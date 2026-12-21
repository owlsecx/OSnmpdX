

from __future__ import annotations
from .deps import Any, Dict, List, Tuple, re
from .context import Audit, Ctx, Directive
from .files import community_weakness, is_loopback, is_wildcard, truthy
from .handlers import _TRAPD_SCRIPT_RULES, check_program, exec_targets
from .snmpd import _level
from .syntax import parse_tspec, source_scope, spec_list, split_opts
from .usm import check_createuser

# ═══════════════════════════════════════════════════════════════
# SNMPTRAPD ANALYZER
# ═══════════════════════════════════════════════════════════════

def analyze_trapd(dirs: List[Directive], audit: Audit, ctx: Ctx) -> Dict[str, Any]:
    as_root = ctx.trapd_root()
    addrs: List[Tuple[str, Directive]] = []
    handlers = 0
    for d in dirs:
        n = d.name
        if n == "disableauthorization" and truthy(d.arg(0, "no")):
            audit.add_d("TRAP-001", d)
        elif n == "traphandle" and len(d.args) >= 2:
            handlers += 1
            argv = d.args[1:]
            targets, inline = exec_targets(argv)
            if inline or any(re.search(r"[;|&`]|\$\(", a) for a in argv[1:]):
                audit.add_d("TRAP-013", d)
            for p, interp in targets:
                check_program(audit, ctx, d, p, _TRAPD_SCRIPT_RULES, as_root, interp)
            if as_root:
                audit.add_d("TRAP-003", d, "traphandle executed by snmptrapd running as root.")
        elif n == "authcommunity":
            _opts, pos = split_opts(d.args)
            if len(pos) >= 2:
                ctx.secret_files.add(d.file)
                w = community_weakness(pos[1])
                if w:
                    audit.add_d("TRAP-005", d, f"authCommunity is weak ({w}).")
                if "execute" in pos[0].lower().split(","):
                    audit.add_d("TRAP-006", d)
                sc, _pl = source_scope(pos[2] if len(pos) > 2 else None)
                if sc == "any":
                    audit.add_d("TRAP-007", d)
        elif n == "authuser":
            _opts, pos = split_opts(d.args)
            if len(pos) >= 2:
                lvl = (_level(pos[2]) if len(pos) > 2 else "") or "auth"
                if lvl == "noauth":
                    audit.add_d("TRAP-008", d, f"authUser '{pos[1]}' accepts noauth.", severity="high")
                elif lvl == "auth":
                    audit.add_d("TRAP-008", d, f"authUser '{pos[1]}' accepts authNoPriv.")
        elif n == "snmptrapdaddr":
            for sp in spec_list(d.args):
                addrs.append((sp, d))
        elif n == "donotlogtraps" and truthy(d.arg(0, "yes")):
            audit.add_d("TRAP-011", d)
        elif n == "forward" and len(d.args) >= 2:
            _t, h, _p = parse_tspec(d.args[1])
            if not is_loopback(h):
                audit.add_d("TRAP-012", d, f"Notifications forwarded to {d.args[1]}.")
        elif n in ("perl", "perlinitfile"):
            audit.add_d("TRAP-014", d)
        elif n == "createuser":
            persistent = "/var/lib/" in d.file or "/var/net-snmp/" in d.file
            check_createuser(audit, ctx, d, persistent=persistent)
    if dirs and not addrs:
        audit.add("TRAP-009", dirs[0].file, 0, "snmpTrapdAddr (absent)",
                  "No snmpTrapdAddr: snmptrapd listens on udp:162 on all interfaces.")
    for sp, d in addrs:
        t, h, _p = parse_tspec(sp)
        if t == "unix":
            continue
        if is_wildcard(h):
            audit.add_d("TRAP-009", d, f"'{sp}' listens on every interface.")
        if t.startswith("tcp") and not is_loopback(h):
            audit.add_d("TRAP-010", d, f"TCP trap listener '{sp}'.")
    return {"handlers": handlers, "addresses": [a for a, _ in addrs],
            "runs_as_root": as_root if ctx.trapd_known else None}
