

from __future__ import annotations
from .presence import path_exists
from .deps import Dict, List, Tuple, os, re
from .context import Audit, Ctx, Directive
from .files import _TEMP_PREFIXES, file_mode, is_group_writable, is_world_writable, mode_str, resolve_under, ww_no_sticky

# ═══════════════════════════════════════════════════════════════
# HANDLER / SCRIPT CHECKS
# ═══════════════════════════════════════════════════════════════

_INTERPRETERS = {"sh", "bash", "dash", "ksh", "zsh", "env", "perl", "python", "python2",
                 "python3", "ruby", "php", "lua", "busybox", "tclsh", "awk", "gawk"}

_SNMPD_SCRIPT_RULES = {"ww": "SNMP-029", "gw": "SNMP-030", "tmp": "SNMP-031", "rel": "SNMP-033"}
_TRAPD_SCRIPT_RULES = {"ww": "TRAP-002", "gw": "TRAP-016", "tmp": "TRAP-004", "rel": "TRAP-004"}

def exec_targets(argv: List[str]) -> Tuple[List[Tuple[str, bool]], bool]:
    """Return [(path, is_interpreter)] to check in a command vector and whether 'sh -c' is used."""
    if not argv:
        return [], False
    prog = argv[0]
    base = os.path.basename(prog)
    out: List[Tuple[str, bool]] = []
    inline = False
    if base in _INTERPRETERS or re.match(r"^python\d(\.\d+)?$", base):
        out.append((prog, True))
        rest = argv[1:]
        if base == "env":
            while rest and ("=" in rest[0] or rest[0].startswith("-")):
                rest = rest[1:]
            sub, sub_inline = exec_targets(rest)
            return out + sub, sub_inline
        j = 0
        while j < len(rest) and rest[j].startswith("-"):
            if rest[j] in ("-c", "-e", "-E"):
                inline = True
                break
            j += 1
        if not inline and j < len(rest):
            out.append((rest[j], False))
    else:
        out.append((prog, False))
    return out, inline

def check_program(audit: Audit, ctx: Ctx, d: Directive, p: str, rules: Dict[str, str],
                  as_root: bool, is_interp: bool = False) -> None:
    if not p.startswith("/"):
        audit.add_d(rules["rel"], d, f"'{p}' is not an absolute path and is resolved via PATH / cwd.")
        return
    if p.startswith(_TEMP_PREFIXES):
        audit.add_d(rules["tmp"], d, f"{p} is located in a temporary, user-writable directory.")
    if is_interp:
        return
    rp = resolve_under(ctx.root, p)
    if not path_exists(rp):
        where = f" under {ctx.root}." if ctx.root else "."
        audit.add_d("SNMP-035", d, f"{p} does not exist{where}")
        return
    mode = file_mode(rp)
    if is_world_writable(mode):
        tail = "; it is executed as root." if as_root else "."
        audit.add_d(rules["ww"], d, f"{p} has mode {mode_str(mode)} (world-writable){tail}",
                    severity="critical" if as_root else None)
    elif is_group_writable(mode):
        audit.add_d(rules["gw"], d, f"{p} has mode {mode_str(mode)} (group-writable).")
    pm = file_mode(rp.parent)
    if ww_no_sticky(pm):
        audit.add_d(rules["tmp"], d, f"Directory {rp.parent} has mode {mode_str(pm)} "
                    f"(world-writable, no sticky bit).")
