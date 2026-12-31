

from __future__ import annotations
from .presence import path_is_dir, path_is_file
from .deps import Any, Dict, List, Optional, Path, Tuple, re
from .context import Audit, Ctx
from .files import file_mode, is_wildcard, parse_version, read_text, resolve_under, tokenize_line, truthy, ver_str
from .syntax import parse_tspec

# ═══════════════════════════════════════════════════════════════
# SERVICE ARGUMENTS (/etc/default, /etc/sysconfig, systemd)
# ═══════════════════════════════════════════════════════════════

_DAEMON_VAL_OPTS = {"-u", "-g", "-c", "-I", "-p", "-x", "-M", "-m"}

def parse_daemon_args(args: List[str]) -> Dict[str, Any]:
    r: Dict[str, Any] = {"user": None, "group": None, "debug": [], "logs": [], "listen": [],
                         "config": [], "I": "", "x": None}
    i = 0
    while i < len(args):
        t = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else None
        if t.startswith("-L") and len(t) >= 3:
            sub, att = t[2], t[3:]
            used = 0
            if sub == "f":
                used = 0 if att else 1
                r["logs"].append(("file", att or (nxt or "")))
            elif sub == "F":
                if att:
                    tgt, used = (nxt or ""), 1
                else:
                    tgt, used = (args[i + 2] if i + 2 < len(args) else ""), 2
                r["logs"].append(("file", tgt))
            elif sub in ("s", "S"):
                used = 0 if att else 1
                r["logs"].append(("syslog", att or (nxt or "")))
            elif sub in ("o", "O", "e", "E"):
                r["logs"].append(("stdio", att))
            elif sub == "n":
                r["logs"].append(("none", ""))
            i += 1 + used
            continue
        if t.startswith("-D") or t == "-d":
            r["debug"].append(t)
            i += 1
            continue
        if t in _DAEMON_VAL_OPTS and nxt is not None:
            if t == "-u":
                r["user"] = nxt
            elif t == "-g":
                r["group"] = nxt
            elif t == "-c":
                r["config"].extend(x for x in nxt.split(",") if x)
            elif t == "-I":
                r["I"] += "," + nxt
            elif t == "-x":
                r["x"] = nxt
            i += 2
            continue
        if t.startswith("-"):
            i += 1
            continue
        r["listen"].append(t)
        i += 1
    return r

def parse_env_file(path: Path) -> Dict[str, Tuple[str, int]]:
    vals: Dict[str, Tuple[str, int]] = {}
    text, _ = read_text(path)
    for i, line in enumerate((text or "").splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$", s)
        if m:
            vals[m.group(1)] = (" ".join(tokenize_line(m.group(2).strip())), i)
    return vals

def parse_unit(files: List[Path]) -> Dict[str, Any]:
    info: Dict[str, Any] = {"exec": None, "user": None, "group": None, "keys": {},
                            "envfiles": [], "env": {}}
    for f in files:
        text, _ = read_text(f)
        section = ""
        for i, line in enumerate((text or "").splitlines(), 1):
            s = line.strip()
            if not s or s[0] in "#;":
                continue
            if s.startswith("["):
                section = s.strip("[]").lower()
                continue
            if section != "service" or "=" not in s:
                continue
            k, v = (x.strip() for x in s.split("=", 1))
            if k == "ExecStart":
                info["exec"] = (v, str(f), i) if v else None
            elif k == "User":
                info["user"] = (v, str(f), i) if v else None
            elif k == "Group":
                info["group"] = (v, str(f), i) if v else None
            elif k == "EnvironmentFile":
                info["envfiles"].append(v.lstrip("-"))
            elif k == "Environment":
                for tok in tokenize_line(v):
                    if "=" in tok:
                        a, b = tok.split("=", 1)
                        info["env"][a] = b
            else:
                info["keys"][k] = v
    return info

def _expand(cmd: str, env: Dict[str, str]) -> str:
    return re.sub(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", lambda m: env.get(m.group(1), ""), cmd)

def classify_service_file(p: Path) -> Tuple[str, str]:
    """→ (daemon, kind) where kind is 'env' or 'unit'."""
    name = p.name.lower()
    parent = p.parent.name.lower()
    daemon = "snmptrapd" if ("trap" in name or "trap" in parent) else "snmpd"
    if p.suffix == ".service" or (p.suffix == ".conf" and parent.endswith(".service.d")):
        return daemon, "unit"
    return daemon, "env"

def analyze_services(files: List[Path], audit: Audit, ctx: Ctx) -> Dict[str, Any]:
    sources: Dict[str, List[Tuple[List[str], str, int, str]]] = {"snmpd": [], "snmptrapd": []}
    units: Dict[str, List[Path]] = {"snmpd": [], "snmptrapd": []}
    unit_users: Dict[str, Any] = {"snmpd": None, "snmptrapd": None}
    for p in files:
        daemon, kind = classify_service_file(p)
        mode = file_mode(p)
        audit.note_file("service", p, mode, kind)
        audit.check_file_perms("service", p)
        if kind == "unit":
            units[daemon].append(p)
            continue
        for var, (val, ln) in parse_env_file(p).items():
            if var == "SNMPDOPTS" or (var == "OPTIONS" and daemon == "snmpd"):
                sources["snmpd"].append((tokenize_line(val), str(p), ln, var))
            elif var == "TRAPDOPTS" or (var == "OPTIONS" and daemon == "snmptrapd"):
                sources["snmptrapd"].append((tokenize_line(val), str(p), ln, var))
    for daemon, ufiles in units.items():
        if not ufiles:
            continue
        ufiles.sort(key=lambda x: (x.suffix != ".service", x.name))
        info = parse_unit(ufiles)
        env: Dict[str, str] = dict(info["env"])
        for ef in info["envfiles"]:
            rp = resolve_under(ctx.root, ef)
            if path_is_file(rp):
                env.update({k: v for k, (v, _l) in parse_env_file(rp).items()})
        unit_users[daemon] = info["user"]
        if info["exec"]:
            cmd, f, ln = info["exec"]
            argv = tokenize_line(_expand(cmd, env))
            if argv:
                sources[daemon].append((argv[1:], f, ln, "ExecStart"))
        keys = info["keys"]
        if (not truthy(keys.get("NoNewPrivileges", "no"))
                and keys.get("ProtectSystem", "no").lower() in ("no", "false", "")):
            audit.add("SVC-008", str(ufiles[-1]), 0, f"{daemon}.service",
                      f"The {daemon} unit sets neither NoNewPrivileges nor ProtectSystem.")
    summary: Dict[str, Any] = {}
    for daemon in ("snmpd", "snmptrapd"):
        srcs = sources[daemon]
        if not srcs and not units[daemon]:
            continue
        users: List[Tuple[str, str, int]] = []
        smux_off = False
        for argv, f, ln, origin in srcs:
            pa = parse_daemon_args(argv)
            ev = f"{origin}: {daemon} " + " ".join(argv)
            if pa["user"] and (daemon == "snmpd" or "/" not in pa["user"]):
                users.append((pa["user"], f, ln))
            if "-smux" in pa["I"]:
                smux_off = True
            if pa["debug"]:
                audit.add("SVC-004", f, ln, ev, "Debug options " + " ".join(pa["debug"]) + " enabled.")
            logs = pa["logs"]
            if logs and all(k == "none" or (k == "file" and v == "/dev/null") for k, v in logs):
                audit.add("SVC-005", f, ln, ev)
            for la in pa["listen"]:
                t, h, _p = parse_tspec(la)
                if t != "unix" and is_wildcard(h):
                    audit.add("SVC-006", f, ln, ev, f"Listening address '{la}' binds all interfaces.")
            if daemon == "snmpd":
                for c in pa["config"]:
                    ctx.extra_configs.append(resolve_under(ctx.root, c))
        if unit_users[daemon]:
            users.append(unit_users[daemon])
        eff: Optional[Tuple[str, str, int]] = None
        for u in users:
            if u[0] in ("root", "0"):
                eff = u
                break
            eff = eff or u
        f0 = srcs[0][1] if srcs else str(units[daemon][0])
        l0 = srcs[0][2] if srcs else 0
        if daemon == "snmpd":
            ctx.snmpd_known = True
            if eff:
                ctx.snmpd_user, ctx.snmpd_user_src = eff[0], (eff[1], eff[2])
            else:
                ctx.snmpd_user_src = (f0, l0)
            if srcs and not smux_off:
                audit.add("SVC-007", f0, l0, "snmpd options without '-I -smux'")
        else:
            ctx.trapd_known = True
            ctx.trapd_user = eff[0] if eff else None
            if ctx.trapd_root():
                who = f"user {eff[0]}" if eff else "(no user switch)"
                audit.add("SVC-003", f0, l0, "snmptrapd " + who)
        summary[daemon] = {"sources": [f"{f}:{ln} ({o})" for _a, f, ln, o in srcs],
                           "user": eff[0] if eff else None}
    return summary

def finalize_services(audit: Audit, ctx: Ctx) -> None:
    if ctx.snmpd_root():
        f, ln = ctx.snmpd_user_src
        audit.add("SVC-001", f, ln, "snmpd user: " + (ctx.snmpd_user or "root (no -u)"))

def analyze_version(audit: Audit, ctx: Ctx) -> None:
    v = ctx.version
    if not v:
        return
    if v < (5, 9):
        audit.add("GEN-007", ctx.version_src, 0, f"net-snmp {ver_str(v)}",
                  f"Detected Net-SNMP {ver_str(v)}; releases before 5.9 are end-of-life.")
    if v < (5, 9, 3) and ctx.has_write:
        audit.add("GEN-008", ctx.version_src, 0, f"net-snmp {ver_str(v)}",
                  f"Net-SNMP {ver_str(v)} with write access configured (CVE-2022-24805..24810).")

def detect_version(root: Path) -> Tuple[Optional[Tuple[int, ...]], str]:
    st = root / "var/lib/dpkg/status"
    if path_is_file(st):
        text, _ = read_text(st)
        for stanza in (text or "").split("\n\n"):
            m = re.search(r"^Package:\s*(snmpd|libsnmp\d+|snmptrapd|libsnmp-base)\s*$", stanza, re.M)
            v = re.search(r"^Version:\s*(?:\d+:)?(\S+)", stanza, re.M)
            if m and v:
                pv = parse_version(v.group(1))
                if pv:
                    return pv, str(st)
    for base in (root / "usr/share/doc", root / "usr/share/licenses"):
        if path_is_dir(base):
            for p in sorted(base.glob("net-snmp*")):
                pv = parse_version(p.name)
                if pv:
                    return pv, str(p)
    return None, ""
