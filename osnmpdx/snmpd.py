

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Set, Tuple, re
from .context import Audit, Ctx, Directive
from .files import _TEMP_PREFIXES, community_weakness, file_mode, is_loopback, is_wildcard, is_world_writable, mode_str, parse_octal, resolve_under, truthy, ww_no_sticky
from .handlers import _SNMPD_SCRIPT_RULES, check_program, exec_targets
from .syntax import OID_ARP, OID_EXTEND, OID_EXTTABLE, OID_HRSWRUN, OID_USM, OID_VACM, norm_oid, oid_str, parse_snmpcmd, parse_tspec, source_scope, spec_list, split_opts
from .usm import check_createuser

# ═══════════════════════════════════════════════════════════════
# SNMPD ANALYZER
# ═══════════════════════════════════════════════════════════════

KNOWN_SNMPD: Set[str] = set("""
rocommunity rwcommunity rocommunity6 rwcommunity6 com2sec com2sec6 com2secunix group access view
rouser rwuser createuser authcommunity authuser authgroup authaccess setaccess vacmview
vacmaccess vacmgroup vacmauthaccess agentaddress agentuser agentgroup agentsecname iquerysecname
syscontact syslocation sysname sysdescr sysobjectid sysservices trapsink trap2sink informsink
trapsess trapcommunity authtrapenable v1trapaddress master agentxsocket agentxperms
agentxretries agentxtimeout agentxpinginterval smuxpeer smuxsocket extend extendfix exec execfix
sh pass pass_persist pass_timeout proxy dlmod perl disableperl perlinitfile includefile
includedir includealldisks persistentdir dodebugging debugtokens logtimestamp
dontlogtcpwrappersconnects norangecheck override injecthandler table add_row proc procfix disk
load swap file logmatch ignoredisk skipnfsinhostresources storageusenfs realstorageunits
interface interface_fadeout interface_replace_old diskio monitor defaultmonitors
linkupdownnotifications notificationevent setevent strictdisman engineid engineidtype
engineidnic oldengineid leave_pidfile maxgetbulkrepeats maxgetbulkresponses serverrecvbuf
serversendbuf clientaddr clientaddrusesport mibs mibdirs mibfile nopersistentload
nopersistentsave tempfilepattern notimelog usmuser setserialno engineboots ifxtablecachetimeout
lmsensors hrstorage_fs_types ignoreinterface includesearch sourcefilteraddress sourcefiltertype
avoid_64bit_counters defversion defcommunity quit
""".split())

_NONE_VIEWS = {"none", '""', "", "_none_", "-"}

def _level(tok: str) -> str:
    t = tok.lower()
    if t.startswith("noauth"):
        return "noauth"
    if t.startswith("priv") or t == "authpriv":
        return "priv"
    if t.startswith("auth"):
        return "auth"
    return ""

_LEAK_RE = re.compile(
    r"([\w.+-]+@[\w-]+\.[\w.-]+)|(\+?\d[\d\s().-]{7,}\d)|(\b\d{1,3}(?:\.\d{1,3}){3}\b)|"
    r"\b(pass(?:word)?|pwd|secret|token|key|vpn|root|admin|rack\s*\d+|room\s*[\w.]+|"
    r"floor\s*\d+|cage|building\s*\w+|home|alarm|badge)\b", re.I)

def _exposes(views: Dict[str, List[Tuple[bool, Tuple[int, ...]]]],
             scope: Tuple[str, Any], target: Tuple[int, ...]) -> bool:
    """Does a credential scope (full / oid / view) give access to any part of target?"""
    kind, val = scope
    if kind == "full":
        return True
    if kind == "oid" and val is not None:
        return target[:len(val)] == val or val[:len(target)] == target
    if kind == "view":
        ent = views.get(val, [])
        best: Optional[bool] = None
        blen = -1
        for inc, o in ent:
            if target[:len(o)] == o and len(o) > blen:
                best, blen = inc, len(o)
        if best:
            return True
        return any(inc and o[:len(target)] == target and len(o) > blen for inc, o in ent)
    return False

def _check_script_directive(d: Directive, audit: Audit, ctx: Ctx, as_root: bool) -> None:
    n = d.name
    a = list(d.args)
    if a and (a[0].startswith(".") or a[0][:1].isdigit()):
        a = a[1:]
    argv = a[1:]
    if n == "sh" and argv:
        argv = ["/bin/sh"] + argv
    targets, inline = exec_targets(argv)
    if inline:
        audit.add_d("SNMP-034", d)
    for p, interp in targets:
        check_program(audit, ctx, d, p, _SNMPD_SCRIPT_RULES, as_root, interp)
    if as_root:
        audit.add_d("SNMP-032", d, f"'{n}' handler runs with root privileges.")

def _check_trapsess(d: Directive, audit: Audit, ctx: Ctx) -> None:
    opts, pos = parse_snmpcmd(d.args)
    ver = opts.get("-v", "")
    if ver in ("1", "2c"):
        audit.add_d("SNMP-046", d)
        c = opts.get("-c")
        w = community_weakness(c) if c else None
        if w:
            audit.add_d("SNMP-045", d, f"trapsess community is weak ({w}).")
    elif ver == "3":
        probs = []
        if opts.get("-l", "").lower() != "authpriv":
            probs.append("security level " + (opts.get("-l") or "not set"))
        if opts.get("-a", "").upper() == "MD5":
            probs.append("MD5 authentication")
        if opts.get("-x", "").upper() in ("DES", "3DES"):
            probs.append("DES privacy")
        if probs:
            audit.add_d("SNMP-047", d, "trapsess uses " + ", ".join(probs) + ".")
    if "-A" in opts or "-X" in opts or "-c" in opts:
        ctx.secret_files.add(d.file)

def analyze_snmpd(dirs: List[Directive], audit: Audit, ctx: Ctx) -> Dict[str, Any]:
    root = ctx.root
    for d in dirs:
        if d.name == "agentuser" and d.args:
            ctx.snmpd_user = d.args[0]
            ctx.snmpd_known = True
            ctx.snmpd_user_src = (d.file, d.line)
    as_root = ctx.snmpd_root()
    views: Dict[str, List[Tuple[bool, Tuple[int, ...]]]] = {}
    communities: List[Dict[str, Any]] = []
    com2sec: List[Dict[str, Any]] = []
    groups: List[Tuple[str, str, str, Directive]] = []
    access: List[Dict[str, Any]] = []
    users: List[Dict[str, Any]] = []
    view_refs: List[Tuple[str, Directive]] = []
    agent_addrs: List[Tuple[str, Directive]] = []
    master_agentx: Optional[Directive] = None
    agentx_perms: Optional[Directive] = None
    agentx_socks: List[Tuple[str, Directive]] = []
    pass_dirs: List[Directive] = []
    trapcomm: Optional[str] = None
    sinks: List[Directive] = []
    authtrap: Optional[Directive] = None

    for d in dirs:
        n = d.name
        if n == "view":
            _opts, pos = split_opts(d.args)
            if len(pos) >= 3:
                o = norm_oid(pos[2])
                if o is not None:
                    inc = pos[1].lower().startswith("incl")
                    views.setdefault(pos[0], []).append((inc, o))
                    if inc and o == (1, 3, 6, 1)[:len(o)]:
                        audit.add_d("SNMP-020", d, f"View '{pos[0]}' includes {oid_str(o)} - the whole tree.")
        elif n in ("rocommunity", "rwcommunity", "rocommunity6", "rwcommunity6"):
            opts, pos = split_opts(d.args)
            if not pos:
                continue
            scope: Tuple[str, Any]
            if "-v" in opts:
                scope = ("view", opts["-v"])
                view_refs.append((opts["-v"], d))
            elif len(pos) >= 3 and norm_oid(pos[2]) is not None:
                scope = ("oid", norm_oid(pos[2]))
            else:
                scope = ("full", None)
            communities.append({"comm": pos[0], "source": pos[1] if len(pos) > 1 else None,
                                "scope": scope, "rw": n.startswith("rw"), "d": d, "kind": n})
            ctx.secret_files.add(d.file)
        elif n in ("com2sec", "com2sec6"):
            _opts, pos = split_opts(d.args)
            if len(pos) >= 3:
                com2sec.append({"sec": pos[0], "source": pos[1], "comm": pos[2], "d": d})
                ctx.secret_files.add(d.file)
        elif n == "group":
            _opts, pos = split_opts(d.args)
            if len(pos) >= 3:
                groups.append((pos[0], pos[1].lower(), pos[2], d))
                if pos[1].lower() in ("usm", "tsm", "ksm"):
                    ctx.v3_present = True
        elif n == "access":
            pos = d.args
            if len(pos) >= 7:
                acc = {"group": pos[0], "model": pos[2].lower(), "level": _level(pos[3]),
                       "read": pos[5], "write": pos[6],
                       "notify": pos[7] if len(pos) > 7 else "none", "d": d}
                access.append(acc)
                for vn in (acc["read"], acc["write"], acc["notify"]):
                    if vn.lower() not in _NONE_VIEWS:
                        view_refs.append((vn, d))
        elif n in ("rouser", "rwuser"):
            opts, pos = split_opts(d.args)
            if not pos:
                continue
            ctx.v3_present = True
            lv = _level(pos[1]) if len(pos) > 1 else ""
            level = lv or "auth"
            if "-v" in opts:
                scope = ("view", opts["-v"])
                view_refs.append((opts["-v"], d))
            else:
                oid_tok = pos[2] if (lv and len(pos) > 2) else (pos[1] if (len(pos) > 1 and not lv) else "")
                o = norm_oid(oid_tok) if oid_tok else None
                scope = ("oid", o) if o is not None else ("full", None)
            users.append({"user": pos[0], "level": level, "rw": n == "rwuser", "scope": scope, "d": d})
        elif n == "createuser":
            check_createuser(audit, ctx, d, persistent=False)
        elif n == "agentaddress":
            for sp in spec_list(d.args):
                agent_addrs.append((sp, d))
        elif n == "master" and d.arg(0).lower() == "agentx":
            master_agentx = d
        elif n == "agentxperms":
            agentx_perms = d
        elif n == "agentxsocket":
            for sp in spec_list(d.args):
                agentx_socks.append((sp, d))
        elif n in ("extend", "extendfix", "exec", "execfix", "sh"):
            _check_script_directive(d, audit, ctx, as_root)
        elif n in ("pass", "pass_persist"):
            _opts, pos = split_opts(d.args, ("-p",))
            if len(pos) >= 2:
                targets, _inline = exec_targets(pos[1:])
                for p, interp in targets:
                    check_program(audit, ctx, d, p, _SNMPD_SCRIPT_RULES, as_root, interp)
                if as_root:
                    audit.add_d("SNMP-032", d, f"'{n}' handler runs with root privileges.")
                pass_dirs.append(d)
        elif n == "proxy":
            opts, _pos = parse_snmpcmd(d.args)
            audit.add_d("SNMP-038", d)
            if opts.get("-v", "") in ("1", "2c") or "-c" in opts:
                audit.add_d("SNMP-039", d)
                ctx.secret_files.add(d.file)
        elif n in ("trapsink", "trap2sink", "informsink"):
            sinks.append(d)
            ctx.secret_files.add(d.file)
        elif n == "trapcommunity" and d.args:
            trapcomm = d.args[0]
            w = community_weakness(trapcomm)
            if w:
                audit.add_d("SNMP-045", d, f"trapcommunity is weak ({w}).")
        elif n == "trapsess":
            _check_trapsess(d, audit, ctx)
        elif n == "authtrapenable":
            authtrap = d
        elif n == "dontlogtcpwrappersconnects" and (not d.args or truthy(d.arg(0))):
            audit.add_d("SNMP-049", d)
        elif n in ("syscontact", "syslocation", "sysname", "sysdescr"):
            hits = sorted({m.group(0).strip() for m in _LEAK_RE.finditer(d.rest)})
            if hits:
                audit.add_d("SNMP-050", d, f"{d.raw.split()[0]} reveals: " + ", ".join(hits[:5]) + ".")
        elif n == "smuxpeer":
            ctx.smux_peer = True
            audit.add_d("SNMP-051", d)
            ctx.secret_files.add(d.file)
        elif n == "smuxsocket" and d.args:
            _t, h, _p = parse_tspec(d.args[0])
            if not is_loopback(h):
                audit.add_d("SNMP-052", d, f"SMUX bound to '{d.args[0]}'.")
        elif n in ("perl", "perlinitfile"):
            audit.add_d("SNMP-053", d)
        elif n == "dlmod" and len(d.args) >= 2:
            p = d.args[1]
            rp = resolve_under(root, p)
            bad = (p.startswith(_TEMP_PREFIXES) or is_world_writable(file_mode(rp))
                   or ww_no_sticky(file_mode(rp.parent)))
            tail = " from a user-writable location." if bad else "."
            audit.add_d("SNMP-054", d, f"Module {p} loaded into snmpd{tail}",
                        severity="high" if bad else None)
        elif n == "persistentdir" and d.args:
            p = d.args[0]
            if (p.rstrip("/") + "/").startswith(_TEMP_PREFIXES) or ww_no_sticky(file_mode(resolve_under(root, p))):
                audit.add_d("SNMP-056", d, f"persistentDir {p} is user-writable.")
        elif n in ("dodebugging", "debugtokens"):
            if n == "debugtokens" or truthy(d.arg(0, "0")):
                audit.add_d("SNMP-057", d)
        elif n not in KNOWN_SNMPD:
            audit.add_d("SNMP-059", d, f"Unknown token '{d.raw.split()[0]}'.")

    # ── com2sec communities ──
    group_models: Dict[str, List[Tuple[str, str]]] = {}
    for gname, model, sec, _gd in groups:
        group_models.setdefault(sec, []).append((gname, model))
    for c in com2sec:
        d = c["d"]
        sc, _pl = source_scope(c["source"])
        if sc == "any":
            audit.add_d("SNMP-009", d, f"com2sec '{c['sec']}' accepts its community from any source.")
        elif sc == "broad":
            audit.add_d("SNMP-007", d, f"com2sec source {c['source']} is very broad.")
        w = community_weakness(c["comm"])
        if w:
            audit.add_d("SNMP-001" if w == "vendor default" else "SNMP-002", d,
                        f"com2sec community is weak ({w}).")
        rw = False
        read_scope: Tuple[str, Any] = ("view", "")
        for gname, model in group_models.get(c["sec"], []):
            for acc in access:
                if acc["group"] == gname and acc["model"] in ("any", model):
                    if acc["write"].lower() not in _NONE_VIEWS:
                        rw = True
                    read_scope = ("view", acc["read"])
        communities.append({"comm": c["comm"], "source": c["source"], "scope": read_scope,
                            "rw": rw, "d": d, "kind": "com2sec"})

    # ── community checks ──
    ro_set = {c["comm"] for c in communities if not c["rw"]}
    for c in communities:
        d = c["d"]
        if c["kind"] == "com2sec":
            if c["rw"] and c["comm"] in ro_set:
                audit.add_d("SNMP-010", d)
            continue
        w = community_weakness(c["comm"])
        sc, plen = source_scope(c["source"])
        if c["rw"]:
            audit.add_d("SNMP-003", d)
            if w:
                audit.add_d("SNMP-004", d, f"Read-write community is weak ({w}).")
            if sc == "any":
                audit.add_d("SNMP-006", d, "Read-write community usable from any address.")
            if c["comm"] in ro_set:
                audit.add_d("SNMP-010", d)
        if w == "vendor default":
            audit.add_d("SNMP-001", d, f"Community '{c['comm']}' is a vendor default.")
        elif w:
            audit.add_d("SNMP-002", d, f"Community is weak ({w}).")
        if sc == "any" and not c["rw"]:
            audit.add_d("SNMP-005", d, "Community has no SOURCE restriction (any address).")
        elif sc == "broad":
            audit.add_d("SNMP-007", d, f"SOURCE {c['source']} is a /{plen} network.")
        if c["scope"][0] == "full":
            audit.add_d("SNMP-008", d)

    # ── exposure ──
    read_scopes: List[Tuple[Tuple[str, Any], Directive, str]] = []
    write_scopes: List[Tuple[Tuple[str, Any], Directive, str]] = []
    for c in communities:
        read_scopes.append((c["scope"], c["d"], "community"))
        if c["rw"] and c["kind"] != "com2sec":
            write_scopes.append((c["scope"], c["d"], "rwcommunity"))
    for u in users:
        read_scopes.append((u["scope"], u["d"], "user " + u["user"]))
        if u["rw"]:
            write_scopes.append((u["scope"], u["d"], "rwuser " + u["user"]))
    for acc in access:
        if acc["read"].lower() not in _NONE_VIEWS:
            read_scopes.append((("view", acc["read"]), acc["d"], "group " + acc["group"]))
        if acc["write"].lower() not in _NONE_VIEWS:
            write_scopes.append((("view", acc["write"]), acc["d"], "group " + acc["group"]))
    for scope, d, who in read_scopes:
        if _exposes(views, scope, OID_HRSWRUN):
            audit.add_d("SNMP-021", d, f"{who} can read hrSWRunTable (process command lines).")
        if any(_exposes(views, scope, o) for o in OID_ARP):
            audit.add_d("SNMP-022", d, f"{who} can read the ARP / neighbour tables.")
        if _exposes(views, scope, OID_EXTEND) or _exposes(views, scope, OID_EXTTABLE):
            audit.add_d("SNMP-023", d, f"{who} can read extend / exec command output.")
    ctx.has_write = bool(write_scopes)
    for scope, d, who in write_scopes:
        if _exposes(views, scope, OID_EXTEND):
            audit.add_d("SNMP-027", d, f"{who} can SET nsExtendObjects -> command execution.")
        if _exposes(views, scope, OID_USM) or _exposes(views, scope, OID_VACM):
            audit.add_d("SNMP-028", d, f"{who} can SET USM / VACM tables.")
    if write_scopes:
        for d in pass_dirs:
            audit.add_d("SNMP-036", d)

    # ── VACM access & users ──
    for acc in access:
        d = acc["d"]
        if acc["model"] in ("v1", "v2c", "any") and acc["write"].lower() not in _NONE_VIEWS:
            audit.add_d("SNMP-013", d, f"Group '{acc['group']}' ({acc['model']}) has write view '{acc['write']}'.")
        if acc["model"] in ("usm", "any") and acc["level"] == "noauth":
            audit.add_d("SNMP-014", d, f"Group '{acc['group']}' allows noauth for model {acc['model']}.")
        elif acc["model"] == "usm" and acc["level"] == "auth":
            audit.add_d("SNMP-015", d, f"Group '{acc['group']}' uses authNoPriv.")
    for u in users:
        d = u["d"]
        if u["rw"]:
            audit.add_d("SNMP-018", d)
            if u["level"] != "priv":
                audit.add_d("SNMP-019", d, f"rwuser '{u['user']}' level is {u['level']}.")
        elif u["level"] == "noauth":
            audit.add_d("SNMP-016", d)
        elif u["level"] == "auth":
            audit.add_d("SNMP-017", d, f"rouser '{u['user']}' uses authNoPriv.")

    for vn, d in view_refs:
        if vn not in views:
            audit.add_d("SNMP-055", d, f"View '{vn}' is referenced but never defined.")

    # ── protocol versions ──
    v12 = bool(communities) or any(m in ("v1", "v2c") for _, m, _, _ in groups)
    if v12:
        d0 = communities[0]["d"] if communities else [g[3] for g in groups if g[1] in ("v1", "v2c")][0]
        audit.add_d("SNMP-011" if ctx.v3_present else "SNMP-012", d0)

    # ── listening addresses ──
    if dirs and not agent_addrs:
        audit.add("SNMP-025", dirs[0].file, 0, "agentAddress (absent)")
    for sp, d in agent_addrs:
        t, h, _p = parse_tspec(sp)
        if t == "unix":
            continue
        if is_wildcard(h):
            audit.add_d("SNMP-024", d, f"'{sp}' listens on every interface.")
        if t.startswith("tcp") and not is_loopback(h):
            audit.add_d("SNMP-026", d, f"TCP listener '{sp}'.")

    # ── AgentX ──
    if master_agentx is not None:
        socks = agentx_socks or [("/var/agentx/master", master_agentx)]
        for sp, d in socks:
            t, h, _p = parse_tspec(sp)
            if t == "unix":
                m = file_mode(resolve_under(root, h))
                if is_world_writable(m):
                    audit.add_d("SNMP-043", d, f"{h} has mode {mode_str(m)}.")
            elif not is_loopback(h):
                audit.add_d("SNMP-040", d, f"AgentX listening on '{sp}' (no authentication).",
                            severity="critical" if is_wildcard(h) else None)
        if agentx_perms is None:
            audit.add_d("SNMP-044", master_agentx)
        else:
            sp_m = parse_octal(agentx_perms.arg(0))
            dp_m = parse_octal(agentx_perms.arg(1)) if len(agentx_perms.args) > 1 else None
            if sp_m is not None and sp_m & 0o002:
                audit.add_d("SNMP-041", agentx_perms, f"Socket permissions {agentx_perms.arg(0)}.")
            if dp_m is not None and dp_m & 0o002:
                audit.add_d("SNMP-042", agentx_perms, f"Directory permissions {agentx_perms.arg(1)}.")

    # ── notifications ──
    for d in sinks:
        _opts, pos = split_opts(d.args)
        comm = pos[1] if len(pos) > 1 else (trapcomm or "public")
        w = community_weakness(comm)
        if w:
            src = "explicit" if len(pos) > 1 else ("trapcommunity" if trapcomm else "implicit default 'public'")
            audit.add_d("SNMP-045", d, f"Sink community is weak ({w}; {src}).")
        audit.add_d("SNMP-046", d)
    if authtrap is not None and authtrap.arg(0) != "1":
        audit.add_d("SNMP-048", authtrap)
    elif authtrap is None and dirs:
        audit.add("SNMP-048", dirs[0].file, 0, "authtrapenable (absent, default 2 = off)")

    return {"communities": len(communities),
            "rw_communities": sum(1 for c in communities if c["rw"]),
            "v3_users": len(users), "views": sorted(views),
            "agent_addresses": [a for a, _ in agent_addrs],
            "agentx": master_agentx is not None, "write_access": ctx.has_write,
            "runs_as_root": as_root if ctx.snmpd_known else None}
