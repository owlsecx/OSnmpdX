

from __future__ import annotations
from .compare import DIFF_FORMATS, compare_reports, read_report, render_diff
from .recognise import why_unknown
from .presence import denied_notes
from .accepted import load_accepted
from .accepted import apply_accepted
from .presence import path_exists
from .deps import Any, Dict, List, Optional, Path, Tuple, sys, time
from .audit import apply_min_severity, run_audit
from .config import CONFIG, _CONFIG_FILE, save_config
from .constants import __author__, __version__, __website__
from .demo import run_demo
from .discovery import discover
from .files import parse_int, ver_str
from .finding_model import MITRE_NAMES, PRODUCTS, SEVERITIES, _SEV_COLOR, sev_label
from .remediation import _PLAN_CMDS, remediation_plan
from .render import render_report
from .rules import RULES
from .save import offer_clipboard, offer_export, offer_save
from .templates import TEMPLATES
from . import ui
from .ui import C, ask, banner, clear, color, err, hint, info, menu_choice, ok, pause, print_header, section, spinner_run, table, terminal_width, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {}

def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts, and say what could not be read."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    for note in denied_notes():
        warn(note)
    return dict(rep, min_severity=CONFIG.get("min_severity", "info"))


def _finish(report: Dict[str, Any], label: str) -> None:
    if all(why_unknown(f["path"]) for f in report["files"]):
        err("Not graded: no Net-SNMP configuration with settings.")
        return
    rep = apply_min_severity(_without_accepted(report), CONFIG.get("min_severity", "info"))
    render_report(rep)
    _LAST["report"] = rep
    offer_export(rep, label)

def _ask_path(prompt: str, default: str = "") -> Optional[str]:
    p = ask(prompt, default).strip().strip("'\"")
    if not p:
        err("No path entered.")
        return None
    if not path_exists(Path(p).expanduser()):
        err(f"Not found: {p}")
        return None
    return p

_FILE_DEFAULTS: Dict[str, Tuple[str, str]] = {
    "snmpd": ("/etc/snmp/snmpd.conf", "snmpd"),
    "usm": ("/var/lib/snmp/snmpd.conf", "persistent"),
    "snmptrapd": ("/etc/snmp/snmptrapd.conf", "trapd"),
    "client": ("/etc/snmp/snmp.conf", "client"),
    "service": ("/etc/default/snmpd", "service"),
}

def module_file(product: str) -> None:
    default, key = _FILE_DEFAULTS[product]
    print_header(f"Audit {PRODUCTS[product]}")
    if product == "usm":
        hint("Only permissions and protocols are reported; key material is never printed.")
    p = _ask_path("File", default)
    if not p:
        return
    kw: Dict[str, Any] = {key: [p]}
    rep = spinner_run(lambda: run_audit(**kw), "auditing")
    _finish(rep, product)

def module_root() -> None:
    print_header("Auto-discover under an offline root")
    hint("Point at a mounted image, container rootfs or extracted backup.")
    p = _ask_path("Root directory", CONFIG.get("default_root", "/"))
    if not p:
        return
    found = discover(Path(p).expanduser())
    section("Discovered")
    n = 0
    for k in ("snmpd", "persistent", "trapd", "client", "service", "pdirs"):
        for f in found[k]:
            print(f"  {color(k, C.CYAN):<22} {f}")
            n += 1
    if found.get("version"):
        info(f"Net-SNMP version: {ver_str(found['version'])} ({found['version_src']})")
    if not n:
        warn("Nothing found.")
    rep = spinner_run(lambda: run_audit(root=p), "auditing")
    _finish(rep, "root")

def module_scan() -> None:
    print_header("Scan this system (read-only)")
    info("Reads /etc/snmp, /var/lib/snmp, /etc/default and systemd units; nothing is modified.")
    rep = spinner_run(lambda: run_audit(root="/"), "scanning")
    _finish(rep, "scan")

def render_rules(product: Optional[str] = None) -> None:
    rows = []
    for r in RULES.values():
        if product and r.product != product:
            continue
        rows.append([r.rid, color(r.severity, _SEV_COLOR[r.severity]), r.product, r.cwe, r.mitre, r.title])
    table(["Rule", "Sev", "Product", "CWE", "MITRE", "Title"], rows, max_col=58)
    print()
    info(f"{len(rows)} rule(s).")

def explain_rule(rid: str) -> bool:
    r = RULES.get(rid.strip().upper())
    if not r:
        err(f"Unknown rule '{rid}'.")
        close = [k for k in RULES if k.startswith(rid.strip().upper()[:3])]
        if close:
            hint("Known: " + ", ".join(close[:12]) + (" …" if len(close) > 12 else ""))
        return False
    print_header(f"{r.rid} — {r.title}")
    print(f"  {color('Severity :', C.DIM)} {sev_label(r.severity)}")
    print(f"  {color('Product  :', C.DIM)} {PRODUCTS.get(r.product, r.product)}")
    print(f"  {color('CWE      :', C.DIM)} {r.cwe}")
    mname = MITRE_NAMES.get(r.mitre, "")
    print(f"  {color('MITRE    :', C.DIM)} {r.mitre}  {color(mname, C.DIM)}")
    section("Description")
    wrap_print(r.desc, indent=4, clr=C.WHITE)
    section("Remediation")
    wrap_print(r.fix, indent=4, clr=C.GREEN)
    if r.rid in _PLAN_CMDS:
        section("Plan snippet")
        print("    " + color(_PLAN_CMDS[r.rid], C.MAGENTA))
    return True

def module_rules() -> None:
    print_header("Rule catalogue")
    opts = {"1": "All rules", "2": "snmpd", "3": "SNMPv3 USM", "4": "snmptrapd",
            "5": "snmp.conf client", "6": "service / systemd", "7": "General"}
    ch = menu_choice(opts, "Filter")
    if not ch:
        return
    prod = {"1": None, "2": "snmpd", "3": "usm", "4": "snmptrapd", "5": "client",
            "6": "service", "7": "general"}[ch]
    render_rules(prod)

def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule id (e.g. SNMP-027)")
    if rid:
        explain_rule(rid)

def module_templates() -> None:
    print_header("Hardened configuration templates")
    keys = list(TEMPLATES)
    opts = {str(i + 1): f"{k:<10} → {TEMPLATES[k][0]}" for i, k in enumerate(keys)}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    name = keys[int(ch) - 1]
    fname, content = TEMPLATES[name]
    section(fname)
    for ln in content.splitlines():
        clr = C.DIM if ln.startswith("#") else C.WHITE
        print("    " + color(ln, clr))
    offer_save(content, fname)
    offer_clipboard(content)

def module_plan() -> None:
    print_header("Remediation plan for last audit")
    rep = _LAST.get("report")
    if not rep:
        warn("Run an audit first.")
        return
    plan = remediation_plan(rep)
    for ln in plan.splitlines():
        print("  " + color(ln, C.DIM if ln.startswith("#") else C.WHITE))
    offer_save(plan, "osnmpdx-plan.sh")

def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OSnmpdX; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "osnmpdx-comparison.html")


def module_settings() -> None:
    print_header("Settings")
    info(f"Config file: {_CONFIG_FILE}")
    rows = [[k, str(v)] for k, v in CONFIG.items()]
    table(["Key", "Value"], rows, max_col=60)
    print()
    key = ask("Key to change (blank = back)")
    if not key:
        return
    if key not in CONFIG:
        err("Unknown key.")
        return
    cur = CONFIG[key]
    val = ask(f"New value for {key}", str(cur))
    if isinstance(cur, bool):
        CONFIG[key] = val.lower() in ("1", "y", "yes", "true", "on")
    elif isinstance(cur, int):
        iv = parse_int(val)
        if iv is None:
            err("Not an integer.")
            return
        CONFIG[key] = iv
    else:
        if key == "min_severity" and val not in SEVERITIES:
            err(f"Must be one of {SEVERITIES}")
            return
        if key == "fail_on" and val not in SEVERITIES + ["none"]:
            err("Must be a severity or 'none'.")
            return
        CONFIG[key] = val
    if save_config(CONFIG):
        ok("Saved.")

def module_demo() -> None:
    run_demo(verbose=True)

def module_about() -> None:
    print_header("About OSnmpdX")
    lines = [
        ("Tool", "OSnmpdX — offline Net-SNMP agent configuration auditor"),
        ("Version", f"{__version__} — Professional Edition"),
        ("Author", __author__), ("Website", __website__), ("License", "GPL-3.0"),
        ("Covers", "snmpd.conf, snmpd.local.conf, /var/lib/snmp, snmptrapd.conf, snmp.conf, units"),
        ("Rules", str(len(RULES))), ("Mode", "Read-only, stdlib only, offline: never sends SNMP / scans"),
        ("Settings", str(_CONFIG_FILE)),
    ]
    for k, v in lines:
        print(f"  {color(k + ':', C.DIM):<22} {color(v, C.WHITE)}")
    section("Why SNMP matters")
    wrap_print("A single 'rocommunity public' leaks interfaces, routes, ARP neighbours, installed "
               "software and every process command line (hrSWRunParameters often carries passwords). "
               "Any write credential reaching NET-SNMP-EXTEND-MIB is remote command execution as the "
               "snmpd user - which is root unless '-u' is set.", indent=4)

_MENU_ITEMS: List[Tuple[str, str, str, str]] = [
    ("1", C.GREEN, "Audit snmpd.conf", "communities, VACM, extend, AgentX"),
    ("2", C.GREEN, "Audit USM store", "/var/lib/snmp/snmpd.conf (perms)"),
    ("3", C.GREEN, "Audit snmptrapd", "snmptrapd.conf"),
    ("4", C.GREEN, "Audit snmp.conf", "client defaults"),
    ("5", C.GREEN, "Audit service args", "/etc/default/snmpd, units"),
    ("6", C.CYAN, "Auto-discover root", "offline image / rootfs"),
    ("7", C.CYAN, "Scan this system", "read-only scan of /"),
    ("8", C.BLUE, "Rule catalogue", "CWE / MITRE mapping"),
    ("9", C.BLUE, "Explain rule", "details + remediation"),
    ("T", C.BLUE, "Hardened templates", "snmpd / snmptrapd / client / unit"),
    ("P", C.MAGENTA, "Remediation plan", "for last audit"),
    ("D", C.MAGENTA, "Self-test demo", "weak vs hardened"),
    ("C", C.MAGENTA, "Compare reports", "what is new, what was resolved"),
    ("S", C.YELLOW, "Settings", ""),
    ("A", C.YELLOW, "About", ""),
    ("X", C.RED, "Exit", ""),
]

_DISPATCH: Dict[str, Any] = {
    "1": lambda: module_file("snmpd"),
    "2": lambda: module_file("usm"),
    "3": lambda: module_file("snmptrapd"),
    "4": lambda: module_file("client"),
    "5": lambda: module_file("service"),
    "6": module_root, "7": module_scan, "8": module_rules, "9": module_explain,
    "T": module_templates, "P": module_plan, "D": module_demo,
    "C": module_compare, "S": module_settings, "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if ui._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                print()
                sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
