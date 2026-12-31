

from __future__ import annotations
from typing import Dict, List, Optional, Tuple
from .recognise import why_unknown
from .recognise import known_only
from .presence import denied_notes
from .compare import show_diff
from .compare import read_report
from .compare import compare_reports
from .accepted import apply_accepted
from .accepted import load_accepted
from .ui import _strip_ansi
import io
import contextlib
from .presence import path_exists, path_is_dir
from .deps import List, Optional, Path, argparse, sys
from .audit import apply_min_severity, fail_triggered, run_audit
from .config import CONFIG
from .constants import __version__, __website__
from .demo import run_demo
from .export import EXPORTERS, report_to_txt
from .finding_model import SEVERITIES
from .interactive import explain_rule, render_rules
from .remediation import remediation_plan
from .render import render_report
from .templates import TEMPLATES, get_template
from . import ui

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OSnmpdX --snmpd /etc/snmp/snmpd.conf               audit the agent
  OSnmpdX --snmpd /etc/snmp/snmpd.conf --snmpd /etc/snmp/snmpd.local.conf
  OSnmpdX --persistent /var/lib/snmp/snmpd.conf      USM store (perms only)
  OSnmpdX --trapd /etc/snmp/snmptrapd.conf --format md -o trapd.md
  OSnmpdX --client /etc/snmp/snmp.conf
  OSnmpdX --service /etc/default/snmpd --service /lib/systemd/system/snmpd.service
  OSnmpdX --root /mnt/image --format sarif -o snmp.sarif
  OSnmpdX --scan --min-severity medium --fail-on high
  OSnmpdX --list-rules                               rule catalogue
  OSnmpdX --explain SNMP-027                         rule details
  OSnmpdX --template snmpd > snmpd.conf              hardened template
  OSnmpdX --demo                                     self-test

  OSnmpdX --root /mnt/image -o report.html --accept accepted.json
  OSnmpdX --root /mnt/image --baseline old.json        what is new, what was resolved

exit codes: 0 ok, 1 error or not recognised, 2 --fail-on threshold hit, 3 demo detection missed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] Written {p} ({len(text.encode()):,} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[!] Cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(text)
    return 0

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="OSnmpdX",
        description="OSnmpdX — offline, read-only Net-SNMP (snmpd / snmptrapd / snmp.conf) "
                    "configuration auditor.",
        epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_argument_group("targets")
    g.add_argument("--snmpd", action="append", metavar="FILE", help="snmpd.conf / snmpd.local.conf")
    g.add_argument("--persistent", action="append", metavar="FILE",
                   help="persistent USM store (/var/lib/snmp/snmpd.conf); keys never printed")
    g.add_argument("--trapd", action="append", metavar="FILE", help="snmptrapd.conf")
    g.add_argument("--client", action="append", metavar="FILE", help="snmp.conf client defaults")
    g.add_argument("--service", action="append", metavar="FILE",
                   help="/etc/default/snmpd, /etc/sysconfig/snmpd or a systemd unit / drop-in")
    g.add_argument("--root", metavar="DIR", help="auto-discover under an offline root")
    g.add_argument("--scan", action="store_true", help="scan this system (read-only, root '/')")
    g.add_argument("--snmpd-version", metavar="X.Y.Z", help="Net-SNMP version (for EOL checks)")
    o = ap.add_argument_group("output")
    o.add_argument("--format", "-f", choices=["text", *EXPORTERS, "plan"],
                   default=None, help="output format (default: coloured text)")
    o.add_argument("-o", "--output", metavar="FILE", help="write report to FILE")
    o.add_argument("--min-severity", choices=SEVERITIES, default=None, help="hide lower findings")
    o.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    o.add_argument("--baseline", metavar="OLD.json",
                        help="audit, then show what is new and what was resolved since a saved report")
    o.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    o.add_argument("--fail-on", choices=SEVERITIES + ["none"], default=None,
                   help="exit 2 if a finding at/above this severity exists")
    o.add_argument("--brief", action="store_true", help="text output without details")
    o.add_argument("--score-only", action="store_true", help="print only score and grade")
    o.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    i = ap.add_argument_group("information")
    i.add_argument("--list-rules", action="store_true", help="list all rules")
    i.add_argument("--explain", metavar="RULE", help="explain a rule")
    i.add_argument("--template", choices=sorted(TEMPLATES), help="print a hardened template")
    i.add_argument("--demo", action="store_true", help="run the self-test demo")
    i.add_argument("--version", action="version",
                   version=f"OSnmpdX {__version__} — Professional Edition ({__website__})")
    return ap

def cli_main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.no_color:
        ui._NO_COLOR = True
    by_name = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    fmt = args.format or (by_name if by_name in EXPORTERS else "text")
    if args.compare:
        try:
            diff = compare_reports(*(read_report(p) for p in args.compare))
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, "txt" if fmt == "text" else fmt, args.output, args.fail_on or CONFIG.get("fail_on", "none"), _emit)
    if args.demo:
        if not args.output:
            return run_demo(verbose=True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_demo(verbose=True)
        return _emit(_strip_ansi(buf.getvalue()), args.output) or rc
    if args.list_rules:
        render_rules()
        return 0
    if args.explain:
        return 0 if explain_rule(args.explain) else 1
    if args.template:
        return _emit(get_template(args.template) or "", args.output)
    root = "/" if args.scan else args.root
    if root and not path_is_dir(Path(root).expanduser()):
        print(f"[!] Root directory not found: {root}", file=sys.stderr)
        return 1
    lists = (args.snmpd, args.persistent, args.trapd, args.client, args.service)
    for lst in lists:
        for p in lst or []:
            if not path_exists(Path(p).expanduser()):
                print(f"[!] File not found: {p}", file=sys.stderr)
                return 1
    if not any(lists) and not root:
        build_parser().print_help()
        return 1
    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    skipped: List[Tuple[str, str]] = []
    args.snmpd = known_only(args.snmpd, skipped)
    args.persistent = known_only(args.persistent, skipped)
    args.trapd = known_only(args.trapd, skipped)
    args.client = known_only(args.client, skipped)
    args.service = known_only(args.service, skipped)
    for p, why in skipped:
        print(f"[ERROR] not graded: {p} ({why})", file=sys.stderr)
    if skipped and not (root or args.snmpd or args.persistent or args.trapd or args.client or args.service or args.service or args.persistent):
        return 1
    report = run_audit(snmpd=args.snmpd, persistent=args.persistent, trapd=args.trapd,
                       client=args.client, service=args.service, root=root,
                       version=args.snmpd_version)
    if root and not skipped and all(why_unknown(f["path"]) for f in report["files"]):
        print(f"[ERROR] nothing to audit under {root}: no Net-SNMP configuration with settings", file=sys.stderr)
        return 1
    if accepted:
        report = apply_accepted(report, accepted)
    report["notes"] = denied_notes()
    for note in report["notes"]:
        print(f"[!] {note}", file=sys.stderr)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    rep = apply_min_severity(report, min_sev)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if args.baseline:
        try:
            diff = compare_reports(read_report(args.baseline), rep)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, "txt" if fmt == "text" else fmt, args.output, args.fail_on or CONFIG.get("fail_on", "none"), _emit)
    if args.score_only:
        print(f"{rep['score']}/100 {rep['grade']}")
    elif fmt == "text":
        if args.output:
            rc = _emit(report_to_txt(rep), args.output)
            if rc:
                return rc
        else:
            render_report(rep, verbose=not args.brief)
    elif fmt == "plan":
        rc = _emit(remediation_plan(rep), args.output)
        if rc:
            return rc
    else:
        rc = _emit(EXPORTERS[fmt][0](rep), args.output)
        if rc:
            return rc
    if fail_triggered(rep, fail_on):
        print(f"[!] fail-on '{fail_on}' threshold reached", file=sys.stderr)
        return 2
    return 1 if skipped else 0
