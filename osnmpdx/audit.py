

from __future__ import annotations
from .presence import path_is_file
from .deps import Any, Dict, List, Optional, Path, Set
from .client import analyze_client
from .constants import __version__
from .context import Audit, Ctx, Directive, filter_findings
from .discovery import discover
from .files import file_mode, is_world_readable, mode_str, parse_version, ver_str
from .finding_model import SEVERITIES, sev_rank
from .parser import parse_conf
from .scoring import compute_score
from .services import analyze_services, analyze_version, finalize_services
from .snmpd import analyze_snmpd
from .snmptrapd import analyze_trapd
from .ui import stamp
from .usm import analyze_persistent, check_persist_dir

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATION
# ═══════════════════════════════════════════════════════════════

def run_audit(snmpd: Optional[List[str]] = None, persistent: Optional[List[str]] = None,
              trapd: Optional[List[str]] = None, client: Optional[List[str]] = None,
              service: Optional[List[str]] = None, root: Optional[str] = None,
              version: Optional[str] = None) -> Dict[str, Any]:
    """Run the full audit. Explicit files and/or an offline root may be combined."""
    audit = Audit()
    rootp = Path(root).expanduser() if root else None
    ctx = Ctx(rootp)
    targets: Dict[str, List[Path]] = {
        "snmpd": [Path(p).expanduser() for p in (snmpd or [])],
        "persistent": [Path(p).expanduser() for p in (persistent or [])],
        "trapd": [Path(p).expanduser() for p in (trapd or [])],
        "client": [Path(p).expanduser() for p in (client or [])],
        "service": [Path(p).expanduser() for p in (service or [])],
        "pdirs": [],
    }
    if rootp is not None:
        disc = discover(rootp)
        for k in ("snmpd", "persistent", "trapd", "client", "service", "pdirs"):
            for p in disc[k]:
                if p not in targets[k]:
                    targets[k].append(p)
        if disc.get("version"):
            ctx.version, ctx.version_src = disc["version"], disc["version_src"]
    if version:
        ctx.version, ctx.version_src = parse_version(version), "--snmpd-version"
    summaries: Dict[str, Any] = {}
    if targets["service"]:
        summaries["service"] = analyze_services(targets["service"], audit, ctx)
    for extra in ctx.extra_configs:
        if path_is_file(extra) and extra not in targets["snmpd"]:
            targets["snmpd"].append(extra)
    if targets["snmpd"]:
        seen: Set[str] = set()
        dirs: List[Directive] = []
        for p in targets["snmpd"]:
            dirs.extend(parse_conf(p, audit, "snmpd", rootp, 0, seen))
        summaries["snmpd"] = analyze_snmpd(dirs, audit, ctx)
    for p in targets["persistent"]:
        summaries.setdefault("usm", []).append(analyze_persistent(p, audit, ctx))
    for p in targets["pdirs"]:
        check_persist_dir(p, audit)
    if targets["trapd"]:
        seen_t: Set[str] = set()
        tdirs: List[Directive] = []
        for p in targets["trapd"]:
            tdirs.extend(parse_conf(p, audit, "snmptrapd", rootp, 0, seen_t))
        summaries["snmptrapd"] = analyze_trapd(tdirs, audit, ctx)
    if targets["client"]:
        cdirs: List[Directive] = []
        for p in targets["client"]:
            cdirs.extend(parse_conf(p, audit, "client", rootp))
        summaries["client"] = analyze_client(cdirs, audit, ctx)
    finalize_services(audit, ctx)
    analyze_version(audit, ctx)
    for f in sorted(ctx.secret_files):
        m = file_mode(Path(f))
        if is_world_readable(m):
            audit.add("GEN-002", f, 0, f"mode {mode_str(m)}",
                      f"{f} contains community strings / credentials and has mode {mode_str(m)}.")
    daemons = [k for k in ("snmpd", "usm", "snmptrapd", "client", "service") if summaries.get(k)]
    if not daemons:
        audit.add("GEN-004", str(rootp or ""), 0, "nothing found")
    findings = audit.sorted_findings()
    score, grade = compute_score(findings)
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    return {
        "tool": "OSnmpdX", "version": __version__, "generated": stamp(),
        "root": str(rootp) if rootp else "", "daemons": daemons,
        "netsnmp_version": ver_str(ctx.version) if ctx.version else "",
        "files": audit.files, "summaries": summaries, "findings": findings,
        "counts": counts, "score": score, "grade": grade,
    }

def apply_min_severity(report: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    rep = dict(report)
    rep["findings"] = filter_findings(report["findings"], min_sev)
    rep["min_severity"] = min_sev
    return rep

def fail_triggered(report: Dict[str, Any], fail_on: str) -> bool:
    if not fail_on or fail_on == "none":
        return False
    floor = sev_rank(fail_on)
    return any(sev_rank(f["severity"]) >= floor for f in report["findings"])
