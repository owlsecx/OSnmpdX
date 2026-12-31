

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Set, Tuple
from .files import file_mode, is_world_writable, mask_secrets, mode_str
from .finding_model import sev_rank
from .rules import RULES
from .ui import stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT CONTEXT & FINDINGS
# ═══════════════════════════════════════════════════════════════

class Directive:
    __slots__ = ("name", "args", "raw", "file", "line", "rest", "product")

    def __init__(self, name: str, args: List[str], raw: str, file: str, line: int,
                 rest: str = "", product: str = "") -> None:
        self.name = name
        self.args = args
        self.raw = raw
        self.file = file
        self.line = line
        self.rest = rest
        self.product = product

    def arg(self, i: int, default: str = "") -> str:
        return self.args[i] if i < len(self.args) else default

class Audit:
    """Collects findings for one audit run."""

    def __init__(self) -> None:
        self.findings: List[Dict[str, Any]] = []
        self.files: List[Dict[str, str]] = []
        self.products: Dict[str, List[str]] = {}
        self._seen: set = set()
        self.started = stamp()

    def add(self, rid: str, file: str = "", line: int = 0, evidence: str = "",
            detail: str = "", severity: Optional[str] = None) -> None:
        rule = RULES[rid]
        key = (rid, file, line, evidence)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append({
            "rule": rid,
            "product": rule.product,
            "severity": severity or rule.severity,
            "title": rule.title,
            "file": file,
            "line": line,
            "evidence": mask_secrets(evidence)[:240],
            "detail": detail or rule.desc,
            "cwe": rule.cwe,
            "mitre": rule.mitre,
            "fix": rule.fix,
        })

    def add_d(self, rid: str, d: Directive, detail: str = "",
              severity: Optional[str] = None) -> None:
        self.add(rid, d.file, d.line, d.raw, detail, severity)

    def note_file(self, product: str, path: Path, mode: Optional[int], status: str) -> None:
        self.files.append({"product": product, "path": str(path),
                           "mode": mode_str(mode), "status": status})
        self.products.setdefault(product, []).append(str(path))

    def check_file_perms(self, product: str, path: Path) -> None:
        mode = file_mode(path)
        if is_world_writable(mode):
            self.add("GEN-001", str(path), 0, f"mode {mode_str(mode)}",
                     f"{path} has mode {mode_str(mode)} (world-writable).")

    def sorted_findings(self) -> List[Dict[str, Any]]:
        return sorted(self.findings,
                      key=lambda f: (-sev_rank(f["severity"]), f["rule"], f["file"], f["line"]))

def filter_findings(findings: List[Dict[str, Any]], min_sev: str) -> List[Dict[str, Any]]:
    floor = sev_rank(min_sev)
    return [f for f in findings if sev_rank(f["severity"]) >= floor]

class Ctx:
    """Cross-file facts shared by the analyzers."""

    def __init__(self, root: Optional[Path]) -> None:
        self.root = root
        self.snmpd_known = False
        self.snmpd_user: Optional[str] = None
        self.snmpd_user_src: Tuple[str, int] = ("", 0)
        self.trapd_known = False
        self.trapd_user: Optional[str] = None
        self.version: Optional[Tuple[int, ...]] = None
        self.version_src = ""
        self.has_write = False
        self.v3_present = False
        self.extra_configs: List[Path] = []
        self.secret_files: Set[str] = set()
        self.smux_peer = False

    def snmpd_root(self) -> bool:
        return self.snmpd_known and (self.snmpd_user is None or self.snmpd_user in ("root", "0"))

    def trapd_root(self) -> bool:
        return self.trapd_known and (self.trapd_user is None or self.trapd_user in ("root", "0"))
