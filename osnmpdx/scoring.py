

from __future__ import annotations
from .deps import Any, Dict, List, Tuple
from .finding_model import _SEV_PENALTY
from .ui import C

# ═══════════════════════════════════════════════════════════════
# SCORING
# ═══════════════════════════════════════════════════════════════

def compute_score(findings: List[Dict[str, Any]]) -> Tuple[int, str]:
    penalty = 0
    seen = set()
    for f in findings:
        k = (f["rule"], f["severity"])
        if k in seen:
            penalty += _SEV_PENALTY.get(f["severity"], 0) // 3
            continue
        seen.add(k)
        penalty += _SEV_PENALTY.get(f["severity"], 0)
    score = max(0, 100 - penalty)
    return score, _letter(score)

def _letter(score: float) -> str:
    if score >= 97: return "A+"
    if score >= 90: return "A"
    if score >= 80: return "B"
    if score >= 70: return "C"
    if score >= 60: return "D"
    if score >= 40: return "E"
    return "F"

def grade_color(g: str) -> str:
    return {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
            "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}.get(g, C.WHITE)
