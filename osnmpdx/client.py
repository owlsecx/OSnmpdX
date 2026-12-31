

from __future__ import annotations
from .deps import Any, Dict, List, Path
from .context import Audit, Ctx, Directive
from .files import community_weakness, file_mode, is_world_readable, mode_str
from .syntax import _SECRET_DIRECTIVES

# ═══════════════════════════════════════════════════════════════
# CLIENT snmp.conf ANALYZER
# ═══════════════════════════════════════════════════════════════

def analyze_client(dirs: List[Directive], audit: Audit, ctx: Ctx) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for d in dirs:
        n = d.name
        v = d.arg(0)
        if n == "defversion":
            out["defVersion"] = v
            if v in ("1", "2c"):
                audit.add_d("CLI-001", d)
        elif n == "defsecuritylevel":
            out["defSecurityLevel"] = v
            if v.lower() == "noauthnopriv":
                audit.add_d("CLI-002", d)
            elif v.lower() == "authnopriv":
                audit.add_d("CLI-003", d)
        elif n == "defcommunity" and v:
            audit.add_d("CLI-005", d)
            w = community_weakness(v)
            if w:
                audit.add_d("CLI-004", d, f"defCommunity is weak ({w}).")
        elif n == "defauthtype" and v.upper() == "MD5":
            audit.add_d("CLI-006", d)
        elif n == "defprivtype" and v.upper() in ("DES", "3DES"):
            audit.add_d("CLI-007", d)
        elif n in _SECRET_DIRECTIVES and v:
            m = file_mode(Path(d.file))
            tok = d.raw.split()[0]
            if is_world_readable(m):
                audit.add_d("CLI-008", d, f"{d.file} has mode {mode_str(m)} and stores {tok}.")
    return out
