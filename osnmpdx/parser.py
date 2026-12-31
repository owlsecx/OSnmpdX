

from __future__ import annotations
from .presence import path_exists, path_is_dir
from .deps import List, Optional, Path, Set, re
from .config import CONFIG
from .context import Audit, Directive
from .files import file_mode, mode_str, read_text, resolve_under, tokenize_line, ww_no_sticky
from .syntax import mask_args

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION PARSER (snmpd.conf / snmptrapd.conf / snmp.conf)
# ═══════════════════════════════════════════════════════════════

def parse_conf(path: Path, audit: Audit, product: str, root: Optional[Path] = None,
               depth: int = 0, seen: Optional[Set[str]] = None) -> List[Directive]:
    """Parse a Net-SNMP style configuration file, following includeFile / includeDir."""
    seen = seen if seen is not None else set()
    try:
        key = str(path.resolve())
    except OSError:
        key = str(path)
    if key in seen:
        return []
    seen.add(key)
    text, why = read_text(path)
    mode = file_mode(path)
    if text is None:
        audit.note_file(product, path, mode, why or "unreadable")
        return []
    audit.note_file(product, path, mode, why or "parsed")
    audit.check_file_perms(product, path)
    out: List[Directive] = []
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^\[([A-Za-z0-9_.-]+)\]\s*(.*)$", s)
        if m:
            s = m.group(2).strip()
            if not s:
                continue
        toks = tokenize_line(s)
        if not toks:
            continue
        name = toks[0].lower()
        args = toks[1:]
        parts = s.split(None, 1)
        rest = parts[1].strip() if len(parts) > 1 else ""
        raw = (toks[0] + " " + " ".join(mask_args(name, args))).strip()
        d = Directive(name, args, raw, str(path), i, rest, product)
        out.append(d)
        if name in ("includefile", "includedir") and args:
            if not CONFIG.get("follow_includes", True):
                continue
            if depth >= int(CONFIG.get("max_include_depth", 6)):
                continue
            target = resolve_under(root, args[0], path.parent)
            if not path_exists(target):
                audit.add_d("GEN-003", d, f"Included path {args[0]} does not exist.")
                continue
            holder = target if (name == "includedir" and path_is_dir(target)) else target.parent
            hm = file_mode(holder)
            if ww_no_sticky(hm):
                audit.add_d("GEN-009", d, f"{holder} has mode {mode_str(hm)}.")
            if name == "includedir" and path_is_dir(target):
                files = sorted(target.glob("*.conf"))
            else:
                files = [target]
            for f in files:
                out.extend(parse_conf(f, audit, product, root, depth + 1, seen))
    return out
