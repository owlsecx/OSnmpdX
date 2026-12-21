

from __future__ import annotations
from .deps import List, Optional, Path, Set, Tuple, re, shlex, stat

# ═══════════════════════════════════════════════════════════════
# SECRET MASKING & FILE HELPERS
# ═══════════════════════════════════════════════════════════════

_MASK = "********"

DEFAULT_COMMUNITIES = {"public", "private"}

WEAK_COMMUNITIES: Set[str] = set("""
public private community snmp snmpd manager admin administrator default cisco secret test
monitor monitoring read write readonly readwrite rw ro system network netman security access all
guest internal mngt mgmt snmptrap trap ilmi cable-docsis tivoli openview hp_admin nagios zabbix
cacti observium librenms prtg solarwinds orion password pass changeme 1234 12345 123456 0392a0
c0nf1g router switch san-fran proxy agent root
""".split())

_WEAK_COMM_RE = re.compile(
    r"(public|private|snmp|community|secret|passw|admin|cisco|monitor|test|changeme|default)", re.I)

WEAK_PASSPHRASES: Set[str] = set("""
maplesyrup password passw0rd password1 password123 12345678 123456789 changeme changeme1
authpass privpass authpassword privpassword public123 private123 snmpv3pass snmpadmin secret12
secret123 admin123 mypassword qwertyui letmein1 trappass trappass1 authpassphrase privpassphrase
""".split())

def mask_comm(c: str) -> str:
    """Show well-known (already public) communities, mask anything else."""
    if c.lower() in WEAK_COMMUNITIES:
        return c
    if len(c) <= 4:
        return _MASK
    return c[:2] + "******"

def community_weakness(c: str) -> Optional[str]:
    lc = c.lower()
    if lc in DEFAULT_COMMUNITIES:
        return "vendor default"
    if lc in WEAK_COMMUNITIES:
        return "dictionary word"
    if len(c) < 8:
        return f"only {len(c)} characters"
    if _WEAK_COMM_RE.search(lc):
        return "contains a well-known fragment"
    if c.isdigit() or (c.isalpha() and c.islower() and len(c) < 12) or len(set(c)) <= 3:
        return "very low complexity"
    return None

def passphrase_weakness(p: str) -> bool:
    lp = p.lower()
    return lp in WEAK_PASSPHRASES or lp in WEAK_COMMUNITIES or len(set(p)) <= 3

_SECRET_OPT_RE = re.compile(r"(\s-[cAXkK]\s+)(?!/)(\S+)")

def mask_secrets(text: str) -> str:
    """Fallback masking for evidence strings (directives are masked at parse time)."""
    if not text:
        return text
    out = _SECRET_OPT_RE.sub(lambda m: m.group(1) + _MASK, " " + text)[1:]
    out = re.sub(r"\b0x[0-9A-Fa-f]{16,}\b", "0x" + _MASK, out)
    out = re.sub(r"(?i)(passphrase\s*[=:]?\s*)\S+", r"\g<1>" + _MASK, out)
    return out

def read_text(path: Path) -> Tuple[Optional[str], str]:
    try:
        data = path.read_bytes()
    except PermissionError:
        return None, "permission denied"
    except FileNotFoundError:
        return None, "not found"
    except OSError as e:
        return None, str(e)
    try:
        return data.decode("utf-8"), ""
    except UnicodeDecodeError:
        return data.decode("latin-1", errors="replace"), "non-utf8 content"

def file_mode(path: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return None

def mode_str(mode: Optional[int]) -> str:
    return "????" if mode is None else f"{mode:04o}"

def is_world_writable(mode: Optional[int]) -> bool:
    return mode is not None and bool(mode & stat.S_IWOTH)

def is_world_readable(mode: Optional[int]) -> bool:
    return mode is not None and bool(mode & stat.S_IROTH)

def is_group_readable(mode: Optional[int]) -> bool:
    return mode is not None and bool(mode & stat.S_IRGRP)

def is_group_writable(mode: Optional[int]) -> bool:
    return mode is not None and bool(mode & stat.S_IWGRP)

def ww_no_sticky(mode: Optional[int]) -> bool:
    return is_world_writable(mode) and not (mode or 0) & stat.S_ISVTX

def resolve_under(root: Optional[Path], p: str, base: Optional[Path] = None) -> Path:
    """Resolve a path referenced in a config file relative to an audit root."""
    pp = Path(p)
    if pp.is_absolute():
        if root is not None and str(root) not in ("/", ""):
            return root / str(pp).lstrip("/")
        return pp
    if base is not None:
        return base / pp
    return pp

def parse_int(s: str) -> Optional[int]:
    try:
        return int(s, 0)
    except (TypeError, ValueError):
        return None

def parse_octal(s: str) -> Optional[int]:
    try:
        return int(s, 8)
    except (TypeError, ValueError):
        return None

def truthy(s: str) -> bool:
    return s.strip().strip('"').lower() in ("1", "yes", "true", "on", "y")

def is_loopback(addr: str) -> bool:
    a = addr.strip("[]").lower()
    return a.startswith("127.") or a in ("::1", "localhost", "0:0:0:0:0:0:0:1", "ip6-localhost")

def is_wildcard(addr: str) -> bool:
    a = addr.strip("[]").lower()
    return a in ("", "0.0.0.0", "::", "*", "0::0", "0", "any", "0:0:0:0:0:0:0:0")

_TEMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/")

def tokenize_line(s: str) -> List[str]:
    try:
        return shlex.split(s, posix=True)
    except ValueError:
        return s.split()

def parse_version(s: str) -> Optional[Tuple[int, ...]]:
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?", s or "")
    if not m:
        return None
    return tuple(int(x) for x in m.groups() if x is not None)

def ver_str(v: Optional[Tuple[int, ...]]) -> str:
    return ".".join(str(x) for x in v) if v else "unknown"
