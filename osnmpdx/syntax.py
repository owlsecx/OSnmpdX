

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Tuple, ipaddress, re
from .files import _MASK, mask_comm

# ═══════════════════════════════════════════════════════════════
# SNMP SYNTAX HELPERS (transports, sources, OIDs)
# ═══════════════════════════════════════════════════════════════

_TRANSPORTS = {"udp", "tcp", "udp6", "tcp6", "udpv6", "tcpv6", "udpipv6", "tcpipv6", "unix",
               "tls", "tlstcp", "dtls", "dtlsudp", "ssh", "ipx", "aal5pvc", "pvc", "callback", "alias"}

def parse_tspec(spec: str) -> Tuple[str, str, str]:
    """Parse a Net-SNMP transport specifier → (transport, host, port)."""
    s = spec.strip()
    t = "udp"
    m = re.match(r"^([A-Za-z0-9]+):(.*)$", s)
    if m and m.group(1).lower() in _TRANSPORTS:
        t, s = m.group(1).lower(), m.group(2)
    elif s.startswith("/"):
        return "unix", s, ""
    if t == "unix":
        return t, s, ""
    if s.startswith("["):
        host, _, rest = s[1:].partition("]")
        return t, host, rest.lstrip(":")
    if s.isdigit():
        return t, "", s
    if s.count(":") == 1:
        host, port = s.split(":")
        return t, host, port
    return t, s, ""

def spec_list(args: List[str]) -> List[str]:
    joined = ",".join(args)
    return [x for x in (p.strip() for p in joined.split(",")) if x]

_ANY_SOURCES = {"default", "any", "0.0.0.0/0", "::/0", "0/0", "0.0.0.0", "::", "*",
                "0.0.0.0/0.0.0.0", "0::0/0"}

def source_scope(src: Optional[str]) -> Tuple[str, Optional[int]]:
    """Classify a community SOURCE → ('any' | 'broad' | 'ok' | 'host', prefixlen)."""
    if src is None or src.lower() in _ANY_SOURCES:
        return "any", 0
    try:
        net = ipaddress.ip_network(src, strict=False)
    except ValueError:
        return "host", None
    if net.prefixlen == 0:
        return "any", 0
    if (net.version == 4 and net.prefixlen < 16) or (net.version == 6 and net.prefixlen < 48):
        return "broad", net.prefixlen
    return "ok", net.prefixlen

_OID_TXT = """
iso=1 org=1.3 dod=1.3.6 internet=1.3.6.1 mgmt=1.3.6.1.2 mib-2=1.3.6.1.2.1 mib2=1.3.6.1.2.1
system=1.3.6.1.2.1.1 interfaces=1.3.6.1.2.1.2 ip=1.3.6.1.2.1.4 ipnettomediatable=1.3.6.1.2.1.4.22
ipnettophysicaltable=1.3.6.1.2.1.4.35 host=1.3.6.1.2.1.25 hrsystem=1.3.6.1.2.1.25.1
hrswrun=1.3.6.1.2.1.25.4 hrswruntable=1.3.6.1.2.1.25.4.2 hrswinstalled=1.3.6.1.2.1.25.6
private=1.3.6.1.4 enterprises=1.3.6.1.4.1 ucdavis=1.3.6.1.4.1.2021 exttable=1.3.6.1.4.1.2021.8
netsnmp=1.3.6.1.4.1.8072 nsextendobjects=1.3.6.1.4.1.8072.1.3 snmpv2=1.3.6.1.6
snmpmodules=1.3.6.1.6.3 snmpusmmib=1.3.6.1.6.3.15 snmpvacmmib=1.3.6.1.6.3.16
"""

OID_NAMES: Dict[str, Tuple[int, ...]] = {
    k: tuple(int(x) for x in v.split(".")) for k, v in (e.split("=") for e in _OID_TXT.split())}

OID_HRSWRUN = (1, 3, 6, 1, 2, 1, 25, 4)
OID_ARP = [(1, 3, 6, 1, 2, 1, 4, 22), (1, 3, 6, 1, 2, 1, 4, 35)]
OID_EXTEND = (1, 3, 6, 1, 4, 1, 8072, 1, 3)
OID_EXTTABLE = (1, 3, 6, 1, 4, 1, 2021, 8)
OID_USM = (1, 3, 6, 1, 6, 3, 15)
OID_VACM = (1, 3, 6, 1, 6, 3, 16)

def norm_oid(s: str) -> Optional[Tuple[int, ...]]:
    s = s.strip().strip('"')
    if "::" in s:
        s = s.split("::", 1)[1]
    s = s.lstrip(".")
    if not s:
        return None
    parts = s.split(".")
    if parts[0].isdigit():
        base: List[int] = []
        rest = parts
    else:
        key = parts[0].lower()
        if key not in OID_NAMES:
            return None
        base = list(OID_NAMES[key])
        rest = parts[1:]
    try:
        return tuple(base + [int(x) for x in rest if x != ""])
    except ValueError:
        return None

def oid_str(o: Tuple[int, ...]) -> str:
    return "." + ".".join(str(x) for x in o)

def split_opts(args: List[str], with_val: Tuple[str, ...] = ("-cn", "-v", "-s")
               ) -> Tuple[Dict[str, str], List[str]]:
    """Separate '-Cn CTX', '-V VIEW', '-s MODEL' style options from positional args."""
    opts: Dict[str, str] = {}
    pos: List[str] = []
    i = 0
    while i < len(args):
        t = args[i]
        if t.lower() in with_val and i + 1 < len(args):
            opts[t.lower()] = args[i + 1]
            i += 2
            continue
        pos.append(t)
        i += 1
    return opts, pos

def _positional_indexes(args: List[str]) -> List[int]:
    idx: List[int] = []
    i = 0
    while i < len(args):
        if args[i].lower() in ("-cn", "-v", "-s") and i + 1 < len(args):
            i += 2
            continue
        idx.append(i)
        i += 1
    return idx

_SNMPCMD_VAL_OPTS = {"-v", "-c", "-l", "-a", "-x", "-A", "-X", "-u", "-e", "-E", "-n", "-r",
                     "-t", "-Z", "-k", "-K", "-T", "-m", "-M", "-O", "-I", "-y", "-Y"}

def parse_snmpcmd(args: List[str]) -> Tuple[Dict[str, str], List[str]]:
    """Parse snmpcmd-style options used by trapsess / proxy."""
    opts: Dict[str, str] = {}
    pos: List[str] = []
    i = 0
    while i < len(args):
        t = args[i]
        if t in _SNMPCMD_VAL_OPTS and i + 1 < len(args):
            opts[t] = args[i + 1]
            i += 2
            continue
        if t.startswith("-") and len(t) > 2 and t[:2] in _SNMPCMD_VAL_OPTS:
            opts[t[:2]] = t[2:]
            i += 1
            continue
        if t.startswith("-"):
            opts[t] = ""
            i += 1
            continue
        pos.append(t)
        i += 1
    return opts, pos

_AUTH_PROTOS = {"md5", "sha", "sha1", "sha-1", "sha-224", "sha-256", "sha-384", "sha-512",
                "sha224", "sha256", "sha384", "sha512"}
_PRIV_PROTOS = {"des", "aes", "aes-128", "aes128", "aes-192", "aes192", "aes-256", "aes256",
                "3des", "aes-192-c", "aes-256-c"}

def parse_createuser(args: List[str]) -> Dict[str, Any]:
    """createUser [-e ENGINEID] [-l|-m] NAME [AUTH authpass [PRIV [privpass]]]."""
    r: Dict[str, Any] = {"name": "", "auth": None, "authpass": None, "priv": None,
                         "privpass": None, "secret_idx": [], "keys": False}
    i = 0
    while i < len(args) and args[i].startswith("-"):
        if args[i] == "-e" and i + 1 < len(args):
            i += 2
            continue
        if args[i] in ("-l", "-m"):
            r["keys"] = True
        i += 1
    if i < len(args):
        r["name"] = args[i]
        i += 1
    if i < len(args) and args[i].lower() in _AUTH_PROTOS:
        r["auth"] = args[i].upper()
        i += 1
        if i < len(args):
            r["authpass"] = args[i]
            r["secret_idx"].append(i)
            i += 1
        if i < len(args) and args[i].lower() in _PRIV_PROTOS:
            r["priv"] = args[i].upper()
            i += 1
            if i < len(args):
                r["privpass"] = args[i]
                r["secret_idx"].append(i)
                i += 1
    for j in range(i, len(args)):
        r["secret_idx"].append(j)
    return r

_USM_AUTH_OIDS = {"1": None, "2": "MD5", "3": "SHA", "4": "SHA-224", "5": "SHA-256",
                  "6": "SHA-384", "7": "SHA-512"}
_USM_PRIV_OIDS = {"1": None, "2": "DES", "3": "3DES", "4": "AES"}

def parse_usmuser(args: List[str]) -> Dict[str, Any]:
    """Decode a persisted 'usmUser' line without ever exposing key material."""
    r: Dict[str, Any] = {"name": "?", "auth": None, "priv": None}
    if len(args) > 3:
        tok = args[3]
        if tok.lower().startswith("0x"):
            try:
                r["name"] = bytes.fromhex(tok[2:]).decode("utf-8", "replace").strip("\x00") or "?"
            except ValueError:
                r["name"] = "?"
        else:
            r["name"] = tok.strip('"')
    for t in args:
        m = re.match(r"^\.?1\.3\.6\.1\.6\.3\.10\.1\.1\.(\d+)$", t)
        if m:
            r["auth"] = _USM_AUTH_OIDS.get(m.group(1), "unknown")
        m = re.match(r"^\.?1\.3\.6\.1\.6\.3\.10\.1\.2\.(\d+)$", t)
        if m:
            r["priv"] = _USM_PRIV_OIDS.get(m.group(1), "unknown")
        if t.startswith(".1.3.6.1.4.1.14832.1."):
            r["priv"] = "AES-256"
    return r

_COMM_POS = {"rocommunity": 0, "rwcommunity": 0, "rocommunity6": 0, "rwcommunity6": 0,
             "trapcommunity": 0, "defcommunity": 0, "authcommunity": 1,
             "trapsink": 1, "trap2sink": 1, "informsink": 1}

_SECRET_DIRECTIVES = {"defauthpassphrase", "defprivpassphrase", "defpassphrase",
                      "defauthmasterkey", "defprivmasterkey", "defauthlocalizedkey",
                      "defprivlocalizedkey"}

def mask_args(name: str, args: List[str]) -> List[str]:
    """Return a copy of directive arguments with every secret masked."""
    a = list(args)
    if name in _COMM_POS:
        idx = _positional_indexes(a)
        k = _COMM_POS[name]
        if k < len(idx):
            a[idx[k]] = mask_comm(a[idx[k]])
    elif name in ("com2sec", "com2sec6"):
        idx = _positional_indexes(a)
        if len(idx) >= 3:
            a[idx[2]] = mask_comm(a[idx[2]])
    elif name == "createuser":
        for i in parse_createuser(a)["secret_idx"]:
            a[i] = _MASK
    elif name == "usmuser":
        a = [("0x" + _MASK if t.lower().startswith("0x") and len(t) > 18 else t) for t in a]
    elif name in ("trapsess", "proxy"):
        for i, t in enumerate(a[:-1]):
            if t == "-c":
                a[i + 1] = mask_comm(a[i + 1])
            elif t in ("-A", "-X", "-k", "-K"):
                a[i + 1] = _MASK
    elif name == "smuxpeer" and len(a) >= 2:
        a = a[:1] + [_MASK]
    elif name in _SECRET_DIRECTIVES:
        a = [_MASK] if a else a
    return a
