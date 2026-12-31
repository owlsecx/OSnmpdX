

from __future__ import annotations
from .presence import path_is_dir, path_is_file
from .deps import Any, Dict, List, Path
from .services import detect_version

# ═══════════════════════════════════════════════════════════════
# DISCOVERY
# ═══════════════════════════════════════════════════════════════

DISCOVERY: Dict[str, List[str]] = {
    "snmpd": ["etc/snmp/snmpd.conf", "etc/snmp/snmpd.local.conf", "usr/share/snmp/snmpd.conf",
              "usr/share/snmp/snmpd.local.conf", "usr/local/etc/snmp/snmpd.conf",
              "usr/local/etc/snmp/snmpd.local.conf", "usr/local/share/snmp/snmpd.conf"],
    "persistent": ["var/lib/snmp/snmpd.conf", "var/net-snmp/snmpd.conf",
                   "var/lib/net-snmp/snmpd.conf", "var/lib/snmp/snmptrapd.conf",
                   "var/net-snmp/snmptrapd.conf", "var/lib/net-snmp/snmptrapd.conf"],
    "trapd": ["etc/snmp/snmptrapd.conf", "usr/share/snmp/snmptrapd.conf",
              "usr/local/etc/snmp/snmptrapd.conf"],
    "client": ["etc/snmp/snmp.conf", "usr/share/snmp/snmp.conf", "usr/local/etc/snmp/snmp.conf"],
    "service": ["etc/default/snmpd", "etc/default/snmptrapd", "etc/sysconfig/snmpd",
                "etc/sysconfig/snmptrapd"],
    "pdirs": ["var/lib/snmp", "var/net-snmp", "var/lib/net-snmp"],
}

UNIT_DIRS = ["usr/lib/systemd/system", "lib/systemd/system", "run/systemd/system", "etc/systemd/system"]
UNIT_NAMES = ["snmpd", "snmptrapd"]

def discover(root: Path) -> Dict[str, Any]:
    """Locate Net-SNMP configuration under an offline root (or '/')."""
    found: Dict[str, Any] = {k: [] for k in DISCOVERY}
    for k, rels in DISCOVERY.items():
        for rel in rels:
            p = root / rel
            if (k == "pdirs" and path_is_dir(p)) or (k != "pdirs" and path_is_file(p)):
                found[k].append(p)
    for unit in UNIT_NAMES:
        main = None
        for rel in UNIT_DIRS:
            p = root / rel / f"{unit}.service"
            if path_is_file(p):
                main = p
        if main:
            found["service"].append(main)
        dmap: Dict[str, Path] = {}
        for rel in UNIT_DIRS:
            dd = root / rel / f"{unit}.service.d"
            if path_is_dir(dd):
                for f in sorted(dd.glob("*.conf")):
                    dmap[f.name] = f
        found["service"].extend(dmap[k] for k in sorted(dmap))
    found["version"], found["version_src"] = detect_version(root)
    return found
