

from __future__ import annotations
from .deps import Dict, List
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]

_SEV_RANK: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

_SEV_PENALTY: Dict[str, int] = {
    "critical": 30, "high": 15, "medium": 7, "low": 2, "info": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]", "low": "[~]", "info": "[i]",
}

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note",
}

PRODUCTS: Dict[str, str] = {
    "snmpd":     "snmpd agent (snmpd.conf / snmpd.local.conf)",
    "usm":       "SNMPv3 USM users (createUser / persistent)",
    "snmptrapd": "snmptrapd (snmptrapd.conf)",
    "client":    "snmp.conf client defaults",
    "service":   "service options / systemd units",
    "general":   "General",
}

MITRE_NAMES: Dict[str, str] = {
    "T1602.001": "Data from Configuration Repository: SNMP (MIB Dump)", "T1078":     "Valid Accounts",
    "T1078.001": "Valid Accounts: Default Accounts", "T1110.001": "Brute Force: Password Guessing",
    "T1110.002": "Brute Force: Password Cracking", "T1040":     "Network Sniffing",
    "T1565":     "Data Manipulation", "T1059":     "Command and Scripting Interpreter",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell", "T1059.006": "Command and Scripting Interpreter: Python / Perl",
    "T1098":     "Account Manipulation", "T1057":     "Process Discovery",
    "T1018":     "Remote System Discovery", "T1046":     "Network Service Discovery",
    "T1068":     "Exploitation for Privilege Escalation", "T1574":     "Hijack Execution Flow",
    "T1574.007": "Hijack Execution Flow: Path Interception by PATH", "T1090":     "Proxy",
    "T1021":     "Remote Services", "T1552":     "Unsecured Credentials",
    "T1552.001": "Unsecured Credentials: Credentials in Files", "T1562":     "Impair Defenses",
    "T1562.002": "Impair Defenses: Disable Windows/System Logging", "T1592":     "Gather Victim Host Information",
    "T1020":     "Automated Exfiltration", "T1190":     "Exploit Public-Facing Application",
    "-":         "",
}

def sev_rank(sev: str) -> int:
    return _SEV_RANK.get(sev, 0)

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))
