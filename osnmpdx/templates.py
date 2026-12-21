

from __future__ import annotations
from .deps import Dict, Optional, Tuple

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════

TEMPLATES: Dict[str, Tuple[str, str]] = {
    "snmpd": ("snmpd.conf", """\
# /etc/snmp/snmpd.conf — OSnmpdX hardened agent template (mode 0600 root:root)
# SNMPv3 only. Create the user while snmpd is STOPPED:
#   net-snmp-create-v3-user -ro -a SHA-512 -A '<16+ random>' -x AES -X '<16+ random>' monitor
# (writes createUser to /var/lib/snmp/snmpd.conf, converted to keys on start)

# Listen on loopback and the management address only
agentAddress udp:127.0.0.1:161,udp:10.20.0.5:161

# Minimal view: system group + hrSystem only (no hrSWRun, no ARP, no extend)
view systemonly included .1.3.6.1.2.1.1
view systemonly included .1.3.6.1.2.1.25.1

# Read-only, authenticated and encrypted
rouser monitor priv -V systemonly

# Neutral system strings
sysLocation DC1
sysContact NOC team (see CMDB)

# Alert on failed authentication, over SNMPv3
authtrapenable 1
trapsess -v 3 -u trapuser -l authPriv -a SHA-512 -x AES 10.20.0.10

# No embedded interpreters, no SMUX, no AgentX on the network
disablePerl true
"""),
    "snmptrapd": ("snmptrapd.conf", """\
# /etc/snmp/snmptrapd.conf — OSnmpdX hardened receiver template (mode 0600)
# Users are created in /var/lib/snmp/snmptrapd.conf (snmptrapd stopped):
#   createUser -e <engineID> trapuser SHA-512 '<16+ random>' AES '<16+ random>'
snmpTrapdAddr udp:10.20.0.10:162
authUser log,execute trapuser priv
disablePerl true
# traphandle default /usr/local/sbin/trap-handler   (root-owned, 0755, reads stdin only)
"""),
    "client": ("snmp.conf", """\
# /etc/snmp/snmp.conf — OSnmpdX hardened client defaults (no secrets here!)
# Put per-user credentials in ~/.snmp/snmp.conf with mode 0600.
defVersion 3
defSecurityLevel authPriv
defAuthType SHA-512
defPrivType AES
"""),
    "default": ("snmpd", """\
# /etc/default/snmpd — OSnmpdX hardened options (Debian / Ubuntu)
# Drop privileges, log to syslog, disable SMUX and DisMan triggers.
SNMPDOPTS='-LSwd -u Debian-snmp -g Debian-snmp -I -smux,mteTrigger,mteTriggerConf -p /run/snmpd.pid'
# snmptrapd: run it as an unprivileged user via a systemd drop-in (User=snmptrapd,
# AmbientCapabilities=CAP_NET_BIND_SERVICE) rather than as root.
"""),
    "systemd": ("snmpd.service", """\
# /etc/systemd/system/snmpd.service.d/hardening.conf — OSnmpdX
[Service]
ExecStart=
ExecStart=/usr/sbin/snmpd -LOw -u Debian-snmp -g Debian-snmp -I -smux,mteTrigger,mteTriggerConf -f -p /run/snmpd.pid
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/snmp /run
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
"""),
}

def get_template(name: str) -> Optional[str]:
    t = TEMPLATES.get(name)
    return t[1] if t else None
