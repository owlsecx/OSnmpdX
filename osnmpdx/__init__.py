#!/usr/bin/env python3
# ============================================================
#        OSnmpdX — Net-SNMP Agent Configuration Auditor
#   snmpd.conf | USM users | snmptrapd.conf | snmp.conf
#   Communities | VACM | Views | Extend RCE | AgentX | Units
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+
#
#   Changelog v1.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  Offline, read-only parsers for snmpd.conf,
#          snmpd.local.conf (+ includeFile / includeDir),
#          /var/lib/snmp persistent USM store, snmptrapd.conf
#          and snmp.conf client defaults
#   [NEW]  Community checks — default / weak strings, any
#          rwcommunity, missing source, com2sec 'default'
#   [NEW]  SNMPv3 checks — noauth / authNoPriv, MD5 / DES,
#          short / reused / example passphrases, rwuser
#   [NEW]  VACM view exposure — full tree, hrSWRun process
#          args, ARP table, EXTEND-MIB write → RCE
#   [NEW]  Handler checks — extend / exec / pass / traphandle
#          world-writable, relative, /tmp, run as root
#   [NEW]  AgentX / SMUX / proxy / listener exposure
#   [NEW]  Service args (-u / -g / -D / -Lf) & systemd units
#   [NEW]  Persistent-dir permissions, EOL version notes
#   [NEW]  CWE + MITRE ATT&CK mapping, severity, remediation
#   [NEW]  Score + grade, hardened templates, self-test demo
#   [NEW]  Export TXT / MD / JSON / CSV / SARIF 2.1.0
#   [NEW]  Secrets (communities, passphrases, keys) masked
# ============================================================

from .entry_point import main
