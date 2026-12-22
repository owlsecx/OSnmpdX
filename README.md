<h1 align="center">🦉 OSnmpdX</h1>

<p align="center"><b>Net-SNMP Agent Configuration Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000" alt="Category ONet"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OSnmpdX is an offline, read-only Net-SNMP agent configuration auditor for snmpd.conf, the USM user store, snmptrapd.conf and snmp.conf. It checks community strings, SNMPv3 users, VACM views, extend/exec RCE handlers and AgentX exposure, masking every secret it encounters. Findings are mapped to CWE and MITRE ATT&CK, scored and graded, and exportable as TXT, Markdown, JSON, CSV or SARIF.

---

## ✨ Features

- Read-only parsers for snmpd.conf, snmpd.local.conf (include file/dir), /var/lib/snmp USM store, snmptrapd.conf and snmp.conf
- Community checks: default/weak strings, any rwcommunity, missing source, com2sec 'default'
- SNMPv3 checks: noauth/authNoPriv, MD5/DES, short/reused/example passphrases, rwuser
- VACM view exposure (full tree, process args, ARP table) and EXTEND-MIB write-to-RCE detection
- Handler checks for extend/exec/pass/traphandle that are world-writable, relative, in /tmp or run as root
- CWE+ATT&CK mapping, score/grade, hardened templates and TXT/MD/JSON/CSV/SARIF export with secrets masked

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OSnmpdX.git
cd OSnmpdX
pip install .          # installs the `OSnmpdX` command
# or run it without installing:
python3 -m osnmpdx
```

## 🚀 Usage

```bash
OSnmpdX                                  # interactive menu
OSnmpdX --scan --format sarif -o snmpd.sarif
OSnmpdX --snmpd /etc/snmp/snmpd.conf --trapd /etc/snmp/snmptrapd.conf
OSnmpdX --root /mnt/image --fail-on high
OSnmpdX --demo
OSnmpdX --help

# without installing:
python3 -m osnmpdx --help
```

## 🗂️ Project layout

A Python package (`osnmpdx/`): `audit`, `cli`, `client`, `config`, `constants`, `context`, `demo`, `deps`, `discovery`, `entry_point`, `export`, `files`, `finding_model`, `handlers`, `interactive`, `parser`, `remediation`, `render`, `rules`, `save`, `scoring`, `services`, `snmpd`, `snmptrapd`, `syntax`, `templates`, `ui`, `usm`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OSnmpdX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
