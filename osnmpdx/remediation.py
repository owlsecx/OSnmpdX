

from __future__ import annotations
from .deps import Any, Dict, re, textwrap

# ═══════════════════════════════════════════════════════════════
# REMEDIATION PLAN
# ═══════════════════════════════════════════════════════════════

_PLAN_CMDS: Dict[str, str] = {
    "SNMP-001": "sed -i 's/^\\s*\\(ro\\|rw\\)community6\\?\\s\\+\\(public\\|private\\)\\b/# &  # OSnmpdX: default community/' {file}",
    "SNMP-003": "sed -i 's/^\\s*rwcommunity/# &/' {file}",
    "SNMP-004": "sed -i 's/^\\s*rwcommunity/# &/' {file}",
    "SNMP-006": "sed -i 's/^\\s*rwcommunity/# &/' {file}",
    "SNMP-018": "sed -i 's/^\\s*rwuser/# &/' {file}",
    "SNMP-024": "sed -i 's/^\\s*agentAddress.*/agentAddress udp:127.0.0.1:161/' {file}",
    "SNMP-025": "echo 'agentAddress udp:127.0.0.1:161' >> {file}",
    "SNMP-038": "sed -i 's/^\\s*proxy/# &/' {file}",
    "SNMP-041": "sed -i 's/^\\s*agentXPerms.*/agentXPerms 0660 0550 root snmp/' {file}",
    "SNMP-044": "echo 'agentXPerms 0660 0550 root snmp' >> {file}",
    "SNMP-048": "sed -i '/^\\s*authtrapenable/d' {file} && echo 'authtrapenable 1' >> {file}",
    "SNMP-049": "sed -i 's/^\\s*dontLogTCPWrappersConnects/# &/' {file}",
    "SNMP-051": "sed -i 's/^\\s*smuxpeer/# &/' {file}",
    "SNMP-053": "sed -i 's/^\\s*perl/# &/' {file} && echo 'disablePerl true' >> {file}",
    "SNMP-057": "sed -i 's/^\\s*\\(doDebugging\\|debugTokens\\)/# &/' {file}",
    "SNMP-029": "chown root:root {target} && chmod 0755 {target}",
    "SNMP-030": "chmod g-w {target}",
    "TRAP-001": "sed -i 's/^\\s*disableAuthorization/# &/' {file}",
    "TRAP-002": "chown root:root {target} && chmod 0755 {target}",
    "TRAP-011": "sed -i 's/^\\s*doNotLogTraps/# &/' {file}",
    "USM-012": "chmod 0600 {file}",
    "USM-014": "chmod 0600 {file}",
    "GEN-001": "chmod o-w {file}",
    "GEN-002": "chmod 0600 {file}",
    "GEN-005": "chmod 0700 {file}",
    "GEN-006": "chmod 0700 {file}",
    "CLI-001": "sed -i 's/^\\s*defVersion.*/defVersion 3/' {file}",
    "CLI-002": "sed -i 's/^\\s*defSecurityLevel.*/defSecurityLevel authPriv/' {file}",
    "CLI-003": "sed -i 's/^\\s*defSecurityLevel.*/defSecurityLevel authPriv/' {file}",
    "CLI-008": "chmod 0600 {file}",
}

def _target_from_detail(detail: str) -> str:
    m = re.match(r"^(\S+) has mode", detail)
    return m.group(1) if m else "<path>"

def remediation_plan(report: Dict[str, Any]) -> str:
    """Produce a reviewable shell plan. OSnmpdX never executes it."""
    lines = ["#!/bin/sh",
             "# OSnmpdX remediation plan — REVIEW BEFORE RUNNING. Generated " + report["generated"],
             "# OSnmpdX is read-only; nothing here has been executed.",
             "set -eu", ""]
    done = set()
    for f in report["findings"]:
        tmpl = _PLAN_CMDS.get(f["rule"])
        lines.append(f"# [{f['severity'].upper()}] {f['rule']} {f['title']}")
        if tmpl:
            cmd = tmpl.format(file=f["file"] or "<file>", target=_target_from_detail(f["detail"]))
            if cmd in done:
                lines.append("#   (command already listed above)")
            else:
                done.add(cmd)
                lines.append("# " + cmd)
        else:
            for ln in textwrap.wrap("manual: " + f["fix"], 74):
                lines.append("#   " + ln)
        lines.append("")
    lines.append("# Afterwards: snmpd -Lo -f -C -c /etc/snmp/snmpd.conf -H >/dev/null  (syntax) ;"
                 " systemctl restart snmpd")
    return "\n".join(lines) + "\n"
