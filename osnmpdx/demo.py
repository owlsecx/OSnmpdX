

from __future__ import annotations
from .deps import Any, Dict, List, Path, Tuple, os, shutil, tempfile
from .audit import run_audit
from .export import EXPORTERS
from .finding_model import sev_rank
from .remediation import remediation_plan
from .rules import RULES
from .templates import TEMPLATES
from .ui import C, color, err, info, ok, print_header, section, table

# ═══════════════════════════════════════════════════════════════
# SELF-TEST DEMO
# ═══════════════════════════════════════════════════════════════

_DEMO_SECRETS = ["Xk9#CorpR0w!2026", "Zq7#VacmRw88x", "Sup3rLongAuthPass!", "LongEnoughAuthPass1",
                 "Medium123x", "Priv12345x", "PendingPass123", "PendingPriv456",
                 "8a9b7c6d5e4f30211203f4e5d6c7b8a9", "ProxyComm2026x", "TrapAuthSecret99",
                 "smuxS3cretPw", "Tr4pC0mmStr0ng!x", "ClientPrivPhrase2026", "ClientPass7"]

_WEAK_FILES: Dict[str, Tuple[str, int]] = {
    "etc/snmp/snmpd.conf": ("""\
# deliberately insecure snmpd.conf (OSnmpdX demo)
agentAddress udp:161,tcp:0.0.0.0:161
sysContact root@corp.example.com +1 555 0100 pager
sysLocation Building 4, Room 2.17, rack 12 (vpn gw 10.0.0.1)
rocommunity public
rocommunity Xk9#CorpR0w!2026 default
rocommunity mon1t0r 10.0.0.0/8 -V undefinedview
rwcommunity private 0.0.0.0/0
rwcommunity Xk9#CorpR0w!2026 192.168.10.0/24
rocommunity6 public ::/0
com2sec readonly default public
com2sec rwsec 10.1.0.0/16 Zq7#VacmRw88x
group roGroup v2c readonly
group rwGroup v1 rwsec
group v3grp usm authonly
view all included .1
view systemonly included .1.3.6.1.2.1.1
access roGroup "" any noauth exact all none none
access rwGroup "" v1 noauth exact all all none
access v3grp "" usm auth exact systemonly none none
rouser lazy noauth
rouser authonly
rwuser admin auth
rwuser opsadmin priv -V all
createUser lazy
createUser authonly MD5 short1 DES
createUser admin SHA maplesyrup
createUser opsadmin SHA-512 Sup3rLongAuthPass! AES Sup3rLongAuthPass!
createUser midpass SHA-256 Medium123x AES Pr1v8x
createUser midpriv SHA-256 LongEnoughAuthPass1 AES Priv12345x
extend uptime /usr/local/bin/snmp-uptime.sh
extend relscript check.sh
extend shell /bin/sh -c "cat /etc/shadow"
extend tmpjob /tmp/job.sh
exec .1.3.6.1.4.1.2021.50 legacy /usr/local/bin/legacy.sh
pass .1.3.6.1.4.1.9999 /usr/bin/perl /usr/local/bin/passhandler.pl
pass_persist .1.3.6.1.4.1.9998 /opt/snmp/handlers/persist.sh
proxy -v 2c -c ProxyComm2026x 10.9.9.9 .1.3.6.1.2.1.2
master agentx
agentXSocket tcp:0.0.0.0:705,/var/agentx/master
agentXPerms 0777 0777
trapsink 10.0.0.50 public
trap2sink 10.0.0.51
trapcommunity private
informsink 10.0.0.52 Xk9#CorpR0w!2026
trapsess -v 3 -u trapuser -l authNoPriv -a MD5 -A TrapAuthSecret99 10.0.0.53
authtrapenable 2
dontLogTCPWrappersConnects yes
smuxpeer .1.3.6.1.4.1.674.10892.1 smuxS3cretPw
smuxsocket 0.0.0.0
perl do "/usr/local/lib/snmp/agent.pl"
dlmod mymod /tmp/mymod.so
persistentDir /tmp/snmp
doDebugging 1
engineID 0x80001f8880c71100000000000a
bogusDirective yes
includeFile /etc/snmp/missing.conf
includeDir /etc/snmp/snmpd.conf.d
""", 0o644),
    "etc/snmp/snmpd.conf.d/10-extra.conf": ("sysName demo-host\n", 0o644),
    "etc/snmp/snmpd.local.conf": ("# local overrides\nsysServices 72\n", 0o666),
    "usr/local/bin/snmp-uptime.sh": ("#!/bin/sh\nuptime\n", 0o777),
    "usr/local/bin/legacy.sh": ("#!/bin/sh\necho legacy\n", 0o775),
    "opt/snmp/handlers/persist.sh": ("#!/bin/sh\nexit 0\n", 0o755),
    "var/agentx/master": ("", 0o777),
    "var/lib/snmp/snmpd.conf": ("""\
createUser pending SHA PendingPass123 AES PendingPriv456
usmUser 1 3 0x80001f88807c0f9a615f4b0768000000 0x6f6c6475736572 0x6f6c6475736572 NULL .1.3.6.1.6.3.10.1.1.2 0x8a9b7c6d5e4f30211203f4e5d6c7b8a9 .1.3.6.1.6.3.10.1.2.2 0x1f2e3d4c5b6a79881f2e3d4c5b6a7988 ""
usmUser 1 3 0x80001f88807c0f9a615f4b0768000000 0x6e6f6175746800 0x6e6f6175746800 NULL .1.3.6.1.6.3.10.1.1.1 "" .1.3.6.1.6.3.10.1.2.1 "" ""
setserialno 1234
""", 0o644),
    "etc/snmp/snmptrapd.conf": ("""\
# deliberately insecure snmptrapd.conf (OSnmpdX demo)
disableAuthorization yes
authCommunity log,execute,net public
authCommunity log Tr4pC0mmStr0ng!x
authUser log,execute trapv3 noauth
snmpTrapdAddr udp:162,tcp:162
traphandle default /usr/local/bin/traphandler.sh
traphandle .1.3.6.1.6.3.1.1.5.3 handler.sh
traphandle .1.3.6.1.6.3.1.1.5.4 /bin/sh -c "logger $1; echo"
traphandle .1.3.6.1.6.3.1.1.5.5 /usr/local/bin/gw-handler.sh
traphandle .1.3.6.1.6.3.1.1.5.6 /var/tmp/trap.sh
doNotLogTraps yes
forward default 203.0.113.9
perl do "/usr/local/lib/snmp/trap.pl"
ignoreAuthFailure yes
createUser trapv3 MD5 trappass1 DES
""", 0o644),
    "usr/local/bin/traphandler.sh": ("#!/bin/sh\ncat\n", 0o777),
    "usr/local/bin/gw-handler.sh": ("#!/bin/sh\ncat\n", 0o775),
    "etc/snmp/snmp.conf": ("""\
defVersion 2c
defCommunity public
defSecurityLevel noAuthNoPriv
defAuthType MD5
defPrivType DES
defAuthPassphrase ClientPass7
defPrivPassphrase ClientPrivPhrase2026
""", 0o644),
    "etc/default/snmpd": ("""\
SNMPDRUN=yes
SNMPDOPTS='-Lf /dev/null -D ALL -I -mteTrigger -p /run/snmpd.pid udp:0.0.0.0:161'
TRAPDRUN=yes
TRAPDOPTS='-Lsd -p /run/snmptrapd.pid'
""", 0o644),
    "etc/systemd/system/snmpd.service.d/override.conf": ("""\
[Service]
ExecStart=
ExecStart=/usr/sbin/snmpd -Lf /dev/null -f -p /run/snmpd.pid
""", 0o644),
    "var/lib/dpkg/status": ("""\
Package: snmpd
Status: install ok installed
Version: 5.7.3+dfsg-5ubuntu4

Package: bash
Version: 5.1-6
""", 0o644),
}

_WEAK_DIRS: Dict[str, int] = {"var/lib/snmp": 0o777, "etc/snmp/snmpd.conf.d": 0o777,
                              "tmp": 0o1777, "var/tmp": 0o1777}

_LEGACY_FILES: Dict[str, Tuple[str, int]] = {
    "etc/snmp/snmpd.conf": ("""\
rocommunity Rk2#lnx-Mon-77q 10.50.0.0/24 -V systemonly
view systemonly included .1.3.6.1.2.1.1
master agentx
authtrapenable 1
""", 0o600),
    "etc/snmp/snmp.conf": ("defVersion 3\ndefSecurityLevel authNoPriv\n", 0o644),
    "etc/default/snmpd": ("SNMPDOPTS='-LSwd -u snmp -I -smux -p /run/snmpd.pid'\n", 0o644),
    "etc/snmp/snmptrapd.conf": ("authUser log trapper\n", 0o600),
}

DEMO_EXCLUDE = {"GEN-004"}

def expected_weak() -> List[str]:
    return [r for r in RULES if r not in DEMO_EXCLUDE]

def _write_tree(base: Path, files: Dict[str, Tuple[str, int]], dirs: Dict[str, int]) -> None:
    for rel, mode in dirs.items():
        p = base / rel
        p.mkdir(parents=True, exist_ok=True)
        os.chmod(p, mode)
    for rel, (content, mode) in files.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        os.chmod(p, mode)

def _template_kwargs(name: str, p: Path) -> Dict[str, Any]:
    key = {"snmpd": "snmpd", "snmptrapd": "trapd", "client": "client"}.get(name, "service")
    return {key: [str(p)]}

def run_demo(verbose: bool = True) -> int:
    """Self-test: weak sets must trigger every expected rule; hardened templates near zero."""
    print_header("OSnmpdX self-test demo")
    tmp = Path(tempfile.mkdtemp(prefix="osnmpdx-demo-"))
    rc = 0
    try:
        weak = tmp / "weak"
        legacy = tmp / "legacy"
        _write_tree(weak, _WEAK_FILES, _WEAK_DIRS)
        _write_tree(legacy, _LEGACY_FILES, {})
        rep = run_audit(root=str(weak))
        rep2 = run_audit(root=str(legacy))
        hit = {f["rule"] for f in rep["findings"]} | {f["rule"] for f in rep2["findings"]}
        exp = expected_weak()
        missed = [r for r in exp if r not in hit]
        section("Weak configuration sets")
        info(f"insecure: {len(rep['findings'])} findings, score {rep['score']}/100 grade {rep['grade']}")
        info(f"legacy  : {len(rep2['findings'])} findings, score {rep2['score']}/100 grade {rep2['grade']}")
        rows = []
        for rid in exp:
            st = color("detected", C.GREEN) if rid in hit else color("MISSED", C.RED + C.BOLD)
            rows.append([rid, RULES[rid].severity, st, RULES[rid].title])
        if verbose:
            table(["Rule", "Sev", "Status", "Title"], rows, max_col=56)
        if missed:
            err(f"Missed detections: {', '.join(missed)}")
            rc = 3
        else:
            ok(f"All {len(exp)} expected detections present.")

        section("Secret leakage check")
        blobs = [fn(r) for r in (rep, rep2) for fn, _ in EXPORTERS.values()]
        blobs += [remediation_plan(rep), remediation_plan(rep2)]
        leaked = sorted({s for s in _DEMO_SECRETS for b in blobs if s in b})
        if leaked:
            err(f"Secrets leaked in output: {len(leaked)} probe(s) - " + ", ".join(x[:3] + "…" for x in leaked))
            rc = 3
        else:
            ok(f"No secrets present in TXT/MD/JSON/CSV/SARIF/plan output ({len(_DEMO_SECRETS)} probes).")

        section("Hardened templates")
        for name, (fname, content) in TEMPLATES.items():
            hdir = tmp / ("hard-" + name)
            if name == "systemd":
                hdir = hdir / "snmpd.service.d"
            hdir.mkdir(parents=True)
            p = hdir / fname
            p.write_text(content, encoding="utf-8")
            os.chmod(p, 0o600)
            hrep = run_audit(**_template_kwargs(name, p))
            bad = [f for f in hrep["findings"] if sev_rank(f["severity"]) >= sev_rank("medium")]
            lows = [f["rule"] for f in hrep["findings"] if f["severity"] == "low"]
            msg = (f"{name:<10} score {hrep['score']:>3}/100 grade {hrep['grade']:<2} "
                   f"medium+:{len(bad)} low:{len(lows)}")
            if bad or hrep["score"] < 90:
                err(msg + "  <- " + ", ".join(f["rule"] for f in bad + [x for x in hrep["findings"] if x["severity"] == "low"]))
                rc = 3
            else:
                ok(msg)
        section("Explain / catalogue sanity")
        if all(r.cwe and r.mitre and r.fix and r.desc for r in RULES.values()):
            ok(f"{len(RULES)} rules carry CWE, MITRE and remediation metadata.")
        else:
            err("Rule metadata incomplete.")
            rc = 3
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if not tmp.exists():
            info("Temporary demo files removed.")
    print()
    if rc == 0:
        ok(color("DEMO PASSED", C.GREEN + C.BOLD))
    else:
        err("DEMO FAILED")
    return rc
