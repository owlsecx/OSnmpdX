

from __future__ import annotations
from .deps import Dict

# ═══════════════════════════════════════════════════════════════
# RULE REGISTRY
# ═══════════════════════════════════════════════════════════════

class Rule:
    __slots__ = ("rid", "product", "severity", "title", "cwe", "mitre", "desc", "fix")

    def __init__(self, rid: str, product: str, severity: str, title: str,
                 cwe: str, mitre: str, desc: str, fix: str) -> None:
        self.rid = rid
        self.product = product
        self.severity = severity
        self.title = title
        self.cwe = cwe
        self.mitre = mitre
        self.desc = desc
        self.fix = fix

    def to_dict(self) -> Dict[str, str]:
        return {k: getattr(self, k) for k in self.__slots__}

RULES: Dict[str, Rule] = {}

def _r(rid: str, product: str, severity: str, title: str, cwe: str, mitre: str,
       desc: str, fix: str) -> None:
    if rid in RULES:
        raise ValueError(f"duplicate rule id {rid}")
    RULES[rid] = Rule(rid, product, severity, title, cwe, mitre, desc, fix)


# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE
# ═══════════════════════════════════════════════════════════════

# ── snmpd: communities / v1-v2c ─────────────────────────────────
_r("SNMP-001", "snmpd", "critical", "Default community string configured (public / private)",
   "CWE-1392", "T1078.001", "A community named 'public' or 'private' is configured. These are the "
   "vendor defaults that every SNMP scanner, worm and botnet tries first; anyone who can reach UDP/161 "
   "can dump the MIB (interfaces, routes, ARP, processes, installed software, users).",
   "Remove the default community. Migrate to SNMPv3 (rouser ... priv) or at minimum use a long random "
   "community restricted to the management subnet: 'rocommunity <32+ random chars> 10.20.0.10/32 -V "
   "systemonly'.")
_r("SNMP-002", "snmpd", "high", "Weak or guessable community string",
   "CWE-521", "T1110.001", "The community string is a dictionary word, shorter than 8 characters, "
   "contains a well-known fragment (snmp, admin, monitor, cisco...) or has very low complexity. "
   "SNMPv1/v2c has no lockout, so communities are brute-forced at thousands of guesses per second "
   "(onesixtyone, hydra).",
   "Replace it with a random string of 24+ characters ('openssl rand -base64 24') or move to SNMPv3 "
   "authPriv.")
_r("SNMP-003", "snmpd", "high", "rwcommunity present (SNMP write access via community)",
   "CWE-284", "T1565", "An 'rwcommunity' grants SET access protected only by a cleartext community "
   "string. Write access allows changing interface state, sysContact/sysLocation, VACM tables and, with"
   " NET-SNMP-EXTEND-MIB, running commands.",
   "Remove every rwcommunity / rwcommunity6. If writes are truly required use an SNMPv3 'rwuser NAME "
   "priv -V narrowview'.")
_r("SNMP-004", "snmpd", "critical", "rwcommunity uses a default or weak community",
   "CWE-1392", "T1078.001", "Read-write access is protected by a default ('private', 'public') or "
   "guessable community. This is a direct remote configuration-change / code-execution vector.",
   "Delete the rwcommunity line immediately and rotate any secret material the agent exposed.")
_r("SNMP-005", "snmpd", "high", "Community without source restriction",
   "CWE-284", "T1602.001", "The community has no SOURCE field, or the source is 'default', 0.0.0.0/0 "
   "or ::/0, so any host that can reach the agent may use it.",
   "Add the management station(s) as SOURCE: 'rocommunity <secret> 10.20.0.10/32'.")
_r("SNMP-006", "snmpd", "critical", "Write community without source restriction",
   "CWE-284", "T1565", "A read-write community is usable from any address. Combined with cleartext "
   "transport this lets any sniffing or guessing attacker change agent state.",
   "Remove the rwcommunity, or at the very least restrict SOURCE to a single management host.")
_r("SNMP-007", "snmpd", "medium", "Community source network is very broad",
   "CWE-284", "T1602.001", "The SOURCE prefix is shorter than /16 (IPv4) or /48 (IPv6); far more hosts"
   " than the monitoring servers can query the agent.",
   "Narrow SOURCE to the monitoring hosts (/32 or a small management subnet).")
_r("SNMP-008", "snmpd", "medium", "Community has no view / OID restriction (full MIB tree)",
   "CWE-200", "T1602.001", "The community is not limited by '-V VIEW' or an OID, so it can walk the "
   "entire MIB including the process table, ARP cache, routing table, installed software and extend "
   "output.",
   "Append a restrictive view: 'rocommunity <secret> <src> -V systemonly' with 'view systemonly "
   "included .1.3.6.1.2.1.1'.")
_r("SNMP-009", "snmpd", "high", "com2sec maps a community from the 'default' source",
   "CWE-284", "T1602.001", "'com2sec NAME default COMMUNITY' (or 0.0.0.0/0, ::/0) accepts the "
   "community from any network. Many distributions ship exactly this line with 'public'.",
   "Replace 'default' with the management subnet: 'com2sec monitor 10.20.0.0/24 <secret>'.")
_r("SNMP-010", "snmpd", "high", "Same community string used for read-only and read-write",
   "CWE-284", "T1078", "The identical community appears in both an ro and an rw definition, so every "
   "monitoring system that knows the read string effectively holds write access.",
   "Remove the rw definition; if writes are required use a separate SNMPv3 user.")
_r("SNMP-011", "snmpd", "medium", "SNMPv1/v2c enabled although SNMPv3 is configured",
   "CWE-319", "T1040", "SNMPv3 users exist, yet cleartext v1/v2c communities remain enabled. Attackers"
   " simply use the weaker protocol; communities travel in cleartext and are trivially sniffed.",
   "Remove rocommunity/rwcommunity/com2sec lines once all pollers are migrated to SNMPv3 authPriv.")
_r("SNMP-012", "snmpd", "high", "Only SNMPv1/v2c configured (no SNMPv3)",
   "CWE-319", "T1040", "The agent is accessed exclusively through cleartext community strings. There "
   "is no authentication of the requester, no integrity protection and no confidentiality.",
   "Create SNMPv3 users ('net-snmp-create-v3-user -ro -a SHA-512 -x AES') and use 'rouser NAME priv'.")
_r("SNMP-013", "snmpd", "high", "VACM access grants write to a v1/v2c/any security model",
   "CWE-284", "T1565", "An 'access' line gives a non-'none' write view to a group using security model"
   " v1, v2c or any, i.e. to cleartext communities.",
   "Set the write view to 'none' for v1/v2c groups; grant writes only to usm groups with level priv.")
_r("SNMP-014", "snmpd", "high", "VACM access permits noauth for usm/any model",
   "CWE-306", "T1078", "An 'access' line with security level 'noauth' lets SNMPv3 requests without any"
   " authentication (or any v1/v2c request when model is 'any') use the listed views.",
   "Use security level 'priv' in VACM access lines for usm groups.")
_r("SNMP-015", "snmpd", "medium", "VACM access with authentication but no privacy",
   "CWE-319", "T1040", "A usm access line uses level 'auth' (authNoPriv): requests are authenticated "
   "but responses are sent in cleartext.",
   "Change the level to 'priv' so that all SNMPv3 traffic is encrypted.")
_r("SNMP-016", "snmpd", "high", "rouser allows noauth (unauthenticated SNMPv3)",
   "CWE-306", "T1602.001", "'rouser NAME noauth' accepts SNMPv3 requests without authentication: "
   "knowing the user name is enough.",
   "Use 'rouser NAME priv -V systemonly'.")
_r("SNMP-017", "snmpd", "medium", "rouser without privacy (auth level / default)",
   "CWE-319", "T1040", "'rouser NAME' defaults to 'auth' (authNoPriv): MIB data is returned in "
   "cleartext.",
   "Specify 'priv' explicitly: 'rouser NAME priv -V systemonly'.")
_r("SNMP-018", "snmpd", "high", "rwuser configured (SNMPv3 write access)",
   "CWE-284", "T1565", "An SNMPv3 user has SET access. Write access is rarely needed for monitoring "
   "and widens the attack surface (EXTEND-MIB command creation, VACM / USM table tampering).",
   "Remove rwuser unless strictly required; if kept, use 'priv' and a narrow '-V' view excluding "
   ".1.3.6.1.4.1.8072 and .1.3.6.1.6.3.")
_r("SNMP-019", "snmpd", "critical", "rwuser with noauth or without privacy",
   "CWE-306", "T1565", "A write-capable SNMPv3 user does not require privacy (or even authentication);"
   " SET requests and credentials-derived traffic can be observed or forged.",
   "Use 'rwuser NAME priv -V narrowview' or remove the rwuser.")
# ── snmpd: views / exposure ─────────────────────────────────────
_r("SNMP-020", "snmpd", "medium", "View includes the entire MIB tree (.1)",
   "CWE-200", "T1602.001", "'view NAME included .1' (or iso / .1.3.6.1) exposes every MIB module the "
   "agent implements.",
   "Define minimal views, e.g. 'view systemonly included .1.3.6.1.2.1.1' and '.1.3.6.1.2.1.25.1'.")
_r("SNMP-021", "snmpd", "medium", "hrSWRun process table exposed (process names and arguments)",
   "CWE-214", "T1057", "HOST-RESOURCES-MIB::hrSWRunTable (.1.3.6.1.2.1.25.4) reveals every running "
   "process including full command-line arguments - often containing passwords, tokens and internal "
   "hostnames.",
   "Exclude it: 'view <name> excluded .1.3.6.1.2.1.25.4' or use a view that does not include host "
   "resources.")
_r("SNMP-022", "snmpd", "low", "ipNetToMedia / ARP table exposed",
   "CWE-200", "T1018", "IP-MIB::ipNetToMediaTable / ipNetToPhysicalTable reveal neighbouring hosts and"
   " MAC addresses, aiding network discovery and lateral movement.",
   "Exclude .1.3.6.1.2.1.4.22 and .1.3.6.1.2.1.4.35 from views given to pollers.")
_r("SNMP-023", "snmpd", "low", "extend / exec output tables exposed",
   "CWE-200", "T1602.001", "NET-SNMP-EXTEND-MIB (.1.3.6.1.4.1.8072.1.3) and UCD extTable "
   "(.1.3.6.1.4.1.2021.8) return the commands and output of configured scripts.",
   "Exclude .1.3.6.1.4.1.8072.1.3 and .1.3.6.1.4.1.2021.8 from views unless the poller needs them.")
_r("SNMP-024", "snmpd", "medium", "Agent listens on all interfaces",
   "CWE-1327", "T1046", "agentAddress (or a listening address on the command line) binds to 0.0.0.0 / "
   ":: / a bare port, exposing UDP/161 on every interface including public ones.",
   "Bind to loopback and the management IP only: 'agentAddress udp:127.0.0.1:161,udp:10.20.0.5:161'.")
_r("SNMP-025", "snmpd", "low", "No agentAddress (implicit udp:161 on all interfaces)",
   "CWE-1188", "T1046", "Without agentAddress snmpd listens on udp:161 on every interface by default.",
   "Add an explicit 'agentAddress udp:127.0.0.1:161' (plus the management IP).")
_r("SNMP-026", "snmpd", "medium", "TCP agent listener exposed",
   "CWE-1327", "T1046", "A tcp:/tcp6: transport on a non-loopback address adds a connection-oriented "
   "SNMP listener that is rarely firewalled and enables reliable brute force.",
   "Remove tcp transports from agentAddress or bind them to 127.0.0.1.")
_r("SNMP-027", "snmpd", "critical", "Write access covers NET-SNMP-EXTEND-MIB (RCE via SNMP SET)",
   "CWE-78", "T1059.004", "A write-capable credential can reach nsExtendObjects "
   "(.1.3.6.1.4.1.8072.1.3). An attacker can create nsExtendCommand/nsExtendArgs rows with SET and then"
   " trigger them with GET - arbitrary command execution as the snmpd user (often root).",
   "Remove write access, or give writers a view that excludes .1.3.6.1.4.1.8072.1.3 ('view rw excluded "
   ".1.3.6.1.4.1.8072').")
_r("SNMP-028", "snmpd", "high", "Write access covers USM / VACM tables",
   "CWE-284", "T1098", "Write access to SNMP-USER-BASED-SM-MIB (.1.3.6.1.6.3.15) or SNMP-VIEW-BASED-"
   "ACM-MIB (.1.3.6.1.6.3.16) lets an attacker clone users, change keys and grant themselves full "
   "access.",
   "Exclude .1.3.6.1.6.3 from every write view.")
# ── snmpd: scripts / RCE ────────────────────────────────────────
_r("SNMP-029", "snmpd", "high", "extend / exec / pass script is world-writable",
   "CWE-732", "T1059.004", "Any local user can modify a program that snmpd executes on SNMP requests -"
   " instant privilege escalation to the snmpd user (root unless -u is used) triggerable remotely.",
   "chown root:root <script> && chmod 0755 <script>; keep it in a root-owned directory.")
_r("SNMP-030", "snmpd", "medium", "extend / exec / pass script is group-writable",
   "CWE-732", "T1059.004", "Members of the owning group can modify a program executed by snmpd.",
   "chmod g-w <script> and ensure it is owned by root.")
_r("SNMP-031", "snmpd", "high", "Script / module in a world-writable or temporary directory",
   "CWE-379", "T1574", "The program lives under /tmp, /var/tmp, /dev/shm or a world-writable directory"
   " without sticky bit; it can be replaced or symlinked by any local user.",
   "Move the program to /usr/local/lib/snmp or /usr/local/sbin (root-owned, 0755).")
_r("SNMP-032", "snmpd", "medium", "extend / exec / pass handler runs as root",
   "CWE-250", "T1068", "snmpd does not drop privileges (-u / agentuser / User=), so every handler runs"
   " as root and any bug or injection in it is a root compromise reachable over SNMP.",
   "Run snmpd with '-u snmp -g snmp' (Debian: Debian-snmp) and give handlers sudo rules for the few "
   "root actions they need.")
_r("SNMP-033", "snmpd", "high", "Handler program referenced by relative path",
   "CWE-426", "T1574.007", "The program is not an absolute path; it is resolved through PATH / the "
   "working directory and can be hijacked.",
   "Always use absolute paths in extend / exec / pass / traphandle directives.")
_r("SNMP-034", "snmpd", "medium", "Inline shell command in extend / exec (sh -c)",
   "CWE-78", "T1059.004", "The handler runs an inline shell string. Inline shell is hard to review, "
   "encourages piping secrets and expands variables at runtime.",
   "Move the logic into a root-owned script with fixed arguments.")
_r("SNMP-035", "snmpd", "low", "Referenced script / handler not found",
   "CWE-1188", "-", "The handler path does not exist (in the audited root). A missing handler can "
   "later be planted by whoever can create that path.",
   "Remove the directive or install the handler with root ownership and 0755 permissions.")
_r("SNMP-036", "snmpd", "medium", "pass / pass_persist handler reachable by SET",
   "CWE-20", "T1059", "Write access exists on the agent, so SET requests for the pass OID are "
   "forwarded to the script with attacker-controlled type and value arguments.",
   "Remove write access or make sure the handler rejects 'set' and validates input strictly.")
_r("SNMP-038", "snmpd", "medium", "proxy directive present",
   "CWE-441", "T1090", "snmpd forwards requests for a subtree to another agent, turning this host into"
   " an SNMP relay into otherwise unreachable networks.",
   "Remove the proxy directive unless explicitly required and documented.")
_r("SNMP-039", "snmpd", "high", "proxy uses SNMPv1/v2c community",
   "CWE-319", "T1552.001", "The proxy line stores a cleartext community for the downstream agent and "
   "talks to it unencrypted.",
   "Use '-v 3 -l authPriv' for proxied agents and keep credentials out of world-readable files.")
# ── snmpd: AgentX / SMUX ────────────────────────────────────────
_r("SNMP-040", "snmpd", "high", "AgentX master socket on a network transport",
   "CWE-306", "T1021", "AgentX has no authentication. A TCP/UDP agentXSocket lets any reachable host "
   "register subagents, hijack MIB subtrees and answer or modify requests.",
   "Use the default Unix socket (/var/agentx/master) or bind TCP AgentX to 127.0.0.1 only.")
_r("SNMP-041", "snmpd", "high", "agentXPerms makes the AgentX socket world-writable",
   "CWE-732", "T1068", "With socket permissions like 0777/0666 any local user can connect as a "
   "subagent and register OIDs or intercept SETs.",
   "Use 'agentXPerms 0660 0550 root snmp' (socket 0660, directory 0550).")
_r("SNMP-042", "snmpd", "medium", "agentXPerms directory permissions world-writable",
   "CWE-732", "T1068", "The AgentX socket directory is world-writable, so the socket can be replaced.",
   "Set directory permissions to 0550 or 0750.")
_r("SNMP-043", "snmpd", "high", "AgentX socket file on disk is world-writable",
   "CWE-732", "T1068", "The existing AgentX socket path is writable by everyone.",
   "Fix agentXPerms and restart snmpd; verify 'ls -l /var/agentx/master'.")
_r("SNMP-044", "snmpd", "low", "master agentx without explicit agentXPerms",
   "CWE-276", "-", "AgentX master mode relies on compile-time default socket permissions.",
   "Add 'agentXPerms 0660 0550 root snmp'.")
_r("SNMP-051", "snmpd", "high", "SMUX peer configured (plaintext password, legacy protocol)",
   "CWE-319", "T1040", "SMUX (RFC 1227, TCP/199) authenticates peers with a cleartext password and is "
   "obsolete.",
   "Remove smuxpeer lines, migrate the subagent to AgentX and start snmpd with '-I -smux'.")
_r("SNMP-052", "snmpd", "high", "SMUX socket bound to a non-loopback address",
   "CWE-1327", "T1046", "smuxsocket exposes TCP/199 beyond localhost.",
   "Use 'smuxsocket 127.0.0.1' or disable SMUX entirely.")
# ── snmpd: notifications ────────────────────────────────────────
_r("SNMP-045", "snmpd", "high", "Notification sink uses a default / weak community",
   "CWE-1392", "T1040", "trapsink / trap2sink / informsink / trapcommunity uses 'public', 'private' or"
   " a guessable string (trapsink without a community falls back to 'public').",
   "Use trapsess with SNMPv3: 'trapsess -v 3 -u trapuser -l authPriv -a SHA-512 -x AES <nms>'.")
_r("SNMP-046", "snmpd", "low", "Notifications sent with SNMPv1/v2c",
   "CWE-319", "T1040", "Traps / informs carry a cleartext community and unencrypted payload.",
   "Replace trapsink/trap2sink/informsink with an SNMPv3 authPriv trapsess.")
_r("SNMP-047", "snmpd", "medium", "trapsess SNMPv3 without authPriv or with MD5 / DES",
   "CWE-327", "T1040", "The SNMPv3 notification session uses noAuthNoPriv / authNoPriv or legacy MD5 /"
   " DES algorithms.",
   "Use '-l authPriv -a SHA-512 -x AES' (AES-256 where supported).")
_r("SNMP-048", "snmpd", "info", "authtrapenable is off",
   "CWE-778", "T1562", "Authentication-failure traps are disabled; community guessing is not reported "
   "to the NMS.",
   "Set 'authtrapenable 1' and make sure a notification sink is configured.")
_r("SNMP-049", "snmpd", "info", "dontLogTCPWrappersConnects enabled",
   "CWE-778", "T1562", "Accepted connections are no longer logged, reducing visibility of who polls "
   "the agent.",
   "Remove 'dontLogTCPWrappersConnects yes' or forward logs to a SIEM with sampling.")
_r("SNMP-050", "snmpd", "info", "sysContact / sysLocation leaks sensitive information",
   "CWE-200", "T1592", "System group strings contain personal e-mail, phone numbers, IP addresses or "
   "physical / security details that are readable by every SNMP poller and often by the Internet.",
   "Use role addresses and coarse locations, e.g. 'sysContact noc@example.org', 'sysLocation DC1'.")
# ── snmpd: misc ─────────────────────────────────────────────────
_r("SNMP-053", "snmpd", "medium", "Embedded Perl enabled in the agent",
   "CWE-94", "T1059.006", "'perl' / 'perlInitFile' run arbitrary Perl inside snmpd's address space "
   "with its privileges.",
   "Set 'disablePerl true' and remove perl directives unless a reviewed module is needed.")
_r("SNMP-054", "snmpd", "medium", "dlmod loads a shared object into snmpd",
   "CWE-829", "T1574", "A dynamically loaded module runs native code inside the agent; from a writable"
   " path it is a direct code-execution vector.",
   "Remove dlmod or load only root-owned modules from /usr/lib/snmp/dlmod (0644).")
_r("SNMP-055", "snmpd", "low", "Referenced view is not defined",
   "CWE-1188", "-", "A community, user or access line references a view name with no matching 'view' "
   "definition. Typos lead to silent misconfiguration and later 'fixes' that over-grant.",
   "Define the view or correct the name.")
_r("SNMP-056", "snmpd", "high", "persistentDir in a world-writable / temporary location",
   "CWE-379", "T1552.001", "Persistent data (including localized USM keys) would be written to a "
   "world-writable location.",
   "Use the default /var/lib/snmp owned by the snmpd user with mode 0700.")
_r("SNMP-057", "snmpd", "low", "Agent debugging enabled in configuration",
   "CWE-532", "T1552", "'doDebugging 1' / debugTokens write verbose protocol data (including "
   "communities) to logs.",
   "Remove doDebugging / debugTokens from production configuration.")
_r("SNMP-059", "snmpd", "low", "Unknown directive in snmpd configuration",
   "CWE-1188", "-", "snmpd ignores unknown tokens with a warning; typos in security directives "
   "silently fail open.",
   "Check spelling against snmpd.conf(5) and run 'snmpd -Dread_config -H'.")
# ── SNMPv3 USM users ────────────────────────────────────────────
_r("USM-001", "usm", "high", "SNMPv3 user uses MD5 authentication",
   "CWE-328", "T1110.002", "HMAC-MD5-96 is legacy; captured authenticated packets allow offline "
   "passphrase cracking.",
   "Recreate the user with '-a SHA-512' (or SHA-256).")
_r("USM-002", "usm", "high", "SNMPv3 user uses DES privacy",
   "CWE-327", "T1040", "CBC-DES (56-bit) is broken and deprecated; traffic can be decrypted.",
   "Recreate the user with '-x AES' (AES-128) or AES-256.")
_r("USM-003", "usm", "low", "SNMPv3 user uses SHA-1 authentication",
   "CWE-328", "-", "HMAC-SHA-96 is acceptable but weaker than the SHA-2 family supported by Net-SNMP "
   "5.8+.",
   "Prefer '-a SHA-512' or '-a SHA-256'.")
_r("USM-004", "usm", "high", "SNMPv3 user without privacy (authNoPriv)",
   "CWE-319", "T1040", "The user has no privacy protocol; data is returned in cleartext.",
   "Recreate with a privacy protocol: 'createUser NAME SHA-512 <auth> AES <priv>'.")
_r("USM-005", "usm", "high", "SNMPv3 user without authentication (noAuthNoPriv)",
   "CWE-306", "T1078", "The user has neither authentication nor privacy; the user name alone grants "
   "access.",
   "Recreate the user with SHA-2 authentication and AES privacy.")
_r("USM-006", "usm", "high", "SNMPv3 authentication passphrase shorter than 8 characters",
   "CWE-521", "T1110.002", "RFC 3414 requires at least 8 characters; short passphrases are cracked "
   "offline from one captured packet.",
   "Use a random passphrase of 16+ characters.")
_r("USM-007", "usm", "medium", "SNMPv3 authentication passphrase shorter than 12 characters",
   "CWE-521", "T1110.002", "Passphrases under 12 characters are within reach of offline GPU cracking "
   "of captured HMACs.",
   "Use a random passphrase of 16+ characters.")
_r("USM-008", "usm", "high", "SNMPv3 privacy passphrase shorter than 8 characters",
   "CWE-521", "T1040", "The privacy passphrase is below the RFC 3414 minimum.",
   "Use a distinct random privacy passphrase of 16+ characters.")
_r("USM-009", "usm", "medium", "SNMPv3 privacy passphrase shorter than 12 characters",
   "CWE-521", "T1040", "A short privacy passphrase weakens confidentiality of captured traffic.",
   "Use a distinct random privacy passphrase of 16+ characters.")
_r("USM-010", "usm", "medium", "Privacy passphrase identical to (or defaulting to) authentication passphrase",
   "CWE-323", "T1110.002", "When the privacy passphrase is omitted Net-SNMP reuses the authentication "
   "passphrase; cracking one secret yields both.",
   "Specify a different privacy passphrase.")
_r("USM-011", "usm", "high", "Dictionary / documentation example passphrase",
   "CWE-1392", "T1110.002", "The passphrase is a well-known example (e.g. 'maplesyrup' from the Net-"
   "SNMP tutorial) or a common password.",
   "Rotate the passphrase to a random value.")
_r("USM-012", "usm", "high", "createUser cleartext passphrases in a readable file",
   "CWE-522", "T1552.001", "A file containing createUser passphrases is readable by group or other "
   "users (critical when world-readable).",
   "chmod 0600 the file, rotate the passphrases and keep createUser only in /var/lib/snmp/snmpd.conf.")
_r("USM-013", "usm", "medium", "createUser in a main configuration file",
   "CWE-256", "T1552.001", "createUser in /etc/snmp/snmpd.conf (or snmptrapd.conf) keeps cleartext "
   "passphrases forever; in the persistent file snmpd replaces them with localized keys on first start.",
   "Stop snmpd, move the line to /var/lib/snmp/snmpd.conf (or use net-snmp-create-v3-user) and start it"
   " again.")
_r("USM-014", "usm", "high", "Persistent USM file readable by other users",
   "CWE-732", "T1552.001", "/var/lib/snmp/snmpd.conf holds localized authentication / privacy keys "
   "which are equivalent to passwords for this engine. It must be readable only by the snmpd user.",
   "chown <snmpd-user> /var/lib/snmp/snmpd.conf && chmod 0600 /var/lib/snmp/snmpd.conf.")
_r("USM-015", "usm", "medium", "Persistent file still contains cleartext createUser lines",
   "CWE-256", "T1552.001", "createUser lines remain in the persistent file (snmpd has not yet consumed"
   " them or was stopped uncleanly); passphrases are on disk in cleartext.",
   "Start snmpd once so it converts them to usmUser keys, then verify no createUser line remains.")
# ── snmptrapd ───────────────────────────────────────────────────
_r("TRAP-001", "snmptrapd", "critical", "snmptrapd disableAuthorization yes",
   "CWE-862", "T1562", "Every received notification, from any source and any community, is logged, "
   "forwarded and passed to traphandle scripts - remote attackers can drive handlers and flood logs.",
   "Remove 'disableAuthorization yes' and use authUser / authCommunity with explicit TYPES.")
_r("TRAP-002", "snmptrapd", "high", "traphandle script is world-writable",
   "CWE-732", "T1059.004", "Any local user can change a program that snmptrapd runs for each trap "
   "(critical when it runs as root).",
   "chown root:root and chmod 0755 the handler.")
_r("TRAP-003", "snmptrapd", "medium", "traphandle runs as root",
   "CWE-250", "T1068", "snmptrapd runs as root so handlers process attacker-influenced trap data as "
   "root.",
   "Run snmptrapd as an unprivileged user (systemd User= or '-u') and keep handlers minimal.")
_r("TRAP-004", "snmptrapd", "high", "traphandle relative path or temporary directory",
   "CWE-426", "T1574", "The handler is referenced by a relative path or lives in /tmp-like locations "
   "and can be hijacked.",
   "Use an absolute path in a root-owned directory.")
_r("TRAP-005", "snmptrapd", "high", "authCommunity uses a default / weak community",
   "CWE-1392", "T1078.001", "Traps with 'public' / guessable communities are accepted, letting anyone "
   "inject events.",
   "Use authUser with SNMPv3 authPriv or a long random community.")
_r("TRAP-006", "snmptrapd", "medium", "authCommunity grants execute",
   "CWE-284", "T1059", "Cleartext-community traps are allowed to trigger traphandle programs.",
   "Restrict execute to authUser with priv level.")
_r("TRAP-007", "snmptrapd", "medium", "authCommunity without source restriction",
   "CWE-284", "T1565", "The community is accepted from any address.",
   "Add a SOURCE network to authCommunity.")
_r("TRAP-008", "snmptrapd", "medium", "authUser without privacy (noauth / auth)",
   "CWE-306", "T1040", "Notifications from this user are accepted without encryption (high when "
   "noauth).",
   "Use 'authUser log,execute NAME priv'.")
_r("TRAP-009", "snmptrapd", "low", "snmptrapd listens on all interfaces",
   "CWE-1327", "T1046", "snmpTrapdAddr is absent (default udp:162 on every interface) or bound to a "
   "wildcard address.",
   "Bind to the management address: 'snmpTrapdAddr udp:10.20.0.5:162'.")
_r("TRAP-010", "snmptrapd", "medium", "snmptrapd TCP listener exposed",
   "CWE-1327", "T1046", "A TCP transport for traps is listening on a non-loopback address.",
   "Remove tcp transports from snmpTrapdAddr unless required.")
_r("TRAP-011", "snmptrapd", "low", "doNotLogTraps yes",
   "CWE-778", "T1562.002", "Received notifications are not logged, removing an audit trail of events "
   "and abuse.",
   "Remove 'doNotLogTraps yes'.")
_r("TRAP-012", "snmptrapd", "low", "Traps forwarded to a remote host",
   "CWE-319", "T1020", "'forward' relays notifications (usually as cleartext v2c) to another host.",
   "Forward only over SNMPv3 or to loopback collectors; document the destination.")
_r("TRAP-013", "snmptrapd", "medium", "traphandle uses inline shell or shell metacharacters",
   "CWE-78", "T1059.004", "Trap varbinds are attacker-controlled; inline shell handlers risk command "
   "injection.",
   "Use a dedicated script that reads stdin safely and never evals trap data.")
_r("TRAP-014", "snmptrapd", "medium", "Embedded Perl in snmptrapd",
   "CWE-94", "T1059.006", "Perl code runs inside snmptrapd with its privileges for each notification.",
   "Set 'disablePerl true' unless a reviewed module is required.")
_r("TRAP-016", "snmptrapd", "medium", "traphandle script is group-writable",
   "CWE-732", "T1059.004", "Members of the owning group can modify a trap handler.",
   "chmod g-w the handler and make root the owner.")
# ── snmp.conf client defaults ───────────────────────────────────
_r("CLI-001", "client", "medium", "Client default version is SNMPv1 / v2c (defVersion)",
   "CWE-319", "T1040", "Tools such as snmpwalk default to cleartext community-based SNMP.",
   "Set 'defVersion 3' and 'defSecurityLevel authPriv'.")
_r("CLI-002", "client", "medium", "Client defSecurityLevel noAuthNoPriv",
   "CWE-306", "T1040", "SNMPv3 requests are sent without authentication or encryption by default.",
   "Set 'defSecurityLevel authPriv'.")
_r("CLI-003", "client", "low", "Client defSecurityLevel authNoPriv",
   "CWE-319", "T1040", "SNMPv3 requests are authenticated but not encrypted by default.",
   "Set 'defSecurityLevel authPriv'.")
_r("CLI-004", "client", "high", "Client defCommunity is default / weak",
   "CWE-1392", "T1078.001", "The default community for client tools is 'public' or guessable, "
   "encouraging its use everywhere.",
   "Remove defCommunity; use SNMPv3 credentials.")
_r("CLI-005", "client", "low", "Client defCommunity stored in snmp.conf",
   "CWE-256", "T1552.001", "A community string is stored in the client defaults file.",
   "Remove defCommunity and pass credentials per invocation or via a 0600 ~/.snmp/snmp.conf.")
_r("CLI-006", "client", "medium", "Client defAuthType MD5",
   "CWE-328", "T1110.002", "Client tools default to HMAC-MD5 authentication.",
   "Set 'defAuthType SHA-512'.")
_r("CLI-007", "client", "medium", "Client defPrivType DES",
   "CWE-327", "T1040", "Client tools default to DES privacy.",
   "Set 'defPrivType AES'.")
_r("CLI-008", "client", "high", "SNMPv3 passphrase / key in a world-readable snmp.conf",
   "CWE-522", "T1552.001", "defAuthPassphrase / defPrivPassphrase / defPassphrase (or keys) are stored"
   " in a file readable by all local users (/etc/snmp/snmp.conf is 0644 by default).",
   "Move credentials to a per-user ~/.snmp/snmp.conf with mode 0600 and rotate them.")
# ── service / unit arguments ────────────────────────────────────
_r("SVC-001", "service", "high", "snmpd runs as root (no -u / agentuser / User=)",
   "CWE-250", "T1068", "The agent keeps root privileges after binding port 161; any parser bug (e.g. "
   "CVE-2022-24805..24810) or extend/pass handler compromise yields root.",
   "Add '-u snmp -g snmp' (Debian-snmp on Debian/Ubuntu) to the snmpd options or systemd unit.")
_r("SVC-003", "service", "medium", "snmptrapd runs as root",
   "CWE-250", "T1068", "snmptrapd parses untrusted network data and executes handlers as root.",
   "Run it with systemd 'User=snmptrapd' (or '-u' where supported) and bind 162 with "
   "CAP_NET_BIND_SERVICE.")
_r("SVC-004", "service", "medium", "Debug / packet dump enabled in daemon arguments",
   "CWE-532", "T1552", "-D tokens or -d dump PDUs (including community strings and user names) to the "
   "logs.",
   "Remove -D / -d from production service arguments.")
_r("SVC-005", "service", "low", "Daemon logging discarded",
   "CWE-778", "T1562.002", "All log output goes to /dev/null (or -Ln); authentication failures and "
   "errors are lost.",
   "Use '-LSwd' (syslog daemon facility, warning+) or '-LOw' under systemd.")
_r("SVC-006", "service", "medium", "Listening address on the command line binds all interfaces",
   "CWE-1327", "T1046", "Positional listening addresses in the options (e.g. 'udp:161', '0.0.0.0') "
   "override or extend agentAddress.",
   "Remove wildcard addresses from the options and use agentAddress with explicit IPs.")
_r("SVC-007", "service", "low", "SMUX not disabled on the command line",
   "CWE-1188", "-", "The legacy SMUX module still listens on TCP/199 (localhost) unless '-I -smux' is "
   "passed.",
   "Add '-I -smux,mteTrigger,mteTriggerConf' to the snmpd options.")
_r("SVC-008", "service", "low", "systemd unit lacks basic sandboxing",
   "CWE-250", "-", "The snmpd / snmptrapd unit sets neither NoNewPrivileges nor ProtectSystem.",
   "Add a drop-in with NoNewPrivileges=yes, ProtectSystem=strict, ProtectHome=yes, PrivateTmp=yes.")
# ── general ─────────────────────────────────────────────────────
_r("GEN-001", "general", "high", "Configuration file is world-writable",
   "CWE-732", "T1574", "Any local user can add communities, rwusers or extend handlers.",
   "chown root:root <file> && chmod 0600 <file>.")
_r("GEN-002", "general", "medium", "Configuration with secrets is world-readable",
   "CWE-732", "T1552.001", "The file contains community strings or credentials and is readable by "
   "every local user.",
   "chmod 0600 <file> (Debian default for snmpd.conf).")
_r("GEN-003", "general", "low", "Included file / directory missing",
   "CWE-1188", "-", "includeFile / includeDir points to a path that does not exist.",
   "Fix or remove the include directive.")
_r("GEN-004", "general", "info", "No SNMP configuration found",
   "CWE-1188", "-", "OSnmpdX found nothing to audit at the given location.",
   "Point OSnmpdX at the configuration with --snmpd / --trapd / --client / --root.")
_r("GEN-005", "general", "high", "SNMP persistent directory is world-readable",
   "CWE-732", "T1552.001", "/var/lib/snmp (or /var/net-snmp) is readable by all users; it stores "
   "localized USM keys and state.",
   "chmod 0700 /var/lib/snmp and chown it to the snmpd user.")
_r("GEN-006", "general", "critical", "SNMP persistent directory is world-writable",
   "CWE-732", "T1574", "Any local user can plant createUser lines (new SNMPv3 users) or replace "
   "persistent files.",
   "chmod 0700 /var/lib/snmp and chown it to the snmpd user.")
_r("GEN-007", "general", "info", "End-of-life Net-SNMP version",
   "CWE-1104", "-", "Net-SNMP releases before 5.9 no longer receive upstream fixes.",
   "Upgrade to a current 5.9.x package from the distribution.")
_r("GEN-008", "general", "medium", "Net-SNMP < 5.9.3 with write access configured",
   "CWE-1395", "T1190", "Versions before 5.9.3 are affected by CVE-2022-24805..24810 (NULL dereference"
   " / out-of-bounds in SET handling) reachable by any holder of a write credential.",
   "Upgrade to 5.9.3+ (or a vendor-patched build) and remove unnecessary write access.")
_r("GEN-009", "general", "high", "Include path in a world-writable directory",
   "CWE-732", "T1574", "includeFile / includeDir resolves into a world-writable directory without "
   "sticky bit; any user can add configuration.",
   "Make the include directory root-owned 0755 (files 0600).")
