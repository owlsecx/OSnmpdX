

from __future__ import annotations
from .presence import path_exists
from .deps import Any, Dict, List, Path
from .context import Audit, Ctx, Directive
from .files import file_mode, is_group_readable, is_world_readable, is_world_writable, mode_str, passphrase_weakness
from .parser import parse_conf
from .syntax import parse_createuser, parse_usmuser

# ═══════════════════════════════════════════════════════════════
# USM (SNMPv3 user) CHECKS
# ═══════════════════════════════════════════════════════════════

def check_createuser(audit: Audit, ctx: Ctx, d: Directive, persistent: bool) -> None:
    cu = parse_createuser(d.args)
    ctx.v3_present = True
    user = cu["name"] or "?"
    if not persistent:
        audit.add_d("USM-013", d, f"createUser for '{user}' stores cleartext passphrases in {d.file}.")
    else:
        audit.add_d("USM-015", d, f"createUser for '{user}' is still present in the persistent file.")
    mode = file_mode(Path(d.file))
    if cu["authpass"] and (is_world_readable(mode) or is_group_readable(mode)):
        audit.add_d("USM-012", d, f"{d.file} (mode {mode_str(mode)}) holds cleartext passphrases "
                    f"for '{user}'.", severity="critical" if is_world_readable(mode) else None)
    if not cu["auth"]:
        audit.add_d("USM-005", d, f"User '{user}' is created without authentication or privacy.")
        return
    a = cu["auth"].upper()
    if a == "MD5":
        audit.add_d("USM-001", d, f"User '{user}' uses HMAC-MD5 authentication.")
    elif a in ("SHA", "SHA1", "SHA-1"):
        audit.add_d("USM-003", d, f"User '{user}' uses HMAC-SHA-1 authentication.")
    if not cu["priv"]:
        audit.add_d("USM-004", d, f"User '{user}' has no privacy protocol (authNoPriv).")
    elif cu["priv"].upper() in ("DES", "3DES"):
        audit.add_d("USM-002", d, f"User '{user}' uses {cu['priv']} privacy.")
    if cu["keys"]:
        return
    ap = cu["authpass"] or ""
    pp = cu["privpass"]
    if ap:
        if len(ap) < 8:
            audit.add_d("USM-006", d, f"Authentication passphrase of '{user}' has {len(ap)} characters.")
        elif len(ap) < 12:
            audit.add_d("USM-007", d, f"Authentication passphrase of '{user}' has {len(ap)} characters.")
        if passphrase_weakness(ap):
            audit.add_d("USM-011", d, f"Authentication passphrase of '{user}' is a known / trivial value.")
    if cu["priv"]:
        if pp is None or pp == ap:
            why = "is omitted (reuses the auth passphrase)." if pp is None else "equals the auth passphrase."
            audit.add_d("USM-010", d, f"Privacy passphrase of '{user}' {why}")
        if pp:
            if len(pp) < 8:
                audit.add_d("USM-008", d, f"Privacy passphrase of '{user}' has {len(pp)} characters.")
            elif len(pp) < 12:
                audit.add_d("USM-009", d, f"Privacy passphrase of '{user}' has {len(pp)} characters.")
            if passphrase_weakness(pp) and pp != ap:
                audit.add_d("USM-011", d, f"Privacy passphrase of '{user}' is a known / trivial value.")

def check_usmuser(audit: Audit, ctx: Ctx, d: Directive) -> Dict[str, Any]:
    u = parse_usmuser(d.args)
    ctx.v3_present = True
    ev = f"usmUser {u['name']} auth={u['auth'] or 'none'} priv={u['priv'] or 'none'}"
    if not u["auth"]:
        audit.add("USM-005", d.file, d.line, ev, f"Persisted user '{u['name']}' has no authentication.")
    elif u["auth"] == "MD5":
        audit.add("USM-001", d.file, d.line, ev, f"Persisted user '{u['name']}' uses HMAC-MD5.")
    elif u["auth"] == "SHA":
        audit.add("USM-003", d.file, d.line, ev, f"Persisted user '{u['name']}' uses HMAC-SHA-1.")
    if u["auth"] and not u["priv"]:
        audit.add("USM-004", d.file, d.line, ev, f"Persisted user '{u['name']}' has no privacy protocol.")
    elif u["priv"] in ("DES", "3DES"):
        audit.add("USM-002", d.file, d.line, ev, f"Persisted user '{u['name']}' uses {u['priv']} privacy.")
    return u

def analyze_persistent(path: Path, audit: Audit, ctx: Ctx) -> Dict[str, Any]:
    """Audit /var/lib/snmp/snmpd.conf (or snmptrapd.conf): permissions and protocols only."""
    dirs = parse_conf(path, audit, "usm", ctx.root)
    mode = file_mode(path)
    if path_exists(path):
        ev = f"mode {mode_str(mode)}"
        if is_world_writable(mode):
            audit.add("USM-014", str(path), 0, ev,
                      f"{path} has mode {mode_str(mode)}: world-writable persistent USM store.",
                      severity="critical")
        elif is_world_readable(mode):
            audit.add("USM-014", str(path), 0, ev,
                      f"{path} has mode {mode_str(mode)}: localized USM keys readable by all users.")
        elif is_group_readable(mode):
            audit.add("USM-014", str(path), 0, ev,
                      f"{path} has mode {mode_str(mode)}: group can read localized USM keys.",
                      severity="medium")
    users: List[Dict[str, Any]] = []
    pending = 0
    for d in dirs:
        if d.name == "usmuser":
            users.append(check_usmuser(audit, ctx, d))
        elif d.name == "createuser":
            pending += 1
            check_createuser(audit, ctx, d, persistent=True)
    return {"file": str(path), "mode": mode_str(mode), "usm_users": len(users),
            "pending_createuser": pending,
            "users": [{"name": u["name"], "auth": u["auth"], "priv": u["priv"]} for u in users]}

def check_persist_dir(path: Path, audit: Audit) -> None:
    mode = file_mode(path)
    if mode is None:
        return
    audit.note_file("general", path, mode, "directory")
    if is_world_writable(mode):
        audit.add("GEN-006", str(path), 0, f"mode {mode_str(mode)}",
                  f"{path} has mode {mode_str(mode)} (world-writable).")
    if is_world_readable(mode):
        audit.add("GEN-005", str(path), 0, f"mode {mode_str(mode)}",
                  f"{path} has mode {mode_str(mode)} (world-readable).")
