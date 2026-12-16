"""Security posture: antivirus, disk encryption, local administrators.

A slow-cadence snapshot (hourly, see ``__main__``) of the three facts
cyber-insurance questionnaires ask for. Reported as product NAME, ENABLED flag
and SIGNATURE AGE only — no vendor health, and never a recovery key: the
BitLocker probe selects exactly three properties, and the tests assert that.

The contract mirrors the other payload collectors: each key is absent when
unknown (failing probe, wrong OS, unreadable output), and an absent key tells
the server "keep what you had", never "all clear". Nothing here raises: a host
that cannot run a single probe sends an empty snapshot rather than losing its
check-in.

The suite patches the module object behind these calls (``sys.platform``,
``subprocess.run``) rather than the collector, so this module keeps plain
imports of them; only the helpers another module shares come from ``_common``.
"""

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from ..procenv import clean_env
from ._common import subprocess, sys

#: Caps that bound the wire payload; the server caps again on ingest.
_MAX_MEMBERS = 50
_MAX_VOLUMES = 20
_MAX_PRODUCTS = 20
_STR_LEN = 120

_TIMEOUT = 20

_PS = ["powershell", "-NoProfile", "-NonInteractive", "-Command"]

# Only the signature fields and the enabled flag — never the health, action or
# detection properties.
_PS_DEFENDER = ("Get-MpComputerStatus | Select-Object AntivirusEnabled,"
                "RealTimeProtectionEnabled,AntivirusSignatureAge,"
                "AntivirusSignatureLastUpdated | ConvertTo-Json -Compress")
_PS_AV_PRODUCTS = ("Get-CimInstance -Namespace root/SecurityCenter2 "
                   "-ClassName AntiVirusProduct -ErrorAction SilentlyContinue "
                   "| Select-Object displayName,productState | ConvertTo-Json -Compress")
# Exactly MountPoint, EncryptionMethod and ProtectionStatus. Selecting the
# whole volume object would carry RecoveryPassword and RecoveryMetadata — keys
# are escrowed in a later phase, behind TOTP and audit, never by accident.
# The last two are enums, which Windows PowerShell's ConvertTo-Json writes as
# bare numbers unless they are turned into strings first.
_PS_BITLOCKER = ("Get-BitLockerVolume -ErrorAction SilentlyContinue "
                 "| Select-Object MountPoint,"
                 "@{n='EncryptionMethod';e={\"$($_.EncryptionMethod)\"}},"
                 "@{n='ProtectionStatus';e={\"$($_.ProtectionStatus)\"}} "
                 "| ConvertTo-Json -Compress")
# The well-known Builtin Administrators SID: localized groups are still 544.
_PS_LOCAL_ADMINS = ("Get-LocalGroupMember -SID S-1-5-32-544 "
                    "-ErrorAction SilentlyContinue "
                    "| Select-Object Name | ConvertTo-Json -Compress")

_ETC_GROUP = Path("/etc/group")

#: Linux groups whose members are treated as local administrators.
_ADMIN_GROUPS = ("sudo", "wheel")


def collect_security_posture() -> dict:
    """Best-effort {av?, encryption?, local_admins?} snapshot. Never raises."""
    posture: dict = {}
    for key, probe in (("av", _collect_av),
                       ("encryption", _collect_encryption),
                       ("local_admins", _collect_local_admins)):
        try:
            value = probe()
        except Exception:
            value = None
        if value:
            posture[key] = value
    return posture


# ── plumbing ──────────────────────────────────────────────────────────────


def _run(cmd: list[str]):
    """Run one probe command; None on any failure. Never a shell, always a
    bounded timeout."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=_TIMEOUT, shell=False, env=clean_env())
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout or ""


def _parse_json(raw):
    """json.loads with a None answer instead of an exception, or the raw
    string itself when it is plain text (fdesetup, dscl)."""
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return None


def _as_list(parsed):
    """ConvertTo-Json emits a bare object when there is exactly one result."""
    if parsed is None:
        return []
    items = parsed if isinstance(parsed, list) else [parsed]
    return [i for i in items if isinstance(i, dict)]


def _text(value) -> str:
    return str(value if value is not None else "").strip()[:_STR_LEN]


def _tri_bool(value):
    """A JSON value as True / False / None(unknown)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "on", "yes"):
            return True
        if low in ("false", "off", "no"):
            return False
    return None


def _iso(value):
    """Normalize a ConvertTo-Json date (ISO-ish, or /Date(<ms>)/ on older
    PowerShell) to an ISO 8601 string, or None."""
    text = str(value if value is not None else "").strip()
    if not text:
        return None
    match = re.fullmatch(r"/Date\((-?\d+)\)/.*", text)
    if match:
        try:
            return datetime.fromtimestamp(int(match.group(1)) / 1000.0,
                                          timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            return None
    try:
        datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return text


# ── antivirus (Windows only) ──────────────────────────────────────────────


def _collect_av():
    if sys.platform != "win32":
        return None
    defender = None
    defender_enabled = None
    status = _parse_json(_run(_PS + [_PS_DEFENDER]))
    if isinstance(status, dict):
        defender_enabled = _tri_bool(status.get("AntivirusEnabled"))
        if defender_enabled is None:
            defender_enabled = _tri_bool(status.get("RealTimeProtectionEnabled"))
        age = status.get("AntivirusSignatureAge")
        defender = {
            # 65535 (and 2^32-1) is how Defender says "never updated", not a date.
            "signature_age_days": (age if isinstance(age, int) and not isinstance(age, bool)
                                   and 0 <= age < 65535 else None),
            "signature_updated_at": _iso(status.get("AntivirusSignatureLastUpdated")),
        }
    products = None
    registered = _parse_json(_run(_PS + [_PS_AV_PRODUCTS]))
    if registered is not None:
        products = []
        for item in _as_list(registered):
            name = _text(item.get("displayName"))
            if not name:
                continue
            enabled = _product_state_enabled(item.get("productState"))
            if defender_enabled is not None and "defender" in name.lower():
                enabled = defender_enabled
            products.append({"name": name, "enabled": enabled})
        products = products[:_MAX_PRODUCTS]
    elif defender_enabled is not None:
        # Windows Server has no Security Center to list products. Defender
        # answered for itself, so report it rather than "unknown".
        products = [{"name": "Microsoft Defender Antivirus", "enabled": defender_enabled}]
    if defender is None and products is None:
        return None
    av: dict = {}
    if products is not None:
        av["products"] = products
    if defender is not None:
        av["defender"] = defender
    return av


def _product_state_enabled(state):
    """SecurityCenter2 productState: the ON/OFF flag lives in bit 0x1000
    (266240 = enabled, 262144 = disabled for the same product)."""
    if isinstance(state, bool):
        return None
    if isinstance(state, int):
        return bool(state & 0x1000)
    if isinstance(state, str) and state.strip().isdigit():
        return bool(int(state.strip()) & 0x1000)
    return None


# ── disk encryption ───────────────────────────────────────────────────────


def _collect_encryption():
    if sys.platform == "win32":
        return _encryption_windows()
    if sys.platform == "darwin":
        return _encryption_macos()
    return _encryption_linux()


def _encryption_windows():
    volumes = None
    parsed = _parse_json(_run(_PS + [_PS_BITLOCKER]))
    if parsed is not None:
        volumes = []
        for item in _as_list(parsed):
            status = _text(item.get("ProtectionStatus")).lower()
            # Anything but the two settled states is unknown, not false.
            protected = {"on": True, "1": True, "off": False, "0": False}.get(status)
            method = _text(item.get("EncryptionMethod"))
            volumes.append({
                "mount": _text(item.get("MountPoint")),
                "method": "" if method.lower() == "none" else method,
                "protected": protected,
            })
        volumes = volumes[:_MAX_VOLUMES]
    return {"volumes": volumes} if volumes is not None else None


def _encryption_linux():
    parsed = _parse_json(_run(["lsblk", "-J", "-o", "NAME,TYPE,MOUNTPOINT"]))
    if not isinstance(parsed, dict):
        return None
    volumes = []

    def mounts(node):
        found = [_text(node.get("mountpoint"))]
        for child in _as_list(node.get("children")):
            found += mounts(child)
        return [m for m in found if m]

    def walk(node):
        if node.get("type") == "crypt":
            # An installer's encrypted disk is LVM inside LUKS: the mounts hang
            # off volumes below the container, so look there too. A container
            # with nothing mounted proves nothing either way.
            inside = mounts(node)
            volumes.append({
                "mount": _text(", ".join(inside)) or f"/dev/{_text(node.get('name')) or '?'}",
                "method": "LUKS",
                "protected": True if inside else None,
            })
            return
        if node.get("mountpoint") == "/":
            # Say so plainly: an encrypted data disk beside an open system disk
            # must not read as an encrypted host.
            volumes.append({"mount": "/", "method": "", "protected": False})
        for child in _as_list(node.get("children")):
            walk(child)

    for device in _as_list(parsed.get("blockdevices")):
        walk(device)
    return {"volumes": volumes[:_MAX_VOLUMES]}


def _encryption_macos():
    raw = _run(["fdesetup", "status"])
    if raw is None:
        return None
    low = raw.lower()
    if "is on" in low:
        protected = True
    elif "is off" in low:
        protected = False
    else:
        protected = None
    return {"volumes": [{"mount": "/", "method": "FileVault", "protected": protected}]}


# ── local administrators ──────────────────────────────────────────────────


def _collect_local_admins():
    if sys.platform == "win32":
        parsed = _parse_json(_run(_PS + [_PS_LOCAL_ADMINS]))
        if parsed is None:
            return None
        members = []
        for item in _as_list(parsed):
            entry = item.get("Name")
            if isinstance(entry, dict):  # AD members arrive as a principal object
                entry = entry.get("Value")
            name = _text(entry)
            if name:
                members.append(name)
    elif sys.platform == "darwin":
        raw = _run(["dscl", ".", "-read", "/Groups/admin", "GroupMembership"])
        if raw is None:
            return None
        _, _, rest = raw.partition(":")
        members = [m[:_STR_LEN] for m in rest.replace("\n", " ").split() if m]
    else:
        members = _linux_admin_members()
        if members is None:
            return None
    # The names are capped; the number is the real one.
    return {"group": _admin_group_label(), "members": members[:_MAX_MEMBERS],
            "count": len(members)}


def _admin_group_label():
    if sys.platform == "win32":
        return "Administrators"
    if sys.platform == "darwin":
        return "admin"
    return ",".join(_ADMIN_GROUPS)


def _linux_admin_members():
    """Members of sudo and wheel from /etc/group — no subprocess. None when
    the file cannot be read (a detection failure is not an empty list)."""
    try:
        text = _ETC_GROUP.read_text(errors="replace")
    except OSError:
        return None
    members: list[str] = []
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) < 4 or parts[0] not in _ADMIN_GROUPS:
            continue
        for name in parts[3].split(","):
            name = name.strip()[:_STR_LEN]
            if name and name not in members:
                members.append(name)
    return members
