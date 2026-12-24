"""Best-effort local account inventory for the hourly check-in snapshot.

The payload contains account metadata and SSH key fingerprints, never key
material.  Each platform probe is independent: an unreadable group, sudoers,
shadow, or home directory does not prevent the other accounts from being sent.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from .procenv import clean_env
import subprocess


_MAX_ACCOUNTS = 500
_MAX_KEYS = 50
_MAX_TEXT_FILE = 4 * 1024 * 1024
_MAX_KEY_FILE = 1024 * 1024
_TIME_OUT = 20

_ETC_PASSWD = Path("/etc/passwd")
_ETC_GROUP = Path("/etc/group")
_ETC_SUDOERS = Path("/etc/sudoers")
_ETC_SUDOERS_D = Path("/etc/sudoers.d")
_ETC_SHADOW = Path("/etc/shadow")
_ADMIN_GROUPS = ("sudo", "wheel")

_PS = ["powershell", "-NoProfile", "-NonInteractive", "-Command"]
_PS_USERS = ("Get-LocalUser -ErrorAction SilentlyContinue "
             "| Select-Object Name,SID,Enabled,LastLogonTime | ConvertTo-Json -Compress")
# Get-LocalGroupMember fails on a group that holds one deleted domain account, so
# this asks ADSI, as actions/localadmin.py does. The group is found by its SID.
_PS_ADMINS = (
    "$ErrorActionPreference='Stop'; $g=Get-LocalGroup -SID 'S-1-5-32-544'; "
    "$p='WinNT://'+$env:COMPUTERNAME+'/'+$g.Name+',group'; "
    "$s=@(([ADSI]$p).Invoke('Members') | ForEach-Object { "
    "$r=$_.GetType().InvokeMember('objectSid','GetProperty',$null,$_,$null); "
    "(New-Object Security.Principal.SecurityIdentifier($r,0)).Value }); "
    "ConvertTo-Json -Compress -InputObject $s")

_FOLDER = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
_NO_LINK = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
_KEY = re.compile(
    r"(?:ssh-ed25519|ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)"
    r"|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)"
    r"\s+([A-Za-z0-9+/]{40,4000}={0,2})"
)
_SAFE_DSCL_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")


def _run(cmd: list[str]):
    """Run one read-only probe, returning None on every failure."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=_TIME_OUT, shell=False, env=clean_env())
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout or ""


def _read_at(dir_fd: int, name: str, limit: int):
    """Read one regular file below an already-open folder, without links."""
    fd = None
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | _NO_LINK, dir_fd=dir_fd)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return None
        with os.fdopen(fd, "rb") as stream:
            fd = None
            body = stream.read(limit + 1)
        if len(body) > limit:
            return None
        return body.decode("utf-8", "replace")
    except (OSError, ValueError):
        return None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _read_safe(path, limit: int = _MAX_TEXT_FILE):
    """Return file text, or None for a missing, linked, or unreadable file."""
    try:
        path = Path(path)
        parent = os.open(str(path.parent), _FOLDER)
        try:
            return _read_at(parent, path.name, limit)
        finally:
            os.close(parent)
    except (OSError, ValueError, TypeError):
        return None


def _sudoers_text():
    """Read the main sudoers file and any regular files in sudoers.d."""
    chunks = []
    try:
        main = _read_safe(_ETC_SUDOERS)
        if main is not None:
            chunks.append(main)
    except Exception:
        pass
    directory = None
    try:
        directory = os.open(str(_ETC_SUDOERS_D), _FOLDER)
        for name in sorted(os.listdir(directory)):
            if "." in name or name.endswith("~"):
                continue                # sudo skips these too
            text = _read_at(directory, name, _MAX_TEXT_FILE)
            if text is not None:
                chunks.append(text)
    except (OSError, ValueError):
        pass
    finally:
        if directory is not None:
            try:
                os.close(directory)
            except OSError:
                pass
    return "\n".join(chunks) if chunks else None


def _passwd(text):
    entries, seen = [], set()
    for line in (text or "").splitlines():
        parts = line.split(":")
        if len(parts) < 7:
            continue
        try:
            uid, gid = int(parts[2]), int(parts[3])
        except ValueError:
            continue
        name = parts[0].strip()[:120]
        if not name or name in seen or uid < 0:
            continue                    # the first entry for a name is the one used
        seen.add(name)
        entries.append({
            "name": name,
            "uid": uid,
            "gid": gid,
            "home": parts[5] or None,
            "shell": parts[6].strip()[:240],
        })
    return entries


def _groups(text):
    result = []
    for line in (text or "").splitlines():
        parts = line.split(":")
        if len(parts) < 4:
            continue
        try:
            gid = int(parts[2])
        except ValueError:
            continue
        result.append({
            "name": parts[0].strip(),
            "gid": gid,
            "members": {name.strip() for name in parts[3].split(",") if name.strip()},
        })
    return result


def _sudoers_admins(text):
    """Return directly named users and groups from readable sudoers rules."""
    aliases = {}
    lines = []
    for raw in (text or "").replace("\\\n", " ").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("User_Alias") and "=" in line:
            words = line.split()
            if len(words) >= 3:
                aliases[words[1]] = {v.strip() for v in line.split("=", 1)[1].split(",")
                                     if v.strip()}
            continue
        lines.append(line)
    names, groups = set(), set()
    for line in lines:
        if "=" not in line or line.startswith(("Defaults", "includedir", "include")):
            continue
        left = line.split("=", 1)[0].strip()
        words = left.split()
        if not words:
            continue
        for principal in words[0].split(","):
            principal = principal.strip()
            if principal in aliases:
                for member in aliases[principal]:
                    (groups if member.startswith("%") else names).add(member.lstrip("%"))
            elif principal.startswith("%"):
                groups.add(principal[1:])
            elif re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", principal):
                names.add(principal)
    return names, groups


def _shadow_disabled(text):
    """Who cannot log in: the account has expired. A locked password ("!") is not
    that. Cloud images and key-only users have one, and their SSH keys still work."""
    result = {}
    today = int(time.time() // 86400)
    for line in (text or "").splitlines():
        parts = line.split(":")
        if len(parts) < 8 or not parts[0]:
            continue
        expires = parts[7].strip()
        result[parts[0]] = expires.isdigit() and int(expires) <= today
    return result


def _fingerprint(encoded: str):
    try:
        raw = base64.b64decode(encoded + "=" * (-len(encoded) % 4), validate=True)
    except (ValueError, TypeError):
        return None
    if not raw:
        return None
    digest = hashlib.sha256(raw).digest()
    return "SHA256:" + base64.b64encode(digest).rstrip(b"=").decode("ascii")


def _parse_keys(text: str):
    keys = []
    for line in text.splitlines():
        if len(keys) >= _MAX_KEYS:
            break
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = _KEY.search(line)
        if match is None:
            continue
        fingerprint = _fingerprint(match.group(1))
        if fingerprint is None:
            continue
        keys.append({"fingerprint": fingerprint, "comment": line[match.end():].strip()[:200]})
    return keys


def _authorized_keys(entry):
    """Return (keys, unreadable), using sshkeys' descriptor-based safeguards."""
    home_path = entry.get("home") or entry.get("_home")
    if not home_path:
        return [], False
    # Imported lazily: executor imports collector, while sshkeys imports
    # executor.  This avoids a module-import cycle during agent startup.
    from .actions import sshkeys

    user = SimpleNamespace(pw_name=entry["name"], pw_uid=entry["uid"],
                           pw_dir=home_path)
    home = None
    ssh = None
    try:
        home = sshkeys._open(home_path, sshkeys._FOLDER, "home folder")
        sshkeys._check(home, user, "home folder")
        try:
            ssh = sshkeys._open(".ssh", sshkeys._FOLDER, ".ssh", dir_fd=home)
        except FileNotFoundError:
            return [], False
        sshkeys._check(ssh, user, ".ssh")
        text = sshkeys._read(ssh, user)
        if text is None:
            return [], False
        return _parse_keys(text), False
    except FileNotFoundError:
        return [], False
    except Exception:
        return [], True
    finally:
        if ssh is not None:
            try:
                os.close(ssh)
            except OSError:
                pass
        if home is not None:
            try:
                os.close(home)
            except OSError:
                pass


def _finish(records):
    """Attach bounded key metadata and remove internal home-directory data."""
    result = []
    records.sort(key=lambda record: not record["admin"])      # the cap never drops an admin first
    for record in records[:_MAX_ACCOUNTS]:
        keys, unreadable = _authorized_keys(record) if record.get("_home") else ([], False)
        record.pop("_home", None)
        record["keys"] = keys
        record["keys_unreadable"] = unreadable
        result.append(record)
    return result


def _collect_linux():
    try:
        passwd_text = _read_safe(_ETC_PASSWD)
    except Exception:
        passwd_text = None
    if passwd_text is None:
        return None
    entries = _passwd(passwd_text)
    try:
        group_text = _read_safe(_ETC_GROUP)
    except Exception:
        group_text = None
    groups = _groups(group_text)
    try:
        sudo_text = _sudoers_text()
    except Exception:
        sudo_text = None
    sudo_names, sudo_groups = _sudoers_admins(sudo_text)
    admin_gids = {g["gid"] for g in groups if g["name"] in _ADMIN_GROUPS}
    admin_names = {name for g in groups if g["name"] in _ADMIN_GROUPS
                   for name in g["members"]}
    try:
        shadow_text = _read_safe(_ETC_SHADOW)
    except Exception:
        shadow_text = None
    disabled = _shadow_disabled(shadow_text) if shadow_text is not None else {}

    records = []
    for entry in entries:
        name, uid, gid = entry["name"], entry["uid"], entry["gid"]
        admin = (uid == 0 or name in admin_names or gid in admin_gids or name in sudo_names)
        if not admin and sudo_groups:
            admin = any(g["name"] in sudo_groups and
                        (name in g["members"] or gid == g["gid"]) for g in groups)
        # Low-uid service identities are omitted unless they are administrators.
        if (uid < 1000 or uid == 65534) and not admin:
            continue
        records.append({
            "name": name,
            "uid": uid,
            "admin": bool(admin),
            "disabled": disabled.get(name),
            "shell": entry["shell"],
            "last_login": None,
            "_home": entry["home"],
        })
    return _finish(records)


def _as_list(parsed):
    if parsed is None:
        return []
    items = parsed if isinstance(parsed, list) else [parsed]
    return [item for item in items if isinstance(item, dict)]


def _json(raw):
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return None


def _text(value, limit=120):
    return str(value if value is not None else "").strip()[:limit]


def _tri_bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "on", "yes", "1"):
            return True
        if low in ("false", "off", "no", "0"):
            return False
    return None


def _sid(value):
    if isinstance(value, dict):
        value = value.get("Value") or value.get("value")
    return _text(value)


def _iso(value):
    text = _text(value)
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


def _collect_windows():
    users_raw = _run(_PS + [_PS_USERS])
    admins_raw = _run(_PS + [_PS_ADMINS])
    if users_raw is None or admins_raw is None:
        return None
    users = _as_list(_json(users_raw))
    admin_sids = _json(admins_raw)
    # The built-in Administrator is always a member: an empty answer is a failed one.
    if not isinstance(admin_sids, list) or not admin_sids:
        return None
    records = []
    for item in users:
        name = _text(item.get("Name"))
        sid = _sid(item.get("SID"))
        if not name or not sid:
            continue
        enabled = _tri_bool(item.get("Enabled"))
        records.append({
            "name": name,
            "uid": sid,
            "admin": sid in admin_sids,
            "disabled": None if enabled is None else not enabled,
            "shell": "",
            "last_login": _iso(item.get("LastLogonTime")),
        })
    return _finish(records)


def _dscl_value(raw, key):
    if not raw:
        return None
    prefix = key + ":"
    for line in raw.splitlines():
        if line.strip().startswith(prefix):
            return line.strip()[len(prefix):].strip()
    return None


def _collect_macos():
    raw = _run(["dscl", ".", "-list", "/Users", "UniqueID"])
    if raw is None:
        return None
    admin_raw = _run(["dscl", ".", "-read", "/Groups/admin", "GroupMembership"])
    if admin_raw is None:
        return None
    _, _, admin_text = admin_raw.partition(":")
    admin_names = {name for name in admin_text.replace("\n", " ").split() if name}
    records = []
    for line in raw.splitlines():
        parts = line.split()            # "alice          501"
        if len(parts) != 2 or not _SAFE_DSCL_NAME.fullmatch(parts[0]):
            continue
        name = parts[0]
        try:
            uid = int(parts[1])
        except ValueError:
            continue
        if uid < 500:
            continue
        detail = _run(["dscl", ".", "-read", f"/Users/{name}",
                       "UserShell", "NFSHomeDirectory", "AuthenticationAuthority"])
        shell = _dscl_value(detail, "UserShell") or ""
        home = _dscl_value(detail, "NFSHomeDirectory")
        disabled = True if detail and "DisabledUser" in detail else (
            False if detail else None)
        records.append({
            "name": name,
            "uid": uid,
            "admin": name in admin_names,
            "disabled": disabled,
            "shell": shell[:240],
            "last_login": None,
            "_home": home,
        })
    return _finish(records)


def collect_accounts_inventory() -> list[dict] | None:
    """Return at most 500 accounts, or None when the whole probe failed."""
    try:
        if sys.platform == "win32":
            return _collect_windows()
        if sys.platform == "darwin":
            return _collect_macos()
        return _collect_linux()
    except Exception:
        return None
