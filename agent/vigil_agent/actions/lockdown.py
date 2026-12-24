"""Lost-device actions: lock, unlock and (Windows) remote wipe.

A stolen laptop gets one of three things: a lock (accounts closed, the
machine reboots into a message that tells whoever stole it who to call), an
unlock that reverses exactly what the lock did, or — Windows only, and only
through the platform's own MDM wipe class — a wipe. macOS and Linux have no
reliable wipe without an MDM profile, so this module has no wipe path for
them at all.

Both switches are the host owner's, not the server's: the agent refuses
unless agent.yml armed them (``allow_device_lock`` / ``allow_device_wipe``,
gated in ``config.AgentConfig.task_allowed`` exactly like
``allow_reprovision``). The handlers check again as defense in depth.

The lock records what it touched in a state file beside the nonce store —
only the accounts it actually disabled, only the old values of the message
surfaces it overwrote — and the unlock replays that file and nothing else.
An account that was already disabled stays disabled. The file is rewritten
after every single change, so a lock that dies halfway can still be undone.

Every command runs through ``executor._run`` (no shell); the Windows wipe
is a PowerShell CIM call whose method name comes only from a fixed pair.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import tempfile
import time
from pathlib import Path

from .. import executor as ex
from ..config import AgentConfig
from ..executor import _SAFE_NAME, _SAFE_USERNAME, ActionOutput

logger = logging.getLogger("vigil.lockdown")

#: The local admins whose passwords Vigil keeps. Locking them out is how a lock
#: becomes an outage, so they are always left open. The server names them in the
#: task (``managed_admins``); without any, this one is.
DEFAULT_MANAGED_ADMIN = {"win32": "Administrator", "darwin": "vigiladmin",
                         "linux": "vigiladmin"}

#: Account floors below which an account is a service identity, not a
#: person who logs in: Linux starts humans at 1000, macOS at 500.
_LINUX_UID_MIN = 1000
_MACOS_UID_MIN = 500

_SHELLS_WITHOUT_LOGIN = frozenset({"nologin", "false", "sync", "shutdown", "halt"})

#: Lock screen / login window surfaces per platform.
LOGINWINDOW_PLIST = "/Library/Preferences/com.apple.loginwindow"
LEGAL_NOTICE_KEY = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
LEGAL_NOTICE_VALUES = ("LegalNoticeCaption", "LegalNoticeText")

#: Reboots carry a small delay so the task result reaches the server before
#: the machine goes away. +1 on macOS is minutes (BSD shutdown), /t on
#: Windows is seconds.
_REBOOT_WIN32_SECONDS = 15
_REBOOT_DARWIN_MINUTES = 1

#: The lock message becomes a registry value, a plist string and /etc/issue.
#: Control characters and quote-shaped injection have no business there.
_MAX_MESSAGE = 500
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_WHITESPACE = re.compile(r"\s+")

#: Lock state lives beside the nonce store (config.data_dir).
STATE_FILENAME = "device_lock_state.json"

#: Module constants so the Linux account scan and the /etc/issue rewrite
#: can be pointed at fixture files in tests.
PASSWD_PATH = Path("/etc/passwd")
ISSUE_PATH = Path("/etc/issue")


# ── state file ──────────────────────────────────────────────────────────────


def _state_path(config: AgentConfig) -> Path:
    return config.data_dir / STATE_FILENAME


def _write_state(config: AgentConfig, state: dict) -> None:
    """Atomic rewrite: temp file in the final directory, then os.replace.

    mkstemp creates the file 0600 already; the rename keeps it. The state
    carries the operator's message, which is nobody's business on a shared
    box, and a half-written lock state is worse than none.
    """
    path = _state_path(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent),
                               prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(state, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _read_state(config: AgentConfig) -> dict:
    raw = _state_path(config).read_text()
    state = json.loads(raw)
    if not isinstance(state, dict) or state.get("version") != 1:
        raise ValueError("Unrecognised device lock state file")
    return state


def _require_matching_platform(state: dict) -> str:
    platform = state.get("platform")
    if platform != sys.platform:
        raise RuntimeError(
            f"Device lock state was written on {platform!r} but this host is "
            f"{sys.platform!r}; refusing to replay it")
    return platform


# ── message sanitising ──────────────────────────────────────────────────────


def _managed_admins(params: dict) -> list[str]:
    names = params.get("managed_admins") or [DEFAULT_MANAGED_ADMIN.get(sys.platform, "vigiladmin")]
    if not isinstance(names, list):
        raise ValueError("managed_admins is not a list")
    # Only ever compared with the accounts found here, so an odd name is no reason
    # to leave a stolen machine open.
    return [str(name) for name in names]


def _lock_message(params: dict) -> str:
    raw = _CONTROL_CHARS.sub("", str(params.get("message") or ""))
    message = _WHITESPACE.sub(" ", raw).strip()
    if not message:
        raise ValueError("message is required for device_lock")
    return message[:_MAX_MESSAGE]


# ── Linux ───────────────────────────────────────────────────────────────────


def _linux_human_accounts() -> list[str]:
    """Interactive accounts from passwd: real uids, login-capable shells.

    Daemon identities are not "user accounts": locking them out breaks
    services without stopping a single login.
    """
    accounts: list[str] = []
    for line in PASSWD_PATH.read_text().splitlines():
        parts = line.split(":")
        if len(parts) < 7:
            continue
        name, uid, shell = parts[0], parts[2], parts[6]
        try:
            uid_num = int(uid)
        except ValueError:
            continue
        if uid_num < _LINUX_UID_MIN:
            continue
        if os.path.basename(shell) in _SHELLS_WITHOUT_LOGIN:
            continue
        accounts.append(name)
    return accounts


def _password_status(username: str) -> str | None:
    """'P' / 'L' / 'NP' from passwd -S, or None when it cannot be read.

    An unreadable status means the account is left alone: locking it on a
    guess would let the unlock re-open an account that was closed before
    the lock ever ran.
    """
    try:
        out = ex._run(["passwd", "-S", username])
    except (RuntimeError, OSError):
        return None
    parts = str(out).split()
    return parts[1] if len(parts) > 1 else ""


def _lock_linux(message: str, config: AgentConfig, state: dict) -> None:
    for name in _linux_human_accounts():
        if name in state["managed_admins"]:
            continue
        if not _SAFE_USERNAME.match(name):
            logger.warning("Skipping account with an unvalidatable name: %r", name)
            state["skipped_users"].append(name)
            continue
        status = _password_status(name)
        if status is None or status == "L":
            continue
        ex._run(["usermod", "-L", name])
        state["locked_users"].append(name)
        _write_state(config, state)

    previous_issue = (ISSUE_PATH.read_text() if ISSUE_PATH.exists() else None)
    state["previous"]["issue"] = previous_issue
    _write_state(config, state)
    tmp = ISSUE_PATH.with_name(f".{ISSUE_PATH.name}.vigil-tmp")
    tmp.write_text(message + "\n")
    os.replace(tmp, ISSUE_PATH)

    for name in state["locked_users"]:
        try:
            ex._run(["loginctl", "terminate-user", name])
        except (RuntimeError, OSError) as exc:
            # A user with no loginctl sessions is the normal case, not a
            # reason to fail a lock that already took their account.
            logger.info("terminate-user %s: %s", name, exc)


def _unlock_linux(state: dict, config: AgentConfig) -> None:
    for name in state["locked_users"]:
        ex._run(["usermod", "-U", name])
    recorded = state.get("previous", {})
    if "issue" not in recorded:
        # The lock stopped before it touched /etc/issue: leave it alone.
        return
    previous = recorded["issue"]
    if previous is None:
        try:
            ISSUE_PATH.unlink()
        except FileNotFoundError:
            pass
    else:
        tmp = ISSUE_PATH.with_name(f".{ISSUE_PATH.name}.vigil-tmp")
        tmp.write_text(previous)
        os.replace(tmp, ISSUE_PATH)


# ── macOS ───────────────────────────────────────────────────────────────────


def _macos_human_accounts() -> list[str]:
    out = ex._run(["dscl", ".", "-list", "/Users", "UniqueID"])
    accounts: list[str] = []
    for line in str(out).splitlines():
        # dscl pads the columns with runs of spaces.
        fields = line.split()
        if len(fields) != 2:
            continue
        head, tail = fields
        try:
            uid = int(tail)
        except ValueError:
            continue
        if uid < _MACOS_UID_MIN or head.startswith("_"):
            continue
        accounts.append(head)
    return accounts


def _macos_admin_names() -> set[str]:
    out = ex._run(["dscl", ".", "-read", "/Groups/admin", "GroupMembership"])
    _, _, members = str(out).partition(":")
    names = {m for m in members.split() if m}
    names.add("root")  # always an admin, never listed in GroupMembership
    return names


def _macos_already_disabled(username: str) -> bool:
    try:
        out = ex._run(["dscl", ".", "-read", f"/Users/{username}",
                       "AuthenticationAuthority"])
    except (RuntimeError, OSError):
        return False
    return "DisabledUser" in str(out)


def _macos_login_message() -> str | None:
    try:
        return ex._run(["defaults", "read", LOGINWINDOW_PLIST,
                        "LoginwindowText"])
    except (RuntimeError, OSError):
        return None


def _lock_darwin(message: str, config: AgentConfig, state: dict) -> None:
    admins = _macos_admin_names()
    for name in _macos_human_accounts():
        # "disable non-admin logins" is the whole rule; root is filtered by
        # the uid floor and a managed admin is an admin anyway. Naming the
        # exclusion keeps it true if an acct.2 admin is ever demoted.
        if name in state["managed_admins"] or name in admins:
            continue
        if not _SAFE_USERNAME.match(name):
            logger.warning("Skipping account with an unvalidatable name: %r", name)
            state["skipped_users"].append(name)
            continue
        if _macos_already_disabled(name):
            continue
        # -append, never -create: AuthenticationAuthority also holds the
        # ShadowHash and SecureToken entries, and replacing them would leave
        # the account without its password even after an unlock.
        ex._run(["dscl", ".", "-append", f"/Users/{name}",
                 "AuthenticationAuthority", ";DisabledUser;"])
        state["locked_users"].append(name)
        _write_state(config, state)

    state["previous"]["loginwindow_text"] = _macos_login_message()
    _write_state(config, state)

    try:
        ex._run(["osascript", "-e",
                 'tell application "System Events" to log out'])
    except (RuntimeError, OSError) as exc:
        logger.info("Console logout: %s", exc)  # the reboot closes this anyway

    ex._run(["defaults", "write", LOGINWINDOW_PLIST, "LoginwindowText",
             "-string", message])
    ex._run(["shutdown", "-r", f"+{_REBOOT_DARWIN_MINUTES}"])


def _set_macos_login_message(value: str | None) -> None:
    if value is None:
        try:
            ex._run(["defaults", "delete", LOGINWINDOW_PLIST, "LoginwindowText"])
        except (RuntimeError, OSError) as exc:
            logger.info("LoginwindowText already absent: %s", exc)
    else:
        ex._run(["defaults", "write", LOGINWINDOW_PLIST, "LoginwindowText",
                 "-string", value])


def _unlock_darwin(state: dict, _config: AgentConfig) -> None:
    for name in state["locked_users"]:
        # Remove only the value the lock appended.
        ex._run(["dscl", ".", "-delete", f"/Users/{name}",
                 "AuthenticationAuthority", ";DisabledUser;"])
    recorded = state.get("previous", {})
    if "loginwindow_text" in recorded:
        _set_macos_login_message(recorded["loginwindow_text"])


# ── Windows ─────────────────────────────────────────────────────────────────


def _windows_lock_sessions() -> None:
    """Disconnect every session a person might be looking at.

    query session prints one row per session; STATE is the last field and
    the numeric id sits right before it. A session that is already gone
    between the query and the disconnect is a warning, not a failed lock:
    the account disable and the reboot are what hold the machine.
    """
    try:
        out = ex._run(["query", "session"])
    except (RuntimeError, OSError) as exc:
        logger.info("query session: %s", exc)
        return
    for line in str(out).splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[-1] not in ("Active", "Conn"):
            continue
        session_id = fields[-2]
        if not session_id.isdigit():
            continue
        try:
            ex._run(["tsdiscon", session_id])
        except (RuntimeError, OSError) as exc:
            logger.info("tsdiscon %s: %s", session_id, exc)


def _windows_enabled_accounts() -> list[str]:
    out = ex._run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                   ("Get-LocalUser | Where-Object Enabled "
                    "| Select-Object -ExpandProperty Name")])
    return [line.strip() for line in str(out).splitlines() if line.strip()]


def _reg_query(value_name: str) -> str | None:
    try:
        out = ex._run(["reg", "query", LEGAL_NOTICE_KEY, "/v", value_name])
    except (RuntimeError, OSError):
        return None
    for line in str(out).splitlines():
        _, marker, value = line.partition("REG_SZ")
        if marker and value.strip():
            return value.strip()
    return None


def _notice_key(value_name: str) -> str:
    """State key for a legal-notice value: legal_notice_caption / _text."""
    return "legal_notice_" + value_name.removeprefix("LegalNotice").lower()


def _lock_win32(message: str, config: AgentConfig, state: dict) -> None:
    _windows_lock_sessions()

    for name in _windows_enabled_accounts():
        # "every local account except the Vigil-managed local admins, when
        # present" — a name that is absent is simply never in the list.
        if name.lower() in {kept.lower() for kept in state["managed_admins"]}:
            continue
        if not _SAFE_NAME.match(name):
            logger.warning("Skipping account with an unvalidatable name: %r", name)
            state["skipped_users"].append(name)
            continue
        ex._run(["net", "user", name, "/active:no"])
        state["locked_users"].append(name)
        _write_state(config, state)

    previous = state["previous"]
    for value_name in LEGAL_NOTICE_VALUES:
        previous[_notice_key(value_name)] = _reg_query(value_name)
        _write_state(config, state)
        ex._run(["reg", "add", LEGAL_NOTICE_KEY, "/v", value_name,
                 "/t", "REG_SZ", "/d", message, "/f"])

    ex._run(["shutdown", "/r", "/t", str(_REBOOT_WIN32_SECONDS), "/f"])


def _unlock_win32(state: dict, _config: AgentConfig) -> None:
    for name in state["locked_users"]:
        ex._run(["net", "user", name, "/active:yes"])
    previous = state.get("previous", {})
    for value_name in LEGAL_NOTICE_VALUES:
        key = _notice_key(value_name)
        if key not in previous:
            continue  # the lock stopped before it wrote this value
        old = previous[key]
        if old is None:
            try:
                ex._run(["reg", "delete", LEGAL_NOTICE_KEY, "/v", value_name, "/f"])
            except (RuntimeError, OSError) as exc:
                logger.info("%s already absent: %s", value_name, exc)
        else:
            ex._run(["reg", "add", LEGAL_NOTICE_KEY, "/v", value_name,
                     "/t", "REG_SZ", "/d", old, "/f"])


# ── public handlers ─────────────────────────────────────────────────────────


def _device_lock(params: dict, config: AgentConfig) -> str:
    if not config.allow_device_lock:
        raise ValueError(
            "device_lock requires allow_device_lock: true in agent.yml")
    message = _lock_message(params)
    managed_admins = _managed_admins(params)

    state_file = _state_path(config)
    if state_file.exists():
        raise ValueError(
            "A device lock is already recorded; run device_unlock first")

    state: dict = {
        "version": 1,
        "platform": sys.platform,
        "locked_at": int(time.time()),
        "message": message,
        "managed_admins": managed_admins,
        "locked_users": [],
        "skipped_users": [],
        "previous": {},
    }
    _write_state(config, state)

    if sys.platform == "win32":
        _lock_win32(message, config, state)
    elif sys.platform == "darwin":
        _lock_darwin(message, config, state)
    elif sys.platform == "linux":
        _lock_linux(message, config, state)
    else:
        state_file.unlink(missing_ok=True)
        raise RuntimeError(f"device_lock is not supported on {sys.platform}")

    return ActionOutput(
        f"Device locked; {len(state['locked_users'])} account(s): "
        f"{', '.join(state['locked_users']) or 'none'}"
        + (f"; skipped (name not safe to pass to a command): "
           f"{', '.join(state['skipped_users'])}" if state["skipped_users"] else ""),
        {"locked_users": state["locked_users"],
         "skipped_users": state["skipped_users"], "platform": sys.platform})


def _device_unlock(params: dict, config: AgentConfig) -> str:
    if not config.allow_device_lock:
        raise ValueError(
            "device_unlock requires allow_device_lock: true in agent.yml")
    if not _state_path(config).exists():
        raise ValueError("No recorded device lock to undo on this host")

    state = _read_state(config)
    platform = _require_matching_platform(state)
    if platform == "win32":
        _unlock_win32(state, config)
    elif platform == "darwin":
        _unlock_darwin(state, config)
    else:
        _unlock_linux(state, config)
    _state_path(config).unlink(missing_ok=True)

    return ActionOutput(
        f"Device unlocked; {len(state['locked_users'])} account(s) restored",
        {"unlocked_users": state["locked_users"], "platform": platform})


#: The two wipe methods, keyed by nothing the server can type in. The
#: protected variant reboots into recovery and wipes the drive with the
#: platform's own mechanism; it is selected by a parameter, never built
#: from one.
WIPE_METHODS = {False: "doWipeMethod", True: "doWipeProtectedMethod"}
WIPE_NAMESPACE = r"ROOT\cimv2\mdm\dmmap"


def _device_wipe(params: dict, config: AgentConfig) -> str:
    if not config.allow_device_wipe:
        raise ValueError(
            "device_wipe requires allow_device_wipe: true in agent.yml")
    if sys.platform != "win32":
        raise RuntimeError(
            "device_wipe is only supported on Windows: without an MDM "
            "enrolment there is no reliable wipe on macOS or Linux")
    method = WIPE_METHODS[bool(params.get("protected"))]
    # The documented call shape: the RemoteWipe instance, and the method's
    # single string parameter "param", passed empty.
    script = (
        f'Get-CimInstance -Namespace "{WIPE_NAMESPACE}" '
        f'-ClassName "MDM_RemoteWipe" '
        f"-Filter \"ParentID='./Vendor/MSFT' and InstanceID='RemoteWipe'\" | "
        f"Invoke-CimMethod -MethodName {method} -Arguments @{{param=''}}"
    )
    # The agent service runs as SYSTEM, which is what the dmmap namespace
    # requires for RemoteWipe.
    output = ex._run(["powershell", "-NoProfile", "-NonInteractive",
                      "-Command", script])
    return ActionOutput(output, {"wipe_method": method})
