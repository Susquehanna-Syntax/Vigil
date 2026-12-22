"""Read-only configuration baseline checks (cfg.1).

The server sends a list of desired-state rules.  This module only observes the
host: it never installs, starts, stops, writes, chmods or deletes anything.
Each rule is evaluated independently so one bad rule does not hide the other
results.  The action's text is a JSON list; ``ActionOutput.data`` carries the
same list for callers that use declared step outputs.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

from .. import executor as ex
from .. import account_inventory, versions
from ..config import AgentConfig
from ..executor import ActionOutput
from ..procenv import clean_env

try:  # These modules are not available on Windows.
    import grp
except ImportError:  # pragma: no cover - exercised on Windows
    grp = None
try:
    import pwd
except ImportError:  # pragma: no cover - exercised on Windows
    pwd = None


_COMMAND_TIMEOUT = 30
#: The largest file a rule reads.
_MAX_FILE = 32 * 1024 * 1024
_MAX_RULES = 100
# None of these may start like an option of the command it is passed to.
_SYSCTL_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
_ACCOUNT_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9@._-]{0,254}$")
_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
# Keep this in step with the server's rule schema.  These values are passed
# as argv entries (or a quoted PowerShell literal), never through a shell.
_RULE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._:+/-]{0,254}$")


def _os_name() -> str:
    if sys.platform == "win32":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform.startswith("freebsd"):
        return "freebsd"
    return sys.platform


def _required_text(params: dict, key: str) -> str:
    value = params.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{key} is required")
    if "\x00" in value or "\r" in value or "\n" in value:
        raise ValueError(f"{key} contains a control character")
    return value.strip()


def _optional_bool(params: dict, key: str, default=None):
    value = params.get(key, default)
    if value is not None and not isinstance(value, bool):
        raise ValueError(f"{key} must be true or false")
    return value


def _rule_name(params: dict, key: str = "name") -> str:
    value = _required_text(params, key)
    if not _RULE_NAME.fullmatch(value):
        raise ValueError(f"invalid {key}")
    return value


def _path_for_rule(raw) -> tuple[Path, bool]:
    """The real path a rule means, and whether its last part is a link.

    Links in the folders above it are followed: /etc is one on macOS, /bin on
    most Linux systems. The last part is not, so a rule never reads what a link
    planted at its path points to."""
    if not isinstance(raw, str) or not os.path.isabs(raw):
        raise ValueError("path must be absolute")
    # normpath drops a trailing slash, which would open the target of a link.
    wanted = Path(os.path.normpath(raw))
    # On Windows a drive letter and nothing else: just looking at a network
    # path (\\server, //server, /??/UNC/server) signs in to that server.
    local = r"[A-Za-z]:[\\/]" if _os_name() == "windows" else r"/(?!/)"
    if not re.match(local, str(wanted)):
        raise ValueError("path must be on this machine")
    if not wanted.name:
        raise ValueError("path must name a file")
    path = ex._validate_path(str(wanted.parent), "path") / wanted.name
    if str(path).startswith(ex._BLOCKED_PREFIXES):
        raise ValueError(f"path in blocked pseudo-filesystem: {path}")
    try:
        return path, stat.S_ISLNK(os.lstat(path).st_mode)
    except FileNotFoundError:
        return path, False


def _symlink_result(path: Path) -> tuple[str, dict]:
    return "drift", {"path": str(path), "present": True, "symlink": True}


def _read_regular_file(path: Path) -> bytes:
    """The file's bytes, never through a link put there since it was checked."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(ex._open_nofollow(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("not a regular file")
        data = stream.read(_MAX_FILE + 1)
    if len(data) > _MAX_FILE:
        raise ValueError(f"the file is larger than {_MAX_FILE // 1024 ** 2} MB")
    return data


def _file_type(info) -> str:
    if stat.S_ISREG(info.st_mode):
        return "file"
    if stat.S_ISDIR(info.st_mode):
        return "directory"
    if stat.S_ISLNK(info.st_mode):
        return "symlink"
    return "other"


def _owner_group(info) -> tuple[str, str, int, int]:
    if _os_name() == "windows" or pwd is None or grp is None:
        return "", "", info.st_uid, info.st_gid
    try:
        owner = pwd.getpwuid(info.st_uid).pw_name
    except KeyError:
        owner = str(info.st_uid)
    try:
        group = grp.getgrgid(info.st_gid).gr_name
    except KeyError:
        group = str(info.st_gid)
    return owner, group, info.st_uid, info.st_gid


def _metadata_matches(params: dict, info, observed: dict) -> bool:
    matches = True
    if params.get("owner"):
        expected = str(params["owner"])
        matches = matches and expected in (observed.get("owner"), str(info.st_uid))
    if params.get("group"):
        expected = str(params["group"])
        matches = matches and expected in (observed.get("group"), str(info.st_gid))
    if params.get("mode") is not None:
        raw_mode = params["mode"]
        if isinstance(raw_mode, bool):
            raise ValueError("mode must be an octal file mode")
        if isinstance(raw_mode, int):
            if not 0 <= raw_mode <= 0o7777:
                raise ValueError("mode must be an octal file mode")
            expected_mode = raw_mode
        else:
            expected_mode = ex._parse_octal_mode(str(raw_mode))
        matches = matches and stat.S_IMODE(info.st_mode) == expected_mode
    return matches


def _file_content(params: dict) -> tuple[str, dict]:
    if _os_name() == "windows" and any(
            params.get(key) is not None for key in ("owner", "group", "mode")):
        return "n/a", {"reason": "owner, group and mode are POSIX-only"}
    path, is_link = _path_for_rule(params.get("path", ""))
    if is_link:
        return _symlink_result(path)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return "drift", {"path": str(path), "present": False}
    observed = {"path": str(path), "present": True, "type": _file_type(info)}
    if not stat.S_ISREG(info.st_mode):
        return "drift", observed

    data = _read_regular_file(path)
    digest = hashlib.sha256(data).hexdigest()
    observed.update({"sha256": digest, "size": len(data)})
    if _os_name() != "windows":
        owner, group, _uid, _gid = _owner_group(info)
        observed.update({"owner": owner, "group": group,
                         "mode": f"{stat.S_IMODE(info.st_mode):04o}"})

    matches = _metadata_matches(params, info, observed)
    sha256 = params.get("sha256")
    if sha256 is not None:
        expected_hash = str(sha256).strip().lower()
        if expected_hash.startswith("sha256:"):
            expected_hash = expected_hash[7:]
        if not _SHA256.fullmatch(expected_hash):
            raise ValueError("sha256 must be a 64-character hexadecimal digest")
        matches = matches and digest == expected_hash.lower()

    text = params.get("text", params.get("content"))
    if text is not None:
        if not isinstance(text, str):
            raise ValueError("text must be a string")
        try:
            actual_text = data.decode("utf-8")
        except UnicodeDecodeError:
            actual_text = None
        matches = matches and actual_text == text
    return ("compliant" if matches else "drift"), observed


def _file_absent(params: dict) -> tuple[str, dict]:
    path, is_link = _path_for_rule(params.get("path", ""))
    if is_link:
        return _symlink_result(path)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return "compliant", {"path": str(path), "present": False}
    return "drift", {"path": str(path), "present": True, "type": _file_type(info)}


def _line_in_file(params: dict) -> tuple[str, dict]:
    path, is_link = _path_for_rule(params.get("path", ""))
    if is_link:
        return _symlink_result(path)
    line = params.get("line")
    if not isinstance(line, str):
        raise ValueError("line must be a string")
    expected = _optional_bool(params, "present", True)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        actual = False
        return ("compliant" if not expected else "drift"), {
            "path": str(path), "present": False, "line": line,
        }
    if not stat.S_ISREG(info.st_mode):
        return "drift", {"path": str(path), "present": True,
                         "type": _file_type(info), "line": line}
    try:
        text = _read_regular_file(path).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("line_in_file requires a UTF-8 text file") from exc
    matches = sum(1 for candidate in text.splitlines() if candidate == line)
    actual = matches > 0
    observed = {"path": str(path), "present": actual, "line": line,
                "matches": matches}
    return ("compliant" if actual == expected else "drift"), observed


def _sysctl(params: dict) -> tuple[str, dict]:
    if _os_name() == "windows":
        return "n/a", {"reason": "sysctl is not available on Windows"}
    key = _required_text(params, "key")
    if not _SYSCTL_KEY.fullmatch(key):
        raise ValueError("invalid sysctl key")
    if "value" not in params:
        raise ValueError("value is required")
    # Some keys hold several numbers, printed with tabs between them.
    expected = " ".join(str(params["value"]).split())
    actual = " ".join(ex._run(["sysctl", "-n", "--", key], timeout=_COMMAND_TIMEOUT).split())
    observed = {"key": key, "value": actual}
    return ("compliant" if actual == expected else "drift"), observed


def _process(cmd: list[str]):
    return subprocess.run(cmd, capture_output=True, text=True,
                          timeout=_COMMAND_TIMEOUT, shell=False, env=clean_env())


def _windows_service(name: str) -> dict:
    # The name has already passed the rule-name pattern, so it is safe to put
    # in this single-quoted PowerShell literal.
    command = (
        f"$s = Get-Service -Name '{name}' -ErrorAction Stop; "
        # As text: Windows PowerShell writes these as bare numbers otherwise.
        "[PSCustomObject]@{Status=\"$($s.Status)\"; StartType=\"$($s.StartType)\"} | "
        "ConvertTo-Json -Compress"
    )
    result = _process(["powershell", "-NoProfile", "-NonInteractive",
                       "-Command", command])
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout).strip()[:500])
    payload = json.loads(result.stdout)
    if isinstance(payload, list):
        payload = payload[0] if payload else {}
    if not isinstance(payload, dict) or not payload.get("Status"):
        raise RuntimeError("could not read Windows service state")
    start_type = str(payload.get("StartType") or "")
    return {"state": "running" if str(payload["Status"]).lower() == "running" else "stopped",
            "enabled": start_type.lower() != "disabled",
            "active": str(payload["Status"]).lower(), "startup": start_type}


def _macos_service(name: str) -> dict:
    result = _process(["launchctl", "list", name])
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout).strip()[:500] or
                           "service not found")
    # With a name it prints that job's settings; one that runs has a "PID" there.
    running = re.search(r'"PID"\s*=\s*\d+', result.stdout) is not None
    return {"state": "running" if running else "stopped", "enabled": True,
            "active": "running" if running else "stopped", "startup": "enabled"}


def _service(params: dict) -> tuple[str, dict]:
    name = _rule_name(params)
    expected_state = params.get("state")
    if expected_state is not None:
        expected_state = str(expected_state).lower()
        if expected_state not in ("running", "stopped"):
            raise ValueError("service state must be running or stopped")
    expected_enabled = _optional_bool(params, "enabled")

    if _os_name() == "windows":
        observed = _windows_service(name)
    elif _os_name() == "macos":
        observed = _macos_service(name)
    else:
        active = ex._systemctl_query("is-active", name)
        startup = ex._systemctl_query("is-enabled", name)
        if not active:
            raise RuntimeError(f"could not read service {name}")
        observed = {
            "state": "running" if active == "active" else "stopped",
            "enabled": startup in ("enabled", "enabled-runtime"),
            "active": active, "startup": startup,
        }
    observed = {"name": name, **observed}
    matches = True
    if expected_state is not None:
        matches = matches and observed["state"] == expected_state
    if expected_enabled is not None:
        matches = matches and observed["enabled"] == expected_enabled
    return ("compliant" if matches else "drift"), observed


def _package(params: dict) -> tuple[str, dict]:
    name = _rule_name(params)
    present = _optional_bool(params, "present", True)
    minimum = params.get("min_version")
    if minimum is not None:
        minimum = str(minimum).strip()
        if not minimum:
            raise ValueError("min_version must not be empty")
    manager = ex.detect_pkg_manager()
    if manager is None:
        raise RuntimeError("no supported package manager found")
    version = str(manager.installed_version(name) or "").strip()
    actual_present = bool(version)
    observed = {"name": name, "present": actual_present, "version": version,
                "manager": manager.name}
    matches = actual_present == present
    if present and minimum and actual_present:
        scheme = {
            "apt": "deb", "apt-get": "deb", "dnf": "rpm", "yum": "rpm",
            "zypper": "rpm", "apk": "apk",
        }.get(manager.name, "generic")
        matches = matches and versions.compare(version, minimum, scheme) >= 0
    return ("compliant" if matches else "drift"), observed


_HIVES = {
    "HKLM": "HKEY_LOCAL_MACHINE", "HKEY_LOCAL_MACHINE": "HKEY_LOCAL_MACHINE",
    "HKU": "HKEY_USERS", "HKEY_USERS": "HKEY_USERS",
    "HKCR": "HKEY_CLASSES_ROOT", "HKEY_CLASSES_ROOT": "HKEY_CLASSES_ROOT",
}
_REG_TYPES = {
    0: "REG_NONE", 1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY",
    4: "REG_DWORD", 5: "REG_DWORD_BIG_ENDIAN", 6: "REG_LINK",
    7: "REG_MULTI_SZ", 8: "REG_RESOURCE_LIST", 9: "REG_FULL_RESOURCE_DESCRIPTOR",
    10: "REG_RESOURCE_REQUIREMENTS_LIST", 11: "REG_QWORD",
}


def _registry_data(data):
    if isinstance(data, bytes):
        return data.hex()
    if isinstance(data, (list, tuple)):
        return [str(item) for item in data]
    return data


def _registry_missing(exc: OSError) -> bool:
    return isinstance(exc, FileNotFoundError) or getattr(exc, "winerror", None) in (2, 3)


def _registry_data_matches(actual, expected) -> bool:
    if isinstance(expected, str):
        if isinstance(actual, bytes):
            return actual.hex().lower() == expected.lower()
        if isinstance(actual, (list, tuple)):
            actual = "\n".join(str(item) for item in actual)
        else:
            actual = str(actual)
        return actual == expected
    if isinstance(actual, tuple):
        actual = list(actual)
    return actual == expected


def _registry_value(params: dict) -> tuple[str, dict]:
    if _os_name() != "windows":
        return "n/a", {"reason": "registry_value is Windows-only"}
    hive = _required_text(params, "hive").upper()
    root_attr = _HIVES.get(hive)
    if root_attr is None:
        raise ValueError("unknown registry hive")
    path = _required_text(params, "path")
    # What these hold is what a password dump is made of. The agent runs as SYSTEM.
    if path.strip("\\").split("\\")[0].upper() in ("SAM", "SECURITY"):
        raise ValueError("this part of the registry holds credentials and is not read")
    name = params.get("name", "")
    if not isinstance(name, str) or "\x00" in name:
        raise ValueError("name must be a string")
    if params.get("type") is None:
        raise ValueError("type is required")
    if "data" not in params:
        raise ValueError("data is required")
    import winreg

    root = getattr(winreg, root_attr)
    handle = None
    try:
        handle = winreg.OpenKey(root, path, 0, winreg.KEY_READ)
        data, value_type = winreg.QueryValueEx(handle, name)
    except OSError as exc:
        if _registry_missing(exc):
            return "drift", {"hive": hive, "path": path, "name": name,
                             "present": False}
        raise
    finally:
        if handle is not None:
            close = getattr(winreg, "CloseKey", None)
            if close is not None:
                close(handle)
            else:  # pragma: no cover - small winreg-compatible fakes
                handle.Close()

    if isinstance(value_type, str):
        type_name = value_type.upper()
    else:
        type_name = _REG_TYPES.get(value_type, f"REG_{value_type}")
    observed_data = _registry_data(data)
    observed = {"hive": hive, "path": path, "name": name, "present": True,
                "type": type_name, "data": observed_data}
    matches = True
    if params.get("type") is not None:
        expected_type = str(params["type"]).upper()
        matches = matches and expected_type == type_name
    if "data" in params:
        matches = matches and _registry_data_matches(data, params["data"])
    return ("compliant" if matches else "drift"), observed


def _account_name(params: dict) -> str:
    name = _required_text(params, "name")
    if not _ACCOUNT_NAME.fullmatch(name):
        raise ValueError("invalid name")
    return name


def _user_present(params: dict) -> tuple[str, dict]:
    name = _account_name(params)
    if _os_name() == "windows":
        result = _process(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                           "$ErrorActionPreference='Stop'; "
                           f"@(Get-LocalUser | Where-Object {{ $_.Name -eq '{name}' }}).Count"])
        found = result.stdout.strip()
        if result.returncode != 0 or not found.isdecimal():
            raise RuntimeError(result.stderr.strip()[:500] or "could not read accounts")
        present = found != "0"
    elif pwd is not None:
        try:
            pwd.getpwnam(name)
            present = True
        except KeyError:
            present = False
    else:  # pragma: no cover - non-POSIX fallback
        result = _process(["getent", "passwd", name])
        if result.returncode not in (0, 2):
            raise RuntimeError("could not read account database")
        present = result.returncode == 0
    observed = {"name": name, "present": present}
    return "compliant" if present else "drift", observed


def _user_absent(params: dict) -> tuple[str, dict]:
    """Gone, or disabled: nobody can sign in with it either way."""
    _, observed = _user_present(params)
    if not observed["present"]:
        return "compliant", observed
    for account in account_inventory.collect_accounts_inventory() or []:
        if account["name"] == observed["name"]:
            observed["disabled"] = bool(account["disabled"])
    return ("compliant" if observed.get("disabled") else "drift"), observed


def _firewall_enabled(params: dict) -> tuple[str, dict]:
    expected = _optional_bool(params, "enabled", True)
    backend = ex.firewall.detect()
    if backend is None:
        return "error", {"supported": False, "enabled": False,
                         "error": "no supported firewall tool found"}
    snapshot = backend.snapshot()
    if "enabled" not in snapshot:
        raise RuntimeError("firewall snapshot did not include enabled state")
    enabled = bool(snapshot["enabled"])
    observed = {"enabled": enabled, "tool": snapshot.get("tool"),
                "supported": True}
    return ("compliant" if enabled == expected else "drift"), observed


_EVALUATORS = {
    "file_content": _file_content,
    "file_absent": _file_absent,
    "line_in_file": _line_in_file,
    "sysctl": _sysctl,
    "service": _service,
    "package": _package,
    "registry_value": _registry_value,
    "user_present": _user_present,
    "user_absent": _user_absent,
    "firewall_enabled": _firewall_enabled,
}


def _requested_os(rule: dict, params: dict):
    return rule.get("os", params.get("os", "any"))


def _os_applicable(requested) -> bool:
    current = _os_name()
    if requested is None or requested == "" or requested == "any":
        return True
    if isinstance(requested, (list, tuple, set)):
        return current in requested or "any" in requested
    return str(requested).lower() == current


def _evaluate_rule(rule: dict) -> dict:
    if not isinstance(rule, dict):
        return {"id": "", "state": "error",
                "observed": {"error": "rule must be an object"}}
    rule_id = rule.get("id", "")
    if not isinstance(rule_id, (str, int, float, bool, type(None))):
        rule_id = str(rule_id)
    try:
        kind = rule.get("kind")
        if not isinstance(kind, str) or kind not in _EVALUATORS:
            raise ValueError(f"unknown baseline rule kind: {kind!r}")
        params = rule.get("params", {})
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise ValueError("params must be an object")
        requested = _requested_os(rule, params)
        if not _os_applicable(requested):
            state, observed = "n/a", {"requested_os": requested,
                                      "current_os": _os_name()}
        else:
            state, observed = _EVALUATORS[kind](params)
        return {"id": rule_id, "state": state, "observed": observed}
    except Exception as exc:  # each rule gets its own error result
        return {"id": rule_id, "state": "error",
                "observed": {"error": str(exc)[:500]}}


def _baseline_check(params: dict, _config: AgentConfig) -> ActionOutput:
    """Evaluate desired-state rules without changing the host."""
    rules = params.get("rules")
    if not isinstance(rules, list) or len(rules) > _MAX_RULES:
        raise ValueError(f"rules must be a list of at most {_MAX_RULES}")
    results = []
    for index, rule in enumerate(rules):
        result = _evaluate_rule(rule)
        if not isinstance(rule, dict) and not result["id"]:
            result["id"] = index
        results.append(result)
    return ActionOutput(json.dumps(results), {"results": results})
