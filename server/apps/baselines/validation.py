"""Server-side schemas for configuration-baseline rules."""

from __future__ import annotations

import re
from typing import Any


class BaselineError(ValueError):
    pass


#: The agent refuses more.
MAX_RULES = 100
MAX_TEXT = 65_536

_CRON_RE = re.compile(r"^[0-9*,/-]{1,64}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_OCTAL_RE = re.compile(r"^0?[0-7]{3,4}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._:+/-]{0,254}$")
# None of these may start like an option of the command the agent passes it to.
_SYSCTL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
_ACCOUNT_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9@._-]{0,254}$")
_REGISTRY_TYPES = {
    "REG_NONE", "REG_SZ", "REG_EXPAND_SZ", "REG_BINARY", "REG_DWORD",
    "REG_DWORD_BIG_ENDIAN", "REG_LINK", "REG_MULTI_SZ", "REG_QWORD",
}
#: Not HKCU: the agent runs as SYSTEM, so that would be SYSTEM's own settings.
_REGISTRY_HIVES = {
    "HKLM", "HKCR", "HKU", "HKEY_LOCAL_MACHINE", "HKEY_CLASSES_ROOT", "HKEY_USERS",
}


def _string(params: dict, key: str, *, required: bool = True,
            allow_blank: bool = False) -> str | None:
    value = params.get(key)
    if value is None:
        if required:
            raise BaselineError(f"{key} is required")
        return None
    if not isinstance(value, str):
        raise BaselineError(f"{key} must be text")
    value = value.strip() if not allow_blank else value
    if required and not value:
        raise BaselineError(f"{key} is required")
    if len(value) > 4096:
        raise BaselineError(f"{key} is too long")
    return value


def _bool(params: dict, key: str, default=None):
    if key not in params:
        return default
    value = params[key]
    if not isinstance(value, bool):
        raise BaselineError(f"{key} must be true or false")
    return value


def _name(params: dict, key: str = "name", allowed=_NAME_RE) -> str:
    value = _string(params, key)
    if not allowed.fullmatch(value):
        raise BaselineError(f"{key} contains unsupported characters")
    return value


def _path(params: dict) -> str:
    value = _string(params, "path")
    # Not //server/share: looking at a network path signs in to that server.
    if not re.match(r"/(?![\\/?])|[A-Za-z]:[\\/]", value):
        raise BaselineError("path must be a full path, such as /etc/hosts or C:\\config.ini")
    return value


def _unknown(params: dict, allowed: set[str]) -> None:
    extra = sorted(set(params) - allowed)
    if extra:
        raise BaselineError(f"unknown parameter(s): {', '.join(extra)}")


def clean_rule(kind: Any, params: Any, *, order: int = 0, os: str = "any") -> dict:
    """Validate and normalise one rule, returning model-ready values."""
    if not isinstance(kind, str) or not kind.strip():
        raise BaselineError("rule kind is required")
    kind = kind.strip()
    if not isinstance(params, dict):
        raise BaselineError("rule params must be an object")
    if any("\x00" in value for value in params.values() if isinstance(value, str)):
        raise BaselineError("a rule cannot contain a NUL character")
    if os not in ("linux", "windows", "macos", "any"):
        raise BaselineError("os must be linux, windows, macos or any")
    params = dict(params)

    if kind == "file_content":
        _unknown(params, {"path", "sha256", "text", "content", "owner", "group", "mode"})
        _path(params)
        if "sha256" in params and not _SHA256_RE.fullmatch(str(params["sha256"])):
            raise BaselineError("sha256 must be 64 hexadecimal characters")
        if "text" in params and "content" in params:
            raise BaselineError("use text or content, not both")
        for key in ("text", "content"):
            if key in params and not isinstance(params[key], str):
                raise BaselineError(f"{key} must be text")
            if len(params.get(key, "")) > MAX_TEXT:
                raise BaselineError(f"{key} is longer than {MAX_TEXT} characters")
        if not set(params) - {"path"}:
            raise BaselineError("say what the file should have: its text, sha256, owner, group or mode")
        for key in ("owner", "group"):
            if key in params:
                _name(params, key)
        if "mode" in params:
            mode = params["mode"]
            if isinstance(mode, bool) or not (
                    isinstance(mode, int) and 0 <= mode <= 0o7777
                    or isinstance(mode, str) and _OCTAL_RE.fullmatch(mode)):
                raise BaselineError("mode must be an octal file mode")
    elif kind == "file_absent":
        _unknown(params, {"path"})
        _path(params)
    elif kind == "line_in_file":
        _unknown(params, {"path", "line", "present"})
        _path(params)
        _string(params, "line", allow_blank=True)
        _bool(params, "present", True)
    elif kind == "sysctl":
        _unknown(params, {"key", "value"})
        key = _string(params, "key")
        if not _SYSCTL_RE.fullmatch(key):
            raise BaselineError("sysctl key contains unsupported characters")
        if "value" not in params or isinstance(params["value"], (dict, list)):
            raise BaselineError("value must be a scalar")
    elif kind == "service":
        _unknown(params, {"name", "state", "enabled"})
        _name(params)
        if "state" in params and params["state"] not in ("running", "stopped"):
            raise BaselineError("state must be running or stopped")
        _bool(params, "enabled")
        if not set(params) - {"name"}:
            raise BaselineError("say whether the service should run, start with the system, or both")
    elif kind == "package":
        _unknown(params, {"name", "present", "min_version"})
        _name(params)
        _bool(params, "present", True)
        if "min_version" in params:
            _string(params, "min_version")
    elif kind == "registry_value":
        _unknown(params, {"hive", "path", "name", "type", "data"})
        hive = _string(params, "hive").upper()
        if hive not in _REGISTRY_HIVES:
            raise BaselineError("unknown registry hive")
        params["hive"] = hive
        path = _string(params, "path")
        if path.strip("\\").split("\\")[0].upper() in ("SAM", "SECURITY"):
            raise BaselineError("this part of the registry holds credentials and is not read")
        _string(params, "name", required=False, allow_blank=True)
        registry_type = _string(params, "type").upper()
        if registry_type not in _REGISTRY_TYPES:
            raise BaselineError("unknown registry type")
        params["type"] = registry_type
        if "data" not in params:
            raise BaselineError("data is required")
    elif kind in ("user_present", "user_absent"):
        _unknown(params, {"name"})
        _name(params, allowed=_ACCOUNT_RE)
    elif kind == "firewall_enabled":
        _unknown(params, set())
    else:
        raise BaselineError(f"unknown rule kind {kind!r}")

    return {"order": order, "kind": kind, "params": params, "os": os}


def clean_rules(raw: Any) -> list[dict]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise BaselineError("rules must be a list")
    if len(raw) > MAX_RULES:
        raise BaselineError(f"a baseline has at most {MAX_RULES} rules")
    cleaned = []
    for n, entry in enumerate(raw):
        if not isinstance(entry, dict):
            raise BaselineError(f"rule #{n + 1} must be an object")
        try:
            cleaned.append(clean_rule(
                entry.get("kind"), entry.get("params") or {}, order=n,
                os=entry.get("os", "any")))
        except BaselineError as exc:
            raise BaselineError(f"Rule {n + 1}: {exc}") from exc
    return cleaned


def clean_cron(value: Any, field: str) -> str:
    value = str(value or "").strip()
    if not _CRON_RE.fullmatch(value):
        raise BaselineError(f"{field} {value!r} is not a cron field")
    return value
