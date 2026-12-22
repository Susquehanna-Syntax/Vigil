"""baseline_apply: put right the baseline rules this host has drifted from (cfg.2).

It runs only where agent.yml says ``allow_baseline_enforce: true``. Neither
full_control nor the allowlist grants it.

Each rule is checked first, changed only when it has drifted, and checked again,
so what is reported is what is there afterwards. One rule that fails does not
stop the others. Files go through the same path checks as every other file
action, and the version a rule replaces is kept in the agent's data directory.
It never deletes a folder, and disables an account rather than deleting it.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path

from .. import executor as ex
from ..config import AgentConfig
from ..executor import ActionOutput
from . import accounts, baselines

_SYSCTL_FILE = "/etc/sysctl.d/90-vigil.conf"
_KEPT = "baseline_backups"


def _keep(path: Path, config: AgentConfig) -> None:
    """Keep the version of *path* a rule is about to replace, over the last one kept."""
    folder = config.data_dir / _KEPT
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    data = baselines._read_regular_file(path)
    copy = folder / f"{hashlib.sha256(str(path).encode()).hexdigest()[:16]}-{path.name[:100]}"
    copy.unlink(missing_ok=True)
    fd = ex._open_nofollow(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def _writable(params: dict, config: AgentConfig) -> Path:
    path, is_link = baselines._path_for_rule(params.get("path", ""))
    if is_link:
        raise ValueError("a link is in its place, and Vigil does not write through links")
    return ex._validate_write_path(str(path), config, strict=True)


def _write(path: Path, data: bytes, config: AgentConfig) -> None:
    """Replace the contents, keeping the owner and mode of a file that is there."""
    if os.path.lexists(path):
        _keep(path, config)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(ex._open_nofollow(path, flags, 0o644), "wb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("not a regular file")
        stream.truncate(0)
        stream.write(data)


def _fix_file_content(params: dict, before: dict, config: AgentConfig) -> None:
    path = _writable(params, config)
    text = params.get("text", params.get("content"))
    if text is not None:
        data = text.encode("utf-8")
        if before.get("sha256") != hashlib.sha256(data).hexdigest():
            _write(path, data, config)
    elif not before.get("present"):
        raise ValueError("the file is missing and the rule has no text to put there")
    mode = params.get("mode")
    mode = f"{mode:o}" if isinstance(mode, int) else str(mode or "")
    owner, group = str(params.get("owner") or ""), str(params.get("group") or "")
    if mode or owner or group:
        ex._set_mode_owner(path, mode, owner, group)


def _fix_file_absent(params: dict, before: dict, config: AgentConfig) -> None:
    path = _writable(params, config)
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise ValueError("Vigil removes files only, not folders")
    ex._validate_delete_path(str(path), False, config, strict=True)
    _keep(path, config)
    path.unlink()


def _fix_line_in_file(params: dict, before: dict, config: AgentConfig) -> None:
    path, line = _writable(params, config), params["line"]
    if "\n" in line or "\r" in line:
        raise ValueError("the line must be a single line")
    text = baselines._read_regular_file(path).decode("utf-8") if os.path.lexists(path) else ""
    if params.get("present", True):
        end = "\r\n" if "\r\n" in text else "\n"
        text += (end if text and not text.endswith("\n") else "") + line + end
    else:
        text = "".join(row for row in text.splitlines(keepends=True) if row.splitlines() != [line])
    _write(path, text.encode("utf-8"), config)


def _fix_sysctl(params: dict, before: dict, config: AgentConfig) -> None:
    if baselines._os_name() != "linux":
        raise ValueError("Vigil sets kernel settings on Linux only")
    key, value = params["key"].strip(), " ".join(str(params["value"]).split())
    if not value.isprintable():
        raise ValueError("value contains a control character")
    ex._run(["sysctl", "-w", "--", f"{key}={value}"])
    path = _writable({"path": _SYSCTL_FILE}, config)
    rows = baselines._read_regular_file(path).decode("utf-8").splitlines() if os.path.lexists(path) else [
        "# Written by Vigil: baseline rules. Your own settings belong in another file."]
    rows = [row for row in rows if row.partition("=")[0].strip() != key]
    _write(path, "\n".join([*rows, f"{key} = {value}", ""]).encode(), config)


def _fix_service(params: dict, before: dict, config: AgentConfig) -> None:
    name = baselines._rule_name(params)
    if re.sub(r"\.service$", "", name.lower()) == "vigil-agent":
        raise ValueError("the agent's own service is not changed")
    state, enabled = params.get("state"), params.get("enabled")
    windows = baselines._os_name() == "windows"
    if not windows and baselines._os_name() != "linux":
        raise ValueError("Vigil changes services on Linux and Windows only")
    commands = []
    if enabled is not None and before["enabled"] != enabled:
        commands.append(f"Set-Service -Name '{name}' -StartupType {'Automatic' if enabled else 'Disabled'}"
                        if windows else ["systemctl", "enable" if enabled else "disable", "--", name])
    if state is not None and before["state"] != state:
        start = state == "running"
        commands.append(f"{'Start' if start else 'Stop'}-Service -Name '{name}'"
                        if windows else ["systemctl", "start" if start else "stop", "--", name])
    for command in commands:
        ex._run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                 f"$ErrorActionPreference='Stop'; {command}"] if windows else command)


def _fix_package(params: dict, before: dict, config: AgentConfig) -> None:
    wanted = {"package_name": baselines._rule_name(params)}
    if not params.get("present", True):
        ex._remove_package(wanted, config)
    else:
        ex._install_package(wanted, config)     # brings one that is there up to date


def _registry_bytes(kind: str, data):
    if kind in ("REG_SZ", "REG_EXPAND_SZ"):
        return str(data)
    if kind in ("REG_DWORD", "REG_QWORD"):
        number = int(data)
        if not 0 <= number < 2 ** (32 if kind == "REG_DWORD" else 64):
            raise ValueError(f"data does not fit a {kind}")
        return number
    if kind == "REG_MULTI_SZ":
        return [str(row) for row in data] if isinstance(data, list) else str(data).split("\n")
    if kind == "REG_BINARY":
        return bytes.fromhex(str(data))
    raise ValueError(f"Vigil does not write {kind} values")


def _fix_registry_value(params: dict, before: dict, config: AgentConfig) -> None:
    import winreg

    kind = str(params["type"]).upper()
    data = _registry_bytes(kind, params["data"])
    root = getattr(winreg, baselines._HIVES[params["hive"].upper()])
    with winreg.CreateKeyEx(root, params["path"].strip(), 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, params.get("name", ""), 0, getattr(winreg, kind), data)


def _fix_user_absent(params: dict, before: dict, config: AgentConfig) -> None:
    accounts._set_user_disabled({"username": params["name"].strip(), "disabled": True,
                                 "managed_admins": params.get("managed_admins")}, config)


_FIXES = {
    "file_content": _fix_file_content, "file_absent": _fix_file_absent,
    "line_in_file": _fix_line_in_file, "sysctl": _fix_sysctl, "service": _fix_service,
    "package": _fix_package, "registry_value": _fix_registry_value,
    "user_absent": _fix_user_absent,
}


def _apply_rule(rule: dict, config: AgentConfig) -> dict:
    checked = baselines._evaluate_rule(rule)
    row = {"id": checked["id"], "state": checked["state"], "changed": False,
           "before": checked["observed"], "after": checked["observed"], "error": ""}
    if checked["state"] != "drift":
        return row
    try:
        fix = _FIXES.get(rule["kind"])
        if fix is None:
            raise ValueError("Vigil only reports this kind of rule")
        fix(rule["params"], checked["observed"], config)
    except Exception as exc:  # noqa: BLE001 - the other rules still get their turn
        row["error"] = str(exc)[:500] or type(exc).__name__
    after = baselines._evaluate_rule(rule)
    row.update(state=after["state"], after=after["observed"],
               changed=after["observed"] != checked["observed"])
    if after["state"] == "drift" and not row["error"]:
        row["error"] = "it was changed, but the rule is still not met"
    return row


def _baseline_apply(params: dict, config: AgentConfig) -> str:
    if not config.allow_baseline_enforce:
        raise ValueError("baseline_apply is refused: this host's agent.yml does not "
                         "set allow_baseline_enforce: true")
    rules = params.get("rules")
    if not isinstance(rules, list) or len(rules) > baselines._MAX_RULES:
        raise ValueError(f"rules must be a list of at most {baselines._MAX_RULES}")
    rows = []
    for rule in rules:
        if isinstance(rule, dict) and rule.get("kind") == "user_absent" and isinstance(rule.get("params"), dict):
            rule = {**rule, "params": {**rule["params"], "managed_admins": params.get("managed_admins")}}
        rows.append(_apply_rule(rule, config))
    return ActionOutput(json.dumps(rows), {"changed": sum(row["changed"] for row in rows),
                                           "failed": sum(bool(row["error"]) for row in rows)})
