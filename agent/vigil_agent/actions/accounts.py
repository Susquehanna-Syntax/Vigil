"""Account actions: create / delete a user, group membership, cron jobs.

Moved out of executor.py. Local accounts go to ``useradd`` / ``userdel`` /
``usermod`` through ``executor._run`` (no shell), with every name re-validated
against the safe username and group patterns here even though the server
already checked them. A crontab is read and rewritten in one argv round-trip;
command substitution in a job's command line is refused outright. executor
re-exports every name defined here.
"""

from __future__ import annotations

import re
import subprocess
import sys

from .. import executor as ex
from ..config import AgentConfig
from ..executor import _SAFE_CRON_SCHEDULE, _SAFE_GROUP, _SAFE_USERNAME, ActionOutput
from ..procenv import clean_env


# Keep these in step with lockdown.DEFAULT_MANAGED_ADMIN and the localadmin
# policy defaults.  A task can name a non-default policy account explicitly.
_DEFAULT_MANAGED_ADMIN = {"win32": "Administrator", "darwin": "vigiladmin",
                          "linux": "vigiladmin"}
_WINDOWS_NAME = re.compile(
    r"[A-Za-z0-9_][A-Za-z0-9 ._-]{0,18}[A-Za-z0-9_-]|[A-Za-z0-9_]")


def _account_username(params: dict) -> str:
    username = params.get("username", "")
    if not isinstance(username, str):
        raise ValueError(f"Invalid username: {username!r}")
    pattern = _WINDOWS_NAME if sys.platform == "win32" else _SAFE_USERNAME
    if not pattern.fullmatch(username):
        raise ValueError(f"Invalid username: {username!r}")
    return username


def _refuse_protected(params: dict, username: str) -> None:
    """Refuse the accounts whose loss would lock out root or Vigil itself."""
    if username.lower() == "root":
        raise ValueError("root cannot be disabled or deleted")
    managed = _DEFAULT_MANAGED_ADMIN.get(sys.platform, "vigiladmin")
    managed_names = {managed}
    supplied = params.get("managed_admin")
    extra = params.get("managed_admins", [])
    if extra is None:
        extra = []
    if not isinstance(extra, list):
        raise ValueError("managed_admins must be a list of account names")
    pattern = _WINDOWS_NAME if sys.platform == "win32" else _SAFE_USERNAME
    for name in ([supplied] if supplied else []) + extra:
        if not isinstance(name, str) or not pattern.fullmatch(name):
            raise ValueError("managed admin is not a valid account name")
        managed_names.add(name)
    for name in managed_names:
        if username == name or (sys.platform == "win32" and
                                username.casefold() == name.casefold()):
            raise ValueError(f"{name} is the Vigil-managed local admin and cannot be changed")
    if sys.platform != "win32":
        import pwd
        try:
            user = pwd.getpwnam(username)
        except KeyError:
            user = None
        if user is not None and user.pw_uid == 0:
            raise ValueError("uid 0 cannot be disabled or deleted")


def _create_user(params: dict, _config: AgentConfig) -> str:
    username = params.get("username", "")
    if not _SAFE_USERNAME.match(username):
        raise ValueError(f"Invalid username: {username!r}")

    cmd = ["useradd"]

    groups = params.get("groups", "")
    if groups:
        if isinstance(groups, str):
            groups = [g.strip() for g in groups.split(",") if g.strip()]
        for g in groups:
            if not _SAFE_GROUP.match(g):
                raise ValueError(f"Invalid group name: {g!r}")
        cmd.extend(["-G", ",".join(groups)])

    shell = params.get("shell", "")
    if shell:
        shell_path = ex._validate_path(shell, "shell")
        if not shell_path.exists():
            raise ValueError(f"Shell not found: {shell}")
        cmd.extend(["-s", str(shell_path)])

    cmd.append(username)
    return ActionOutput(ex._run(cmd), {"username": username})


def _delete_user(params: dict, _config: AgentConfig) -> str:
    username = _account_username(params)
    _refuse_protected(params, username)
    if sys.platform == "win32":
        if params.get("remove_home", False):
            raise ValueError("removing the profile folder is not supported on Windows")
        return ActionOutput(
            ex._run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                     f"Remove-LocalUser -Name '{username}' -ErrorAction Stop"]),
            {"username": username})
    if sys.platform == "darwin":
        raise ValueError("deleting an account is not supported on macOS: disable it instead")
    cmd = ["userdel"]
    if params.get("remove_home", False):
        cmd.append("--remove")
    cmd.append(username)
    return ActionOutput(ex._run(cmd), {"username": username})


def _set_user_disabled(params: dict, _config: AgentConfig) -> str:
    username = _account_username(params)
    _refuse_protected(params, username)
    disabled = params.get("disabled")
    if not isinstance(disabled, bool):
        raise ValueError("disabled must be true or false")
    if sys.platform == "win32":
        command = "Disable-LocalUser" if disabled else "Enable-LocalUser"
        ex._run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                 f"{command} -Name '{username}' -ErrorAction Stop"])
    elif sys.platform == "darwin":
        operation = "-append" if disabled else "-delete"
        ex._run(["dscl", ".", operation, f"/Users/{username}",
                 "AuthenticationAuthority", ";DisabledUser;"])
    elif sys.platform == "linux":
        # Expiry, not a locked password: a locked one still lets an SSH key in.
        ex._run(["usermod", "-e", "1" if disabled else "", username])
    else:
        raise ValueError("account disabling is not supported on this platform")
    state = "disabled" if disabled else "enabled"
    return ActionOutput(f"{username}: {state}", {"username": username, "disabled": disabled})


def _add_user_to_group(params: dict, _config: AgentConfig) -> str:
    username = params.get("username", "")
    group = params.get("group", "")
    if not _SAFE_USERNAME.match(username):
        raise ValueError(f"Invalid username: {username!r}")
    if not _SAFE_GROUP.match(group):
        raise ValueError(f"Invalid group name: {group!r}")
    return ActionOutput(
        ex._run(["usermod", "-aG", group, username]),
        {"username": username, "group": group})


def _create_cron_job(params: dict, _config: AgentConfig) -> str:
    schedule = params.get("schedule", "")
    if not _SAFE_CRON_SCHEDULE.match(schedule):
        raise ValueError(f"Invalid cron schedule: {schedule!r}")

    command = params.get("command", "")
    if not command:
        raise ValueError("command is required")
    if any(c in command for c in ("`", "$(")):
        raise ValueError("Command contains dangerous shell substitution")

    user = params.get("user", "root")
    if not _SAFE_USERNAME.match(user):
        raise ValueError(f"Invalid user: {user!r}")

    cron_line = f"{schedule} {command}"

    # Read existing crontab, append new entry
    try:
        existing = subprocess.run(
            ["crontab", "-u", user, "-l"],
            capture_output=True, text=True, timeout=10, shell=False,
            env=clean_env(),
        )
        current = existing.stdout if existing.returncode == 0 else ""
    except subprocess.TimeoutExpired:
        current = ""

    new_crontab = current.rstrip("\n") + "\n" + cron_line + "\n"

    proc = subprocess.run(
        ["crontab", "-u", user, "-"],
        input=new_crontab, capture_output=True, text=True,
        timeout=10, shell=False,
        env=clean_env(),
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to set crontab: {proc.stderr.strip()}")

    return ActionOutput(
        f"Added cron job for user {user}: {cron_line}", {"user": user})


def _delete_cron_job(params: dict, _config: AgentConfig) -> str:
    pattern = params.get("pattern", "")
    if not pattern:
        raise ValueError("pattern is required")

    user = params.get("user", "root")
    if not _SAFE_USERNAME.match(user):
        raise ValueError(f"Invalid user: {user!r}")

    result = subprocess.run(
        ["crontab", "-u", user, "-l"],
        capture_output=True, text=True, timeout=10, shell=False,
        env=clean_env(),
    )
    if result.returncode != 0:
        return ActionOutput(f"No crontab for user {user}",
                            {"user": user, "removed": 0})

    lines = result.stdout.splitlines()
    filtered = [line for line in lines if pattern not in line]
    removed = len(lines) - len(filtered)

    if removed == 0:
        return ActionOutput(f"No cron entries matched pattern {pattern!r}",
                            {"user": user, "removed": 0})

    new_crontab = "\n".join(filtered) + "\n"
    proc = subprocess.run(
        ["crontab", "-u", user, "-"],
        input=new_crontab, capture_output=True, text=True,
        timeout=10, shell=False,
        env=clean_env(),
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Failed to update crontab: {proc.stderr.strip()}"
        )

    return ActionOutput(
        f"Removed {removed} cron entry/entries matching {pattern!r}",
        {"user": user, "removed": removed})
