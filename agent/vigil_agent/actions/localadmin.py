"""local_admin_rotate: give this host's local admin account a new password.

The server picks the password, keeps it sealed, and shows it to an admin who
passes two-factor. What this module owes that arrangement:

* It runs only where agent.yml says ``allow_local_admin: true``. Neither
  full_control nor the allowlist grants it.
* The password reaches the system tool on stdin, never on a command line, where
  any local user could read it. No log line, error or result carries it.
* It changes a local *admin* and nothing else. An existing account that is not an
  admin is refused, so a mistyped policy cannot take over somebody's login, and
  so is root: giving root a password would open a login most hosts keep shut.

Windows and Linux only. On a Mac, setting a password from outside breaks the
account's keychain and its right to unlock FileVault.
"""

from __future__ import annotations

import logging
import re
import subprocess
import sys

from .. import executor as ex
from ..config import AgentConfig
from ..executor import _SAFE_USERNAME, ActionOutput
from ..procenv import clean_env

logger = logging.getLogger("vigil.localadmin")

#: The groups that make an account an admin on Linux, the usual one first.
ADMIN_GROUPS = ("sudo", "wheel")

#: What the server generates. Checked because the password is written into
#: line-based input, where a newline or a colon would mean something else.
_PASSWORD = re.compile(r"[A-Za-z0-9!#%+=@_-]{12,128}")

#: A local Windows account name: no path, no domain, nothing PowerShell reads.
_WINDOWS_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9 ._-]{0,18}[A-Za-z0-9_-]|[A-Za-z0-9_]")

_TIMEOUT = 60

#: The account, the password and whether to create it arrive on stdin. The admin
#: group is found by its SID, because its name is translated.
WINDOWS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$name = [Console]::In.ReadLine()
$secure = ConvertTo-SecureString ([Console]::In.ReadLine()) -AsPlainText -Force
$create = [Console]::In.ReadLine() -eq 'create'
$group = Get-LocalGroup -SID 'S-1-5-32-544'
$user = Get-LocalUser | Where-Object { $_.Name -eq $name }
if (-not $user) {
  if (-not $create) { throw 'there is no such local account' }
  $user = New-LocalUser -Name $name -Password $secure -PasswordNeverExpires -Description 'Managed by Vigil'
  Add-LocalGroupMember -Group $group -Member $user
  'created'
  exit 0
}
$path = 'WinNT://' + $env:COMPUTERNAME + '/' + $group.Name + ',group'
$sids = @(([ADSI]$path).Invoke('Members') | ForEach-Object {
  $raw = $_.GetType().InvokeMember('objectSid', 'GetProperty', $null, $_, $null)
  (New-Object Security.Principal.SecurityIdentifier($raw, 0)).Value })
if ($sids -notcontains $user.SID.Value) { throw 'the account is not a local administrator' }
Set-LocalUser -SID $user.SID -Password $secure
if ($user.Enabled) { 'changed' } else { 'changed, but the account is disabled' }
"""


def _local_admin_rotate(params: dict, config: AgentConfig) -> str:
    if not config.allow_local_admin:
        raise ValueError("local_admin_rotate is refused: this host's agent.yml does not "
                         "set allow_local_admin: true")
    account = str(params.get("account") or "")
    password = params.get("password")
    if not isinstance(password, str) or not _PASSWORD.fullmatch(password):
        raise ValueError("the task carried no usable password")
    create = params.get("create_if_missing") is True

    if sys.platform == "win32":
        said = _windows(account, password, create)
    elif sys.platform == "linux":
        said = _linux(account, password, create)
    else:
        raise ValueError("local admin passwords are managed on Windows and Linux only")
    logger.info("local admin %s: password %s", account, said)
    return ActionOutput(f"{account}: password {said}", {"account": account, "result": said})


def _feed(cmd: list[str], text: str, password: str) -> str:
    """Run *cmd* with *text* on stdin. Whatever it says, the password is not repeated."""
    try:
        done = subprocess.run(cmd, input=text, capture_output=True, text=True,
                              timeout=_TIMEOUT, shell=False, env=clean_env())
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"{cmd[0]} did not finish; the password may have changed") from None
    if done.returncode != 0:
        said = (done.stderr or done.stdout).strip().replace(password, "[hidden]")
        raise RuntimeError(f"{cmd[0]} failed: {said[:500]}")
    return done.stdout.strip()


# ── Linux ───────────────────────────────────────────────────────────────────


def _linux(account: str, password: str, create: bool) -> str:
    import grp
    import pwd

    if not _SAFE_USERNAME.match(account):
        raise ValueError(f"Invalid username: {account!r}")
    groups = {}
    for name in ADMIN_GROUPS:
        try:
            groups[name] = grp.getgrnam(name)
        except KeyError:
            continue
    try:
        user = pwd.getpwnam(account)
    except KeyError:
        user = None

    if user is None:
        if not create:
            raise ValueError(f"there is no account {account} on this host")
        if not groups:
            raise RuntimeError("this host has neither a sudo nor a wheel group")
        ex._run(["useradd", "--create-home", "--shell", "/bin/bash",
                 "--groups", next(iter(groups)), account])
    elif user.pw_uid == 0:
        raise ValueError("root's password is not managed: use an account of its own")
    elif not any(account in g.gr_mem or user.pw_gid == g.gr_gid for g in groups.values()):
        raise ValueError(f"{account} is not an admin on this host (not in sudo or wheel)")

    _feed(["chpasswd"], f"{account}:{password}\n", password)
    return "changed" if user else "created"


# ── Windows ─────────────────────────────────────────────────────────────────


def _windows(account: str, password: str, create: bool) -> str:
    if not _WINDOWS_NAME.fullmatch(account):
        raise ValueError(f"Invalid account name: {account!r}")
    said = _feed(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", WINDOWS_SCRIPT],
                 f"{account}\n{password}\n{'create' if create else 'keep'}\n", password)
    return said.splitlines()[-1] if said else "changed"
