"""Service state for server-pushed requirements: is each named service running?

Every scrape reports each watched name as a ``service/running`` point. The name
is the one the host's own service manager uses, never a process name: a systemd
unit on Linux (the query ``check_service`` makes), a service name on Windows, a
launchd label on macOS.

A service the manager does not know is not running. A manager that gives no
answer means "cannot tell", not "stopped", so that emits no point rather than a
false outage.
"""

import os
import re
import subprocess
import sys

import psutil

from ..procenv import clean_env
from ._common import _point

#: Full path: a launchd job's PATH is short, and this one ships with macOS.
LAUNCHCTL = "/bin/launchctl"
_LAUNCHCTL_NOT_FOUND = 113


def _service_state(name: str) -> bool | None:
    """True running, False stopped, None when the state cannot be determined."""
    if sys.platform == "win32":
        return _windows_state(name)
    if sys.platform == "darwin":
        return _launchd_state(name)
    return _systemd_state(name)


def _systemd_state(name: str) -> bool | None:
    # Imported lazily: the actions module pulls in ``executor``, which imports
    # this package in turn, so a module-level import here would close the cycle.
    from ..actions.services import _systemctl_query

    answer = _systemctl_query("is-active", name)
    if answer == "":
        return None
    return answer == "active"


def _windows_state(name: str) -> bool | None:
    try:
        return psutil.win_service_get(name).status() == "running"
    except psutil.NoSuchProcess:  # psutil's word for "no such service"
        return False
    except (psutil.Error, OSError):
        # Mostly access denied: monitor mode does not run as an administrator.
        return None


def _console_uid() -> int:
    """Who is signed in at the Mac's screen; 0 when nobody is."""
    try:
        return os.stat("/dev/console").st_uid
    except OSError:
        return 0


def _launchd_state(name: str) -> bool | None:
    """Daemons live in the system domain; Homebrew puts its services in the
    signed-in user's instead, unless it was run with sudo."""
    domains = ["system"]
    uid = _console_uid()
    if uid:
        domains.append(f"gui/{uid}")
    for domain in domains:
        try:
            result = subprocess.run(
                [LAUNCHCTL, "print", f"{domain}/{name}"],
                capture_output=True, text=True, timeout=10, shell=False,
                env=clean_env(),
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode == 0:
            return _launchd_job_up(result.stdout)
        if result.returncode != _LAUNCHCTL_NOT_FOUND:
            return None
    return False


def _launchd_job_up(text: str) -> bool | None:
    """Read ``launchctl print``. The job's own keys are one tab in; blocks
    nested deeper have a ``state`` of their own."""
    job = dict(re.findall(r"^\t(\w[\w ]*?) = (.*)$", text, re.MULTILINE))
    state = job.get("state")
    if state is None:
        return None
    if state == "running":
        return True
    # launchd starts an on-demand job when something asks for it and lets it go
    # again, so one that is merely idle is healthy unless its last run failed.
    stays_up = {"keepalive", "runatload"} & set(re.split(r"[\s|]+", job.get("properties", "")))
    last_exit = job.get("last exit code", "0")
    failed = "last terminating signal" in job or not (
        last_exit.startswith("(never") or last_exit.split(":")[0] == "0")
    return not stays_up and not failed


def collect_service_state(names: list[str]) -> list[dict]:
    """One ``service/running`` point per named service whose state is known."""
    points = []
    for name in names or []:
        running = _service_state(name)
        if running is None:
            continue
        points.append(_point("service", "running", 1 if running else 0, {"name": name}))
    return points
