"""Read native backup-tool status and report it to backup-job heartbeats.

The watch list belongs to the agent's own ``agent.yml``.  In particular, the
server never supplies repository names, password files, or job tokens here.
Collection runs on a daemon thread so a slow PowerShell or restic process cannot
hold up the agent's check-in.
"""

from __future__ import annotations

import json
import logging
import re
import subprocess
import threading
import time
from datetime import datetime, timezone

from . import client
from .procenv import clean_env

logger = logging.getLogger("vigil.backup_watch")

COMMAND_TIMEOUT = 20
DEFAULT_EXPECTED = 3600
MIN_EXPECTED = 900

_WSB_SCRIPT = (
    "Get-WBSummary | Select LastSuccessfulBackupTime, LastBackupResultHR, "
    "LastBackupTime | ConvertTo-Json"
)
_WSB_ARGV = ["powershell", "-NoProfile", "-NonInteractive", "-Command", _WSB_SCRIPT]


def _run(argv: list[str], extra_env: dict[str, str] | None = None):
    """Run one fixed argv with a bounded timeout and a sanitized environment."""
    return subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=COMMAND_TIMEOUT,
        shell=False,
        env=clean_env(extra_env),
    )


def _first_stderr_line(stderr) -> str:
    """The useful, bounded part of a tool error; never include its argv."""
    lines = str(stderr or "").splitlines()
    return (lines[0].strip() if lines else "")[:500]


def _message(value, fallback: str) -> str:
    text = str(value or "").strip()
    return (text or fallback)[:500]


def _summary_row(raw: str):
    try:
        value = json.loads(raw or "")
    except (TypeError, ValueError):
        return None
    if isinstance(value, list):
        value = value[0] if value else None
    return value if isinstance(value, dict) else None


def _snapshot_row(raw: str):
    try:
        value = json.loads(raw or "")
    except (TypeError, ValueError):
        return None
    if isinstance(value, dict):
        value = value.get("snapshots", value)
    if not isinstance(value, list):
        return None
    # "--latest 1" is one snapshot for each host and folder set, not one in all.
    rows = [row for row in value if isinstance(row, dict) and _finished(row.get("time"))]
    return max(rows, key=lambda row: datetime.fromisoformat(_finished(row["time"])), default=None)


def _finished(value):
    """The run's own end time as ISO text, or None. Never the time of the check.

    Windows PowerShell writes dates as ``/Date(1766397600000)/``, which the server
    does not read, and the year 1 for "never"."""
    text = str(value or "").strip()
    try:
        if match := re.fullmatch(r"/Date\((-?\d+)(?:[+-]\d{4})?\)/", text):
            when = datetime.fromtimestamp(int(match[1]) / 1000, timezone.utc)
        else:
            when = datetime.fromisoformat(text)
    except (ValueError, OverflowError, OSError):
        return None
    if when.tzinfo is None:
        when = when.astimezone()        # a time without a zone is this machine's own
    return when.isoformat() if when.year >= 2000 else None


def collect_windows_server_backup(entry: dict) -> dict | None:
    """Return the last Windows Server Backup run, or nothing when unavailable."""
    try:
        proc = _run(list(_WSB_ARGV))
    except (OSError, subprocess.TimeoutExpired):
        # PowerShell and the Windows Server Backup feature are optional.  An
        # absent feature is not a failed backup and must not raise an alert.
        return None

    row = _summary_row(proc.stdout)
    if proc.returncode != 0:
        # A missing cmdlet/feature commonly arrives as a non-zero PowerShell
        # exit.  Only a summary containing a real run time can be reported.
        if row is None or not row.get("LastBackupTime"):
            return None
        return {
            "status": "failure",
            "message": _first_stderr_line(proc.stderr) or "Windows Server Backup could not be read",
            "finished_at": _finished(row.get("LastBackupTime")),
        }
    if row is None:
        return None

    try:
        result_hr = int(row.get("LastBackupResultHR"))
    except (TypeError, ValueError):
        return None
    if result_hr == 0:
        finished = (_finished(row.get("LastSuccessfulBackupTime"))
                    or _finished(row.get("LastBackupTime")))
        if finished is None:
            return None
        return {
            "status": "success",
            "message": "Windows Server Backup succeeded",
            "finished_at": finished,
        }
    finished = _finished(row.get("LastBackupTime"))
    if finished is None:
        return None
    return {
        "status": "failure",
        "message": f"Windows Server Backup failed (HR {result_hr})",
        "finished_at": finished,
    }


def collect_restic(entry: dict) -> dict | None:
    """Return the latest restic snapshot, or a bounded command failure.

    The snapshot's own ``time`` is the run's finish time.  Its age is deliberately
    not judged here: the server owns the job's expected interval and lateness.
    """
    argv = [
        "restic", "snapshots", "--no-lock", "--json", "--latest", "1",
    ]
    try:
        proc = _run(argv, {"RESTIC_PASSWORD_FILE": entry["password_file"],
                           # not in argv: a repository address can hold a login
                           "RESTIC_REPOSITORY": entry["repository"]})
    except (OSError, subprocess.TimeoutExpired):
        # There is no run timestamp to send when the executable could not be
        # started.  Keep the failure bounded and do not invent a finish time or
        # include an exception string that could contain command details.
        return {
            "status": "failure",
            "message": "restic could not be run",
            "finished_at": None,
        }

    row = _snapshot_row(proc.stdout)
    finished = _finished(row.get("time")) if row else None
    if proc.returncode != 0:
        return {
            "status": "failure",
            "message": _first_stderr_line(proc.stderr) or f"restic exited with status {proc.returncode}",
            "finished_at": finished,
        }
    if row is None or finished is None:
        # An empty snapshot list means there is no run to report.  The server
        # will raise the overdue alert from the job's own schedule.
        return None
    return {
        "status": "success",
        "message": "Latest restic snapshot",
        "finished_at": finished,
    }


def collect(entry: dict) -> dict | None:
    """Dispatch one validated watch entry to its native collector."""
    if entry.get("kind") == "windows_server_backup":
        return collect_windows_server_backup(entry)
    if entry.get("kind") == "restic":
        return collect_restic(entry)
    return None


def post_report(config, entry: dict, result: dict):
    """POST one report with the job token, never the agent token or a secret body."""
    if not result or not result.get("finished_at"):
        return None
    payload = {
        "status": result["status"],
        "message": _message(result.get("message"), ""),
        "finished_at": result["finished_at"],
    }
    url = f"{config.server_url.rstrip('/')}/api/v1/backups/{entry['job_id']}/report"
    response = client.requests.post(
        url,
        json=payload,
        headers={"Authorization": f"Bearer {entry['token']}"},
        timeout=client._TIMEOUT,
    )
    response.raise_for_status()
    return response


class BackupWatch:
    """A small per-job monotonic gate and a daemon collection loop."""

    def __init__(self, config, entries=None, clock=time.monotonic):
        self.config = config
        configured = getattr(config, "backup_watch", []) if entries is None else entries
        self.entries = list(configured or [])
        self._clock = clock
        self._next_report = {entry["job_id"]: 0.0 for entry in self.entries}
        self._failed_logged = set()

    def _log_failure(self, job_id: str) -> None:
        if job_id not in self._failed_logged:
            # Do not interpolate the exception: HTTP/client errors can contain
            # request details, and the job token is a secret.
            logger.warning("Backup report failed for job %s; retrying next cycle", job_id)
            self._failed_logged.add(job_id)

    def run_once(self, now=None) -> None:
        """Run due entries; a failed POST remains due for the next cycle."""
        now = self._clock() if now is None else now
        for entry in self.entries:
            job_id = entry["job_id"]
            if now < self._next_report.get(job_id, 0.0):
                continue
            expected = max(MIN_EXPECTED, int(entry.get("expected", DEFAULT_EXPECTED)))
            try:
                result = collect(entry)
                if result is None:
                    # An empty snapshot list (or an unavailable optional WSB
                    # feature) has no run to report.  Wait for the next interval.
                    self._next_report[job_id] = now + expected
                    continue
                if not result.get("finished_at"):
                    if result.get("status") == "failure":
                        # A failed tool invocation has no trustworthy run end.
                        # Retry collection next cycle rather than inventing one.
                        self._log_failure(job_id)
                        continue
                    self._next_report[job_id] = now + expected
                    continue
                post_report(self.config, entry, result)
            except Exception:  # noqa: BLE001 - one job must not stop the others
                self._log_failure(job_id)
                # Leave the deadline in the past so the next cycle retries.
                continue
            self._next_report[job_id] = now + expected
            self._failed_logged.discard(job_id)

    def start(self, should_stop) -> None:
        """Collect outside the check-in path until the agent is stopping."""
        if not self.entries:
            return
        threading.Thread(
            target=self._loop,
            args=(should_stop,),
            name="vigil-backup-watch",
            daemon=True,
        ).start()

    def _loop(self, should_stop) -> None:
        interval = max(1, int(getattr(self.config, "checkin_interval", 60)))
        while not should_stop():
            try:
                self.run_once()
            except Exception:  # noqa: BLE001 - the daemon must survive a bad pass
                logger.warning("Backup watch pass failed")
            # Sleep in short slices so shutdown does not wait for a long
            # check-in interval.  Each pass still respects the per-job gate.
            for _ in range(interval * 2):
                if should_stop():
                    return
                time.sleep(0.5)
