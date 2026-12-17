"""Reading the four sources the shipper can collect from.

Each reader is split in two on purpose. The pure half — ``parse``,
``build_command``, and for files ``read``/``safe_path`` — never touches a
subprocess or the network, so it is unit-testable on any host and is where the
security-critical decisions live: which channels exist, which paths are allowed,
what argv a source runs with. The imperative half (``run``) is a thin, guarded
wrapper: an argv *list* with ``shell=False``, a timeout, and a scrubbed
environment, exactly like the rest of the agent's subprocess use. The shipper
drives it and turns raw output into entries with the pure half.

Nothing in here ships anything or holds state — that is the shipper's job.
"""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone

from ..procenv import clean_env

#: syslog severity when a source gives us nothing to go on: "informational".
DEFAULT_SEVERITY = 6
#: The shipper reads this many of a source's newest lines on its very first
#: pass, before it has a cursor. Enough to be useful, bounded so a first run on
#: a host with a huge backlog cannot stall the thread.
INITIAL_TAIL = 2000


def make_entry(source, stream, severity, ts, message, fields=None):
    """One entry in the shape the server's ingest accepts.

    The message is coerced to text and the severity clamped to 0-7 here, so a
    malformed source line can only ever produce an entry the server will store,
    never one it will refuse and drop."""
    try:
        sev = int(severity)
    except (TypeError, ValueError):
        sev = DEFAULT_SEVERITY
    sev = max(0, min(7, sev))
    return {
        "source": source,
        "stream": stream if isinstance(stream, str) else "",
        "severity": sev,
        "ts": ts,
        "message": message if isinstance(message, str) else ("" if message is None else str(message)),
        "fields": fields if isinstance(fields, dict) else {},
    }


def run(argv: list[str], timeout: float) -> str:
    """Run *argv* (never a shell string) and return stdout, or ``""`` on any
    trouble. A missing binary, a timeout or a non-zero exit is not worth a
    traceback: the shipper simply gets nothing for that source this pass."""
    if not argv or not isinstance(argv[0], str) or shutil.which(argv[0]) is None:
        return ""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                              shell=False, env=clean_env())
    except (OSError, subprocess.SubprocessError):
        return ""
    return proc.stdout or ""


# ── journald ───────────────────────────────────────────────────────────────

class JournaldReader:
    SOURCE = "journald"

    @staticmethod
    def build_command(cursor, unit_patterns) -> list[str]:
        """argv for a journald read. With a cursor we continue after it; with
        none we take the newest ``INITIAL_TAIL`` records. Unit patterns go to
        ``--unit`` one per argument, never spliced into a string."""
        cmd = ["journalctl", "-o", "json", "--no-pager"]
        if cursor:
            cmd += ["--after-cursor", str(cursor)]
        else:
            cmd += ["-n", str(INITIAL_TAIL)]
        for pattern in unit_patterns or []:
            cmd += ["--unit", str(pattern)]
        return cmd

    @staticmethod
    def _decode(value):
        # journalctl renders a non-UTF-8 message as "@<hexlen> <base64>", and a
        # multi-line message as a JSON list; fold both back to plain text.
        if isinstance(value, list):
            return "\n".join(JournaldReader._decode(v) for v in value)
        if isinstance(value, (bytes, bytearray)):
            return value.decode("utf-8", "replace")
        text = str(value)
        if text.startswith("@"):
            _, _, b64 = text.partition(" ")
            try:
                return base64.b64decode(b64, validate=False).decode("utf-8", "replace")
            except (ValueError, TypeError):
                return text
        return text

    @staticmethod
    def _iso(record):
        raw = record.get("__REALTIME_TIMESTAMP")
        try:
            return datetime.fromtimestamp(int(raw) / 1_000_000, tz=timezone.utc).isoformat()
        except (TypeError, ValueError, OSError, OverflowError):
            return None

    @classmethod
    def parse(cls, text: str) -> tuple[list[dict], str | None]:
        """Newline-delimited journalctl JSON. Returns the entries (oldest
        first) and the resume cursor — the ``__CURSOR`` of the last record that
        carried one."""
        entries: list[dict] = []
        cursor = None
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if not isinstance(record, dict):
                continue
            message = cls._decode(record.get("MESSAGE", ""))
            stream = record.get("_SYSTEMD_UNIT") or record.get("SYSLOG_IDENTIFIER") or ""
            entry = make_entry(cls.SOURCE, stream, record.get("PRIORITY"),
                               cls._iso(record), message)
            this_cursor = record.get("__CURSOR")
            if isinstance(this_cursor, str) and this_cursor:
                entry["_cursor"] = {"key": cls.SOURCE, "value": this_cursor}
                cursor = this_cursor
            entries.append(entry)
        return entries, cursor


# ── syslog files ───────────────────────────────────────────────────────────

class SyslogFileReader:
    SOURCE = "syslog"
    ROOT = "/var/log"
    _PRI = re.compile(r"^<(\d{1,3})>")

    @classmethod
    def safe_path(cls, path) -> str | None:
        """The absolute path to *path* only if it is a real file under
        ``/var/log``. A symlink is refused outright — and the resolved target is
        checked again, so a link whose target is itself a link out of the tree
        is caught too. Returns ``None`` for anything else."""
        if not isinstance(path, str) or not path:
            return None
        if os.path.islink(path):
            return None
        real = os.path.realpath(path)
        if real == cls.ROOT or not real.startswith(cls.ROOT + os.sep):
            return None
        if os.path.islink(real):
            return None
        return real

    @staticmethod
    def _split_state(state):
        head, _, tail = (state or "").partition(":")
        if head.isdigit() and tail.isdigit():
            return int(head), int(tail)
        return None, 0

    @classmethod
    def read_tracked(cls, path, state):
        """(lines, state) where ``lines`` is ``[(text, offset_after), ...]``.
        Only newline-complete lines are returned; the offset only advances past
        a full line, so a partial tail is read again next time. A change of
        inode means the file rotated, so we start over from the top of the new
        one rather than re-reading the old offsets."""
        try:
            stat = os.stat(path)
        except OSError:
            return [], state or "0:0"
        inode = stat.st_ino
        prev_inode, offset = cls._split_state(state)
        if prev_inode != inode:
            offset = 0  # rotated (or first read): the new file from the start
        try:
            with open(path, "rb") as fh:
                fh.seek(offset)
                data = fh.read()
        except OSError:
            return [], state or f"{inode}:0"
        cut = data.rfind(b"\n")
        if cut == -1:
            return [], f"{inode}:{offset}"  # nothing complete to ship yet
        tracked = []
        consumed = 0
        for raw in data[:cut].split(b"\n"):
            consumed += len(raw) + 1  # the byte for the newline we split on
            tracked.append((raw.decode("utf-8", "replace"), offset + consumed))
        return tracked, f"{inode}:{offset + consumed}"

    @classmethod
    def read(cls, path, state):
        tracked, new_state = cls.read_tracked(path, state)
        return [line for line, _ in tracked], new_state

    @classmethod
    def parse(cls, path, line) -> dict:
        """One raw line to an entry. A leading ``<PRI>`` header carries the
        severity (``pri & 7``); without one the line is informational."""
        severity = DEFAULT_SEVERITY
        message = line
        match = cls._PRI.match(line)
        if match:
            severity = int(match.group(1)) & 7
            message = line[match.end():]
        return make_entry(cls.SOURCE, path, severity, None, message)


# ── Windows Event Log ──────────────────────────────────────────────────────

class WindowsEventLogReader:
    SOURCE = "eventlog"
    #: The channels we will read. Anything else is refused by build_command —
    #  a rule's stream must never reach Get-WinEvent as an arbitrary name.
    KNOWN = ("Application", "System", "Security", "Setup", "ForwardedEvents")
    #: Channels read without opting in; Security needs ``allow_security_log``.
    BASE = ("Application", "System")
    _CHANNEL = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
    #: Get-WinEvent Level -> syslog severity (lower is worse on both sides).
    _LEVEL = {1: 2, 2: 3, 3: 4, 4: 6, 5: 7}
    _LEVEL_NAME = {"critical": 2, "error": 3, "warning": 4,
                   "information": 6, "informational": 6, "verbose": 7,
                   "logalways": 4, "log always": 4}

    @classmethod
    def channels(cls, allow_security_log: bool) -> list[str]:
        out = list(cls.BASE)
        if allow_security_log:
            out.append("Security")
        return out

    @classmethod
    def map_level(cls, value) -> int:
        if isinstance(value, bool):
            return DEFAULT_SEVERITY
        if isinstance(value, int):
            return cls._LEVEL.get(value, DEFAULT_SEVERITY)
        if isinstance(value, str):
            text = value.strip().lower()
            if text in cls._LEVEL_NAME:
                return cls._LEVEL_NAME[text]
            if text.isdigit():
                return cls._LEVEL.get(int(text), DEFAULT_SEVERITY)
        return DEFAULT_SEVERITY

    @classmethod
    def parse(cls, channel, text: str) -> tuple[list[dict], int]:
        """A ConvertTo-Json array (or single object) of events to entries plus
        the highest ``RecordId`` seen, which is the floor for the next read."""
        try:
            data = json.loads(text) if text and text.strip() else []
        except ValueError:
            return [], 0
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            return [], 0
        entries: list[dict] = []
        floor = 0
        for event in data:
            if not isinstance(event, dict):
                continue
            level = event.get("LevelDisplayName")
            if level is None:
                level = event.get("Level")
            entry = make_entry(
                cls.SOURCE, channel, cls.map_level(level), event.get("TimeCreated"),
                event.get("Message") or "",
                {"id": event.get("Id"), "provider": event.get("Provider")})
            record = event.get("RecordId")
            if isinstance(record, bool):
                record = None
            if isinstance(record, int):
                entry["_cursor"] = {"key": f"{cls.SOURCE}:{channel}", "value": str(record)}
                floor = max(floor, record)
            entries.append(entry)
        return entries, floor

    #: Read the newest events after a RecordId floor, oldest first, capped so a
    #  first pass on a busy channel is bounded. Channel and floor arrive as
    #  separate process arguments ($args), never interpolated into the script.
    _SCRIPT = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$floor=[int64]$args[1];"
        "$e=@(Get-WinEvent -FilterHashtable @{LogName=$args[0]} -ErrorAction SilentlyContinue |"
        " Where-Object { $_.RecordId -gt $floor } | Sort-Object RecordId | Select-Object -First 5000 |"
        " ForEach-Object { [pscustomobject]@{ Id=$_.Id; Level=$_.Level;"
        " LevelDisplayName=$_.LevelDisplayName; Provider=$_.ProviderName;"
        " TimeCreated=$_.TimeCreated.ToString('o'); Message=$_.Message; RecordId=$_.RecordId } });"
        " ConvertTo-Json -Compress -InputObject $e"
    )

    @classmethod
    def build_command(cls, channel, floor) -> list[str]:
        if not (isinstance(channel, str) and cls._CHANNEL.match(channel)
                and channel in cls.KNOWN):
            raise ValueError(f"not a readable event log channel: {channel!r}")
        try:
            floor_arg = str(int(floor))
        except (TypeError, ValueError):
            floor_arg = "0"
        return ["powershell", "-NoProfile", "-NonInteractive", "-Command",
                cls._SCRIPT, channel, floor_arg]


# ── container logs ─────────────────────────────────────────────────────────

class ContainerLogReader:
    SOURCE = "container"
    #: ``docker logs --timestamps`` prefixes each line with an RFC3339Nano time.
    _STAMP = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s?(.*)$")

    @staticmethod
    def available() -> bool:
        return shutil.which("docker") is not None

    @staticmethod
    def build_command(container, since) -> list[str]:
        cmd = ["docker", "logs", "--timestamps"]
        if since:
            cmd += ["--since", str(since)]
        cmd.append(str(container))
        return cmd

    @staticmethod
    def parse(container, text: str) -> list[dict]:
        entries: list[dict] = []
        for line in text.splitlines():
            if not line:
                continue
            match = ContainerLogReader._STAMP.match(line)
            if match:
                ts, message = match.group(1), match.group(2)
            else:
                ts, message = None, line
            entry = make_entry(ContainerLogReader.SOURCE, container, DEFAULT_SEVERITY,
                               ts, message)
            if ts:
                entry["_cursor"] = {"key": f"{ContainerLogReader.SOURCE}:{container}",
                                    "value": ts}
            entries.append(entry)
        return entries
