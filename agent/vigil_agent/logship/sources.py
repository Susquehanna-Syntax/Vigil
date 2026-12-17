"""Reading the four sources the shipper can collect from.

Each reader is split in two on purpose. The pure half (``parse``,
``build_command``, ``parse_time``) touches no subprocess, so it is testable on
any host and is where the decisions live: which channels exist, which files may
be read, what argv a source runs with. ``run`` is the thin other half: an argv
list, no shell, a timeout, a scrubbed environment.

Nothing here ships anything or remembers anything; that is the shipper's job.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import shutil
import stat
import subprocess
from datetime import datetime, timedelta, timezone

from ..procenv import clean_env

#: syslog severity when a source gives us nothing to go on: "informational".
DEFAULT_SEVERITY = 6
#: How many of a source's newest lines the very first read takes.
INITIAL_LINES = 2000
#: How many lines one later read takes; the rest waits for the next pass.
PASS_LINES = 5000
#: The server keeps 8 KiB of a message and marks what it cut. Sending a little
#: more than that lets it see there was more, without sending all of it.
MAX_MESSAGE = 9000


def make_entry(source, stream, severity, ts, message, fields=None):
    """One entry in the shape the server's ingest accepts, whatever a source
    line held."""
    try:
        sev = max(0, min(7, int(severity)))
    except (TypeError, ValueError):
        sev = DEFAULT_SEVERITY
    return {
        "source": source,
        "stream": stream if isinstance(stream, str) else "",
        "severity": sev,
        "ts": ts,
        "message": ("" if message is None else str(message))[:MAX_MESSAGE],
        "fields": fields if isinstance(fields, dict) else {},
    }


def run(argv: list[str], timeout: float, merge_stderr: bool = False) -> str | None:
    """Run *argv* and return what it printed. ``""`` when it is missing or took
    too long, which the next pass may not; ``None`` when it ran and refused.

    Bytes that are not UTF-8 are replaced: one bad line in a log must not stop
    everything after it from being read."""
    if not argv or shutil.which(argv[0]) is None:
        return ""
    try:
        proc = subprocess.run(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if merge_stderr else subprocess.DEVNULL,
            encoding="utf-8", errors="replace", timeout=timeout, env=clean_env())
    except (OSError, subprocess.SubprocessError):
        return ""
    return proc.stdout or "" if proc.returncode == 0 else None


# ── journald ───────────────────────────────────────────────────────────────

class JournaldReader:
    SOURCE = "journald"

    @staticmethod
    def available() -> bool:
        return shutil.which("journalctl") is not None

    @staticmethod
    def build_command(cursor) -> list[str]:
        """Everything after *cursor*, oldest first, or the newest lines without
        one. Units are not filtered here: a rule's stream may also be the plain
        identifier of a program that is no unit, such as ``cron`` or ``sudo``.
        ``--all`` because a message over 4 KiB is otherwise printed as null."""
        cmd = ["journalctl", "--output=json", "--all", "--no-pager"]
        if cursor:
            return [*cmd, f"--after-cursor={cursor}", f"--lines={PASS_LINES}"]
        return [*cmd, f"--lines={INITIAL_LINES}"]

    @classmethod
    def _text(cls, value) -> str:
        """A journal field as text. A value that is not valid text arrives as a
        list of byte values, a field set more than once as a list of values."""
        if value is None:
            return ""
        if isinstance(value, list):
            if value and all(isinstance(v, int) and 0 <= v <= 255 for v in value):
                return bytes(value).decode("utf-8", "replace")
            return "\n".join(cls._text(v) for v in value)
        return str(value)

    @staticmethod
    def _iso(record):
        try:
            when = int(record.get("__REALTIME_TIMESTAMP")) / 1_000_000
            return datetime.fromtimestamp(when, tz=timezone.utc).isoformat()
        except (TypeError, ValueError, OSError, OverflowError):
            return None

    @classmethod
    def parse(cls, text: str) -> tuple[list[dict], str | None]:
        """The entries, oldest first, and the cursor of the last record."""
        entries: list[dict] = []
        cursor = None
        # Not splitlines(): a message may hold other characters it splits on.
        for line in text.split("\n"):
            try:
                record = json.loads(line) if line else None
            except ValueError:
                continue
            if not isinstance(record, dict):
                continue
            program = cls._text(record.get("SYSLOG_IDENTIFIER"))
            stream = cls._text(record.get("_SYSTEMD_UNIT")) or program
            # A unit may hold many programs: sudo runs in the session's own.
            entry = make_entry(cls.SOURCE, stream, record.get("PRIORITY"),
                               cls._iso(record), cls._text(record.get("MESSAGE")),
                               {"program": program} if program else None)
            if isinstance(record.get("__CURSOR"), str) and record["__CURSOR"]:
                cursor = record["__CURSOR"]
                entry["_cursor"] = {"key": cls.SOURCE, "value": cursor}
            entries.append(entry)
        return entries, cursor


# ── files under /var/log ───────────────────────────────────────────────────

class SyslogFileReader:
    SOURCE = "syslog"
    ROOT = "/var/log"
    #: The system's own log on the platforms we run on, for a rule that names
    #: this source but no file. "Every file" would include whatever any program
    #: keeps there, so anything else is read only when a rule names it.
    DEFAULT_NAMES = ("syslog", "messages", "auth.log", "secure", "kern.log",
                     "cron", "cron.log", "maillog", "mail.log", "daemon.log",
                     "system.log", "security")
    MAX_FILES = 200
    #: The newest part of a file the first read takes, and the most any takes.
    INITIAL_BYTES = 256 * 1024
    PASS_BYTES = 4 * 1024 * 1024
    #: Rotated copies: their lines were read while the file was current.
    _OLD = re.compile(r"(\.\d+|\.old|[-.]\d{8,})?(\.(gz|xz|bz2|zst))?$")
    _PRI = re.compile(r"^<(\d{1,3})>")
    _ISO = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:?\d\d))\s")
    _BSD = re.compile(r"^([A-Z][a-z]{2}) {1,2}(\d{1,2}) (\d\d):(\d\d):(\d\d)\s")
    _MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
               "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

    @classmethod
    def files(cls, patterns, defaults: bool) -> list[str]:
        """The files a rule's stream patterns name, matched on the full path as
        the server matches them, plus the system's own when *defaults*."""
        found = []
        if defaults:
            found = [path for name in cls.DEFAULT_NAMES
                     if os.path.isfile(path := os.path.join(cls.ROOT, name))]
        if patterns:
            for folder, dirs, names in os.walk(cls.ROOT):
                dirs.sort()
                for name in sorted(names):
                    path = os.path.join(folder, name)
                    if (not cls._OLD.search(name).group()
                            and any(fnmatch.fnmatch(path, p) for p in patterns)):
                        found.append(path)
        return list(dict.fromkeys(found))[:cls.MAX_FILES]

    @classmethod
    def _real_path(cls, path) -> str | None:
        """Where *path* really is, or None unless it lies under ``/var/log``
        with no symlink anywhere below that. ``/var/log`` itself may be reached
        through one: on a Mac ``/var`` is."""
        if not isinstance(path, str) or not path.startswith(cls.ROOT + os.sep):
            return None
        real = os.path.realpath(path)
        expected = os.path.realpath(cls.ROOT) + path[len(cls.ROOT):]
        return real if real == expected else None

    @classmethod
    def open(cls, path):
        """*path* opened for reading, or None when it may not be read.

        Programs own folders under ``/var/log`` and could swap a file for a link
        to one only root may read, so what was opened is checked, not what was
        there a moment before. A pipe must not block the thread either."""
        real = cls._real_path(path)
        if real is None:
            return None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(real, flags)
        except OSError:
            return None
        try:
            info = os.fstat(fd)
            if os.path.exists(f"/proc/self/fd/{fd}"):
                same = os.readlink(f"/proc/self/fd/{fd}") == real
            else:
                now = os.lstat(real)
                same = ((now.st_dev, now.st_ino) == (info.st_dev, info.st_ino)
                        and cls._real_path(path) == real)
            if same and stat.S_ISREG(info.st_mode):
                return os.fdopen(fd, "rb")
        except OSError:
            pass
        os.close(fd)
        return None

    @staticmethod
    def _split_state(state) -> tuple[int | None, int]:
        inode, _, offset = (state or "").partition(":")
        if inode.isdigit() and offset.isdigit():
            return int(inode), int(offset)
        return None, 0

    @classmethod
    def read(cls, path, state) -> tuple[list[tuple[str, str]], str | None]:
        """The complete lines after *state*, each with the state that follows
        it, and the state to read from next. A state is ``inode:offset``.

        When the file was rotated, what was left in the old one (``path.1``) is
        read first. When it was cut short in place, reading starts over."""
        known, offset = cls._split_state(state)
        fh = cls.open(path)
        if fh is None:
            return [], state
        with fh:
            info = os.fstat(fh.fileno())
            if known is not None and known != info.st_ino:
                old = cls.open(path + ".1")
                if old is not None:
                    with old:
                        if os.fstat(old.fileno()).st_ino == known:
                            lines, after = cls._read_from(old, known, offset)
                            if lines:
                                return lines, after
                offset = 0
            elif known is None and info.st_size > cls.INITIAL_BYTES:
                fh.seek(info.st_size - cls.INITIAL_BYTES)
                fh.readline()  # the rest of a line we started inside
                offset = fh.tell()
            elif offset > info.st_size:
                offset = 0
            return cls._read_from(fh, info.st_ino, offset)

    @classmethod
    def _read_from(cls, fh, inode, offset):
        fh.seek(offset)
        data = fh.read(cls.PASS_BYTES)
        if b"\0" in data:  # not a text log; nothing in it is a line
            return [], f"{inode}:{offset + len(data)}"
        end = data.rfind(b"\n") + 1
        if not end and len(data) == cls.PASS_BYTES:
            end = len(data)  # one line longer than a whole read
        lines = []
        for raw in data[:end].splitlines(keepends=True) if end else []:
            offset += len(raw)
            lines.append((raw.rstrip(b"\r\n").decode("utf-8", "replace"), f"{inode}:{offset}"))
        return lines, f"{inode}:{offset}"

    @classmethod
    def parse_time(cls, line: str, now: datetime) -> str | None:
        """The time a line starts with, in either of syslog's two forms. The
        older one has no year and no zone: it is the host's own, and a date that
        would lie ahead is last year's."""
        if match := cls._ISO.match(line):
            return match.group(1)
        match = cls._BSD.match(line)
        if not match or match.group(1) not in cls._MONTHS:
            return None
        month = cls._MONTHS.index(match.group(1)) + 1
        day, hour, minute, second = (int(v) for v in match.groups()[1:])
        for year in (now.year, now.year - 1):
            try:
                when = datetime(year, month, day, hour, minute, second).astimezone()
            except (ValueError, OverflowError):
                continue
            if when <= now + timedelta(days=1):
                return when.isoformat()
        return None

    @classmethod
    def parse(cls, path, line, now: datetime | None = None) -> dict:
        """One line as an entry. A leading ``<PRI>`` carries the severity;
        without one the line is informational."""
        severity = DEFAULT_SEVERITY
        if match := cls._PRI.match(line):
            severity = int(match.group(1)) & 7
            line = line[match.end():]
        when = cls.parse_time(line, now or datetime.now(timezone.utc))
        return make_entry(cls.SOURCE, path, severity, when, line)


# ── Windows Event Log ──────────────────────────────────────────────────────

class WindowsEventLogReader:
    SOURCE = "eventlog"
    #: The channels we will read. A rule's stream only ever picks among these.
    BASE = ("Application", "System")
    SECURITY = "Security"
    PASS_EVENTS = 1000
    #: Event level -> syslog severity (lower is worse on both sides). Level 0 is
    #: "log always", which the Security channel uses for every event.
    _LEVEL = {1: 2, 2: 3, 3: 4, 4: 6, 5: 7}

    @classmethod
    def channels(cls, allow_security_log: bool) -> list[str]:
        return [*cls.BASE, cls.SECURITY] if allow_security_log else list(cls.BASE)

    @classmethod
    def map_level(cls, value) -> int:
        return cls._LEVEL.get(value, DEFAULT_SEVERITY) if isinstance(value, int) else DEFAULT_SEVERITY

    #: Events after a record id, oldest first, or the newest without one. A
    #: channel that was cleared counts from the start again, so an id above its
    #: newest record is no longer a place in it.
    _SCRIPT = (
        "$ErrorActionPreference='SilentlyContinue';"
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
        "$floor=[int64]%(floor)d;"
        "$newest=Get-WinEvent -LogName '%(channel)s' -MaxEvents 1;"
        "if($newest -and $newest.RecordId -lt $floor){$floor=0};"
        "if($floor -gt 0){$found=@(Get-WinEvent -LogName '%(channel)s' -Oldest -MaxEvents %(limit)d"
        " -FilterXPath ('*[System[(EventRecordID > '+$floor+')]]'))}"
        "else{$found=@(Get-WinEvent -LogName '%(channel)s' -MaxEvents %(limit)d);[array]::Reverse($found)};"
        "$out=@($found | Where-Object {$_} | ForEach-Object {[pscustomobject]@{Id=$_.Id;Level=[int]$_.Level;"
        "Provider=$_.ProviderName;TimeCreated=$_.TimeCreated.ToUniversalTime().ToString('o');"
        "Message=$_.Message;RecordId=$_.RecordId}});"
        "ConvertTo-Json -Compress -InputObject $out"
    )

    @classmethod
    def build_command(cls, channel, floor) -> list[str]:
        """The channel is one of ours and the floor a number, so both may stand
        in the script: ``-Command`` takes no arguments of its own."""
        if channel not in (*cls.BASE, cls.SECURITY):
            raise ValueError(f"not a readable event log channel: {channel!r}")
        try:
            floor = max(0, int(floor))
        except (TypeError, ValueError):
            floor = 0
        script = cls._SCRIPT % {"channel": channel, "floor": floor, "limit": cls.PASS_EVENTS}
        return ["powershell", "-NoProfile", "-NonInteractive", "-Command", script]

    @classmethod
    def parse(cls, channel, text: str) -> tuple[list[dict], str | None]:
        """The events as entries, and the record id to read after next."""
        try:
            data = json.loads(text) if text.strip() else []
        except ValueError:
            return [], None
        entries: list[dict] = []
        floor = None
        for event in data if isinstance(data, list) else [data]:
            if not isinstance(event, dict):
                continue
            entry = make_entry(
                cls.SOURCE, channel, cls.map_level(event.get("Level")), event.get("TimeCreated"),
                event.get("Message"), {"id": event.get("Id"), "provider": event.get("Provider")})
            record = event.get("RecordId")
            if isinstance(record, int) and not isinstance(record, bool):
                floor = str(record)
                entry["_cursor"] = {"key": f"{cls.SOURCE}:{channel}", "value": floor}
            entries.append(entry)
        return entries, floor


# ── container logs ─────────────────────────────────────────────────────────

class ContainerLogReader:
    SOURCE = "container"
    #: ``docker logs --timestamps`` puts a time of fixed width before each line.
    _STAMP = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{9}Z) ?(.*)$", re.DOTALL)

    LIST = ["docker", "ps", "--all", "--format", "{{.Names}}\t{{.Status}}"]

    @staticmethod
    def parse_list(text: str) -> tuple[list[str], list[str]]:
        """The names ``LIST`` printed: of running containers, and of the rest."""
        running, stopped = [], []
        for line in text.splitlines():
            name, _, status = line.partition("\t")
            if name:
                (running if status.startswith("Up") else stopped).append(name.split(",")[0])
        return running, stopped

    @staticmethod
    def build_command(container, since) -> list[str]:
        cmd = ["docker", "logs", "--timestamps"]
        cmd += (["--since", str(since), "--tail", str(PASS_LINES)] if since
                else ["--tail", str(INITIAL_LINES)])
        return [*cmd, "--", str(container)]

    @classmethod
    def parse(cls, container, text: str, since=None) -> tuple[list[dict], str | None]:
        """The lines after *since*, in time order, and the time to read from
        next. ``--since`` includes its own moment, so the last line of one read
        comes first in the next and is left out. A container's two outputs
        arrive one after the other; a line without a time is docker's own."""
        found = []
        for line in text.split("\n"):
            match = cls._STAMP.match(line.rstrip("\r"))
            if match and (not since or match.group(1) > since):
                found.append(match.groups())
        found.sort(key=lambda pair: pair[0])
        entries = []
        for when, message in found:
            entry = make_entry(cls.SOURCE, container, DEFAULT_SEVERITY, when, message)
            entry["_cursor"] = {"key": f"{cls.SOURCE}:{container}", "value": when}
            entries.append(entry)
        return entries, found[-1][0] if found else None
