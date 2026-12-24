"""One live log tail: a browser watching one source of this host's logs.

The server opens a ``logtail`` session through the usual signed wake ticket and
sends one ``start`` frame. What follows is logship's own readers, asked once a
second for what is new since the last time: nothing here opens a file or runs a
command of its own, so a tail can read exactly what log shipping can, and the
same ``log_ship`` switch turns both off.

Nothing is kept. A line that does not match, or is over the limit, is dropped
here; the count of those over the limit is sent in its place.
"""
from __future__ import annotations

import fnmatch
import json
import logging
import sys
import time

from .logship import sources
from .logship.sources import (
    ContainerLogReader,
    JournaldReader,
    SyslogFileReader,
    WindowsEventLogReader,
)

logger = logging.getLogger("vigil.logtail")

#: A tail ends by itself after this long; the page offers to start it again.
MAX_SECONDS = 30 * 60
#: How many lines a tail sends in a second, and in one frame.
LINES_PER_SECOND = 200
FRAME_LINES = 100
#: The same limits in characters: a line may be thousands of them long.
CHARS_PER_SECOND = 1024 * 1024
FRAME_CHARS = 256 * 1024
#: The lines from just before the tail began, so a quiet log is not a blank page.
BACKLOG_LINES = 20
#: How often a source is asked for more. PowerShell takes a second to start.
POLL_SECONDS = {"eventlog": 3.0}
DEFAULT_POLL_SECONDS = 1.0
#: One read may take this long; the page waits for a close no longer than that.
READ_TIMEOUT = 10.0
#: Reads in a row that were refused before the log counts as gone.
MAX_FAILURES = 3
#: What one filter may hold; the server sends no more than this.
MAX_FILTER = 200


class CannotStart(Exception):
    """The log asked for cannot be read here. The code says why; the page has
    the words for it."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class _FirstEvents(WindowsEventLogReader):
    """The start of an event log tail needs a place to read from, not the
    thousand events a shipping pass takes."""

    PASS_EVENTS = 50


class LogTail:
    """Answers one session's frames and, once started, its clock."""

    def __init__(self, config, ws, clock=time.monotonic):
        self._config = config
        self._ws = ws
        self._clock = clock
        self._source = None        # (entries) -> None once it was refused
        self._stream = ""
        self._grep = ""
        self._max_severity = 7
        self._every = DEFAULT_POLL_SECONDS
        self._position: dict[str, str | None] = {}
        self._began = clock()
        self._polled_at = 0.0
        self._failures = 0
        #: Why it ended, once it did.
        self.reason: str | None = None

    # ── frames in ────────────────────────────────────────────────────────

    def handle(self, raw) -> bool:
        """Take one frame. False when it ends the session."""
        try:
            frame = json.loads(raw) if isinstance(raw, str) else raw
        except ValueError:
            return True
        if not isinstance(frame, dict):
            return True
        if frame.get("t") == "close":
            self.reason = "closed"
            return False
        if frame.get("op") == "start" and self._source is None:
            return self._start(frame)
        return True

    def _start(self, frame) -> bool:
        self._stream = _text(frame.get("stream"))
        self._grep = _text(frame.get("grep")).lower()
        severity = frame.get("min_severity")
        if isinstance(severity, int) and not isinstance(severity, bool) and 0 <= severity <= 7:
            self._max_severity = severity
        openers = {"journald": self._open_journald, "syslog": self._open_syslog,
                   "eventlog": self._open_eventlog, "container": self._open_container}
        opener = openers.get(frame.get("source"))
        try:
            if opener is None:
                raise CannotStart("bad_source")
            self._source = opener()
            first = self._source()
        except CannotStart as exc:
            self._send({"ok": False, "error": exc.code})
            self.reason = exc.code
            return False
        self._every = POLL_SECONDS.get(frame["source"], DEFAULT_POLL_SECONDS)
        self._polled_at = self._clock()
        self._send({"ok": True})
        self._send_lines(self._matching(first or [])[-BACKLOG_LINES:])
        return True

    # ── the clock ────────────────────────────────────────────────────────

    def tick(self) -> bool:
        """Read and send what is new, when it is time to. False at the end."""
        now = self._clock()
        if now - self._began >= MAX_SECONDS:
            return self._done("time_limit")
        if self._source is None or now - self._polled_at < self._every:
            return True
        waited = now - self._polled_at
        self._polled_at = now
        entries = self._source()
        if entries is None:
            self._failures += 1
            return True if self._failures < MAX_FAILURES else self._done("log_gone")
        self._failures = 0
        self._send_lines(*self._within_limits(self._matching(entries), waited))
        return True

    def _done(self, reason: str) -> bool:
        self._send({"done": reason})
        self.reason = reason
        return False

    def _matching(self, entries) -> list[dict]:
        return [e for e in entries
                if e["severity"] <= self._max_severity
                and (not self._grep or self._grep in e["message"].lower())]

    def _within_limits(self, entries, waited) -> tuple[list[dict], int]:
        """The newest lines that fit what the time since the last read allows,
        and how many older ones did not."""
        seconds = max(1.0, min(waited, 5.0))
        lines, chars = int(LINES_PER_SECOND * seconds), int(CHARS_PER_SECOND * seconds)
        kept = 0
        for entry in reversed(entries[-lines:]):
            chars -= len(entry["message"])
            if kept and chars < 0:
                break
            kept += 1
        return entries[len(entries) - kept:], len(entries) - kept

    def _send_lines(self, entries, dropped=0) -> None:
        if dropped:
            self._send({"dropped": dropped})
        frame, chars = [], 0
        for entry in entries:
            size = len(entry["message"])
            if frame and (len(frame) == FRAME_LINES or chars + size > FRAME_CHARS):
                self._send({"lines": frame})
                frame, chars = [], 0
            frame.append({k: v for k, v in entry.items() if k != "_cursor"})
            chars += size
        if frame:
            self._send({"lines": frame})

    def _send(self, frame: dict) -> None:
        self._ws.send(json.dumps(frame))

    # ── the sources ──────────────────────────────────────────────────────
    # Each opener checks that the log can be read at all and returns the
    # function that reads on from where it last was: a list of entries, or
    # None when the log refused.

    def _open_journald(self):
        if not JournaldReader.available():
            raise CannotStart("no_journal")

        def read():
            text = sources.run(JournaldReader.build_command(self._position.get("journald")),
                               READ_TIMEOUT)
            if text is None:
                return None
            entries, cursor = JournaldReader.parse(text)
            if cursor:
                self._position["journald"] = cursor
            return [e for e in entries if self._names(e["stream"], e["fields"].get("program"))]

        return read

    def _names(self, unit, program) -> bool:
        """Whether the stream asked for is this unit, with or without its
        ``.service``, or this program. ``*`` and ``?`` work as in a ship rule."""
        wanted = self._stream
        return not wanted or any(
            name and fnmatch.fnmatch(name, wanted)
            for name in (unit, unit.removesuffix(".service"), program))

    def _open_syslog(self):
        if sys.platform == "win32":
            raise CannotStart("no_file")
        root = SyslogFileReader.ROOT + "/"
        if self._stream:
            path = self._stream if self._stream.startswith(root) else root + self._stream
            # A rotated copy never grows, and a compressed one is not text.
            paths = [] if SyslogFileReader._OLD.search(path).group() else [path]
        else:
            paths = SyslogFileReader.files([], True)
        readable = []
        for path in paths:
            handle = SyslogFileReader.open(path)
            if handle is not None:
                handle.close()
                readable.append(path)
        if not readable:
            raise CannotStart("no_file")

        def read():
            entries = []
            for path in readable:
                lines, after = SyslogFileReader.read(path, self._position.get(path))
                self._position[path] = after
                entries += [SyslogFileReader.parse(path, line)
                            for line, _state in lines if line.strip()]
            return entries

        return read

    def _open_eventlog(self):
        if sys.platform != "win32":
            raise CannotStart("no_event_log")
        allowed = WindowsEventLogReader.channels(
            getattr(self._config, "allow_security_log", False) is True)
        channels = [c for c in allowed if not self._stream or c.lower() == self._stream.lower()]
        if not channels:
            security = self._stream.lower() == WindowsEventLogReader.SECURITY.lower()
            raise CannotStart("security_log_off" if security else "no_channel")

        def read():
            entries = []
            for channel in channels:
                floor = self._position.get(channel)
                reader = WindowsEventLogReader if floor else _FirstEvents
                found, last = reader.parse(
                    channel, sources.run(reader.build_command(channel, floor), READ_TIMEOUT) or "")
                self._position[channel] = last or floor
                entries += found
            return entries

        return read

    def _open_container(self):
        if not self._stream:
            raise CannotStart("no_container_name")
        listed = sources.run(ContainerLogReader.LIST, READ_TIMEOUT)
        if not listed:
            raise CannotStart("no_docker")
        if self._stream not in ContainerLogReader.parse_list(listed)[0]:
            raise CannotStart("container_not_running")

        def read():
            since = self._position.get("container")
            text = sources.run(ContainerLogReader.build_command(self._stream, since),
                               READ_TIMEOUT, merge_stderr=True)
            if text is None:
                return None
            entries, last = ContainerLogReader.parse(self._stream, text, since)
            self._position["container"] = last or since
            return entries

        return read


def _text(value) -> str:
    return value.strip()[:MAX_FILTER] if isinstance(value, str) else ""
