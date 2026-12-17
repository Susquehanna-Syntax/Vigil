"""The shipper: the shipper's own thread, its buffer, and its one loop.

The check-in hands us rules (:meth:`Shipper.learn`); this turns them into log
lines delivered to the server, off the check-in path so a slow or down server
never delays a check-in. Three promises shape every branch here:

* **Nothing leaves until the server took it.** A cursor is committed and
  persisted only after a batch is accepted, so a crash or a dead server loses at
  most the in-flight batch — a line is sent at least once, never skipped.
* **The server's size limits are respected by splitting, not dropping.** A batch
  it answers ``413`` to is cut in half and retried, so a single oversized batch
  never costs a whole minute of logs.
* **Backpressure is local and bounded.** When the server is down we hold a fixed
  number of lines, drop the oldest past that, and back off, so a long outage is
  lost data plus a low retry rate — never an unbounded pile and a hammering agent.
"""
from __future__ import annotations

import fnmatch
import glob
import json
import logging
import os
import re
import sys
import threading
import time

from .. import client
from .sources import (ContainerLogReader, JournaldReader, SyslogFileReader,
                      WindowsEventLogReader, run)

logger = logging.getLogger("vigil.logship")

#: Flush cadence and the buffer depth that forces an early flush.
FLUSH_SECONDS = 5.0
FLUSH_ENTRIES = 500
#: The server's own per-request ceilings (apps.logs.views); we never exceed them.
MAX_REQUEST_ENTRIES = 2000
MAX_REQUEST_BYTES = 2 * 1024 * 1024
#: Send retry schedule: 5 s, doubling, capped, so an outage costs a trickle.
BACKOFF_BASE = 5.0
BACKOFF_MAX = 300.0
#: How long a single reader (journalctl, docker, powershell) may run.
SOURCE_TIMEOUT = 15.0
#: Wall-clock seconds a POST waits on the server.
SEND_TIMEOUT = 30
#: Exclude patterns are matched against at most this many leading characters.
EXCLUDE_WINDOW = 4096
#: Sources we can read, in the server's vocabulary.
SOURCES = ("journald", "syslog", "eventlog", "container")


class BatchTooLarge(Exception):
    """The server answered ``413``: this batch must be split and retried."""


def batch(entries, max_entries=MAX_REQUEST_ENTRIES, max_bytes=MAX_REQUEST_BYTES) -> list[list]:
    """Greedy chunking into requests that each fit both caps.

    The size estimate counts a comma and a byte per entry, so the JSON we
    actually serialize is always a hair under ``max_bytes``. An entry larger
    than the whole budget still gets its own batch: it is the batcher's job to
    group, never to silently drop — dropping oversized lines is the shipper's
    call, made only once the server has refused them."""
    out: list[list] = []
    cur: list = []
    cur_bytes = 0
    for entry in entries:
        item = len(json.dumps(entry, separators=(",", ":")).encode()) + 1
        if cur and (len(cur) >= max_entries or cur_bytes + item + 1 > max_bytes):
            out.append(cur)
            cur = []
            cur_bytes = 0
        cur.append(entry)
        cur_bytes += item
    if cur:
        out.append(cur)
    return out


class RuleSet:
    """The ``log_ship`` check-in payload, judged exactly as the server does.

    A line ships when one rule admits it — source, stream, severity and excludes
    are read together within an entry, never across entries, so one rule's
    wildcard cannot widen another and one rule's exclude cannot silence another.
    Volume is the exception: the smallest ``max_lines_per_minute`` governs the
    whole host."""

    def __init__(self, payload=None):
        payload = payload if isinstance(payload, dict) else {}
        raw_rules = payload.get("rules")
        self.rules: list[dict] = []
        if isinstance(raw_rules, list):
            for entry in raw_rules:
                rule = self._compile(entry)
                if rule is not None:
                    self.rules.append(rule)
        try:
            self._mlpm = int(payload.get("max_lines_per_minute", 600))
        except (TypeError, ValueError):
            self._mlpm = 600
        self._mlpm = max(0, self._mlpm)

    @staticmethod
    def _str_list(value) -> list[str]:
        return [str(v) for v in value] if isinstance(value, list) else []

    @classmethod
    def _compile(cls, entry):
        if not isinstance(entry, dict):
            return None
        try:
            min_severity = int(entry.get("min_severity", 7))
        except (TypeError, ValueError):
            min_severity = 7
        excludes = []
        for pattern in cls._str_list(entry.get("exclude_patterns")):
            try:
                excludes.append(re.compile(pattern))
            except re.error:  # a broken pattern is skipped, never fatal
                continue
        return {
            "sources": cls._str_list(entry.get("sources")),
            "streams": cls._str_list(entry.get("streams")),
            "min_severity": min_severity,
            "excludes": excludes,
        }

    @property
    def max_lines_per_minute(self) -> int:
        return self._mlpm

    def ships(self, source, stream, severity, message) -> bool:
        stream = stream or ""
        message = message or ""
        head = message[:EXCLUDE_WINDOW]
        for rule in self.rules:
            if rule["sources"] and source not in rule["sources"]:
                continue
            if rule["streams"] and not any(fnmatch.fnmatch(stream, pat)
                                           for pat in rule["streams"]):
                continue
            if severity > rule["min_severity"]:
                continue
            if any(pattern.search(head) for pattern in rule["excludes"]):
                continue
            return True
        return False


class RateCap:
    """A rolling per-minute allowance, host-wide, mirroring the server's cap."""

    def __init__(self, limit: int):
        try:
            self.limit = max(0, int(limit))
        except (TypeError, ValueError):
            self.limit = 0
        self._window_start = None
        self._used = 0

    def allow(self, requested: int, now: float) -> int:
        if self.limit <= 0 or requested <= 0:
            return 0
        if self._window_start is None or now - self._window_start >= 60.0:
            self._window_start = now
            self._used = 0
        room = max(0, self.limit - self._used)
        allowed = min(requested, room)
        self._used += allowed
        return allowed


class Shipper:
    MAX_BUFFER = 20000

    def __init__(self, config, *, store, send=None, collect=None, clock=time.monotonic):
        self._config = config
        self.store = store
        self._send = send if send is not None else _default_send
        self._collect = collect
        self._clock = clock
        self._lock = threading.RLock()
        self._buffer: list = []
        self._cursors: dict = dict(store.load() or {})
        self.rules = RuleSet()
        self._rate = RateCap(self.rules.max_lines_per_minute)
        self.backoff = 0.0
        self._retry_at = 0.0
        self._last_flush = 0.0
        self.dropped_send = 0
        self.dropped_buffer = 0
        self.dropped_filter = 0
        self.dropped_rate = 0
        self._logged: set = set()
        self._stop = threading.Event()

    # ── what the check-in hands us ───────────────────────────────────────

    def learn(self, response, verify_key=None, pq_key=None) -> None:
        """Adopt the ship rules and resume points from a check-in response.

        Unlike the device-check list, these rules are not separately signed:
        they only ever name the four fixed sources and, for files, paths under
        ``/var/log``, and the server re-checks every delivered line against them
        anyway. So an unsigned set can widen what we *send*, not what the server
        *keeps*."""
        if not isinstance(response, dict):
            return
        payload = response.get("log_ship")
        if isinstance(payload, dict):
            rules = RuleSet(payload)
            with self._lock:
                self.rules = rules
                self._rate = RateCap(rules.max_lines_per_minute)
        cursors = response.get("log_cursors")
        if isinstance(cursors, dict):
            with self._lock:
                # The server's resume points reflect what it actually stored, so
                # they win over our local idea of the same key.
                self._cursors.update({str(k): str(v) for k, v in cursors.items()})

    def current_cursors(self) -> dict:
        with self._lock:
            return dict(self._cursors)

    # ── the buffer ───────────────────────────────────────────────────────

    def buffer(self) -> list:
        with self._lock:
            return list(self._buffer)

    def _push(self, entries) -> int:
        """Add entries, dropping the oldest past ``MAX_BUFFER``. Dropped lines
        still advance their source cursor: we have read them, and re-reading a
        backlog we have already decided to lose would only delay the live edge."""
        dropped = 0
        with self._lock:
            self._buffer.extend(entries)
            overflow = len(self._buffer) - self.MAX_BUFFER
            if overflow > 0:
                lost = self._buffer[:overflow]
                del self._buffer[:overflow]
                for entry in lost:
                    self._commit_cursor(entry)
                self.dropped_buffer += overflow
                dropped = overflow
        return dropped

    def _requeue(self, entries) -> None:
        """Put an un-sent batch back at the front, newest-first on overflow so
        the retry keeps what it already paid to read."""
        with self._lock:
            self._buffer = list(entries) + self._buffer
            overflow = len(self._buffer) - self.MAX_BUFFER
            if overflow > 0:
                lost = self._buffer[len(self._buffer) - overflow:]
                del self._buffer[len(self._buffer) - overflow:]
                for entry in lost:
                    self._commit_cursor(entry)
                self.dropped_buffer += overflow

    # ── filtering ────────────────────────────────────────────────────────

    def _select(self, entries, now):
        """Split raw reads into (to ship, filtered drops, rate drops). The rules
        decide what is worth sending; the per-minute cap decides how much of
        that fits this minute."""
        matched = []
        filtered = 0
        for entry in entries:
            try:
                severity = int(entry.get("severity", 6))
            except (TypeError, ValueError):
                severity = 6
            if self.rules.ships(entry.get("source"), entry.get("stream"),
                                severity, entry.get("message")):
                matched.append(entry)
            else:
                filtered += 1
        allowed = self._rate.allow(len(matched), now)
        kept = matched[:allowed]
        return kept, filtered, len(matched) - allowed

    # ── batching ─────────────────────────────────────────────────────────

    def _take_batch(self):
        """Pop the front request off the buffer and return it with the resume
        points its entries carry (so the server advances exactly as far as this
        batch read, not as far as the whole buffer)."""
        with self._lock:
            if not self._buffer:
                return [], {}
            groups = batch(self._buffer)
            front = groups[0] if groups else []
            del self._buffer[:len(front)]
            return front, _cursors_of(front)

    # ── the loop ─────────────────────────────────────────────────────────

    def run_once(self, now=None) -> None:
        """One scheduler pass: read, filter, buffer, and flush if due. A no-op
        while inside a back-off window, so a down server is not hammered."""
        now = self._clock() if now is None else now
        with self._lock:
            if now < self._retry_at:
                return
            if self._collect is not None:
                raw = list(self._collect())
            elif self.rules.rules:
                raw = self._collect_sources()
            else:
                raw = []
            kept, filtered, rate_dropped = self._select(raw, now)
            self.dropped_filter += filtered
            self.dropped_rate += rate_dropped
            self._push(kept)
            due = bool(self._buffer) and (
                len(self._buffer) >= self.FLUSH_ENTRIES
                or now - self._last_flush >= self.FLUSH_SECONDS)
            if not due:
                return
            entries, cursors = self._take_batch()
            send_cursors = {**self._cursors, **cursors}
        self._attempt(entries, send_cursors, cursors, now)

    def _attempt(self, entries, send_cursors, cursors, now) -> None:
        """Send one request. ``413`` splits it; any other failure requeues the
        whole batch and starts a back-off. Only a success commits cursors."""
        if not entries:
            return
        payload = [_strip(entry) for entry in entries]
        try:
            self._send(self._config, payload, send_cursors)
        except BatchTooLarge:
            if len(entries) == 1:
                # A single line the server will not take: count it and lose it,
                # rather than split down to nothing.
                with self._lock:
                    self.dropped_send += 1
                return
            mid = len(entries) // 2
            first, second = entries[:mid], entries[mid:]
            self._attempt(first, send_cursors, _cursors_of(first), now)
            self._attempt(second, send_cursors, _cursors_of(second), now)
            return
        except Exception as exc:  # noqa: BLE001 - a send failure is expected
            with self._lock:
                self._requeue(entries)
                self._fail(now)
            self._warn_once(("send", type(exc).__name__),
                            "log ship failed; holding and retrying later")
            return
        with self._lock:
            self._cursors.update(cursors)
            self._last_flush = now
            self.backoff = 0.0
            self._retry_at = 0.0
            persisted = dict(self._cursors)
        try:
            self.store.save(persisted)
        except OSError:
            # The batch is already on the server; a cursor write that fails only
            # risks re-sending, so we keep going and try again next success.
            self._warn_once(("persist", None), "could not persist log cursors")

    def _fail(self, now=None) -> None:
        """Advance the retry schedule after a failed send: 5 s, doubling to a
        300 s ceiling."""
        now = self._clock() if now is None else now
        with self._lock:
            self.backoff = BACKOFF_BASE if self.backoff <= 0 else min(BACKOFF_MAX, self.backoff * 2)
            self._retry_at = now + self.backoff

    def start(self, should_stop) -> None:
        """Ship on a daemon thread until should_stop() is true."""
        thread = threading.Thread(target=self._loop, args=(should_stop,),
                                  name="vigil-logship", daemon=True)
        thread.start()

    def _loop(self, should_stop) -> None:
        while not should_stop():
            try:
                self.run_once()
            except Exception:  # noqa: BLE001 - the thread must survive any pass
                logger.exception("log ship pass failed")
            self._sleep(should_stop)

    def _sleep(self, should_stop) -> None:
        # Wake often enough to honour shutdown, rarely enough to matter.
        slices = max(1, int(FLUSH_SECONDS / 0.5))
        for _ in range(slices):
            if should_stop() or self._stop.wait(0.5):
                return

    # ── production collection ────────────────────────────────────────────

    def _collect_sources(self) -> list:
        """Read every source the rules name. Each source is guarded on its own:
        one unreadable or slow source must not stop the others or the thread."""
        if self._config is None:
            return []
        want = self._wanted_streams()
        entries: list = []
        for collect in (self._collect_journald, self._collect_syslog,
                        self._collect_eventlog, self._collect_containers):
            try:
                entries.extend(collect(want))
            except Exception as exc:  # noqa: BLE001 - one source must not stop the pass
                self._warn_once((collect.__name__, type(exc).__name__),
                                f"log source {collect.__name__} failed")
        return entries

    def _wanted_streams(self) -> dict:
        """source -> (set of stream patterns, open?) where open means some rule
        names this source with no stream filter, i.e. read it all."""
        want = {source: (set(), False) for source in SOURCES}
        for rule in self.rules.rules:
            sources = rule["sources"] or list(SOURCES)
            open_streams = not rule["streams"]
            for source in sources:
                if source not in want:
                    continue
                patterns, open_ = want[source]
                patterns.update(rule["streams"])
                want[source] = (patterns, open_ or open_streams)
        return want

    def _collect_journald(self, want) -> list:
        if "journald" not in want:
            return []
        patterns, _open = want["journald"]
        cursor = self._cursors.get("journald")
        argv = JournaldReader.build_command(cursor, sorted(patterns))
        entries, _cursor = JournaldReader.parse(run(argv, SOURCE_TIMEOUT))
        return entries

    def _collect_syslog(self, want) -> list:
        if "syslog" not in want:
            return []
        patterns, _open = want["syslog"]
        # A tailer cannot read "everything under /var/log" safely, so only the
        # files a rule names (as paths or globs) are collected.
        entries: list = []
        with self._lock:
            states = {k: v for k, v in self._cursors.items() if k.startswith("syslog:")}
        for path in _expand_varlog(patterns):
            state = states.get(f"syslog:{path}")
            tracked, _new = SyslogFileReader.read_tracked(path, state)
            for line, offset_after in tracked:
                entry = SyslogFileReader.parse(path, line)
                entry["_cursor"] = {"key": f"syslog:{path}",
                                    "value": f"{_state_inode(_new)}:{offset_after}"}
                entries.append(entry)
        return entries

    def _collect_eventlog(self, want) -> list:
        if "eventlog" not in want:
            return []
        if sys.platform != "win32":
            return []
        patterns, open_ = want["eventlog"]
        allowed = set(WindowsEventLogReader.channels(
            getattr(self._config, "allow_security_log", False)))
        channels = (WindowsEventLogReader.channels(getattr(self._config, "allow_security_log", False))
                    if open_ and not patterns else
                    [c for c in patterns if c in allowed])
        entries: list = []
        for channel in channels:
            floor = self._cursors.get(f"eventlog:{channel}") or "0"
            argv = WindowsEventLogReader.build_command(channel, floor)
            parsed, _floor = WindowsEventLogReader.parse(channel, run(argv, SOURCE_TIMEOUT))
            entries.extend(parsed)
        return entries

    def _collect_containers(self, want) -> list:
        if "container" not in want or not ContainerLogReader.available():
            return []
        patterns, open_ = want["container"]
        names = _docker_names()
        if not open_ and patterns:
            names = [n for n in names
                     if any(fnmatch.fnmatch(n, pat) for pat in patterns)]
        entries: list = []
        for name in names:
            since = self._cursors.get(f"container:{name}")
            argv = ContainerLogReader.build_command(name, since)
            entries.extend(ContainerLogReader.parse(name, run(argv, SOURCE_TIMEOUT)))
        return entries

    # ── logging ──────────────────────────────────────────────────────────

    def _warn_once(self, key, message) -> None:
        with self._lock:
            if key in self._logged:
                return
            if len(self._logged) >= 1000:
                self._logged.clear()
            self._logged.add(key)
        logger.warning(message)

    def _commit_cursor(self, entry) -> None:
        cursor = entry.get("_cursor")
        if isinstance(cursor, dict) and "key" in cursor and "value" in cursor:
            self._cursors[cursor["key"]] = cursor["value"]

    FLUSH_SECONDS = FLUSH_SECONDS
    FLUSH_ENTRIES = FLUSH_ENTRIES


def _strip(entry) -> dict:
    return {k: v for k, v in entry.items() if k != "_cursor"}


def _cursors_of(entries) -> dict:
    out = {}
    for entry in entries:
        cursor = entry.get("_cursor")
        if isinstance(cursor, dict) and "key" in cursor:
            out[cursor["key"]] = cursor.get("value")
    return out


def _default_send(config, entries, cursors):
    """The production send: POST the batch and translate ``413`` into a split."""
    response = client.post_log_entries(config, entries, cursors, timeout=SEND_TIMEOUT)
    if response.status_code == 413:
        raise BatchTooLarge("batch over the server's size limit")
    response.raise_for_status()
    return response.json()


def _expand_varlog(patterns) -> list[str]:
    out = []
    for pattern in patterns:
        candidate = (pattern if pattern.startswith("/")
                     else os.path.join(SyslogFileReader.ROOT, pattern))
        for path in sorted(glob.glob(candidate)):
            safe = SyslogFileReader.safe_path(path)
            if safe:
                out.append(safe)
    return out


def _state_inode(state) -> int:
    head, _, _tail = (state or "").partition(":")
    return int(head) if head.isdigit() else 0


def _docker_names() -> list[str]:
    out = run(["docker", "ps", "--format", "{{.Names}}"], SOURCE_TIMEOUT)
    return [line for line in out.splitlines() if line]
