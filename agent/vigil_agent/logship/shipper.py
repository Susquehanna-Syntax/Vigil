"""The shipper: one thread that reads what the server's rules ask for and
delivers it, off the check-in path, so neither a slow log nor a slow server ever
delays a check-in.

Two positions are kept per source. ``_read`` is how far this process has read;
``_cursors`` is how far the server has taken it, and only that is written down.
So a crash sends a few lines again and loses none.

While the server is away nothing is read at all. The lines wait where they
already are, in the journal and the log files, instead of in our memory.
"""
from __future__ import annotations

import fnmatch
import json
import logging
import re
import sys
import threading
import time

from .. import client
from .sources import (ContainerLogReader, JournaldReader, SyslogFileReader,
                      WindowsEventLogReader, run)

logger = logging.getLogger("vigil.logship")

#: Seconds between passes, and between reads of the sources that start a process
#: for every channel or container.
PASS_SECONDS = 5.0
SLOW_SOURCE_SECONDS = {"eventlog": 30.0, "container": 15.0}
#: The server's per-request ceilings (apps.logs.views), the second one less the
#: room the cursors and the rest of the body take.
MAX_REQUEST_ENTRIES = 2000
MAX_REQUEST_BYTES = 2 * 1024 * 1024 - 256 * 1024
#: Wait after a failed delivery: 5 s, doubling to 5 minutes.
BACKOFF_BASE = 5.0
BACKOFF_MAX = 300.0
#: How long one journalctl, docker or powershell may run, and one delivery.
SOURCE_TIMEOUT = 15.0
SEND_TIMEOUT = 30
#: The most lines one pass keeps, whatever the rules allow.
MAX_BUFFER = 20000
#: How often to note the position when every line read was one not to send.
IDLE_SAVE_SECONDS = 60.0
#: An exclude pattern sees this much of a line. One that takes longer than
#: SLOW_MATCH seconds sees half as much from then on: matching cannot be
#: interrupted, and the rest of the agent waits while it runs.
EXCLUDE_WINDOW = 512
EXCLUDE_WINDOW_MIN = 64
SLOW_MATCH = 0.05


class BatchTooLarge(Exception):
    """The server answered ``413``: split this batch."""


def batch(entries, max_entries=MAX_REQUEST_ENTRIES, max_bytes=MAX_REQUEST_BYTES) -> list[list]:
    """*entries* in order, in groups that each fit one request. An entry larger
    than a whole request stands alone: the server decides about that one."""
    out: list[list] = []
    size = 0
    for entry in entries:
        item = len(json.dumps(_strip(entry))) + 2  # as requests writes it, with its comma
        if not out or len(out[-1]) >= max_entries or size + item > max_bytes:
            out.append([])
            size = 2
        out[-1].append(entry)
        size += item
    return out


class RuleSet:
    """The ``log_ship`` check-in payload.

    A line ships when any one rule admits it: source, stream, severity and
    excludes of one rule are read together, never across rules. Volume is the
    exception: ``max_lines_per_minute`` holds for the host as a whole."""

    def __init__(self, payload=None):
        payload = payload if isinstance(payload, dict) else {}
        rules = payload.get("rules")
        self.rules = [self._compile(rule) for rule in rules if isinstance(rule, dict)] \
            if isinstance(rules, list) else []
        self.max_lines_per_minute = max(0, _int(payload.get("max_lines_per_minute"), 600))

    @staticmethod
    def _compile(rule) -> dict:
        excludes = []
        for pattern in _strings(rule.get("exclude_patterns")):
            try:
                excludes.append([re.compile(pattern), EXCLUDE_WINDOW])
            except (re.error, OverflowError, RecursionError):
                logger.warning("ignoring a log exclude pattern that does not compile")
        return {"sources": _strings(rule.get("sources")), "streams": _strings(rule.get("streams")),
                "min_severity": _int(rule.get("min_severity"), 7), "excludes": excludes}

    @staticmethod
    def _excluded(exclude, message) -> bool:
        pattern, window = exclude
        began = time.perf_counter()
        hit = pattern.search(message[:window]) is not None
        if time.perf_counter() - began > SLOW_MATCH:
            exclude[1] = max(EXCLUDE_WINDOW_MIN, window // 2)
        return hit

    def ships(self, source, stream, severity, message) -> bool:
        for rule in self.rules:
            if rule["sources"] and source not in rule["sources"]:
                continue
            if rule["streams"] and not any(fnmatch.fnmatch(stream, p) for p in rule["streams"]):
                continue
            if severity > rule["min_severity"]:
                continue
            if not any(self._excluded(exclude, message) for exclude in rule["excludes"]):
                return True
        return False

    def streams_of(self, source) -> tuple[bool, bool, list[str]]:
        """What the rules want of *source*: whether anything, whether all of it
        because a rule names it without naming streams, and the named streams."""
        rules = [r for r in self.rules if not r["sources"] or source in r["sources"]]
        patterns = [p for r in rules for p in r["streams"]]
        return bool(rules), any(not r["streams"] for r in rules), patterns

    def names(self, source) -> bool:
        """Does a rule ask for *source* by name, and for all of it?"""
        return any(source in r["sources"] and not r["streams"] for r in self.rules)


class RateCap:
    """The host's allowance per minute, as the server counts it too."""

    def __init__(self, limit: int):
        self.limit = limit
        self._window_start = None
        self._used = 0

    def allow(self, requested: int, now: float) -> int:
        if self._window_start is None or now - self._window_start >= 60.0:
            self._window_start = now
            self._used = 0
        allowed = max(0, min(requested, self.limit - self._used))
        self._used += allowed
        return allowed


class Shipper:
    def __init__(self, config, *, store, send=None, collect=None, clock=time.monotonic):
        self._config = config
        self.store = store
        self._send = send or _default_send
        self._collect = collect or self._collect_sources
        self._clock = clock
        # Guards only what the check-in thread hands over, and only for a moment:
        # nothing is read, matched or sent while it is held.
        self._lock = threading.Lock()
        self.rules = RuleSet()
        self._payload: dict | None = None
        self._cursors: dict[str, str] = store.load()
        self._read: dict[str, str] = {}
        self._pending: list[dict] = []
        self._rate = RateCap(self.rules.max_lines_per_minute)
        self._source_read_at: dict[str, float] = {}
        self._running: set[str] = set()
        self._saved_at: float | None = None
        self.backoff = 0.0
        self._retry_at: float | None = None
        self._warned: set = set()

    # ── what the check-in hands us ───────────────────────────────────────

    def learn(self, response, verify_key=None, pq_key=None) -> None:
        """Adopt the rules and, for a source we know nothing of, the position
        the server last took: that is how a reinstalled agent picks up where it
        left off. Ours are newer for every other source.

        The rules are not signed. They can only choose among four fixed sources
        and files under ``/var/log``, and ``log_ship: false`` here outranks
        them."""
        if not isinstance(response, dict):
            return
        payload, cursors = response.get("log_ship"), response.get("log_cursors")
        rules = None
        if isinstance(payload, dict) and payload != self._payload:
            rules = RuleSet(payload)  # kept while unchanged, with what it learned
            self._payload = payload
        with self._lock:
            if rules is not None:
                self.rules = rules
            for key, value in cursors.items() if isinstance(cursors, dict) else ():
                if isinstance(key, str) and isinstance(value, str):
                    self._cursors.setdefault(key, value)

    def current_cursors(self) -> dict:
        with self._lock:
            return dict(self._cursors)

    def position(self, key) -> str | None:
        """Where to read *key* from next."""
        if key in self._read:
            return self._read[key]
        with self._lock:
            return self._cursors.get(key)

    def advance(self, key, value) -> None:
        """Note that *key* was read up to *value*."""
        if value is not None:
            self._read[key] = value

    def _forget(self, key) -> None:
        self._read.pop(key, None)
        with self._lock:
            self._cursors.pop(key, None)

    # ── the loop ─────────────────────────────────────────────────────────

    def run_once(self, now=None) -> None:
        """Deliver what is waiting; once nothing is, read more and deliver it."""
        now = self._clock() if now is None else now
        if self._retry_at is not None and now < self._retry_at:
            return
        if not self._deliver(now):
            return
        with self._lock:
            rules = self.rules
        if not rules.rules:
            return
        self._pending = self._select(rules, self._collect(rules, now), now)
        if self._deliver(now):
            self._settle(now)

    def _select(self, rules, entries, now) -> list[dict]:
        """The entries to send. Over the allowance the least severe go first."""
        matched = [e for e in entries
                   if rules.ships(e["source"], e["stream"], e["severity"], e["message"])]
        self._rate.limit = rules.max_lines_per_minute
        allowed = min(MAX_BUFFER, self._rate.allow(len(matched), now))
        if allowed < len(matched):
            self._warn_once("rate", "More log lines match than the rules allow in a minute; "
                                    "the least severe are not sent")
            # The positions of the most severe lines (0 is the worst), so that those kept
            # stay in the order they were logged.
            keep = set(sorted(range(len(matched)), key=lambda i: matched[i]["severity"])[:allowed])
            matched = [e for i, e in enumerate(matched) if i in keep]
        return matched

    def _deliver(self, now) -> bool:
        """Send everything pending. False when the server did not take it."""
        while self._pending:
            group = batch(self._pending[:MAX_REQUEST_ENTRIES])[0]
            if not self._send_group(group, now):
                return False
        return True

    def _send_group(self, group, now) -> bool:
        """Send the first entries of ``_pending``, in halves if need be."""
        cursors = _cursors_of(group)
        with self._lock:
            known = {**self._cursors, **cursors}
        try:
            self._send(self._config, [_strip(entry) for entry in group], known)
        except BatchTooLarge:
            if len(group) > 1:
                middle = len(group) // 2
                return self._send_group(group[:middle], now) and self._send_group(group[middle:], now)
            self._warn_once("size", "The server refused a log line as too large; it is not sent")
        except Exception as exc:  # noqa: BLE001 - an unreachable server is expected
            self.backoff = min(BACKOFF_MAX, self.backoff * 2) or BACKOFF_BASE
            self._retry_at = now + self.backoff
            self._warn_once(("send", type(exc).__name__),
                            f"Log lines could not be delivered ({type(exc).__name__}); "
                            "they stay on this host until they can")
            return False
        del self._pending[:len(group)]
        self.backoff = 0.0
        self._retry_at = None
        with self._lock:
            self._cursors.update(cursors)
        if cursors:
            self._save(now)
        return True

    def _settle(self, now) -> None:
        """Everything read is delivered or was not to be sent, so the place read
        up to is the place to start from after a restart."""
        with self._lock:
            changed = any(self._cursors.get(k) != v for k, v in self._read.items())
            self._cursors.update(self._read)
        if changed and (self._saved_at is None or now - self._saved_at >= IDLE_SAVE_SECONDS):
            self._save(now)

    def _save(self, now) -> None:
        self._saved_at = now
        try:
            self.store.save(self.current_cursors())
        except OSError:
            self._warn_once("save", "The log positions could not be saved; after a restart "
                                    "some lines are sent again")

    def start(self, should_stop) -> None:
        """Ship on a daemon thread until should_stop() is true."""
        threading.Thread(target=self._loop, args=(should_stop,),
                         name="vigil-logship", daemon=True).start()

    def _loop(self, should_stop) -> None:
        while not should_stop():
            try:
                self.run_once()
            except Exception:  # noqa: BLE001 - the thread must survive any pass
                logger.exception("log ship pass failed")
            for _ in range(int(PASS_SECONDS / 0.5)):
                if should_stop():
                    return
                time.sleep(0.5)

    # ── reading ──────────────────────────────────────────────────────────

    def _collect_sources(self, rules, now) -> list[dict]:
        """New lines of every source the rules want. A source that fails keeps
        none of the others from being read, nor loses what it had read: each
        collector moves a position only after handing over the lines before it."""
        entries: list[dict] = []
        for source, collect in (("journald", self._collect_journald),
                                ("syslog", self._collect_syslog),
                                ("eventlog", self._collect_eventlog),
                                ("container", self._collect_containers)):
            wanted, everything, patterns = rules.streams_of(source)
            every = SLOW_SOURCE_SECONDS.get(source, 0.0)
            last = self._source_read_at.get(source)
            if not wanted or (last is not None and now - last < every):
                continue
            self._source_read_at[source] = now
            try:
                entries.extend(collect(rules, everything, patterns))
            except Exception:  # noqa: BLE001
                self._warn_once(("source", source), f"Reading {source} logs failed")
                logger.debug("reading %s logs failed", source, exc_info=True)
        return entries

    def _collect_journald(self, rules, everything, patterns):
        position = self.position("journald")
        text = run(JournaldReader.build_command(position), SOURCE_TIMEOUT)
        if text is None and position:
            # A cursor the journal refuses would be refused every time.
            self._forget("journald")
        entries, cursor = JournaldReader.parse(text or "")
        yield from entries
        self.advance("journald", cursor)

    def _collect_syslog(self, rules, everything, patterns):
        if sys.platform == "win32":
            return
        # The system's own log files repeat the journal where there is one, so
        # there they are read only for a rule that asks for this source by name.
        defaults = rules.names("syslog") or (everything and not JournaldReader.available())
        for path in SyslogFileReader.files(patterns, defaults):
            key = f"syslog:{path}"
            lines, after = SyslogFileReader.read(path, self.position(key))
            for line, state in lines:
                if line.strip():
                    yield {**SyslogFileReader.parse(path, line),
                           "_cursor": {"key": key, "value": state}}
            self.advance(key, after)

    def _collect_eventlog(self, rules, everything, patterns):
        if sys.platform != "win32":
            return
        for channel in WindowsEventLogReader.channels(
                getattr(self._config, "allow_security_log", False) is True):
            if everything or _any_match(channel, patterns):
                key = f"eventlog:{channel}"
                argv = WindowsEventLogReader.build_command(channel, self.position(key))
                entries, floor = WindowsEventLogReader.parse(channel, run(argv, SOURCE_TIMEOUT) or "")
                yield from entries
                self.advance(key, floor)

    def _collect_containers(self, rules, everything, patterns):
        listed = run(ContainerLogReader.LIST, SOURCE_TIMEOUT)
        if not listed:
            return
        running, stopped = ContainerLogReader.parse_list(listed)
        # A container that stopped since the last read still has its last words.
        names = running + [name for name in stopped if name in self._running]
        self._running = set(running)
        for name in names:
            if everything or _any_match(name, patterns):
                key = f"container:{name}"
                since = self.position(key)
                text = run(ContainerLogReader.build_command(name, since), SOURCE_TIMEOUT,
                           merge_stderr=True)
                entries, last = ContainerLogReader.parse(name, text or "", since)
                yield from entries
                self.advance(key, last)
        for key in set(self.current_cursors()) | set(self._read):
            if key.startswith("container:") and key[len("container:"):] not in {*running, *stopped}:
                self._forget(key)

    def _warn_once(self, key, message) -> None:
        if key not in self._warned:
            self._warned.add(key)
            logger.warning(message)


def _int(value, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _strings(value) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _any_match(name, patterns) -> bool:
    return any(fnmatch.fnmatch(name, pattern) for pattern in patterns)


def _strip(entry) -> dict:
    return {k: v for k, v in entry.items() if k != "_cursor"}


def _cursors_of(entries) -> dict[str, str]:
    return {e["_cursor"]["key"]: e["_cursor"]["value"] for e in entries if "_cursor" in e}


def _default_send(config, entries, cursors) -> None:
    response = client.post_log_entries(config, entries, cursors, timeout=SEND_TIMEOUT)
    if response.status_code == 413:
        raise BatchTooLarge
    response.raise_for_status()
