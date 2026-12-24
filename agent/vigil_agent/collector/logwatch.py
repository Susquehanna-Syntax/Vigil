"""Count error lines selected by server-pushed journald/syslog rules.

The server sends a unit, a Python regular expression and a window.  The unit is
used only as a journalctl argument; the expression is compiled and applied here,
never interpolated into a shell command.  Syslog paths are a fixed local list,
so a pushed rule cannot choose a file to read.
"""
import re
import signal
import time
from datetime import datetime, timedelta

from ..procenv import clean_env
from ._common import _point, _warn_once, shutil, subprocess, sys

_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_UNIT_RE = re.compile(r"^[A-Za-z0-9_.@-]+$")
_DEFAULT_WINDOW = 10
_MAX_PATTERN = 200
_MAX_LINES = 10_000
_SYSLOG_BYTES = 4 * 1024 * 1024
_REGEX_TIMEOUT = 1.0
_COMMAND_TIMEOUT = 10
#: All rules together: this runs before every check-in and must not hold it up.
_TOTAL_TIMEOUT = 20

#: Deliberately not configurable through a rule.  The first readable file is
#: used, since syslog and messages commonly contain the same entries.
SYSLOG_PATHS = ("/var/log/syslog", "/var/log/messages")


class _RegexTimeout(Exception):
    pass


def _regex_alarm(signum, frame):
    raise _RegexTimeout()


def _plain_int(value, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def _clean_rule(entry) -> dict | None:
    """Return one normalized logwatch rule, or None for an unsafe entry."""
    if not isinstance(entry, dict) or entry.get("kind") != "logwatch":
        return None
    name = entry.get("name")
    if not (isinstance(name, str) and len(name) <= 60 and _NAME_RE.fullmatch(name)):
        return None
    params = entry.get("params")
    if not isinstance(params, dict):
        return None
    if set(params) - {"unit", "pattern", "window_minutes"}:
        return None
    unit = params.get("unit")
    if unit is not None and not (
            isinstance(unit, str) and _UNIT_RE.fullmatch(unit)):
        return None
    pattern = params.get("pattern")
    if not isinstance(pattern, str) or len(pattern) > _MAX_PATTERN:
        return None
    try:
        re.compile(pattern)
    except (re.error, OverflowError, RecursionError):
        return None
    window = params.get("window_minutes", _DEFAULT_WINDOW)
    if not _plain_int(window, 1, 1440):
        return None
    return {"name": name, "kind": "logwatch", "params": {
        "unit": unit, "pattern": pattern, "window_minutes": window,
    }}


def validate_log_watch_rules(raw) -> list[dict]:
    """Validate only logwatch entries, retaining the shared rule cap/dedupe."""
    from .eventlog import _validate_rules
    return _validate_rules(raw, {"logwatch"})


def _supported_platform() -> bool:
    return sys.platform.startswith("linux") or sys.platform.startswith("freebsd")


def _journal_argv(rule: dict) -> list[str]:
    params = rule["params"]
    # -q: without it an empty window prints "-- No entries --", a line that can match.
    argv = ["journalctl", "--no-pager", "-q", "-o", "cat", "-n", str(_MAX_LINES), "--since",
            f"-{params['window_minutes']}min", "-p", "err"]
    unit = params["unit"]
    if unit:
        if unit.startswith("-"):
            # A leading dash must remain part of the option's value, not become
            # a new journalctl option.  The long --unit=VALUE form is unambiguous.
            argv.append(f"--unit={unit}")
        else:
            argv.extend(["-u", unit])
    return argv


def _syslog_time(line: str, now: datetime) -> datetime | None:
    """When a syslog line was written: "Dec 22 07:01:42" or ISO 8601."""
    try:
        if line[:1].isdigit():
            when = datetime.fromisoformat(line.split(" ", 1)[0])
            return when if when.tzinfo else when.astimezone()
        when = datetime.strptime(f"{now.year} {line[:15]}", "%Y %b %d %H:%M:%S").astimezone()
        # No year in it: a December line read in January is last year's.
        return when.replace(year=now.year - 1) if when > now + timedelta(days=1) else when
    except ValueError:
        return None


def _syslog_lines(unit: str | None, minutes: int) -> list[str] | None:
    """The window's lines from the first readable fixed syslog path, or None.
    Only the end of the file is read: it can be gigabytes, on every check-in."""
    now = datetime.now().astimezone()
    since = now - timedelta(minutes=minutes)
    tag = re.compile(rf"\s{re.escape(unit.removesuffix('.service'))}(\[\d+\])?:") if unit else None
    for path in SYSLOG_PATHS:
        try:
            with open(path, "rb") as stream:
                size = stream.seek(0, 2)
                stream.seek(max(0, size - _SYSLOG_BYTES))
                lines = stream.read(_SYSLOG_BYTES).decode("utf-8", "replace").splitlines()
        except OSError:
            continue
        if size > _SYSLOG_BYTES:
            lines = lines[1:]           # the first one is cut in half
        kept = []
        for line in reversed(lines[-_MAX_LINES:]):
            when = _syslog_time(line, now)
            if when is not None and when < since:
                break
            if when is not None and (tag is None or tag.search(line)):
                kept.append(line)
        return kept
    return None


def _count_matches(pattern, lines) -> int | None:
    """Count matches with a hard alarm deadline on Linux and FreeBSD.

    Python's re engine has no timeout argument.  The collector runs on the main
    thread on the supported platforms; if an alarm cannot be installed, skip the
    rule rather than risk an unbounded match.
    """
    if not (hasattr(signal, "setitimer") and hasattr(signal, "SIGALRM")):
        return None
    previous_handler = None
    previous_timer = None
    try:
        previous_handler = signal.signal(signal.SIGALRM, _regex_alarm)
        previous_timer = signal.setitimer(signal.ITIMER_REAL, _REGEX_TIMEOUT)
    except (AttributeError, OSError, ValueError):
        if previous_handler is not None:
            signal.signal(signal.SIGALRM, previous_handler)
        return None
    try:
        count = 0
        for line in lines:
            # One deadline covers the whole rule, not one alarm per log line.
            if pattern.search(line):
                count += 1
        return count
    except Exception:
        # Includes _RegexTimeout and regex engine recursion/overflow failures.
        return None
    finally:
        try:
            signal.setitimer(signal.ITIMER_REAL, 0)
        finally:
            signal.signal(signal.SIGALRM, previous_handler)
            if previous_timer and previous_timer[0] > 0:
                signal.setitimer(signal.ITIMER_REAL, *previous_timer)


def _count(rule: dict) -> int | None:
    params = rule["params"]
    name = rule["name"]
    try:
        pattern = re.compile(params["pattern"])
    except (re.error, OverflowError, RecursionError) as exc:
        _warn_once(f"logwatch rule {name!r}", exc)
        return None

    try:
        if shutil.which("journalctl") is None:
            lines = _syslog_lines(params["unit"], params["window_minutes"])
            if lines is None:
                return None
        else:
            proc = subprocess.run(
                _journal_argv(rule), capture_output=True, text=True, errors="replace",
                timeout=_COMMAND_TIMEOUT, shell=False, env=clean_env())
            if proc.returncode != 0:
                _warn_once(f"logwatch rule {name!r}",
                           RuntimeError(f"journalctl exited {proc.returncode}"))
                return None
            lines = (proc.stdout or "").splitlines()
    except FileNotFoundError:
        # which() and exec can disagree when PATH changes between the two calls.
        lines = _syslog_lines(params["unit"], params["window_minutes"])
        if lines is None:
            return None
    except (OSError, subprocess.SubprocessError) as exc:
        _warn_once(f"logwatch rule {name!r}", exc)
        return None

    count = _count_matches(pattern, lines)
    if count is None:
        _warn_once(f"logwatch rule {name!r}",
                   RuntimeError("regular expression matching exceeded its time limit"))
        return None
    return count


def collect_log_watch(rules) -> list[dict]:
    """Return one ``logwatch/matches`` point per successfully counted rule."""
    if not _supported_platform():
        return []
    points = []
    stop = time.monotonic() + _TOTAL_TIMEOUT
    for rule in validate_log_watch_rules(rules):
        if time.monotonic() > stop:
            _warn_once("the remaining logwatch rules", RuntimeError("reading the logs took too long"))
            break
        count = _count(rule)
        if count is None:
            continue
        points.append(_point("logwatch", "matches", count, {"rule": rule["name"]}))
    return points
