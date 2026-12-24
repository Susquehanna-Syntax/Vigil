"""Windows Event Log counts for rules pushed from the server (issue #100).

One PowerShell call per rule through a fixed command line: every value of a
rule is validated with the server's own regexes first and reaches the process
only in its environment, so nothing the server sent is ever part of the
script PowerShell runs. A rule that counts nothing because the call failed is silence
plus one log line, never a zero — absence and zero mean different things to
the alert rules reading this metric.

Reading the Security log is the host operator's decision alone: the local
agent.yml must set ``allow_security_log: true`` (the monitor-mode service
account cannot read that log; see docs/AGENT-PRIVILEGES.md).
"""

import base64
import os
import re

from ._common import _point, _warn_once, logger, subprocess, sys

_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_CHANNEL_RE = re.compile(r"^[A-Za-z0-9 _./-]{1,120}$")
_KNOWN_LOGS = ("System", "Application", "Security")
_MAX_RULES = 20
_DEFAULT_LEVELS = [1, 2]
_DEFAULT_WINDOW = 60

# The rule's values reach PowerShell only as environment variables, read back
# with $env: as plain strings. powershell.exe joins everything after -Command
# into the script it runs, so a value placed on the command line would be
# code; here the command line is fixed and the script is sent encoded.
_COUNT_SCRIPT = (
    "$h = @{LogName = $env:VIGIL_EL_LOG;"
    " Level = @($env:VIGIL_EL_LEVELS -split ',' | ForEach-Object { [int]$_ });"
    " StartTime = (Get-Date).AddMinutes(-[int]$env:VIGIL_EL_MINUTES) };"
    " if ($env:VIGIL_EL_IDS) { $h.Id = @($env:VIGIL_EL_IDS -split ',' | ForEach-Object { [int]$_ }) };"
    " if ($env:VIGIL_EL_PROVIDER) { $h.ProviderName = $env:VIGIL_EL_PROVIDER };"
    " (Get-WinEvent -FilterHashtable $h -ErrorAction SilentlyContinue"
    " | Measure-Object).Count"
)
_ARGV = ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand",
         base64.b64encode(_COUNT_SCRIPT.encode("utf-16-le")).decode("ascii")]
#: An event provider's name: what Windows itself uses, letters to slashes.
_PROVIDER_RE = re.compile(r"^[A-Za-z0-9 _.()/-]{1,120}$")


def canonical_log(log):
    """The log's own name, or None. Windows names logs case-insensitively and
    ignores the spaces around one, so "security " is the Security log and must
    meet the same gate; a known log always comes back spelled as Windows does."""
    if not isinstance(log, str):
        return None
    log = log.strip()
    for known in _KNOWN_LOGS:
        if log.casefold() == known.casefold():
            return known
    return log if _CHANNEL_RE.fullmatch(log) else None


def _windows() -> bool:
    return sys.platform == "win32"


def _plain_int(value, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def _clean_rule(entry) -> dict | None:
    """One pushed rule entry, or None when it must not reach the collector."""
    if not isinstance(entry, dict) or entry.get("kind") != "eventlog":
        return None
    name = entry.get("name")
    if not (isinstance(name, str) and len(name) <= 60 and _NAME_RE.fullmatch(name)):
        return None
    params = entry.get("params")
    if not isinstance(params, dict):
        return None
    log = canonical_log(params.get("log"))
    if log is None:
        return None
    levels = params.get("levels", _DEFAULT_LEVELS)
    if not (isinstance(levels, list) and levels
            and all(_plain_int(v, 1, 5) for v in levels)):
        return None
    event_ids = params.get("event_ids")
    if event_ids is not None and not (
            isinstance(event_ids, list)
            and all(_plain_int(v, 1, 2**31 - 1) for v in event_ids)):
        return None
    provider = params.get("provider")
    if provider is not None and not (isinstance(provider, str) and _PROVIDER_RE.fullmatch(provider)):
        return None
    window = params.get("window_minutes", _DEFAULT_WINDOW)
    if not _plain_int(window, 1, 1440):
        return None
    return {"name": name, "kind": "eventlog",
            "params": {"log": log, "levels": list(levels), "event_ids": event_ids,
                       "provider": provider, "window_minutes": window}}


def _validate_rules(raw, kinds: set[str]) -> list[dict]:
    """Validate the requested kinds with one shared cap and name dedupe."""
    kept = []
    names = set()
    for entry in raw or []:
        kind = entry.get("kind") if isinstance(entry, dict) else None
        # A kind-specific collector must not let the other collector's rules
        # consume its cap.  Invalid entries still go through the normal warning.
        if kind in ("eventlog", "logwatch") and kind not in kinds:
            continue
        if kind == "logwatch":
            from .logwatch import _clean_rule as clean_logwatch
            rule = clean_logwatch(entry)
        else:
            rule = _clean_rule(entry)
        if rule is None:
            name = entry.get("name") if isinstance(entry, dict) else entry
            logger.warning("Ignoring invalid log watch rule %r", name)
            continue
        # One count per name: a second rule with it would report into the
        # first one's series, and the alert reading it.
        if rule["name"].casefold() in names:
            logger.warning("Ignoring log watch rule %r: the name is already used",
                           rule["name"])
            continue
        names.add(rule["name"].casefold())
        if len(kept) >= _MAX_RULES:
            logger.warning("Ignoring log watch rule %r: %d rules is the cap",
                           rule["name"], _MAX_RULES)
            continue
        kept.append(rule)
    return kept


def validate_log_watch_rules(raw) -> list[dict]:
    """Validate both kinds of server-pushed rule for the check-in response.

    Each collector applies the same second pass to its own kind before use.
    """
    return _validate_rules(raw, {"eventlog", "logwatch"})


def _count(rule: dict) -> int | None:
    params = rule["params"]
    env = {**os.environ,
           "VIGIL_EL_LOG": params["log"],
           "VIGIL_EL_LEVELS": ",".join(str(level) for level in params["levels"]),
           "VIGIL_EL_IDS": ",".join(str(event_id) for event_id in params["event_ids"] or []),
           "VIGIL_EL_PROVIDER": params["provider"] or "",
           "VIGIL_EL_MINUTES": str(params["window_minutes"])}
    name = rule["name"]
    try:
        proc = subprocess.run(_ARGV, capture_output=True, text=True,
                              timeout=30, shell=False, env=env)
    except Exception as exc:
        _warn_once(f"eventlog rule {name!r}", exc)
        return None
    if proc.returncode != 0:
        _warn_once(f"eventlog rule {name!r}",
                   RuntimeError((proc.stderr or "").strip() or f"exit {proc.returncode}"))
        return None
    try:
        return int((proc.stdout or "").strip())
    except ValueError as exc:
        _warn_once(f"eventlog rule {name!r}", exc)
        return None


def collect_event_log(rules, allow_security_log: bool = False) -> list[dict]:
    """One ``eventlog/count`` point per enabled rule, labelled with the rule
    name. Security-log rules are skipped until the operator opts in locally."""
    if not _windows():
        return []
    points = []
    event_rules = [entry for entry in rules or []
                   if isinstance(entry, dict) and entry.get("kind") == "eventlog"]
    for rule in validate_log_watch_rules(event_rules):
        if canonical_log(rule["params"]["log"]) == "Security" and not allow_security_log:
            _warn_once(f"eventlog rule {rule['name']!r} reading the Security log "
                       "(allow_security_log: true in agent.yml is required)",
                       RuntimeError("the local configuration forbids it"))
            continue
        count = _count(rule)
        if count is None:
            continue
        points.append(_point("eventlog", "count", count, {"rule": rule["name"]}))
    return points
