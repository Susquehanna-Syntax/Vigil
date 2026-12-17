"""Evaluating ship rules: what a host gets at check-in, what it may deliver."""
import fnmatch

from .models import LogShipRule

SHIP_FEATURE = "log_ship"
#: Ship cap advertised when the agent has the feature but nothing matches it.
DEFAULT_MAX_LINES_PER_MINUTE = LogShipRule._meta.get_field(
    "max_lines_per_minute").get_default()


def matching_rules(host) -> list[LogShipRule]:
    """Enabled rules aimed at *host*. A site's own rules steer only its
    site's hosts (matches() weighs the sites); a global rule steers the
    instance. So reads here run unscoped: the ship decision belongs to no
    operator session."""
    return [rule for rule in LogShipRule.objects.unscoped(
                reason="agent API: the ship decision spans every site's rules")
            .filter(enabled=True)
            if rule.matches(host)]


def ship_payload(host) -> dict:
    """The ``log_ship`` check-in key: the rules for this host, one entry each.

    The agent ships a line when any one entry admits it: source, stream,
    severity and excludes are read together, never across entries, so one
    rule's excludes cannot silence another and one rule's wildcard cannot
    widen it. An empty list of rules means ship nothing; an empty list inside
    an entry means no limit on that. Volume is the exception: the smallest
    cap wins, for the host as a whole."""
    rules = matching_rules(host)
    return {
        "rules": [{
            "sources": sorted(rule.sources or []),
            "streams": sorted(rule.streams or []),
            "min_severity": rule.min_severity,
            "exclude_patterns": list(rule.exclude_patterns or []),
        } for rule in rules],
        "max_lines_per_minute": min((rule.max_lines_per_minute for rule in rules),
                                    default=DEFAULT_MAX_LINES_PER_MINUTE),
    }


def admits(rule: LogShipRule, source: str, stream: str, severity: int) -> bool:
    """Does this single rule accept the entry?"""
    if rule.sources and source not in rule.sources:
        return False
    if rule.streams and not any(fnmatch.fnmatch(stream, pat)
                                for pat in rule.streams):
        return False
    return severity <= rule.min_severity


def permits(rules, source: str, stream: str, severity: int) -> bool:
    """May an entry from *source*/*stream* be stored at all?

    With no rules, nothing ships, and a source or stream no rule names is
    dropped. Exclude patterns are the agent's to apply: they save it the
    sending, and running them here would let one line hold up the server.
    """
    return any(admits(rule, source, stream, severity) for rule in rules)


def cursor_payload(host) -> dict:
    """The ``log_cursors`` check-in key: the host's own resume points."""
    cursors = host.log_cursors or {}
    return cursors if isinstance(cursors, dict) else {}
