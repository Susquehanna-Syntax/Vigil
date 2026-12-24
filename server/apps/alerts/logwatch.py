"""Log watch rules pushed down to agents (issue #100).

Each kind has its own feature gate: Windows Event Log rules go only to
``event_watch`` hosts, and journald/syslog rules only to ``log_watch`` hosts.
The agent re-validates what it is handed, so the delivered list stays inside
the same cap and every params dict holds the shape that validator accepts.
"""
from vigil import scoping

from .models import LogWatchRule

#: The agent's own cap (`_MAX_RULES` in agent/vigil_agent/collector/eventlog.py).
#: Global and site rules could together outgrow it; the push never does.
MAX_PUSHED_RULES = 20


_KIND_FEATURES = {
    LogWatchRule.Kind.EVENTLOG: "event_watch",
    LogWatchRule.Kind.LOGWATCH: "log_watch",
}


def has_event_watch(host) -> bool:
    return "event_watch" in set(host.agent_features or [])


def has_log_watch(host) -> bool:
    return "log_watch" in set(host.agent_features or [])


def feature_for_kind(kind):
    return _KIND_FEATURES.get(kind)


def has_rule_feature(host, kind) -> bool:
    feature = feature_for_kind(kind)
    return feature is not None and feature in set(host.agent_features or [])


def matches_host(rule, host) -> bool:
    """Does *rule* target *host*? Tags match whole values, never substrings
    ("web" must not match "webserver"), as in maintenance.covers()."""
    if rule.site_id is not None and scoping.site_id_of(host) != rule.site_id:
        return False
    tags = [str(t) for t in (rule.target_tags or [])]
    if not tags:
        return True
    names = {str(t).lower() for t in (host.tags or [])}
    return any(str(t).lower() in names for t in tags)


def rules_for_host(host) -> list[dict]:
    """The enabled rules for *host*, newest first, capped for the agent.

    A rule is included only when the host advertises the feature required by
    its kind.  Site and tag targeting are applied independently of that gate.
    """
    out = []
    names = set()
    for rule in (LogWatchRule.objects.filter(enabled=True)
                 .order_by("-created_at", "name")):
        if not has_rule_feature(host, rule.kind):
            continue
        if not matches_host(rule, host):
            continue
        # The agent reports one series per name; the API keeps names unique,
        # and this keeps a row written some other way from doubling one.
        if rule.name.casefold() in names:
            continue
        names.add(rule.name.casefold())
        out.append({"name": rule.name, "kind": rule.kind,
                    "params": dict(rule.params or {})})
        if len(out) >= MAX_PUSHED_RULES:
            break
    return out
