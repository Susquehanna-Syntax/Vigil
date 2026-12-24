"""Log watch rules pushed down to agents (issue #100).

The rules live here; `checkin` hands every enabled `eventlog` rule that
targets a host advertising the `event_watch` feature to it. The agent
re-validates what it is handed (agent/vigil_agent/collector/eventlog.py), so
the delivered list stays inside the same cap and every params dict holds the
shape that validator accepts (apps/alerts/serializers.py produces it).
"""
from vigil import scoping

from .models import LogWatchRule

#: The agent's own cap (`_MAX_RULES` in agent/vigil_agent/collector/eventlog.py).
#: Global and site rules could together outgrow it; the push never does.
MAX_PUSHED_RULES = 20


def has_event_watch(host) -> bool:
    return "event_watch" in set(host.agent_features or [])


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
    """The `log_watch_rules` entry for *host*: enabled eventlog rules that
    target it, newest first, capped at what the agent accepts. Called from
    the check-in view, which already reads this host under the system
    scope; no site filtering here — the rule rows carry their own site_id
    and match the host directly."""
    out = []
    names = set()
    for rule in (LogWatchRule.objects.filter(enabled=True)
                 .order_by("-created_at", "name")):
        if rule.kind != LogWatchRule.Kind.EVENTLOG:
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
