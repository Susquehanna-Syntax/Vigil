"""Which hosts a baseline covers, and the tasks it sends them."""

from __future__ import annotations

import secrets

from apps.hosts.models import Host
from apps.tasks.models import Task

from .models import BaselineResult

FEATURE = "baselines"
ACTION = "baseline_check"
ENFORCE_FEATURE = "baselines_enforce"
APPLY = "baseline_apply"
_ACTIVE_STATES = (Task.State.PENDING, Task.State.DISPATCHED, Task.State.EXECUTING)


def baseline_hosts(baseline, *, capable_only: bool = True):
    """The managed hosts it covers. One that belongs to a site never leaves it."""
    from apps.policies.drift import hosts_of_site, hosts_with_tags, managed_hosts

    hosts = managed_hosts()
    if baseline.site_id:
        hosts = hosts_of_site(hosts, baseline.site_id)
    if baseline.target == baseline.Target.SITE:
        hosts = hosts_of_site(hosts, baseline.target_site)
    elif baseline.target == baseline.Target.TAGS:
        hosts = hosts_with_tags(hosts, baseline.target_tags)
    elif baseline.target == baseline.Target.HOSTS:
        hosts = hosts.filter(pk__in=baseline.target_hosts)
    hosts = hosts.distinct().order_by("hostname")
    if capable_only:
        hosts = [host for host in hosts if FEATURE in (host.agent_features or [])]
    return hosts


def covered_by(baseline, host) -> bool:
    return baseline_hosts(baseline, capable_only=False).filter(pk=host.pk).exists()


def _rule_payload(rule) -> dict:
    return {"id": str(rule.id), "kind": rule.kind,
            "params": rule.params or {}, "os": rule.os}


def _already_queued(baseline, host) -> bool:
    """Avoid a second task when beat or a save fires during an active audit."""
    for task in Task.objects.filter(host=host, action__in=(ACTION, APPLY),
                                    state__in=_ACTIVE_STATES).only("params"):
        if (task.params or {}).get("baseline_id") == str(baseline.id):
            return True
    return False


def dispatch_baseline(baseline, *, user=None, scheduled=False, only=None) -> int:
    """Queue one signed, low-risk ``baseline_check`` per eligible host, or for the
    host *only*. What a *scheduled* one finds is put right if the baseline is to
    fix drift.

    The baseline id is server metadata in the signed params.  The agent ignores
    it; result ingestion uses it to bind reported rule ids to this baseline.
    """
    from .alerts import resolve_departed

    targets = list(baseline_hosts(baseline, capable_only=False)) if baseline.enabled else []
    # Hosts it no longer covers have no say in how much of it is in place.
    BaselineResult.objects.filter(rule__baseline=baseline).exclude(host__in=targets).delete()
    resolve_departed(baseline, targets)
    rules = list(baseline.rules.all().order_by("order", "id"))
    if not rules:
        return 0
    payload = [_rule_payload(rule) for rule in rules]
    dispatched = 0
    for host in targets:
        if only is not None and host.pk != only.pk:
            continue
        if FEATURE not in (host.agent_features or []):
            continue
        if host.mode == Host.Mode.MONITOR or _already_queued(baseline, host):
            continue
        # An allowlist refusal is a host configuration fact, not a reason to
        # send a task that is guaranteed to be rejected.
        from apps.tasks.refusals import refused_actions
        if refused_actions(host, {ACTION}):
            continue
        Task.objects.create(
            host=host, requested_by=user or baseline.created_by,
            step_label=f"Baseline: {baseline.name}"[:120], action=ACTION,
            params={"baseline_id": str(baseline.id), "rules": payload,
                    **({"fix": True} if scheduled and baseline.enforcing else {})},
            risk_level=Task.RiskLevel.LOW, state=Task.State.PENDING,
            ttl_seconds=3600, nonce=secrets.token_hex(32),
        )
        dispatched += 1
    return dispatched


def can_fix(host) -> bool:
    """Whether this host lets a baseline change it. Its own agent.yml decides."""
    return (ENFORCE_FEATURE in (host.agent_features or []) and host.agent_allow_baseline_enforce
            and host.mode != Host.Mode.MONITOR)


def dispatch_fixes(check, rules) -> bool:
    """Send the host of the scheduled *check* a task that puts *rules* right.

    Asked again here, minutes or an hour after the check went out: the baseline
    must still be there to fix things and still cover this host."""
    baseline = rules[0].baseline if rules else None
    if (baseline is None or not (check.params or {}).get("fix") or not baseline.enforcing
            or not can_fix(check.host) or not covered_by(baseline, check.host)):
        return False
    send_fix(baseline, check.host, rules)
    return True


def send_fix(baseline, host, rules) -> None:
    """Have the agent put *rules* right on *host* by itself."""
    from apps.accounts.local import managed_admin_names

    Task.objects.create(
        host=host, requested_by=baseline.created_by,
        step_label=f"Baseline: fix {baseline.name}"[:120], action=APPLY,
        params={"baseline_id": str(baseline.id), "rules": [_rule_payload(rule) for rule in rules],
                "managed_admins": managed_admin_names(host)},
        risk_level=Task.RiskLevel.HIGH, state=Task.State.PENDING,
        ttl_seconds=3600, nonce=secrets.token_hex(32),
    )
