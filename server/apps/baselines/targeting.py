"""Host selection and read-only task dispatch for configuration baselines."""

from __future__ import annotations

import secrets

from apps.hosts.models import Host
from apps.tasks.models import Task

from .models import BaselineResult

FEATURE = "baselines"
ACTION = "baseline_check"
_ACTIVE_STATES = (Task.State.PENDING, Task.State.DISPATCHED, Task.State.EXECUTING)


def baseline_hosts(baseline, *, capable_only: bool = True):
    """Managed hosts selected by the same tag/site rules as update policies."""
    from apps.policies.drift import policy_hosts

    hosts = policy_hosts(baseline)
    if capable_only:
        hosts = [host for host in hosts if FEATURE in (host.agent_features or [])]
    return hosts


def _rule_payload(rule) -> dict:
    return {"id": str(rule.id), "kind": rule.kind,
            "params": rule.params or {}, "os": rule.os}


def _already_queued(baseline, host) -> bool:
    """Avoid a second task when beat or a save fires during an active audit."""
    for task in Task.objects.filter(host=host, action=ACTION,
                                    state__in=_ACTIVE_STATES).only("params"):
        if (task.params or {}).get("baseline_id") == str(baseline.id):
            return True
    return False


def dispatch_baseline(baseline, *, user=None) -> int:
    """Queue one signed, low-risk ``baseline_check`` per eligible host.

    The baseline id is server metadata in the signed params.  The agent ignores
    it; result ingestion uses it to bind reported rule ids to this baseline.
    """
    if not baseline.enabled:
        return 0
    rules = list(baseline.rules.all().order_by("order", "id"))
    if not rules:
        return 0
    targets = list(baseline_hosts(baseline, capable_only=False))
    # Hosts it no longer covers have no say in how much of it is in place.
    BaselineResult.objects.filter(rule__baseline=baseline).exclude(host__in=targets).delete()
    payload = [_rule_payload(rule) for rule in rules]
    dispatched = 0
    for host in targets:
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
            params={"baseline_id": str(baseline.id), "rules": payload},
            risk_level=Task.RiskLevel.LOW, state=Task.State.PENDING,
            ttl_seconds=3600, nonce=secrets.token_hex(32),
        )
        dispatched += 1
    return dispatched
