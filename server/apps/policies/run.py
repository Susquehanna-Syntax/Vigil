"""Run a policy: dispatch its compiled task to the hosts that have drifted.

Compliant hosts get nothing — not a task that would report "no change", but
no task at all. With a wave ladder the run is an ordinary staged rollout
restricted to the drifted hosts; without one every drifted host gets the task
at once, and those tasks expire when the window closes so nothing starts
after it.
"""

from __future__ import annotations

import logging
import secrets
from datetime import timedelta

from django.db import transaction
from django.utils.timezone import now

from apps.tasks.models import Task, TaskRun

from .compile import compile_policy, window_close
from .drift import policy_drift

logger = logging.getLogger("vigil.policies")


def window_end(policy, started=None):
    """When a direct run's tasks stop being dispatchable: *started* (now, when it
    has none) plus the policy's hours. Beat fires a scheduled policy as its
    window opens, and an immediate run means to start now."""
    return (started or now()) + timedelta(hours=policy.window_hours)


def dispatch_to_hosts(policy, definition, hosts, *, user, started=None,
                      schedule: dict | None = None,
                      expires_at_window_close: bool = False) -> TaskRun | None:
    """One signed task per host, grouped under a run, expiring at window end.

    A *schedule* is the policy's window as a checkin gate: an approved change
    carries one so its tasks wait for the window to open instead of going out on
    the next check-in. Tasks gated that way have to outlive the wait, which is
    what *expires_at_window_close* says — see ``compile.window_close``. A policy
    whose cron says no window has neither: it dispatches as it always did.
    """
    from apps.tasks.dispatch import resolve_task_spec, task_params, task_schedule

    if not hosts:
        return None
    from apps.playbooks.expansion import including_from
    from vigil.scoping import owning_site_id
    with including_from(owning_site_id(policy)):
        spec = resolve_task_spec(definition, user=user)
    params, risk, expires_at = task_params(spec)
    sched = task_schedule(spec)
    if schedule:
        # The policy's own window wins over the one in the task definition.
        sched["schedule"] = schedule
    closes = (window_close(policy, started) if expires_at_window_close
              else window_end(policy, started)) or window_end(policy, started)
    expires_at = min(expires_at, closes) if expires_at else closes
    with transaction.atomic():
        run = TaskRun.objects.create(
            source=TaskRun.Source.POLICY,
            definition=definition,
            name_snapshot=definition.name,
            requested_by=user,
            host_count=len(hosts),
            step_count=len(params["steps"]),
            state=TaskRun.State.RUNNING,
        )
        for host in hosts:
            Task.objects.create(
                host=host, run=run, requested_by=user, step_order=0,
                step_label=definition.name, action="_script", params=params,
                risk_level=risk, state=Task.State.PENDING, expires_at=expires_at,
                nonce=secrets.token_hex(32),
                **sched,
            )
    return run


def high_risk_refusal(policy, definition) -> str | None:
    """Why a high-risk policy task may not go out, or None when it may.

    A reboot step makes the compiled task high risk; like an automation, the
    policy must have been opted in (with a TOTP code) before it runs one
    unattended.
    """
    if definition.risk_level == "high" and not policy.allow_high_risk:
        logger.warning("policy %s wants to reboot hosts but allow_high_risk is "
                       "off — refusing to dispatch", policy.name)
        return ("this policy reboots hosts, which is high risk — allow high-risk "
                "steps in its settings (asks for a TOTP code) or set reboot to never")
    return None


def _site_scope(policy):
    """The policy's site id for its rollout, None when it is global (no site
    or the global site)."""
    from vigil.scoping import _sites_models

    if not policy.site_id:
        return None
    mods = _sites_models()
    if mods is None:
        return None
    is_global = mods.Site.objects.filter(pk=policy.site_id, is_global=True).exists()
    return None if is_global else policy.site_id


def run_policy(policy, *, user=None, narrow_to=None) -> dict:
    """Compile, find the drifted hosts, and dispatch (or queue for approval).

    *narrow_to* is a person running it by hand: only hosts they may run tasks
    on are touched (decisions-06 item 4), so a site admin running a global
    policy reaches their own site's hosts. When none of the drifted hosts is
    theirs the result carries ``unreachable`` rather than doing nothing quietly.

    Returns ``{"dispatched": n, "mode": ..., "run_id" | "rollout_id"}``.
    """
    from apps.hosts.models import Host

    definition = compile_policy(policy)
    drift = policy_drift(policy)
    if narrow_to is not None and drift["hosts"]:
        from apps.tasks.authz import runnable
        drifted = Host.objects.unscoped(
            reason="policy run: narrowing is by run permission, checked per host below"
        ).filter(pk__in=[row["host_id"] for row in drift["hosts"]])
        mine = {str(h.pk) for h in runnable(narrow_to, drifted)}
        drift["hosts"] = [row for row in drift["hosts"] if str(row["host_id"]) in mine]
        if not drift["hosts"]:
            return {"dispatched": 0, "mode": "none", "compliant": drift["compliant"],
                    "unknown": len(drift["unknown"]), "unreachable": True}
    host_ids = [row["host_id"] for row in drift["hosts"]]
    result = {"dispatched": 0, "mode": "none", "compliant": drift["compliant"],
              "unknown": len(drift["unknown"])}
    if definition is None or not host_ids:
        return result
    if refused := high_risk_refusal(policy, definition):
        result.update(error=refused)
        return result

    if policy.approval_mode == policy.ApprovalMode.APPROVE:
        from .approval import queue_changes
        result.update(mode="approval", queued=queue_changes(policy, drift["hosts"]))
        return result

    if policy.wave_group_tag:
        from apps.tasks.rollout import start_rollout
        try:
            rollout = start_rollout(definition, user=user,
                                    wave_group_tag=policy.wave_group_tag,
                                    host_ids=host_ids, site_id=_site_scope(policy))
        except ValueError as exc:
            logger.warning("policy %s: rollout refused: %s", policy.name, exc)
            result.update(mode="rollout", error=str(exc))
            return result
        result.update(mode="rollout", dispatched=len(host_ids),
                      rollout_id=str(rollout.pk))
        return result

    hosts = list(Host.objects.filter(pk__in=host_ids).order_by("hostname"))
    run = dispatch_to_hosts(policy, definition, hosts, user=user)
    result.update(mode="direct", dispatched=len(hosts),
                  run_id=str(run.pk) if run else None)
    return result
