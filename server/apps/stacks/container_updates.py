"""Windowed container auto-update (upd.1).

``alerts.check_docker_image_updates`` knows which containers run outdated
images; this turns that knowledge into action, but only while a policy's
maintenance window is open, only ``max_parallel`` containers at a time, and
only for agents that advertise the ``container_update`` feature. Each update
is an ordinary signed ``_script`` task whose one step is ``container_update``
— the agent pulls, recreates, health-waits and rolls itself back when the new
build is unhealthy; this module records the outcome and settles the alert.
"""

from __future__ import annotations

import fnmatch
import logging
import secrets
from datetime import datetime, timedelta

from django.utils.timezone import now

from apps.hosts.models import Host
from vigil.locks import advisory_lock

from .models import ContainerUpdatePolicy, ContainerUpdateRun

logger = logging.getLogger(__name__)

#: The feature string an agent must advertise for us to dispatch to it.
FEATURE = "container_update"

#: The alerts check_docker_image_updates() manages (apps/alerts/tasks.py).
OUTDATED_RULE_NAME = "Docker: Outdated Image"

#: Our own sentinel rule: a rolled-back update is a problem the old
#: outdated-image alert cannot express (the image is current-by-policy again,
#: the new build simply broke).
ROLLBACK_RULE_NAME = "Docker: Container Update Rolled Back"

ACTIVE_STATES = [ContainerUpdateRun.State.QUEUED, ContainerUpdateRun.State.RUNNING]


# ---------------------------------------------------------------------------
# the window
# ---------------------------------------------------------------------------

def _field_matches(expr: str, value: int, lo: int, hi: int) -> bool:
    """One cron field (``*``, ``a``, ``a,b``, ``a-b``, ``*/n``, ``a-b/n``)."""
    for part in str(expr).split(","):
        part = part.strip()
        step = 1
        if "/" in part:
            part, _, step_s = part.partition("/")
            if not step_s.isdigit():
                continue
            step = max(1, int(step_s))
        if part == "*":
            first, last = lo, hi
        elif "-" in part:
            a, _, b = part.partition("-")
            if not (a.isdigit() and b.isdigit()):
                continue
            first, last = int(a), int(b)
        elif part.isdigit():
            first = last = int(part)
        else:
            continue
        if first <= value <= last and (value - first) % step == 0:
            return True
    return False


def _dow_matches(expr: str, at: datetime) -> bool:
    """Cron days: 0 and 7 are Sunday; Python's weekday() starts at Monday."""
    dow = (at.weekday() + 1) % 7
    if _field_matches(expr, dow, 0, 7):
        return True
    return dow == 0 and _field_matches(expr, 7, 0, 7)


def _local(at: datetime) -> datetime:
    """``at`` on the install's wall clock (VIGIL_TIMEZONE), which is what an
    admin means by "2 am" — the same clock check-in uses for task windows."""
    import zoneinfo

    from apps.instance.config import setting

    try:
        return at.astimezone(zoneinfo.ZoneInfo(setting("VIGIL_TIMEZONE") or "UTC"))
    except (zoneinfo.ZoneInfoNotFoundError, ValueError):
        return at


def current_window(policy: ContainerUpdatePolicy, at: datetime | None = None):
    """``(opens, closes)`` for the window containing ``at``, or None.

    The most recent minute at or before ``at`` whose cron fields match opens
    the window; ``window_hours`` later it closes — the same shape the
    patching window uses, evaluated here without cron installed.
    """
    at = _local(at or now())
    for back in range(policy.window_hours * 60):
        start = at - timedelta(minutes=back)
        if not _dow_matches(policy.cron_dow, start):
            continue
        if not _field_matches(policy.cron_hour, start.hour, 0, 23):
            continue
        if not _field_matches(policy.cron_minute, start.minute, 0, 59):
            continue
        return start, start + timedelta(hours=policy.window_hours)
    return None


def in_window(policy: ContainerUpdatePolicy, at: datetime | None = None) -> bool:
    return current_window(policy, at) is not None


def needs_new_agent(host: Host) -> bool:
    """True when this host's agent predates container_update — the UI says
    "needs agent 2027.1" and the sweep never dispatches to it."""
    return FEATURE not in set(host.agent_features or [])


def _covers(policy: ContainerUpdatePolicy, host: Host) -> bool:
    if policy.stack_id:
        return policy.stack.host_id == host.id
    if policy.host_id:
        return policy.host_id == host.id
    if policy.tag:
        return policy.tag in (host.tags or [])
    return True


def policies_for(host: Host, containers) -> dict:
    """For the badge: container name -> {"name", "mode", "needs_agent"}.
    The first enabled policy that covers it wins; UI only."""
    by_name: dict = {}
    for p in ContainerUpdatePolicy.objects.filter(enabled=True):
        if not _covers(p, host):
            continue
        for c in containers:
            if c.name in by_name or _is_excluded(p, c.name):
                continue
            if p.stack_id and c.stack != p.stack.name:
                continue
            by_name[c.name] = {"name": p.name, "mode": p.mode,
                               "needs_agent": needs_new_agent(host)}
    return by_name


# ---------------------------------------------------------------------------
# candidates
# ---------------------------------------------------------------------------

def _target_qs(policy: ContainerUpdatePolicy):
    from apps.hosts.models import DockerContainer

    qs = DockerContainer.objects.select_related("host")
    if policy.stack_id:
        return qs.filter(host_id=policy.stack.host_id, stack=policy.stack.name)
    if policy.host_id:
        return qs.filter(host_id=policy.host_id)
    if policy.tag:
        # icontains narrows in the database (JSONField contains lookups are
        # not portable); the exact membership check is done in Python, or a
        # policy for "web" would also update hosts tagged "webserver".
        hosts = [h.pk for h in Host.objects.filter(tags__icontains=policy.tag)
                 if policy.tag in (h.tags or [])]
        return qs.filter(host_id__in=hosts)
    return qs  # no target set = every container (the API requires a target;
    # the module stays permissive so callers can narrow with patterns)


def _is_excluded(policy: ContainerUpdatePolicy, name: str) -> bool:
    if policy.host_id and policy.container_pattern:
        if not fnmatch.fnmatch(name, policy.container_pattern):
            return True
    return any(fnmatch.fnmatch(name, pat) for pat in policy.exclude_patterns or [])


def _open_outdated_alert(container):
    from apps.alerts.models import Alert, AlertRule

    rule = AlertRule.objects.filter(name=OUTDATED_RULE_NAME).first()
    if rule is None:
        return None
    return Alert.objects.filter(
        host=container.host, rule=rule,
        state__in=[Alert.State.FIRING, Alert.State.ACKNOWLEDGED],
        fix_context__container_name=container.name,
    ).order_by("-fired_at").first()


def _candidates(policy: ContainerUpdatePolicy, window_start) -> list:
    """(container, alert) pairs that owe an update under this policy.

    A container with any run in this window is left alone — an update that
    already succeeded, failed or rolled back since the window opened is not
    retried until the next one. That keeps a broken build from being pulled
    and rolled back every five minutes."""
    busy = set(
        ContainerUpdateRun.objects.filter(policy=policy, state__in=ACTIVE_STATES)
        .values_list("container", flat=True)
    ) | set(
        ContainerUpdateRun.objects.filter(
            policy=policy, finished_at__gte=window_start)
        .values_list("container", flat=True)
    )
    found = []
    for container in _target_qs(policy):
        if container.name in busy or _is_excluded(policy, container.name):
            continue
        if container.host.status != Host.Status.ONLINE or needs_new_agent(container.host):
            continue
        alert = _open_outdated_alert(container)
        if alert is None:
            continue
        found.append((container, alert))
    return found


# ---------------------------------------------------------------------------
# dispatch
# ---------------------------------------------------------------------------

def _build_task(policy: ContainerUpdatePolicy, run: ContainerUpdateRun,
                window_end: datetime):
    import yaml

    from apps.tasks.dispatch import task_params
    from apps.tasks.models import Task
    from apps.tasks.spec import parse_and_validate

    name = f"Auto-update {run.container}"[:120]
    spec = parse_and_validate(yaml.safe_dump({
        "name": name,
        "actions": [{
            "id": "update",
            "type": FEATURE,
            "params": {"container_name": run.container,
                       "health_wait_seconds": policy.health_wait_seconds},
        }],
    }))
    params, risk, expires_at = task_params(spec)
    # Past the window the update is not wanted anymore, even mid-night.
    if expires_at is None or window_end < expires_at:
        expires_at = window_end
    return Task.objects.create(
        host=run.host,
        requested_by=None,
        step_label=name,
        action="_script",
        params=params,
        risk_level=risk,
        state=Task.State.PENDING,
        expires_at=expires_at,
        nonce=secrets.token_hex(32),
    )


def _dispatch(policy: ContainerUpdatePolicy, at: datetime, window_end: datetime) -> list:
    """Start as many queued runs as max_parallel allows; return the started."""
    running = ContainerUpdateRun.objects.filter(
        policy=policy, state=ContainerUpdateRun.State.RUNNING).count()
    slots = max(0, policy.max_parallel - running)
    if slots <= 0:
        return []
    started = []
    queued = (ContainerUpdateRun.objects.filter(
        policy=policy, state=ContainerUpdateRun.State.QUEUED)
        .order_by("created_at", "container")[:slots])
    for run in queued:
        run.task = _build_task(policy, run, window_end)
        run.state = ContainerUpdateRun.State.RUNNING
        run.started_at = at
        run.save(update_fields=["task", "state", "started_at"])
        started.append(run)
    return started


def _close_dead_runs(at: datetime) -> None:
    """A running run whose task expired or was cancelled never reports; close
    it, or its slot is lost for the rest of the window."""
    from apps.tasks.models import Task

    dead = ContainerUpdateRun.objects.filter(
        state=ContainerUpdateRun.State.RUNNING,
        task__state__in=[Task.State.EXPIRED, Task.State.REJECTED],
    )
    for run in dead:
        run.state = ContainerUpdateRun.State.FAILED
        run.log = (f"task {run.task_id} ended in state "
                   f"'{run.task.state}' with no result")
        run.finished_at = at
        run.save(update_fields=["state", "log", "finished_at"])


def sweep(at: datetime | None = None) -> list:
    """Beat entry: queue what the window allows and start up to max_parallel.

    Returns the runs this pass started (empty outside every window)."""
    at = at or now()
    with advisory_lock("stacks.container_auto_update_sweep") as acquired:
        if not acquired:
            return []
        _close_dead_runs(at)
        started = []
        policies = ContainerUpdatePolicy.objects.filter(
            enabled=True, mode=ContainerUpdatePolicy.Mode.AUTO)
        for policy in policies:
            window = current_window(policy, at)
            if window is None:
                continue
            _, window_end = window
            for container, _alert in _candidates(policy, window[0]):
                ContainerUpdateRun.objects.create(
                    policy=policy, host=container.host, container=container.name,
                    old_image_digest=container.image_digest[:300])
            started.extend(_dispatch(policy, at, window_end))
        return started


# ---------------------------------------------------------------------------
# results
# ---------------------------------------------------------------------------

def _step_result(task) -> dict:
    # These tasks are built here and carry exactly one step.
    for step in (task.result_data or {}).get("steps") or []:
        if isinstance(step, dict) and isinstance(step.get("result"), dict):
            return step["result"]
    return {}


def _rollback_rule():
    from apps.alerts.models import AlertRule

    rule, _ = AlertRule.objects.get_or_create(
        name=ROLLBACK_RULE_NAME,
        defaults={
            "category": "docker",
            "metric": "container_update_rolled_back",
            "operator": "gt",
            "threshold": 0,
            "severity": AlertRule.Severity.CRITICAL,
            "duration_seconds": 0,
            "enabled": False,  # the metric engine must not evaluate this
            "is_default": True,
        },
    )
    return rule


def _raise_rollback_alert(run: ContainerUpdateRun, result: dict) -> None:
    from apps.alerts.models import Alert, AlertRule
    from apps.alerts.notifications import dispatch_alert_notification

    rule = _rollback_rule()
    alert = Alert.objects.create(
        host=run.host,
        rule=rule,
        state=Alert.State.FIRING,
        severity=AlertRule.Severity.CRITICAL,
        message=(
            f"Docker: Update of container '{run.container}' was rolled back "
            f"to its previous image — the new build was unhealthy.\n\n{run.log}"
        ),
        fix_context={"container_name": run.container,
                     "rollback_image": str(result.get("rollback_image") or ""),
                     "failed_image_digest": str(result.get("new_image_digest") or "")},
    )
    dispatch_alert_notification(alert, event="firing")


def _resolve_outdated_alert(run: ContainerUpdateRun) -> None:
    from apps.alerts.models import Alert, AlertRule
    from apps.alerts.notifications import dispatch_alert_notification

    rule = AlertRule.objects.filter(name=OUTDATED_RULE_NAME).first()
    if rule is None:
        return
    for alert in Alert.objects.filter(
        host=run.host, rule=rule,
        state__in=[Alert.State.FIRING, Alert.State.ACKNOWLEDGED],
        fix_context__container_name=run.container,
    ):
        alert.state = Alert.State.RESOLVED
        alert.resolved_at = now()
        alert.save(update_fields=["state", "resolved_at"])
        dispatch_alert_notification(alert, event="resolved")


def record_update_result(task, at: datetime | None = None) -> None:
    """Called from the agent result view for every terminal task; returns
    immediately for the vast majority that are not container updates."""
    run = ContainerUpdateRun.objects.filter(task=task).first()
    if run is None:
        return
    at = at or now()
    result = _step_result(task)
    run.log = task.result_output or ""
    run.new_image_digest = str(result.get("new_image_digest") or "")[:300]
    run.finished_at = at
    if task.state == task.State.COMPLETED and result.get("rolled_back"):
        run.state = ContainerUpdateRun.State.ROLLED_BACK
        run.save(update_fields=["state", "log", "new_image_digest", "finished_at"])
        _raise_rollback_alert(run, result)
    elif task.state == task.State.COMPLETED:
        run.state = ContainerUpdateRun.State.SUCCEEDED
        run.save(update_fields=["state", "log", "new_image_digest", "finished_at"])
        _resolve_outdated_alert(run)
    else:
        run.state = ContainerUpdateRun.State.FAILED
        run.save(update_fields=["state", "log", "new_image_digest", "finished_at"])

    # The slot this run held is free now; take it with the next in line.
    policy = run.policy
    window = current_window(policy, at) if policy.mode == policy.Mode.AUTO else None
    if window is not None:
        _dispatch(policy, at, window[1])
