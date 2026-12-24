import json
import logging
import operator as op
from collections import namedtuple
from datetime import timedelta
from uuid import UUID

from celery import shared_task
from django.conf import settings
from django.utils.timezone import localdate, now

from vigil import hooks, scoping
from vigil.locks import advisory_lock

#: A breach that returns within this many seconds of resolving is treated as
#: the same episode rather than a new alert. Long enough to absorb a metric
#: oscillating around its threshold, short enough that a genuinely new problem
#: an hour later still pages.
FLAP_WINDOW_SECONDS = 900

#: Every offline alert's message starts with this; check-in matches on it.
OFFLINE_PREFIX = "Host offline:"
AGENT_OUTDATED_ALERT_PREFIX = "Agent outdated:"

#: This many hosts of one site going offline (or coming back) in the same pass
#: of the stale-host job send one notice instead of one each.
GROUP_MIN = 3


from apps.hosts.models import Host
from apps.instance.config import setting
from apps.metrics.models import MetricPoint
from apps.services.models import ServiceRequirement, ServiceWatchState
from apps.services.requirements import requirement_hosts

from .models import Alert, AlertRule, DeviceAlert, NotificationChannel
from .notifications import (dispatch_alert_notification, dispatch_offline_group,
                            renotify, send_escalation_step)

logger = logging.getLogger(__name__)

OPERATOR_MAP = {
    "gt": op.gt,
    "lt": op.lt,
    "gte": op.ge,
    "lte": op.le,
    "eq": op.eq,
}


def _not_in_maintenance():
    """Q filter excluding hosts inside an alert-suppression window.

    A rebuild means ~40 minutes of "host down". Without this the first real
    rebuild pages everyone and teaches people to ignore the alerts. Set by
    RebuildJob entering REBOOTING, cleared on every terminal state — see
    docs/reprovisioning.md §6.
    """
    from django.db.models import Q

    return Q(maintenance_until__isnull=True) | Q(maintenance_until__lte=now())


def _parent_down(host):
    """The parent host this one depends on, when that parent is offline.

    Same site only, checked here and not just when the dependency is set: a
    host can move to another site afterwards, and one site's outage must
    never silence another site's pages.
    """
    parent = host.depends_on
    if parent is None or parent.status != Host.Status.OFFLINE:
        return None
    if scoping.site_id_of(parent) != scoping.site_id_of(host):
        return None
    return parent


def _send_offline_notices(alerts, event) -> list:
    """Send firing or resolved notices for offline alerts: 3 or more of one
    site as one grouped notice, the rest one by one. Returns the alerts whose
    notice went out."""
    by_site = {}
    for alert in alerts:
        by_site.setdefault(scoping.site_id_of(alert.host), []).append(alert)
    sent = []
    for group in by_site.values():
        if len(group) >= GROUP_MIN:
            sent.extend(dispatch_offline_group(group, event=event))
            continue
        for alert in group:
            if dispatch_alert_notification(alert, event=event):
                sent.append(alert)
    return sent


#: What ``effective_rule`` resolves for one (rule, host) pair: the values the
#: evaluator actually applies.
EffectiveRule = namedtuple("EffectiveRule",
                           ["threshold", "duration_seconds", "enabled"])


def effective_rule(rule, host, overrides):
    """The (threshold, duration_seconds, enabled) *host* gets under *rule*.

    *overrides* are the rule's ``AlertRuleOverride`` rows (any iterable, read
    once per rule by the evaluator). A host override beats a tag override
    beats the rule's own values; a null field on the winning row inherits the
    next level down, so a row changes only what it means to change. Among
    several tag overrides whose tag the host carries, the lowest pk decides —
    arbitrary but stable, so two tags on one host never flip the
    threshold between passes. An override with ``enabled=False`` excludes the
    host from the rule (the caller checks the resolved ``enabled``).
    """
    tags = {str(t).lower() for t in (host.tags or [])}
    host_override = None
    tag_override = None
    for override in overrides:
        if override.host_id == host.pk:
            if host_override is None or override.pk < host_override.pk:
                host_override = override
        elif override.tag and str(override.tag).lower() in tags:
            if tag_override is None or override.pk < tag_override.pk:
                tag_override = override

    threshold = rule.threshold
    duration_seconds = rule.duration_seconds
    enabled = rule.enabled
    # Lowest level first, so the higher row overwrites only its non-null
    # fields and the rest inherit.
    for override in (tag_override, host_override):
        if override is None:
            continue
        if override.threshold is not None:
            threshold = override.threshold
        if override.duration_seconds is not None:
            duration_seconds = override.duration_seconds
        if override.enabled is not None:
            enabled = override.enabled
    return EffectiveRule(threshold, duration_seconds, enabled)


def _check_rule(rule, host, current_time, effective=None):
    """Evaluate a single AlertRule against a host's recent metrics.

    *effective* is what ``effective_rule`` resolved for this host; without it
    the rule's own threshold and duration apply.

    Returns (is_breaching, value, labels) tuple, where *value* and *labels*
    describe the worst series in the window (`{}` when the metric is
    unlabelled or there is no data).

    The agent reports one series per label set — `disk/usage_percent` once per
    mount, `cpu/usage_percent` once per core. Averaging or taking "the latest
    point" across all of them hid a full `/` behind a quiet `/boot`, and made
    the result depend on which mount the agent happened to write last, so each
    label set is evaluated on its own and the worst one decides.

    A host-level CPU rule means total CPU and not one busy core, so when the
    window carries a `{"core": "total"}` series that is the only one evaluated.
    """
    compare = OPERATOR_MAP.get(rule.operator)
    if compare is None:
        return False, None, {}

    threshold = rule.threshold if effective is None else effective.threshold
    duration = (rule.duration_seconds if effective is None
                else effective.duration_seconds)

    # Look back over the rule's duration window (minimum 60s for a meaningful sample)
    window = max(duration, 60)
    since = current_time - timedelta(seconds=window)

    points = MetricPoint.objects.filter(
        host=host,
        category=rule.category,
        metric=rule.metric,
        time__gte=since,
    ).order_by("-time")

    # Issue #100: a rule with labels reads only the series that carry every
    # one of them (each log watch kind is one series per rule). Compared
    # here, never turned into ORM lookups, so a key is only ever a key.
    wanted = dict(rule.labels or {})
    groups: dict[str, list] = {}
    for labels, value in points.values_list("labels", "value"):
        if wanted and any((labels or {}).get(k) != v for k, v in wanted.items()):
            continue
        # The group key is the whole label set — what the agent sent per mount
        # or core. `mount` alone would split one mount's points when device and
        # fstype vary between check-ins.
        series_labels = labels or {}
        groups.setdefault(json.dumps(series_labels, sort_keys=True), []).append(
            (series_labels, value)
        )
    if not groups:
        return False, None, {}

    total_key = json.dumps({"core": "total"}, sort_keys=True)
    if total_key in groups:
        groups = {total_key: groups[total_key]}

    values = []
    for series in groups.values():
        labels, latest = series[0]
        if duration == 0:
            # Instantaneous check — the series' newest point on its own.
            value = latest
        else:
            # Sustained check — that series' average; never a blend of two mounts.
            value = sum(point for _, point in series) / len(series)
        values.append((labels, value))

    breaching = [
        (labels, value) for labels, value in values if compare(value, threshold)
    ]
    worst_labels, worst_value = _worst_series(rule.operator, breaching, values)
    return bool(breaching), worst_value, worst_labels


def _worst_series(operator, breaching, values):
    """Pick the series whose value the alert reports: the max for `gt`/`gte`,
    the min for `lt`/`lte`, and for any other operator the first breaching one
    (or the latest series when none breach)."""
    if operator not in ("gt", "gte", "lt", "lte"):
        if breaching:
            return breaching[0]
        return values[0] if values else ({}, None)
    pool = breaching or values
    if not pool:
        return {}, None
    if operator in ("lt", "lte"):
        return min(pool, key=lambda item: item[1])
    return max(pool, key=lambda item: item[1])


def _series_text(labels):
    """Name the breaching series: ` on /` for a mount, `(core=total)` otherwise."""
    if not labels:
        return ""
    if "mount" in labels:
        return f" on {labels['mount']}"
    return (
        " ("
        + ", ".join(f"{key}={value}" for key, value in sorted(labels.items()))
        + ")"
    )


def _rule_has_scope(rule) -> bool:
    """Does *rule* narrow its hosts at all? All three fields empty means the
    rule applies to every host, exactly as it did before scope existed."""
    return bool(rule.target_tags) or rule.target_site_id is not None \
        or rule.target_hosts.exists()


def hosts_in_scope(rule, hosts):
    """The *hosts* a rule applies to.

    A host is in scope when every non-empty ``target_*`` on the rule accepts
    it: it is named in ``target_hosts`` (or none are named), it carries at
    least one of ``target_tags`` (or none are set — the match is "any"), and
    it lives in ``target_site_id`` (or that is null). All three empty is every
    host, reproducing the pre-scope behaviour exactly.

    A host that leaves the rule's scope while its alert is FIRING has that
    alert AUTO-RESOLVED. That is not done here — this answers only which hosts
    a rule applies to; ``_evaluate_alert_rules`` resolves the stragglers.
    """
    hosts = list(hosts)
    if not _rule_has_scope(rule):
        return hosts

    scoping.prime_site_ids(hosts)
    target_host_ids = set(rule.target_hosts.values_list("pk", flat=True))
    wanted_tags = {str(t).lower() for t in rule.target_tags}
    site_id = rule.target_site_id

    out = []
    for host in hosts:
        if target_host_ids and host.pk not in target_host_ids:
            continue
        if wanted_tags:
            names = {str(t).lower() for t in (host.tags or [])}
            if not names & wanted_tags:
                continue
        if site_id is not None and scoping.site_id_of(host) != site_id:
            continue
        out.append(host)
    return out


@shared_task(name="alerts.evaluate_alert_rules")
@scoping.system_job(reason="background job: alert rules are evaluated for every site's hosts")
def evaluate_alert_rules():
    """Periodic task: evaluate all enabled AlertRules against online hosts.

    Serialized against itself. The guard on firing is check-then-create —
    "is there already a FIRING alert for this rule and host" — with no lock and
    no uniqueness on the table, so two overlapping passes both saw no alert and
    both created one, and dispatch_alert_notification ran for each. The
    operator got paged twice for one condition and had two rows to resolve.
    This beat runs every 60 seconds over a host x rule loop, so it overlaps
    itself exactly when the fleet is big enough for that to hurt.
    """
    with advisory_lock("alerts.evaluate_alert_rules") as acquired:
        if not acquired:
            return "alerts.evaluate_alert_rules already running — skipped"
        return _evaluate_alert_rules()


def _evaluate_alert_rules():
    rules = AlertRule.objects.filter(enabled=True)
    if not rules.exists():
        return "No enabled rules"

    online_hosts = Host.objects.filter(
        status=Host.Status.ONLINE).filter(_not_in_maintenance())
    if not online_hosts.exists():
        return "No online hosts"

    from .maintenance import hosts_in_maintenance
    skip = hosts_in_maintenance(online_hosts)
    if skip:
        online_hosts = online_hosts.exclude(pk__in=skip)

    current_time = now()
    fired = 0
    resolved = 0

    for rule in rules:
        # Read the override rows once per rule; a rule without them resolves
        # to its own values for every host, unchanged.
        overrides = list(rule.overrides.all())
        for host in hosts_in_scope(rule, online_hosts):
            effective = effective_rule(rule, host, overrides)
            if not effective.enabled:
                continue
            is_breaching, value, labels = _check_rule(
                rule, host, current_time, effective=effective)

            # Check for existing firing/acknowledged alert for this rule+host
            existing = Alert.objects.filter(
                rule=rule,
                host=host,
                state__in=[Alert.State.FIRING, Alert.State.ACKNOWLEDGED],
            ).first()

            if is_breaching and not existing:
                message = (f"{rule.name}: {rule.category}/{rule.metric} is "
                           f"{value:.2f}{_series_text(labels)} (threshold: "
                           f"{rule.operator} {effective.threshold})")

                # Flap suppression. The `existing` check above only stops two
                # simultaneous FIRING alerts; it does nothing about the cycle
                # that actually happens — breach, recover, breach again — which
                # produced a new row and a fresh page every time. A disk
                # oscillating across 90% once a minute meant 1,440 rows and
                # 2,880 notifications a day from one host, and the operator
                # learned to ignore the channel.
                #
                # A breach that returns soon after a resolve is the same
                # episode, so the alert that just resolved re-opens instead:
                # one row, a flap count that says what is happening, and no
                # second page for a condition already reported.
                recent = Alert.objects.filter(
                    rule=rule, host=host, state=Alert.State.RESOLVED,
                    resolved_at__gte=current_time - timedelta(
                        seconds=FLAP_WINDOW_SECONDS),
                ).order_by("-resolved_at").first()

                if recent is not None:
                    recent.state = Alert.State.FIRING
                    recent.resolved_at = None
                    recent.metric_value = value
                    recent.message = message
                    recent.flap_count = (recent.flap_count or 0) + 1
                    recent.save(update_fields=["state", "resolved_at",
                                               "metric_value", "message",
                                               "flap_count"])
                    fired += 1
                    logger.info(
                        "Alert re-firing within the flap window (%s on %s, "
                        "flap %d) — not re-notifying",
                        rule.name, host.hostname, recent.flap_count)
                    # Nothing is sent here on purpose, so this is the one
                    # place an automation can see a flap at all.
                    hooks.emit("alert_refired", alert=recent)
                    continue

                # Fire new alert
                alert = Alert.objects.create(
                    host=host,
                    rule=rule,
                    state=Alert.State.FIRING,
                    severity=rule.severity,
                    message=message,
                    metric_value=value,
                )
                fired += 1
                logger.info("Alert fired: %s on %s (value=%.2f)", rule.name, host.hostname, value)
                dispatch_alert_notification(alert, event="firing")

            elif (not is_breaching and existing
                  and existing.state in (Alert.State.FIRING,
                                         Alert.State.ACKNOWLEDGED)):
                # Auto-resolve — metric recovered. An acknowledged alert
                # resolves too: leaving it acknowledged kept it blocking new
                # alerts for this rule/host, and when a timed ack lapsed
                # expire_acknowledgements re-fired it and paged "firing" for a
                # condition that had cleared long ago. acknowledged_until goes
                # with the state so no expiry outlives the alert;
                # acknowledged_at stays as the record of who acked.
                existing.state = Alert.State.RESOLVED
                existing.resolved_at = current_time
                existing.acknowledged_until = None
                existing.save(update_fields=["state", "resolved_at",
                                             "acknowledged_until"])
                resolved += 1
                logger.info("Alert resolved: %s on %s", rule.name, host.hostname)
                dispatch_alert_notification(existing, event="resolved")

        # A host that dropped out of this rule while its alert was open, by
        # leaving the targets or through an override that switches it off, is
        # resolved here: the loop above only visits hosts still in the rule.
        # With no scope and no overrides no host is ever out of it.
        if _rule_has_scope(rule) or overrides:
            stragglers = Alert.objects.filter(
                rule=rule, state__in=[Alert.State.FIRING, Alert.State.ACKNOWLEDGED],
            ).select_related("host")
            in_scope = {h.pk for h in hosts_in_scope(rule, [a.host for a in stragglers])}
            for alert in stragglers:
                if (alert.host_id in in_scope
                        and effective_rule(rule, alert.host, overrides).enabled):
                    continue
                alert.state = Alert.State.RESOLVED
                alert.resolved_at = current_time
                alert.save(update_fields=["state", "resolved_at"])
                resolved += 1
                logger.info("Alert auto-resolved (host left scope or an "
                            "override disabled it): %s on %s",
                            rule.name, alert.host.hostname)
                dispatch_alert_notification(alert, event="resolved")

    return f"Evaluated {rules.count()} rules × {online_hosts.count()} hosts: {fired} fired, {resolved} resolved"


def _service_alert_source_key(req_id, host_id) -> str:
    """The alert's dedup key: one problem, this requirement on this host.

    ``service:`` plus two UUIDs runs past ``Alert.source_key``, and an over-long
    key is rejected on insert, so the page never lands. Cap to the column: the
    requirement id sits inside the prefix and the host is a separate query
    filter, so the tail that falls off never merges two distinct episodes.
    """
    key = f"service:{req_id}:{host_id}"
    return key[:Alert._meta.get_field("source_key").max_length]


def _alerted_requirement(alert):
    """The requirement id a service alert's key names, or None when the key is
    not one of ours. A task's raise_alert step picks its own key, and that may
    start with ``service:`` too."""
    try:
        req_id = UUID(alert.source_key.split(":")[1])
    except (IndexError, ValueError):
        return None
    ours = alert.source_key == _service_alert_source_key(req_id, alert.host_id)
    return req_id if ours else None


def _close_unwatched_service_alerts(current_time) -> int:
    """Resolve open service alerts nothing will look at again: the requirement
    was deleted or turned off, or its tags or site no longer cover the host. A
    host that is only offline or in maintenance keeps its alert."""
    closed = 0
    covered: dict[UUID, set] = {}
    open_alerts = Alert.objects.filter(
        rule__isnull=True, source_key__startswith="service:",
        state__in=[Alert.State.FIRING, Alert.State.ACKNOWLEDGED],
    ).select_related("host")
    for alert in open_alerts:
        req_id = _alerted_requirement(alert)
        if req_id is None:
            continue
        if req_id not in covered:
            req = ServiceRequirement.objects.filter(pk=req_id, enabled=True).first()
            covered[req_id] = set(requirement_hosts(req).values_list("pk", flat=True)) if req else set()
        if alert.host_id in covered[req_id]:
            continue
        alert.state = Alert.State.RESOLVED
        alert.resolved_at = current_time
        alert.save(update_fields=["state", "resolved_at"])
        closed += 1
        logger.info("Service alert closed, no longer watched: %s", alert.message)
        dispatch_alert_notification(alert, event="resolved")
    return closed


def _open_service_alert(req, host):
    return Alert.objects.filter(
        host=host,
        source_key=_service_alert_source_key(req.id, host.id),
        state__in=[Alert.State.FIRING, Alert.State.ACKNOWLEDGED],
    ).first()


def _service_alert_message(req, host):
    return f"Service {req.name} is not running on {host.hostname}"


#: Auto-restart (#101 phase 2). At most this many restarts per (requirement,
#: host) inside a rolling hour, and at least this long between two: one per
#: twenty minutes is what keeps it to three in any hour, wherever it starts. A
#: recovery resets neither, or a service that keeps crashing would be restarted
#: every few minutes.
RESTART_CAP = 3
RESTART_WINDOW = timedelta(hours=1)
RESTART_COOLDOWN = timedelta(minutes=20)
RESTART_LIMIT_MESSAGE = "restart limit reached; not restarting again this hour"

#: A service name may be 120 characters on its own, and both strings derived
#: from it for display carry a 120-character limit of their own — the spec
#: name the parser checks and ``Task.step_label`` the history row stores.
#: Clipping those is what keeps a long unit name restartable at all; the step
#: param is never clipped, because that is what chooses the unit to restart.
_RESTART_LABEL_LIMIT = 120


def _auto_restart_task(req, host, current_time):
    """The signed one-step restart task, built the way logtail builds its
    tasks. ``requested_by=None``: no operator asked for this restart, and the
    audit entry is what names the requirement that did. It lapses when the next
    try is due: a host that was away must not restart a healthy service later."""
    import secrets

    import yaml

    from apps.tasks.dispatch import task_params
    from apps.tasks.models import Task
    from apps.tasks.spec import parse_and_validate

    spec = parse_and_validate(yaml.safe_dump({
        "name": f"Auto-restart: {req.name}"[:_RESTART_LABEL_LIMIT],
        "risk": "standard",
        "actions": [{"id": "restart", "type": "restart_service",
                     "params": {"service_name": req.name}}]}))
    params, risk, _ = task_params(spec)
    return Task.objects.create(
        host=host, requested_by=None,
        step_label=f"auto-restart: {req.name}"[:_RESTART_LABEL_LIMIT],
        action="_script", params=params, risk_level=risk, state=Task.State.PENDING,
        expires_at=current_time + RESTART_COOLDOWN, nonce=secrets.token_hex(32))


def _audit_restart(req, host, task, attempt: int) -> None:
    """Audit one auto-restart. Core must not hard-depend on apps_business."""
    try:
        from apps_business.audits.models import record
    except ImportError:
        return
    record("service.auto_restart", target=f"{req.name}@{host.hostname}",
           requirement_id=str(req.id), host_id=str(host.id),
           task_id=str(task.id), attempt=attempt)


def _maybe_auto_restart(req, host, state, alert, current_time) -> bool:
    """One capped, audited restart attempt for a pair paged past its grace.

    A monitor-mode agent refuses tasks, so it never receives one. Past the
    cap the alert stays open and says so; when a new window opens with a
    restart in it, the stale limit line comes back off.
    """
    if host.mode == Host.Mode.MONITOR:
        return False
    if (state.window_started_at is None
            or current_time - state.window_started_at >= RESTART_WINDOW):
        state.window_started_at, state.restart_count = current_time, 0
    limit = f"{_service_alert_message(req, host)}: {RESTART_LIMIT_MESSAGE}"
    if state.restart_count >= RESTART_CAP:
        if alert.message != limit:
            alert.message = limit
            alert.save(update_fields=["message"])
        return False
    if (state.last_restart_at is not None
            and current_time - state.last_restart_at < RESTART_COOLDOWN):
        return False
    try:
        task = _auto_restart_task(req, host, current_time)
    except Exception:  # a bad spec must not kill the whole evaluator pass
        logger.exception("auto-restart of %s on %s could not be built",
                         req.name, host.hostname)
        return False
    state.restart_count += 1
    state.last_restart_at = current_time
    state.save(update_fields=["window_started_at", "restart_count", "last_restart_at"])
    _audit_restart(req, host, task, state.restart_count)
    if alert.message == limit:
        alert.message = _service_alert_message(req, host)
        alert.save(update_fields=["message"])
    logger.info("Auto-restart %d for %s on %s (task %s)",
                state.restart_count, req.name, host.hostname, task.id)
    return True


@shared_task(name="alerts.evaluate_service_requirements")
@scoping.system_job(reason="background job: service requirements are evaluated for every site's hosts")
def evaluate_service_requirements():
    """Periodic task (#101): page when a required service is not running.

    Not a rule — it has no metric threshold, only "the agent last said this
    service was down, and it has been down past the grace period". Serialized
    against itself like the rule evaluator, and it only ever trusts a fresh
    ``service/running`` point: no point is unknown, not "stopped", so a host
    that stopped phoning home (or never had the feature) never pages from here.
    """
    with advisory_lock("alerts.evaluate_service_requirements") as acquired:
        if not acquired:
            return "alerts.evaluate_service_requirements already running — skipped"
        return _evaluate_service_requirements()


def _evaluate_service_requirements():
    from .maintenance import hosts_in_maintenance

    current_time = now()
    fired = 0
    restarts = 0
    resolved = _close_unwatched_service_alerts(current_time)
    judged = []  # state rows of the pairs this pass could look at

    for req in ServiceRequirement.objects.filter(enabled=True):
        hosts = (requirement_hosts(req)
                 .filter(status=Host.Status.ONLINE)
                 .filter(_not_in_maintenance()))
        skip = hosts_in_maintenance(hosts)
        if skip:
            hosts = hosts.exclude(pk__in=skip)
        # Only a host whose agent can report service state can be judged from it.
        hosts = [h for h in hosts if "service_watch" in (h.agent_features or [])]
        if not hosts:
            continue

        judged.extend(ServiceWatchState.objects.filter(
            requirement=req, host__in=hosts).values_list("pk", flat=True))

        # Read back at least the lookback window, so a point exactly grace old
        # is still the latest answer rather than "no data".
        since = current_time - timedelta(seconds=max(req.grace_seconds, 120))

        for host in hosts:
            latest = MetricPoint.objects.filter(
                host=host, category="service", metric="running",
                labels__name=req.name, time__gte=since,
            ).order_by("-time").first()
            if latest is None:
                continue  # unknown — a silent agent must not look "not running"

            state, _created = ServiceWatchState.objects.get_or_create(
                requirement=req, host=host)

            if latest.value == 0:
                if state.down_since is None:
                    state.down_since = current_time
                    state.save(update_fields=["down_since"])
                down_for = (current_time - state.down_since).total_seconds()
                # First seen down: record it, but hold the page until the grace
                # period has passed. Already-open means already paged — do not
                # page again while the same episode lasts.
                if down_for >= req.grace_seconds:
                    alert = _open_service_alert(req, host)
                    if alert is None:
                        alert = Alert.objects.create(
                            host=host,
                            rule=None,
                            state=Alert.State.FIRING,
                            severity=req.severity,
                            metric_value=latest.value,
                            message=_service_alert_message(req, host),
                            source_key=_service_alert_source_key(req.id, host.id),
                        )
                        fired += 1
                        logger.info("Service alert fired: %s on %s (down %.0fs)",
                                    req.name, host.hostname, down_for)
                        dispatch_alert_notification(alert, event="firing")
                    if req.auto_restart and _maybe_auto_restart(
                            req, host, state, alert, current_time):
                        restarts += 1
            else:
                # Running again: clear the down clock and close any open alert.
                if state.down_since is not None:
                    state.down_since = None
                    state.save(update_fields=["down_since"])
                open_alert = _open_service_alert(req, host)
                if open_alert is not None:
                    open_alert.state = Alert.State.RESOLVED
                    open_alert.resolved_at = current_time
                    open_alert.save(update_fields=["state", "resolved_at"])
                    resolved += 1
                    logger.info("Service alert resolved: %s on %s", req.name, host.hostname)
                    dispatch_alert_notification(open_alert, event="resolved")

    # A pair nobody could look at (host offline or in maintenance, requirement
    # off) starts its grace period over when it comes back.
    ServiceWatchState.objects.filter(
        down_since__isnull=False, down_since__lt=current_time,
    ).exclude(pk__in=judged).update(down_since=None)

    return (f"Evaluated service requirements: {fired} fired, {resolved} resolved, "
            f"{restarts} auto-restarted")


@shared_task(name="alerts.evaluate_device_alerts")
@scoping.system_job(reason="background job: device alerts are evaluated for every site's devices")
def evaluate_device_alerts(check_ids: list[str]) -> str:
    """Open or resolve device alerts for checks that just reported (S9 04b)."""
    from .device_alerts import evaluate
    fired, resolved = evaluate(check_ids)
    return f"Device alerts: {fired} fired, {resolved} resolved"


@shared_task(name="alerts.expire_acknowledgements")
@scoping.system_job(reason="background job: acknowledgements expire on every site")
def expire_acknowledgements():
    """Re-fire acknowledged alerts whose timed acknowledgement has lapsed.

    Permanent acks (acknowledged_until is null) are never touched — they stay
    quiet until the underlying condition resolves or the user un-acknowledges.
    """
    current = now()
    expired = Alert.objects.filter(
        state=Alert.State.ACKNOWLEDGED,
        acknowledged_until__isnull=False,
        acknowledged_until__lt=current,
    ).select_related("host", "rule")

    count = 0
    for alert in expired:
        alert.state = Alert.State.FIRING
        alert.acknowledged_at = None
        alert.acknowledged_until = None
        alert.save(update_fields=["state", "acknowledged_at", "acknowledged_until"])
        count += 1
        logger.info(
            "Acknowledgement lapsed — alert re-firing: %s on %s",
            alert.message, alert.host.hostname,
        )
        dispatch_alert_notification(alert, event="firing")

    return f"{count} acknowledgements expired"


@shared_task(name="alerts.renotify_unacknowledged")
@scoping.system_job(reason="background job: unacknowledged alerts are re-notified on every site")
def renotify_unacknowledged():
    """Re-send the notice of every alert still FIRING and unacknowledged.

    Issue #95 phase 2: a notice went out once, and an operator who never saw it
    got nothing more until the condition resolved. Only the channels that set
    ``renotify_minutes`` hear again — every channel of an install that set
    nothing behaves exactly as before, which is why this needs no flag.

    An acknowledgement is the operator saying "I have this", so it holds the
    re-sends; a timed one that lapsed re-fires through
    ``expire_acknowledgements``, and the interval starts again from that
    notice. So does an alert held back by a parent's outage or a maintenance
    window: its first notice is still owed, so it has no interval running.
    """
    with advisory_lock("alerts.renotify_unacknowledged") as acquired:
        if not acquired:
            return "alerts.renotify_unacknowledged already running — skipped"
        return _renotify_unacknowledged()


def _renotify_unacknowledged():
    from django.db.models import Q

    current = now()
    # The common install sets no interval anywhere: one query and out.
    if not NotificationChannel.objects.filter(
            enabled=True, renotify_minutes__isnull=False).exists():
        return "0 alerts re-notified"

    sent = 0
    firing = list(Alert.objects.filter(
        state=Alert.State.FIRING,
        notified_at__isnull=False,
    ).filter(Q(acknowledged_until__isnull=True) | Q(acknowledged_until__lt=current)
     ).select_related("host", "rule"))

    from .maintenance import hosts_in_maintenance
    skip = hosts_in_maintenance([a.host for a in firing])
    for alert in firing:
        if alert.host_id in skip:
            continue
        # Counted once per alert: how many channels heard it is their business.
        sent += 1 if renotify(alert, current) else 0

    for device_alert in DeviceAlert.objects.filter(
            state=DeviceAlert.State.FIRING,
            notified_at__isnull=False).select_related("device"):
        # A device is not a host: no maintenance window and no timed
        # acknowledgement covers it, so its state is the whole story.
        sent += 1 if renotify(device_alert, current) else 0

    return f"{sent} alerts re-notified"


@shared_task(name="alerts.run_escalations")
@scoping.system_job(reason="background job: escalation steps run for every site's alerts")
def run_escalations():
    """Move every alert still FIRING to its policy's next escalation step.

    Issue #95 phase 3: an alert that nobody acknowledged should reach further
    as time passes. For a FIRING alert with an enabled policy, once
    ``now - fired_at`` reaches the next step's ``after_minutes`` the alert is
    sent to that step's channels and its ``escalation_step`` advances, so each
    step fires exactly once. An acknowledgement (or a resolve) takes the alert
    out of FIRING, and the step where it stopped is simply where it stays.
    """
    with advisory_lock("alerts.run_escalations") as acquired:
        if not acquired:
            return "alerts.run_escalations already running — skipped"
        return _run_escalations()


def _run_escalations():
    from django.db.models import Q

    from .maintenance import hosts_in_maintenance
    from .models import EscalationPolicy

    # The common install sets no policy anywhere: one query and out, exactly as
    # the re-notify beat does when no channel has an interval.
    policies = list(EscalationPolicy.objects.filter(enabled=True))
    if not policies:
        return "0 escalations sent"
    by_rule = {p.rule_id: p for p in policies if p.rule_id}
    by_kind = {p.device_kind: p for p in policies if p.device_kind}

    current = now()
    sent = 0
    firing = list(Alert.objects.filter(
        state=Alert.State.FIRING, rule_id__in=by_rule,
    ).filter(Q(acknowledged_until__isnull=True) | Q(acknowledged_until__lt=current)
     ).select_related("host", "rule"))
    skip = hosts_in_maintenance([a.host for a in firing])
    for alert in firing:
        if alert.host_id not in skip:
            sent += _advance_escalation(alert, by_rule[alert.rule_id], current)
    for alert in DeviceAlert.objects.filter(
            state=DeviceAlert.State.FIRING,
            device_check__kind__in=by_kind).select_related("device", "device_check"):
        sent += _advance_escalation(alert, by_kind[alert.device_check.kind], current)
    return f"{sent} escalations sent"


def _advance_escalation(alert, policy, current) -> bool:
    """Send *alert*'s next escalation step if it is due, and move past it.
    Returns whether anything went out. At most one step goes per alert per
    pass, so a long-delayed alert does not page every step at once."""
    steps = policy.steps or []
    step = alert.escalation_step or 0
    if step >= len(steps):
        return False
    # int() so a step stored as text (an import or a row predating the
    # write-path normalization) still escalates instead of raising here, which
    # would stop every other alert's escalation in this pass.
    try:
        after = int(steps[step].get("after_minutes"))
    except (TypeError, ValueError):
        logger.warning("run_escalations: policy %s has a step with no usable "
                       "after_minutes; left in place", policy.pk)
        return False
    # From the last firing notice, so a lapsed acknowledgement, which sends
    # one, gives people the full delay again. No notice: from when it fired.
    if current - (alert.notified_at or alert.fired_at) < timedelta(minutes=after):
        return False
    # Moves on even when nobody could be told: a channel that was turned off
    # or deleted must not keep the alert from the people after it.
    sent = send_escalation_step(alert, steps[step].get("channel_ids", []))
    if not sent:
        logger.warning("run_escalations: step %d of policy %s reached no channel", step + 1, policy.pk)
    alert.escalation_step = step + 1
    alert.save(update_fields=["escalation_step"])
    return bool(sent)


@shared_task(name="alerts.mark_stale_hosts_offline")
@scoping.system_job(reason="background job: every site's silent hosts are marked offline")
def mark_stale_hosts_offline():
    """Mark hosts that haven't checked in for 5 minutes as offline."""
    with advisory_lock("alerts.mark_stale_hosts_offline") as acquired:
        if not acquired:
            return "alerts.mark_stale_hosts_offline already running — skipped"
        return _mark_stale_hosts_offline()


def _mark_stale_hosts_offline():
    cutoff = now() - timedelta(minutes=5)
    stale = Host.objects.filter(
        status=Host.Status.ONLINE,
        last_checkin__lt=cutoff,
    )
    # A host in a maintenance window is still marked offline — it genuinely
    # is down, and hiding that would be lying. Only the page is suppressed,
    # so stale_list (which drives alert creation) excludes it while stale
    # (which drives the status update) does not.
    stale_list = list(stale.filter(_not_in_maintenance()))
    count = stale.update(status=Host.Status.OFFLINE)
    if count:
        logger.info("Marked %d stale hosts as offline", count)
    to_page = []
    for host in stale_list:
        already_firing = Alert.objects.filter(
            host=host,
            rule=None,
            state__in=[Alert.State.FIRING, Alert.State.ACKNOWLEDGED],
            message__startswith=OFFLINE_PREFIX,
        ).exists()
        if already_firing:
            continue
        parent = _parent_down(host)
        message = f"{OFFLINE_PREFIX} {host.hostname} has not checked in for 5+ minutes"
        if parent is not None:
            message += f" (it depends on {parent.hostname}, which is offline)"
        alert = Alert.objects.create(
            host=host,
            rule=None,
            state=Alert.State.FIRING,
            severity="warning",
            message=message,
            metric_value=None,
        )
        # A scheduled maintenance window holds the notice back (the host is
        # not in stale_list's maintenance_until exclusion, only in a window);
        # notified_at stays null then, so its return is not announced either.
        # A host behind an offline parent is not paged for: the parent's own
        # alert is the page. _send_late_offline_notices sends this one later,
        # once the parent is back and this host is still down.
        if parent is None:
            to_page.append(alert)

    for alert in _send_offline_notices(to_page, "firing"):
        alert.notified_at = now()
        alert.save(update_fields=["notified_at"])
    _send_late_offline_notices()
    sent = _send_owed_resolutions()
    return f"{count} hosts marked offline, {sent} back-online notices sent"


def _send_owed_resolutions() -> int:
    """Send the resolved notices that check-ins left owing (see
    apps.hosts.views.agent). Only an alert whose firing notice went out
    announces its end. The count is the number of alerts the notices covered,
    so a grouped notice counts as the hosts it names."""
    owed = list(Alert.objects.filter(resolve_pending=True).select_related("host"))
    announced = [a for a in owed if a.notified_at is not None]
    sent = len(_send_offline_notices(announced, "resolved"))
    # An offline notice still un-sent here belongs to an outage nobody was
    # paged for: its end stays quiet with its beginning, and the flag clears
    # so no later pass pages over an outage nobody heard begin.
    Alert.objects.filter(pk__in=[a.pk for a in owed]).update(resolve_pending=False)
    return sent


def _send_late_offline_notices() -> int:
    """Send the offline notices held back earlier, now that nothing holds them:
    the parent came back while this host is still down, or the maintenance
    window ended. Acknowledged alerts are left alone — someone already knows —
    and so is a notice whose host has since come back: only an outage still
    unfinished is worth a page."""
    sent = 0
    held = (Alert.objects
            .filter(rule=None, state=Alert.State.FIRING, notified_at=None,
                    message__startswith=OFFLINE_PREFIX,
                    host__status=Host.Status.OFFLINE)
            .select_related("host", "host__depends_on"))
    for alert in held:
        if _parent_down(alert.host) is not None:
            continue
        if dispatch_alert_notification(alert, event="firing"):
            alert.notified_at = now()
            alert.save(update_fields=["notified_at"])
            sent += 1
    return sent


def _metricpoint_has_retention_policy() -> bool:
    """True when a TimescaleDB retention policy owns metrics_metricpoint's
    expiry. False on an Apache-licensed build, which has no policies."""
    from django.db import connection

    try:
        with connection.cursor() as cur:
            cur.execute(
                "SELECT 1 FROM timescaledb_information.jobs "
                "WHERE proc_name = 'policy_retention' AND hypertable_name = 'metrics_metricpoint'"
            )
            return cur.fetchone() is not None
    except Exception:
        return False


def _metricpoint_is_hypertable() -> bool:
    """True when metrics_metricpoint has been converted to a TimescaleDB
    hypertable (migration 0002). On a hypertable, retention is owned by a
    native drop_chunks policy, so the row-by-row DELETE below must not run —
    DELETE on compressed chunks is slow and never returns disk to the OS."""
    from django.db import connection

    if connection.vendor != "postgresql":
        return False
    try:
        with connection.cursor() as cur:
            cur.execute(
                "SELECT 1 FROM timescaledb_information.hypertables "
                "WHERE hypertable_name = 'metrics_metricpoint'"
            )
            return cur.fetchone() is not None
    except Exception:
        # timescaledb_information not present (plain Postgres) — treat as plain.
        return False


@shared_task(name="metrics.prune_old_metric_points")
@scoping.system_job(reason="background job: retention prunes every site's metrics")
def prune_old_metric_points():
    """Delete MetricPoints older than VIGIL_METRIC_RETENTION_DAYS (default: 30).

    Fallback path only. When the table is a TimescaleDB hypertable the native
    retention policy handles expiry (and frees disk per chunk), so this no-ops.
    """
    retention_days = getattr(settings, "VIGIL_METRIC_RETENTION_DAYS", 30)
    cutoff = now() - timedelta(days=retention_days)
    # Device check results (S9) follow the metrics' retention. They are an
    # ordinary table even on TimescaleDB, so they are pruned here first, before
    # any of the hypertable branches below return.
    from apps.hosts.models import CheckResult, InterfaceSample
    CheckResult.objects.filter(time__lt=cutoff).delete()
    # Interface samples are the same history at a finer grain (S9 05d).
    InterfaceSample.objects.filter(time__lt=cutoff).delete()
    if _metricpoint_is_hypertable():
        if _metricpoint_has_retention_policy():
            return "Retention handled by TimescaleDB drop_chunks policy; DELETE skipped"
        # An Apache-licensed TimescaleDB has hypertables but no retention
        # policies (migration 0002 stops before them). drop_chunks itself is in
        # that build, and frees disk per chunk as the policy would.
        from django.db import connection
        with connection.cursor() as cur:
            cur.execute("SELECT drop_chunks('metrics_metricpoint', older_than => %s)",
                        [timedelta(days=retention_days)])
            dropped = len(cur.fetchall())
        return f"Dropped {dropped} metric chunks older than {retention_days} days"
    deleted, _ = MetricPoint.objects.filter(time__lt=cutoff).delete()
    if deleted:
        logger.info("Pruned %d metric points older than %d days", deleted, retention_days)
    return f"Pruned {deleted} metric points older than {retention_days} days"


# ---------------------------------------------------------------------------
# Docker image update alerts
# ---------------------------------------------------------------------------

def _get_or_create_docker_rule() -> AlertRule:
    """Return the sentinel AlertRule for Docker outdated-image alerts.

    enabled=False so the standard metric evaluation engine ignores it;
    check_docker_image_updates() manages firing and resolving directly.
    """
    rule, _ = AlertRule.objects.get_or_create(
        name="Docker: Outdated Image",
        defaults={
            "category": "docker",
            "metric": "image_outdated",
            "operator": "gt",
            "threshold": 0,
            "severity": AlertRule.Severity.WARNING,
            "duration_seconds": 0,
            "enabled": False,
            "is_default": True,
        },
    )
    return rule


@shared_task(name="alerts.check_docker_image_updates")
@scoping.system_job(reason="background job: image updates are checked for every site's hosts")
def check_docker_image_updates():
    """Evaluate docker/image_outdated metrics and fire or resolve per-container alerts."""
    with advisory_lock("alerts.check_docker_image_updates") as acquired:
        if not acquired:
            return "alerts.check_docker_image_updates already running — skipped"
        return _check_docker_image_updates()


def _check_docker_image_updates():
    rule = _get_or_create_docker_rule()
    online_hosts = Host.objects.filter(status=Host.Status.ONLINE)
    window = now() - timedelta(minutes=15)
    fired = resolved = 0

    for host in online_hosts:
        points = MetricPoint.objects.filter(
            host=host,
            category="docker",
            metric="image_outdated",
            time__gte=window,
        ).order_by("-time")

        # Latest point per container (ordered desc, first-seen wins)
        latest_by_container: dict[str, MetricPoint] = {}
        for pt in points:
            key = pt.labels.get("container_name", "")
            if key and key not in latest_by_container:
                latest_by_container[key] = pt

        for container_name, pt in latest_by_container.items():
            image = pt.labels.get("image", "unknown")
            existing = Alert.objects.filter(
                host=host,
                rule=rule,
                state__in=[Alert.State.FIRING, Alert.State.ACKNOWLEDGED],
                message__contains=f"'{container_name}'",
            ).first()

            if pt.value >= 1.0 and not existing:
                alert = Alert.objects.create(
                    host=host,
                    rule=rule,
                    state=Alert.State.FIRING,
                    severity=AlertRule.Severity.WARNING,
                    message=f"Docker: Container '{container_name}' is running an outdated image ({image})",
                    metric_value=1.0,
                    fix_context={"container_name": container_name, "image": image},
                )
                fired += 1
                logger.info("Docker alert fired: %s on %s (%s)", container_name, host.hostname, image)
                dispatch_alert_notification(alert, event="firing")

            elif pt.value == 0.0 and existing and existing.state in (
                Alert.State.FIRING, Alert.State.ACKNOWLEDGED,
            ):
                # Resolve both FIRING and ACKNOWLEDGED alerts. An ack
                # means "I see this," not "leave it open forever" — once
                # the agent confirms the container is on the latest
                # image, the alert has served its purpose either way.
                existing.state = Alert.State.RESOLVED
                existing.resolved_at = now()
                existing.save(update_fields=["state", "resolved_at"])
                resolved += 1
                logger.info("Docker alert resolved: %s on %s", container_name, host.hostname)
                dispatch_alert_notification(existing, event="resolved")

        resolved += _resolve_alerts_for_departed_containers(host, rule, window)

    return f"Docker image check: {fired} fired, {resolved} resolved"


def _resolve_alerts_for_departed_containers(host, rule, window) -> int:
    """Resolve outdated-image alerts for containers the host no longer runs.

    A container that is removed stops emitting metric points altogether, and
    the resolve branch above only ever runs when a *fresh* point arrives saying
    the image is current. So tearing down a stack left its alerts firing for
    good, pointing at containers that no longer existed.

    The container table is refreshed wholesale on every check-in that carries a
    docker payload, so it is the authority on what is actually running. It is
    only trustworthy when a payload arrived recently: a host whose agent has
    stopped reporting docker has an empty table too, and resolving on that
    would hide real alerts rather than stale ones.
    """
    if not host.docker_snapshot_at or host.docker_snapshot_at < window:
        return 0

    running = {
        name.strip().lower()
        for name in host.docker_containers.values_list("name", flat=True)
        if name
    }

    resolved = 0
    open_alerts = Alert.objects.filter(
        host=host, rule=rule,
        state__in=[Alert.State.FIRING, Alert.State.ACKNOWLEDGED],
    )
    for alert in open_alerts:
        name = (alert.fix_context or {}).get("container_name", "")
        if not name or name.strip().lower() in running:
            continue
        alert.state = Alert.State.RESOLVED
        alert.resolved_at = now()
        alert.save(update_fields=["state", "resolved_at"])
        resolved += 1
        logger.info("Docker alert resolved (container gone): %s on %s",
                    name, host.hostname)
        dispatch_alert_notification(alert, event="resolved")
    return resolved


# ---------------------------------------------------------------------------
# Outdated agent version alerts
# ---------------------------------------------------------------------------

def _version_key(version: str) -> tuple[int, ...] | None:
    """(2026, 7, 1) for "2026.7.1", or None when that cannot be read.

    Trailing letters are tolerated because Vigil has shipped them —
    "2026.1.8b" sorts as (2026, 1, 8). None means "unparseable", which
    callers must treat as unknown rather than as any particular ordering.
    """
    if not version:
        return None
    parts = []
    for chunk in version.strip().lstrip("vV").split("."):
        digits = ""
        for char in chunk:
            # ASCII digits only: str.isdigit() is also true for "²" and other
            # Unicode digits that int() refuses, and agent_version is whatever
            # an agent sent. One such host used to crash the hourly check.
            if char not in "0123456789":
                break
            digits += char
        if not digits:
            return None
        parts.append(int(digits))
    return tuple(parts) or None


def _is_older(reported: str, expected: str) -> bool:
    """True only when *reported* is provably behind *expected*.

    This used to be ``reported != expected``, which called an agent NEWER
    than the server "outdated" — so rolling the server back lit up the whole
    fleet with warnings telling operators to upgrade agents that were already
    ahead. Nothing here is actionable in that direction: the server is the
    thing that is behind, and the agent is fine.

    Unparseable on either side returns False. An alert that cannot be
    justified is worse than a missing one, because it trains people to
    ignore the ones that matter.
    """
    left, right = _version_key(reported), _version_key(expected)
    if left is None or right is None:
        return False
    # Compare on equal footing: (2026, 7) is not behind (2026, 7, 0).
    width = max(len(left), len(right))
    left += (0,) * (width - len(left))
    right += (0,) * (width - len(right))
    if left != right:
        return left < right
    # Same release number: a release candidate or experimental build is behind
    # its final release, and rc1 behind rc2. An rc against an ex build has no
    # order between them, so it never warns.
    lpre, rpre = _prerelease(reported), _prerelease(expected)
    if lpre and not rpre:
        return True
    if lpre and rpre and lpre[0] == rpre[0]:
        return lpre[1] < rpre[1]
    return False


def _prerelease(version: str) -> tuple[str, int] | None:
    """("rc", 1) for "2026.17.0-rc1", ("ex", 3) for "-ex3", else None."""
    import re

    match = re.search(r"-(rc|ex)(\d+)\s*$", version or "")
    return (match.group(1), int(match.group(2))) if match else None


def _open_version_alert(host, prefix: str):
    """The host's open alert whose message starts with *prefix*, or None. An
    acknowledged one is open too: an ack is "I see this", not "leave it open"."""
    return Alert.objects.filter(
        host=host, rule=None, message__startswith=prefix,
        state__in=[Alert.State.FIRING, Alert.State.ACKNOWLEDGED]).first()


def _fire_version_alert(host, message: str) -> str:
    alert = Alert.objects.create(
        host=host, rule=None, state=Alert.State.FIRING, severity="warning",
        message=message, metric_value=None,
        fix_context={"host_id": str(host.id), "hostname": host.hostname})
    logger.info("Alert fired: %s", message)
    dispatch_alert_notification(alert, event="firing")
    return "fired"


def _resolve_version_alert(alert) -> str:
    # Claimed in one statement: the hourly job and a recheck may both get here,
    # and only one of them may send the notice.
    claimed = Alert.objects.filter(
        pk=alert.pk, state__in=[Alert.State.FIRING, Alert.State.ACKNOWLEDGED],
    ).update(state=Alert.State.RESOLVED, resolved_at=now())
    if not claimed:
        return ""
    alert.refresh_from_db()
    logger.info("Alert resolved: %s", alert.message)
    dispatch_alert_notification(alert, event="resolved")
    return "resolved"


def _sync_outdated_alert(host, current_version: str) -> str:
    """Open, reword or close one host's "Agent outdated" alert. Answers "fired",
    "resolved" or ""."""
    if not host.agent_version:
        return ""
    existing = _open_version_alert(host, AGENT_OUTDATED_ALERT_PREFIX)
    if not _is_older(host.agent_version, current_version):
        return _resolve_version_alert(existing) if existing else ""
    message = (f"{AGENT_OUTDATED_ALERT_PREFIX} {host.hostname} is running "
               f"v{host.agent_version} (current: v{current_version})")
    if existing is None:
        return _fire_version_alert(host, message)
    if existing.message != message:
        # The server or the agent changed version, and the agent is still
        # behind: the same alert, so nobody is notified a second time.
        existing.message = message
        existing.save(update_fields=["message"])
    return ""


@shared_task(name="alerts.check_outdated_agents")
@scoping.system_job(reason="background job: agent versions are checked for every site's hosts")
def check_outdated_agents():
    """Fire an alert for any online host running an older agent version."""
    with advisory_lock("alerts.check_outdated_agents") as acquired:
        if not acquired:
            return "alerts.check_outdated_agents already running — skipped"
        return _check_outdated_agents()


def _check_outdated_agents():
    from django.conf import settings as _s
    current_version = getattr(_s, "VIGIL_AGENT_VERSION", "")
    if not current_version:
        return "VIGIL_AGENT_VERSION not set, skipping"

    outcomes = [_sync_outdated_alert(host, current_version)
                for host in Host.objects.filter(status=Host.Status.ONLINE)]
    fired, resolved = outcomes.count("fired"), outcomes.count("resolved")
    return f"Agent version check: {fired} fired, {resolved} resolved"


#: How the below-window alert finds its own rows again — the dedupe key of the
#: rule below, and what distinguishes it from every other ad-hoc alert.
AGENT_WINDOW_ALERT_PREFIX = "Agent below supported window:"


@shared_task(name="alerts.check_agent_window")
@scoping.system_job(reason="background job: the agent support window is checked for every site's hosts")
def check_agent_window():
    """Fire an alert for any host whose agent sits below the supported window."""
    with advisory_lock("alerts.check_agent_window") as acquired:
        if not acquired:
            return "alerts.check_agent_window already running — skipped"
        return _check_agent_window()


def _sync_window_alert(host, minimum: str) -> str:
    """Open or close one host's below-window alert. Answers "fired", "resolved" or ""."""
    from apps.hosts.versions import agent_supported

    # `_version_key` is what the neighbouring rule uses and what its tests
    # call a hostile string "unknown": int() refuses "2026.²" even though
    # str.isdigit() accepts it. An unreadable version is not a *below-window*
    # one — there is no build to name as the upgrade — so it alerts nobody and
    # must not stop the sweep for the hosts behind it in the loop.
    if _version_key(host.agent_version) is None:
        return ""
    existing = _open_version_alert(host, AGENT_WINDOW_ALERT_PREFIX)
    if agent_supported(host.agent_version, minimum):
        return _resolve_version_alert(existing) if existing else ""
    if existing:
        return ""
    return _fire_version_alert(host, f"{AGENT_WINDOW_ALERT_PREFIX} {host.hostname} is running "
                                     f"v{host.agent_version}; this server supports v{minimum} "
                                     f"and newer")


@shared_task(name="alerts.recheck_agent_version")
@scoping.system_job(reason="background job: one host's version alerts after its agent changed version")
def recheck_agent_version(host_id):
    """Close one host's version alerts if its new agent version ends them: an
    upgraded machine must not look outdated until the next hourly check.

    It never opens one. The agent says which version it runs, so one that
    changed its story at every check-in could page somebody each time."""
    from apps.hosts.versions import agent_supported

    host = Host.objects.filter(pk=host_id, status=Host.Status.ONLINE).first()
    if host is None or _version_key(host.agent_version) is None:
        return "nothing to check"
    current = getattr(settings, "VIGIL_AGENT_VERSION", "")
    minimum = getattr(settings, "VIGIL_AGENT_MIN_SUPPORTED", "")
    over = []
    if current and not _is_older(host.agent_version, current):
        over.append(AGENT_OUTDATED_ALERT_PREFIX)
    if minimum and agent_supported(host.agent_version, minimum):
        over.append(AGENT_WINDOW_ALERT_PREFIX)
    alerts = [alert for prefix in over if (alert := _open_version_alert(host, prefix))]
    return f"{sum(_resolve_version_alert(a) == 'resolved' for a in alerts)} resolved"


def _check_agent_window():
    """One open alert per below-window host, resolved when it is inside again.

    The window (issue #67) is a support policy, not a capability: a flagged
    agent keeps working, so this rule says nothing about the tasks it runs —
    that is what the "Agent outdated" version-drift check and the task gates
    are for. A host whose reported version cannot be read is *not* alerted here
    even though `agent_supported()` calls it unsupported: a message naming no
    build to upgrade to is one nobody can act on, so the UI carries that case as
    "version unknown" instead.
    """
    minimum = getattr(settings, "VIGIL_AGENT_MIN_SUPPORTED", "") or ""
    if not minimum:
        return "VIGIL_AGENT_MIN_SUPPORTED not set, skipping"

    # Approved hosts only: a pending or rejected enrolment is not in the fleet.
    outcomes = [_sync_window_alert(host, minimum)
                for host in Host.objects.filter(status__in=[Host.Status.ONLINE, Host.Status.OFFLINE])]
    fired, resolved = outcomes.count("fired"), outcomes.count("resolved")
    return f"Agent support window check: {fired} fired, {resolved} resolved"


@shared_task(name="alerts.prune_old_alerts")
@scoping.system_job(reason="background job: retention prunes every site's alerts")
def prune_old_alerts() -> str:
    """Delete resolved alerts past their retention window.

    Nothing pruned alerts_alert, and it is the one growing table whose rate is
    set by how often the evaluator runs rather than by how much hardware
    exists: every firing left a row forever. Only RESOLVED rows are removed —
    a firing or acknowledged alert is live state, and an operator deleting
    their own history is a different decision from Vigil doing it silently.
    """
    from django.conf import settings

    days = int(setting("VIGIL_ALERT_RETENTION_DAYS"))
    if days <= 0:
        return "Alert retention disabled (VIGIL_ALERT_RETENTION_DAYS=0)"
    cutoff = now() - timedelta(days=days)
    deleted, _ = Alert.objects.filter(
        state=Alert.State.RESOLVED, resolved_at__lt=cutoff).delete()
    device_deleted, _ = DeviceAlert.objects.filter(
        state=DeviceAlert.State.RESOLVED, resolved_at__lt=cutoff).delete()
    deleted += device_deleted
    if deleted:
        logger.info("Pruned %d resolved alert(s) older than %d days",
                    deleted, days)
    return (f"Pruned {deleted} resolved alert(s) "
            f"({device_deleted} for a device) older than {days} days")


# ── security requirements (103.2) ────────────────────────────────────────────

_OPEN = (Alert.State.FIRING, Alert.State.ACKNOWLEDGED)

#: The requirement fields that make each check demanded of a host.
_SECURITY_REQUIRED_BY = {
    "av": "require_av",
    "encryption": "require_encryption",
    "admins": "max_local_admins",
}


def _check_required(req, check) -> bool:
    """Whether *req* demands *check* of a host. The two flags are booleans;
    a local-admin cap is demanded by being set, and a cap of 0 ("none
    allowed") is a cap — so it is tested against None, not for truthiness."""
    value = getattr(req, _SECURITY_REQUIRED_BY[check])
    return value is not None if check == "admins" else bool(value)


@shared_task(name="alerts.evaluate_security_requirements")
@scoping.system_job(reason="background job: security requirements are checked for every site's hosts")
def evaluate_security_requirements():
    """Raise one alert per violated security check per host; resolve on compliance."""
    with advisory_lock("alerts.evaluate_security_requirements") as acquired:
        if not acquired:
            return "alerts.evaluate_security_requirements already running — skipped"
        return _evaluate_security_requirements()


def _evaluate_security_requirements():
    from apps.hosts import security_posture as posture
    from apps.hosts.models import SecurityRequirement

    from .maintenance import hosts_in_maintenance

    # The newest enabled row per site wins; a site with no row of its own
    # answers to the global one (null site_id).
    rows = {}
    for req in SecurityRequirement.objects.filter(enabled=True):
        rows[req.site_id] = req

    open_by_host = {}
    for alert in Alert.objects.filter(source_key__startswith="security:",
                                      rule__isnull=True, state__in=_OPEN).select_related("host"):
        # A task writes its own keys, so one is ours only on the host it names.
        for check in posture.SECURITY_CHECKS:
            if alert.source_key == posture.source_key(check, alert.host_id):
                open_by_host.setdefault(alert.host_id, {})[check] = alert

    # Approved hosts only, and as everywhere else none in maintenance. An
    # offline host's last report still counts while it is fresh.
    hosts = (Host.objects.filter(status__in=[Host.Status.ONLINE, Host.Status.OFFLINE])
             .filter(_not_in_maintenance()))
    hosts = list(hosts.exclude(pk__in=hosts_in_maintenance(hosts)))
    scoping.prime_site_ids(hosts)
    fired = resolved = 0

    for host in hosts:
        req = rows.get(scoping.site_id_of(host), rows.get(None))
        open_alerts = open_by_host.get(host.pk, {})
        fresh = None
        for check in posture.SECURITY_CHECKS:
            required = req is not None and _check_required(req, check)
            alert = open_alerts.get(check)
            if not required:
                # Not demanded (no row, check off): the host cannot violate it.
                if alert is not None and _resolve_own(alert):
                    resolved += 1
                continue
            if fresh is None:
                fresh = posture.fresh_posture(host)
            if check == "av":
                bad = posture.av_violation(fresh, req.max_signature_age_days)
            elif check == "encryption":
                bad = posture.encryption_violation(fresh)
            else:
                bad = posture.admins_violation(fresh, req.max_local_admins)
            if bad is None:
                continue  # unknown, not reported or stale: no evidence either way
            if bad:
                if alert is None:
                    _raise_security(host, check, fresh, req)
                    fired += 1
            elif alert is not None and _resolve_own(alert):
                resolved += 1

    return f"Security requirements: {fired} fired, {resolved} resolved"


def _raise_security(host, check, fresh, req) -> None:
    """Open the one alert this check has on this host, and page the channels."""
    from apps.hosts import security_posture as posture

    if check == "av":
        reasons = []
        products = (fresh.get("av") or {}).get("products") if isinstance(fresh.get("av"), dict) else None
        if isinstance(products, list):
            states = [p.get("enabled") for p in products if isinstance(p, dict)]
            if True not in states and None not in states:
                reasons.append("no antivirus is enabled")
        age = posture.judged_signature_age(fresh)
        if age is not None and age > req.max_signature_age_days:
            reasons.append(f"signatures are {age} days old (max {req.max_signature_age_days})")
        detail = " and ".join(reasons) or "antivirus requirement not met"
    elif check == "encryption":
        volumes = (fresh.get("encryption") or {}).get("volumes") or []
        mounts = ", ".join(str(v.get("mount") or "?") for v in volumes
                           if isinstance(v, dict) and v.get("protected") is False)
        detail = f"unencrypted volume(s): {mounts}"
    else:
        detail = (f"{posture.admin_count(fresh)} local administrators "
                  f"(max {req.max_local_admins})")

    alert = Alert.objects.create(
        host=host, rule=None, state=Alert.State.FIRING, severity="warning",
        message=f"Security requirement ({check}) on {host.hostname}: {detail}",
        source_key=posture.source_key(check, host.pk),
        fix_context={"host_id": str(host.id), "hostname": host.hostname,
                     "check": check})
    logger.info("Security requirement alert fired: %s (%s)", host.hostname, check)
    dispatch_alert_notification(alert, event="firing")


def _resolve_own(alert) -> bool:
    """Close an alert Vigil opened without a rule, and send its resolution."""
    alert.state = Alert.State.RESOLVED
    alert.resolved_at = now()
    alert.acknowledged_until = None
    alert.save(update_fields=["state", "resolved_at", "acknowledged_until"])
    logger.info("Alert resolved: %s (%s)",
                alert.host.hostname, alert.source_key)
    dispatch_alert_notification(alert, event="resolved")
    return True


# ── disk health (102.1) ──────────────────────────────────────────────────────


@shared_task(name="alerts.evaluate_storage_health")
@scoping.system_job(reason="background job: disk health is checked for every site's hosts")
def evaluate_storage_health():
    """One alert per failing disk or array; closed once the agent reads it as fine."""
    with advisory_lock("alerts.evaluate_storage_health") as acquired:
        if not acquired:
            return "alerts.evaluate_storage_health already running — skipped"
        return _evaluate_storage_health()


def _evaluate_storage_health():
    from apps.hosts import storage_health

    from .maintenance import hosts_in_maintenance

    hosts = (Host.objects.filter(status__in=[Host.Status.ONLINE, Host.Status.OFFLINE],
                                 storage_health__isnull=False)
             .filter(_not_in_maintenance()))
    fired = resolved = 0
    for host in hosts.exclude(pk__in=hosts_in_maintenance(hosts)):
        if not storage_health.is_fresh(host):
            continue  # nobody has looked lately: no evidence either way
        prefix = storage_health.source_key(host.pk)
        open_alerts = {alert.source_key: alert for alert in Alert.objects.filter(
            host=host, rule__isnull=True, source_key__startswith=prefix, state__in=_OPEN)}
        for name, (severity, message) in storage_health.problems(host.storage_health).items():
            key = storage_health.source_key(host.pk, name)
            fired += _raise_own(host, open_alerts.pop(key, None), key, severity,
                                    f"{message} on {host.hostname}")
        for key, alert in open_alerts.items():
            if storage_health.is_known(host.storage_health, key.removeprefix(prefix)):
                _resolve_own(alert)
                resolved += 1
    return f"Disk health: {fired} fired, {resolved} resolved"


def _raise_own(host, alert, key, severity, message) -> bool:
    """Open the alert, or bring the open one up to date. True when channels hear of it."""
    if alert is None:
        alert = Alert.objects.create(
            host=host, rule=None, state=Alert.State.FIRING, severity=severity,
            message=message, source_key=key,
            fix_context={"host_id": str(host.id), "hostname": host.hostname})
    elif (alert.severity, alert.message) == (severity, message):
        return False
    else:
        worse = severity == "critical" and alert.severity != "critical"
        alert.severity, alert.message = severity, message
        if worse:  # acknowledged as a warning, not as this
            alert.state, alert.acknowledged_until = Alert.State.FIRING, None
        alert.save(update_fields=["severity", "message", "state", "acknowledged_until"])
        if not worse:
            return False
    logger.info("Alert fired: %s (%s)", host.hostname, key)
    dispatch_alert_notification(alert, event="firing")
    return True


# ── backup jobs that report in (102.2) ───────────────────────────────────────


@shared_task(name="alerts.evaluate_backup_jobs")
@scoping.system_job(reason="background job: backup jobs are checked for every site's hosts")
def evaluate_backup_jobs():
    """One alert per backup job that failed or is late; closed by its next success."""
    with advisory_lock("alerts.evaluate_backup_jobs") as acquired:
        if not acquired:
            return "alerts.evaluate_backup_jobs already running — skipped"
        return _evaluate_backup_jobs()


def _backup_problem(job) -> str:
    if job.state == "failed":
        return f"Backup {job.name} failed on {job.host.hostname}" + (
            f": {job.last_message}" if job.last_message else "")
    if job.state == "late":
        last = f"last succeeded {job.last_success_at:%Y-%m-%d %H:%M} UTC" if job.last_success_at else "never succeeded"
        return f"Backup {job.name} is late on {job.host.hostname}: {last}"
    return ""


def _evaluate_backup_jobs():
    from apps.backups.models import BackupJob

    from .maintenance import hosts_in_maintenance

    open_alerts = {alert.source_key: alert for alert in Alert.objects.filter(
        rule__isnull=True, source_key__startswith="backup:", state__in=_OPEN).select_related("host")}
    approved = Host.objects.filter(status__in=[Host.Status.ONLINE, Host.Status.OFFLINE])
    judged = approved.filter(_not_in_maintenance())
    judged = set(judged.values_list("pk", flat=True)) - set(hosts_in_maintenance(judged))
    fired = resolved = 0
    for job in BackupJob.objects.select_related("host"):
        key = f"backup:{job.pk}"
        alert = open_alerts.pop(key, None)
        if job.host_id not in judged:
            continue
        if job.state == "late" and job.host.status == Host.Status.OFFLINE:
            continue  # a machine that is down cannot back up, and has its own alert
        if problem := _backup_problem(job):
            fired += _raise_own(job.host, alert, key, "critical", problem)
        elif alert:
            resolved += _resolve_own(alert)
    for alert in open_alerts.values():  # the job was deleted
        resolved += _resolve_own(alert)
    return f"Backup jobs: {fired} fired, {resolved} resolved"


# ── warranty expiry (107.3) ──────────────────────────────────────────────────


@shared_task(name="alerts.evaluate_warranty_expiry")
@scoping.system_job(reason="background job: warranty dates are checked for every site's hosts")
def evaluate_warranty_expiry():
    """One info alert per host whose warranty ends soon."""
    with advisory_lock("alerts.evaluate_warranty_expiry") as acquired:
        if not acquired:
            return "alerts.evaluate_warranty_expiry already running — skipped"
        return _evaluate_warranty_expiry()


def _evaluate_warranty_expiry():
    from apps.hosts.models import HostLifecycle
    from vigil.licensing import has_feature

    # Turned off or unlicensed, nothing is due, which closes what was open.
    days = int(setting("VIGIL_WARRANTY_ALERT_DAYS") or 0) if has_feature("warranty_lookup") else 0
    today = localdate()
    due = {}
    if days > 0:
        rows = (HostLifecycle.objects.filter(warranty_end__lte=today + timedelta(days=days),
                                             host__status__in=[Host.Status.ONLINE, Host.Status.OFFLINE])
                .exclude(state=HostLifecycle.State.RETIRED).select_related("host"))
        due = {f"warranty:{row.host_id}": row for row in rows}
    fired = resolved = 0
    # A task writes its own keys, so one is ours only on the host it names.
    for alert in Alert.objects.filter(source_key__startswith="warranty:", rule__isnull=True,
                                      state__in=_OPEN).select_related("host"):
        if alert.source_key != f"warranty:{alert.host_id}":
            continue
        row = due.pop(alert.source_key, None)
        if row is None:
            _resolve_own(alert)
            resolved += 1
        elif alert.message != _warranty_message(row):
            alert.message = _warranty_message(row)
            alert.save(update_fields=["message"])
    for key, row in due.items():
        # An alert outlives the last day, since passing it renews nothing. But a
        # warranty that had already ended is old news and opens none.
        if row.warranty_end < today:
            continue
        alert = Alert.objects.create(
            host=row.host, rule=None, state=Alert.State.FIRING, severity=AlertRule.Severity.INFO,
            message=_warranty_message(row), source_key=key,
            fix_context={"host_id": str(row.host_id), "hostname": row.host.hostname})
        dispatch_alert_notification(alert, event="firing")
        fired += 1
    return f"Warranty expiry: {fired} fired, {resolved} resolved"


def _warranty_message(row) -> str:
    return f"The warranty of {row.host.hostname} ends on {row.warranty_end.isoformat()}"
