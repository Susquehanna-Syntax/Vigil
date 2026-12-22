"""The "Baseline drift" alert: one per host and baseline while a rule is not met."""

from django.db import transaction
from django.utils.timezone import now

from apps.alerts.models import Alert, AlertRule

from .models import BaselineResult

RULE_NAME = "Baseline drift"
_OPEN = (Alert.State.FIRING, Alert.State.ACKNOWLEDGED)


def _open_alerts(baseline):
    return Alert.objects.filter(rule__name=RULE_NAME, state__in=_OPEN,
                                fix_context__baseline_id=str(baseline.pk))


def _notify(alert, event) -> None:
    from apps.alerts.notifications import dispatch_alert_notification

    # After the commit: a channel must not hear of something that was rolled back.
    transaction.on_commit(lambda: dispatch_alert_notification(alert, event=event))


def _resolve(alerts) -> None:
    for alert in alerts:
        alert.state, alert.resolved_at = Alert.State.RESOLVED, now()
        alert.save(update_fields=["state", "resolved_at"])
        _notify(alert, "resolved")


def resolve_departed(baseline, hosts=()) -> None:
    """End the alerts of hosts the baseline no longer covers."""
    _resolve(_open_alerts(baseline).exclude(host__in=hosts))


def sync(baseline, host, *, failed: str = "") -> None:
    """Fire, raise or end this host's alert to match its latest results. *failed*
    says why drift that should have been fixed was not."""
    drifted = BaselineResult.objects.filter(
        rule__baseline=baseline, host=host, state=BaselineResult.State.DRIFT).count()
    alert = _open_alerts(baseline).filter(host=host).first()
    if not drifted and not failed:
        _resolve([alert] if alert else [])
        return
    severity = AlertRule.Severity.CRITICAL if failed else AlertRule.Severity.WARNING
    if alert and (alert.severity == severity or not failed):
        return
    message = f"{host.hostname} has drifted from the baseline {baseline.name}: {drifted} rule(s) not met"
    if failed:
        message = f"Vigil could not put {host.hostname} back to the baseline {baseline.name}: {failed}"
    if alert:
        alert.severity, alert.message, alert.state = severity, message, Alert.State.FIRING
        alert.save(update_fields=["severity", "message", "state"])
    else:
        rule, _ = AlertRule.objects.get_or_create(name=RULE_NAME, defaults={
            "category": "baseline", "metric": "drift", "operator": "gt", "threshold": 0,
            "severity": AlertRule.Severity.WARNING, "duration_seconds": 0,
            "enabled": False,       # the metric engine must not evaluate this
            "is_default": True})
        alert = Alert.objects.create(
            host=host, rule=rule, state=Alert.State.FIRING, severity=severity, message=message,
            metric_value=drifted, fix_context={"baseline_id": str(baseline.pk)})
    _notify(alert, "firing")
