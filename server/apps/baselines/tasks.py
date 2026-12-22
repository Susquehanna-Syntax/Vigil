"""Five-minute beat sweep for due configuration-baseline audits."""

from datetime import datetime, timedelta

from celery import shared_task
from django.utils.timezone import now

from apps.stacks.container_updates import _dow_matches, _field_matches, _local
from vigil import scoping

from .targeting import dispatch_baseline

#: How far back a sweep looks for a missed time, after the server was down.
CATCH_UP = timedelta(days=1)


def cron_matches(baseline, at: datetime) -> bool:
    """Whether the baseline's schedule names this minute on the install's clock."""
    at = _local(at)
    return (_field_matches(baseline.cron_minute, at.minute, 0, 59)
            and _field_matches(baseline.cron_hour, at.hour, 0, 23)
            and _dow_matches(baseline.cron_dow, at))


def baseline_due(baseline, at: datetime) -> bool:
    """Whether a scheduled minute has passed since the baseline last ran."""
    minute = at.replace(second=0, microsecond=0)
    since = max(baseline.last_run_at, at - CATCH_UP)
    while minute > since:
        if cron_matches(baseline, minute):
            return True
        minute -= timedelta(minutes=1)
    return False


@shared_task(name="baselines.run_due_baselines")
@scoping.system_job(reason="background job: configuration baseline audits are read-only")
def run_due_baselines(at: datetime | None = None) -> int:
    """Dispatch each enabled baseline whose scheduled time has come."""
    from .models import Baseline

    at = at or now()
    dispatched = 0
    for baseline in Baseline.objects.filter(enabled=True):
        if baseline_due(baseline, at):
            # Claimed first, so that two sweeps at once send one set of tasks.
            if Baseline.objects.filter(pk=baseline.pk, last_run_at=baseline.last_run_at).update(last_run_at=at):
                dispatched += dispatch_baseline(baseline)
    return dispatched
