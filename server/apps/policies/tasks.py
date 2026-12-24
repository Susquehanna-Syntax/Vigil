"""Celery entry point for policy windows, and keeping beat in step."""

import json
import logging

from celery import shared_task
from vigil import scoping

from apps.instance.config import server_zone

logger = logging.getLogger("vigil.policies")


@shared_task
@scoping.system_job(reason="background job: a scheduled policy runs, bounded by its own site")
def run_scheduled_policy(policy_id):
    """Beat fires this when a policy's window opens."""
    from .models import UpdatePolicy
    from .run import run_policy

    policy = UpdatePolicy.objects.filter(pk=policy_id, enabled=True).first()
    if policy is None:
        return "skipped"
    return f"dispatched:{run_policy(policy, user=policy.created_by)['dispatched']}"


@shared_task
@scoping.system_job(reason="background job: wake a policy's offline hosts just before its window")
def run_pre_window_wake(policy_id):
    """Beat fires this ~10 minutes before a policy that opted into
    ``wake_before_window``: a machine switched off overnight has to be awake to
    catch the window, and only its online neighbours can send the packet.

    Every offline host the policy covers is woken through up to three of them.
    Idempotent within a window — a peer still holding a live wake for the same
    machine is reused rather than sent a second task — so a schedule that
    re-fires does not pile up magic packets."""
    from apps.hosts.models import Host
    from apps.hosts.views._common import wake_offline_host

    from .drift import policy_hosts
    from .models import UpdatePolicy

    policy = UpdatePolicy.objects.filter(pk=policy_id, enabled=True,
                                         wake_before_window=True).first()
    if policy is None:
        return "skipped"
    woken = 0
    for host in policy_hosts(policy).filter(status=Host.Status.OFFLINE):
        if wake_offline_host(host, user=policy.created_by)["status"] == "sent":
            woken += 1
    return f"woken:{woken}"


def task_name(policy) -> str:
    return f"policy:{policy.id}"


def wake_task_name(policy) -> str:
    return f"policy:{policy.id}:wake"


def _wake_cron(policy):
    """``(minute, hour, day_of_week)`` ten minutes before the policy's window, or None when
    the window does not open at one fixed minute of one fixed hour. A wake for
    ``5 2 * * *`` is exactly 2:05 minus ten; a wake for ``0 */2 * * *`` could be
    any of twelve times, so the pre-window wake is skipped rather than guessed.
    Wraps over midnight (a 00:05 window wakes at 23:55 the evening before)."""
    from .compile import _PLAIN_INT

    if not (_PLAIN_INT.match(policy.cron_minute or "") and _PLAIN_INT.match(policy.cron_hour or "")):
        return None
    hour, minute = int(policy.cron_hour), int(policy.cron_minute)
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        return None
    total = hour * 60 + minute - 10
    dow = policy.cron_dow or "*"
    if total < 0 and dow != "*":
        # The wake falls on the evening before, so its weekdays move back one:
        # a Monday 00:05 window wakes on Sunday at 23:55, not Monday night.
        days = set()
        for part in dow.split(","):
            # A day or a range ("1-5", the usual weekdays); 7 is Sunday too.
            lo, _, hi = part.partition("-")
            hi = hi or lo
            if not (_PLAIN_INT.match(lo) and _PLAIN_INT.match(hi)):
                return None
            first, last = int(lo), int(hi)
            if first > 7 or last > 7 or first > last:
                return None
            days.update((d - 1) % 7 for d in range(first, last + 1))
        dow = ",".join(str(d) for d in sorted(days))
    total %= 24 * 60
    return str(total % 60), str(total // 60), dow


def sync_periodic_task(policy) -> None:
    """One beat task per enabled policy, at its window's start, plus — for a
    policy that asked to be woken first — a second ten minutes earlier. A
    disabled policy has neither: the rows are deleted rather than left disabled,
    so a re-enable starts from the policy's current window."""
    try:
        from django_celery_beat.models import CrontabSchedule, PeriodicTask
    except Exception:  # noqa: BLE001 — beat not installed: windows just won't open
        logger.warning("django_celery_beat unavailable; policy window not synced")
        return
    if not policy.enabled or policy.pk is None:
        PeriodicTask.objects.filter(name=task_name(policy)).delete()
        PeriodicTask.objects.filter(name=wake_task_name(policy)).delete()
        return
    schedule, _ = CrontabSchedule.objects.get_or_create(
        minute=policy.cron_minute, hour=policy.cron_hour, day_of_month="*",
        month_of_year="*", day_of_week=policy.cron_dow, timezone=server_zone())
    PeriodicTask.objects.update_or_create(
        name=task_name(policy),
        defaults=dict(crontab=schedule, interval=None,
                      task="apps.policies.tasks.run_scheduled_policy",
                      args=json.dumps([str(policy.id)]), enabled=True))

    # The pre-window wake only exists when it is asked for and unambiguous.
    wake = _wake_cron(policy) if policy.wake_before_window else None
    if wake is None:
        PeriodicTask.objects.filter(name=wake_task_name(policy)).delete()
        return
    wake_schedule, _ = CrontabSchedule.objects.get_or_create(
        minute=wake[0], hour=wake[1], day_of_month="*", month_of_year="*",
        day_of_week=wake[2])
    PeriodicTask.objects.update_or_create(
        name=wake_task_name(policy),
        defaults={"crontab": wake_schedule, "interval": None,
                  "task": "apps.policies.tasks.run_pre_window_wake",
                  "args": json.dumps([str(policy.id)]), "enabled": True})


def delete_periodic_task(policy) -> None:
    try:
        from django_celery_beat.models import PeriodicTask
    except Exception:  # noqa: BLE001
        return
    PeriodicTask.objects.filter(name=task_name(policy)).delete()
    PeriodicTask.objects.filter(name=wake_task_name(policy)).delete()
