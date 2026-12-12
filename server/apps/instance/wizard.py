"""Agent upgrade waves and the 2027.1 banner — the mig.3 runtime.

``start_wave`` freezes an operator's selection into ``AgentUpgradeItem`` rows
(canary hosts first, then the rest in the order picked); ``advance_runs`` is
the whole runner, called once a minute by the beat task
(``instance.upgrade_waves_tick``) and testable at any clock. It sends the
existing ``update_agent`` task exactly the way ``host_update_agent`` does, one
batch at a time, and reads the outcome the way an operator would: a check-in
carrying a newer version is upgraded, a dead task is failed with the task's
own error, and thirty minutes of silence is a failure too. Once failures
climb past the wave's maximum the runner pauses itself — a bad binary
unrolling across a fleet is exactly what the dialog's "pause after" field
exists to stop.

Nothing here talks to agents: the server only ever queues tasks, and the
relay delivers them on each host's next check-in.
"""

from __future__ import annotations

import secrets
from datetime import timedelta

from django.core.cache import cache
from django.db.models import Max
from django.utils import timezone

from apps.accounts.permissions import OWNER, Role, role_of
from apps.hosts.models import Host
from apps.tasks.models import Task
from vigil.locks import advisory_lock

from . import upgrade
from .models import AgentUpgradeItem, AgentUpgradeRun, InstanceSetting

#: A host that has not answered — no check-in, no task result — for this long
#: has missed its update; the item fails and the wave may move on.
HOST_TIMEOUT = timedelta(minutes=30)
#: One runner at a time even with several servers.
LOCK_NAME = "instance.upgrade_waves"

#: The banner's shared check tally, recomputed at most this often.
BANNER_CACHE_KEY = "upgrade:banner:report"
BANNER_CACHE_SECONDS = 600
#: Dismissing the banner is per-user and lasts this long...
BANNER_DISMISS_PREFIX = "upgrade.banner.dismissed."
BANNER_DISMISS_DAYS = 7
#: ...unless the report has grown blockers since.
BANNER_URL = "/settings/upgrade/"

#: Task states that mean "this host's update is not coming".
_TASK_FAILURES = (Task.State.FAILED, Task.State.REJECTED, Task.State.EXPIRED)
_IN_FLIGHT = (Task.State.PENDING, Task.State.DISPATCHED, Task.State.EXECUTING)

Item = AgentUpgradeItem.State
Run = AgentUpgradeRun.State


class WaveRefused(ValueError):
    """The wave as asked for cannot start: unknown host, host mid-upgrade."""


class NoBinaries(WaveRefused):
    """Nothing to send: the server has no signed agent binaries yet."""


def _binary_sha256_map() -> dict[str, str]:
    """Platform -> digest of every binary the agent distribution can serve."""
    from apps.agent_dist.views import all_binary_sha256

    return all_binary_sha256()


def _host_has_registered_key(host: Host) -> bool:
    """Whether this host's agent has registered an agent key.

    Reads the column #66 adds through ``getattr`` so the wave runner ships
    (and reports "unknown") before that migration does.
    """
    return getattr(host, "agent_key_id", None) is not None


# ── waves ─────────────────────────────────────────────────────────────────


def start_wave(*, user, host_ids, batch_size: int = 10,
               wait_seconds: int = 300, max_failures: int = 2,
               canary_tag: str = "") -> AgentUpgradeRun:
    """Queue a wave and return it; nothing is dispatched until the tick.

    Raises :class:`WaveRefused` (a ``ValueError``) when a host is unknown or
    already mid-wave, and :class:`NoBinaries` when the server has nothing to
    serve — both before any row is written, so a refused wave leaves nothing
    behind.
    """
    ordered_ids = list(dict.fromkeys(str(pk) for pk in host_ids))
    if not ordered_ids:
        raise WaveRefused("No hosts selected")

    hosts = {str(h.pk): h for h in Host.objects.filter(pk__in=ordered_ids)}
    missing = [pk for pk in ordered_ids if pk not in hosts]
    if missing:
        raise WaveRefused("Unknown host")
    unenrolled = sorted(h.hostname for h in hosts.values()
                        if h.status in (Host.Status.PENDING, Host.Status.REJECTED))
    if unenrolled:
        # Neither checks in, so the update could only time out as a failure.
        raise WaveRefused(f"{', '.join(unenrolled)} is not an enrolled agent")

    busy = (AgentUpgradeItem.objects
            .filter(host_id__in=ordered_ids,
                    state__in=[Item.QUEUED, Item.SENT],
                    run__state__in=[Run.RUNNING, Run.PAUSED])
            .select_related("host"))
    if busy.exists():
        names = ", ".join(sorted({b.host.hostname for b in busy}))
        raise WaveRefused(f"{names} is already in a live upgrade wave")

    sha_map = _binary_sha256_map()
    if not sha_map:
        raise NoBinaries("No agent binaries are available on the server to update to")

    # The canary hosts go first so a bad digest is caught on a handful of
    # machines rather than across the fleet; within each group the operator's
    # own order holds.
    picked = [hosts[pk] for pk in ordered_ids]
    if canary_tag:
        picked = ([h for h in picked if canary_tag in (h.tags or [])]
                  + [h for h in picked if canary_tag not in (h.tags or [])])

    keys_present = upgrade._agent_keys_present()
    run = AgentUpgradeRun.objects.create(
        created_by=user, batch_size=batch_size, wait_seconds=wait_seconds,
        max_failures=max_failures, canary_tag=canary_tag)
    AgentUpgradeItem.objects.bulk_create(
        AgentUpgradeItem(
            run=run, host=h,
            from_version=h.agent_version or "",
            # Null while agent keys do not exist here: the version-diff proof
            # is all the wave has until #66 lands.
            had_key=None if not keys_present else _host_has_registered_key(h))
        for h in picked)
    return run


def _finish(item: AgentUpgradeItem, state: str, error: str, now) -> None:
    item.state = state
    item.error = error
    item.done_at = now
    item.save(update_fields=["state", "error", "done_at"])


def _read_outcomes(run: AgentUpgradeRun, now) -> None:
    """Move ``sent`` items to ``upgraded``/``failed`` from what the host left
    behind: a task result, a check-in, or thirty silent minutes."""
    for item in (run.items.filter(state=Item.SENT)
                 .select_related("host", "task")):
        task = item.task
        if task is not None and task.state in _TASK_FAILURES:
            _finish(item, Item.FAILED,
                    (task.result_output or "").strip() or f"update task {task.state}",
                    now)
            continue
        if item.sent_at and now - item.sent_at >= HOST_TIMEOUT:
            # No answer at all. Silence is failure: a wave that waits forever
            # on one host never reaches the rest.
            _finish(item, Item.FAILED, "No result in 30 minutes", now)
            continue
        host = Host.objects.get(pk=item.host_id)
        answered = bool(item.sent_at and host.last_checkin
                        and host.last_checkin > item.sent_at)
        if answered and (host.agent_version or "") != item.from_version:
            _finish(item, Item.UPGRADED, "", now)
        elif answered and item.had_key is False and _host_has_registered_key(host):
            # #66's path: the agent proved who it is on this check-in even
            # though the version it reports has not moved yet.
            _finish(item, Item.UPGRADED, "", now)


def _dispatch(run: AgentUpgradeRun, items: list[AgentUpgradeItem], now) -> int:
    sha_map = _binary_sha256_map()
    sent = 0
    for item in items:
        host = item.host
        if host.mode == Host.Mode.MONITOR:
            _finish(item, Item.FAILED,
                    "Host is in monitor mode — it does not execute tasks", now)
            continue
        if not sha_map:
            _finish(item, Item.FAILED,
                    "No agent binaries are available on the server to update to", now)
            continue
        if Task.objects.filter(host=host, action="update_agent",
                               state__in=_IN_FLIGHT).exists():
            _finish(item, Item.FAILED,
                    "An update task is already queued for this host", now)
            continue
        # Identical to host_update_agent's task: the relay signs and delivers
        # it, and the agent decides whether its allowlist permits it.
        task = Task.objects.create(
            host=host,
            requested_by=run.created_by,
            action="update_agent",
            params={"binary_sha256": dict(sha_map)},
            risk_level=Task.RiskLevel.STANDARD,
            state=Task.State.PENDING,
            nonce=secrets.token_hex(32),
        )
        item.state = Item.SENT
        item.task = task
        item.sent_at = now
        item.save(update_fields=["state", "task", "sent_at"])
        sent += 1
    return sent


def _advance_run(run: AgentUpgradeRun, now) -> int:
    _read_outcomes(run, now)

    failures = run.items.filter(state=Item.FAILED)
    if run.resumed_at is not None:
        # Resumed past its failures: only new ones can pause it again.
        failures = failures.filter(done_at__gt=run.resumed_at)
    if failures.count() > run.max_failures:
        run.state = Run.PAUSED
        run.save(update_fields=["state"])
        return 0

    live = run.items.filter(state=Item.SENT).exists()
    queued = list(run.items.filter(state=Item.QUEUED)
                  .select_related("host").order_by("id"))
    if not queued:
        if not live:
            run.state = Run.DONE
            run.save(update_fields=["state"])
        return 0
    if live:
        # The current batch has not finished reporting.
        return 0

    last_done = run.items.filter(done_at__isnull=False).aggregate(m=Max("done_at"))["m"]
    if last_done is not None and now < last_done + timedelta(seconds=run.wait_seconds):
        # The batch is done; the quiet period between batches is not.
        return 0

    return _dispatch(run, queued[:run.batch_size], now)


def advance_runs(now=None) -> int:
    """One tick over every running wave. Returns the number of tasks sent."""
    now = now or timezone.now()
    sent = 0
    with advisory_lock(LOCK_NAME):
        for run in AgentUpgradeRun.objects.filter(state=Run.RUNNING):
            sent += _advance_run(run, now)
    return sent


def pause_run(run: AgentUpgradeRun) -> None:
    if run.state != Run.RUNNING:
        raise ValueError(f"A {run.state} wave cannot be paused")
    run.state = Run.PAUSED
    run.save(update_fields=["state"])


def resume_run(run: AgentUpgradeRun, now=None) -> None:
    if run.state != Run.PAUSED:
        raise ValueError("Only a paused wave can be resumed")
    run.state = Run.RUNNING
    run.resumed_at = now or timezone.now()
    run.save(update_fields=["state", "resumed_at"])


def stop_run(run: AgentUpgradeRun) -> None:
    if run.state not in (Run.RUNNING, Run.PAUSED):
        raise ValueError(f"A {run.state} wave cannot be stopped")
    run.state = Run.STOPPED
    run.save(update_fields=["state"])


def active_run() -> AgentUpgradeRun | None:
    """The wave the page should reattach to: the newest live one, if any."""
    return (AgentUpgradeRun.objects
            .filter(state__in=[Run.RUNNING, Run.PAUSED])
            .order_by("-created_at", "-id").first())


# ── banner ────────────────────────────────────────────────────────────────


def _banner_counts() -> dict[str, int]:
    """Blocker/action tally of the upgrade report, cached for ten minutes:
    this is read on every page render for every admin."""
    counts = cache.get(BANNER_CACHE_KEY)
    if counts is None:
        try:
            checks = upgrade.run_checks()
        except Exception:  # noqa: BLE001 — a banner that cannot count must not 500 every page
            return {"blockers": 0, "actions": 0}  # not cached: retry on the next render
        counts = {
            "blockers": sum(1 for c in checks if c.status == upgrade.BLOCKER),
            "actions": sum(1 for c in checks if c.status == upgrade.ACTION),
        }
        cache.set(BANNER_CACHE_KEY, counts, BANNER_CACHE_SECONDS)
    return counts


def _dismissed_recently(user, now) -> bool:
    cutoff = now - timedelta(days=BANNER_DISMISS_DAYS)
    return InstanceSetting.objects.filter(
        key=BANNER_DISMISS_PREFIX + str(user.pk), updated_at__gt=cutoff).exists()


def banner_state(user, now=None) -> dict | None:
    """What the every-page banner should say to this user, or ``None``.

    Admins only, and only while the report needs attention. A wave of
    "remind me later" clicks must not bury a blocker, so dismissal hides the
    nag for a week — and never hides a report that has grown blockers.
    """
    now = now or timezone.now()
    if not getattr(user, "is_authenticated", False):
        return None
    if role_of(user) not in (Role.ADMIN, OWNER):
        return None
    counts = _banner_counts()
    count = counts["blockers"] + counts["actions"]
    if count == 0:
        return None
    if counts["blockers"] == 0 and _dismissed_recently(user, now):
        return None
    noun = "item needs attention" if count == 1 else "items need attention"
    return {"count": count, "blockers": counts["blockers"],
            "actions": counts["actions"], "url": BANNER_URL,
            "message": f"2027.1 upgrade: {count} {noun}"}


def dismiss_banner(user) -> None:
    """Quiet the banner for this user for a week."""
    InstanceSetting.objects.update_or_create(
        key=BANNER_DISMISS_PREFIX + str(user.pk),
        defaults={"value": f"dismissed by {user.username}"})
