"""Choosing what to scan, and sending the task.

Two ways a scan starts: a person presses "Scan now", or the weekly schedule
fires for a tag. Both end here, in one function, because both have to answer
the same three questions — which benchmark profile fits this host, will its
agent accept the task at all, and is there already a scan running?

The feature check is not decoration. `cis_scan` reaches an agent only if that
agent advertised the matching feature (`cis_linux`, `cis_windows`,
`cis_macos`) at check-in; handing the action to an older agent produces a
rejected task and an operator with no idea why, so the answer here is a reason
string the UI shows as "needs agent 2027.1".
"""

from __future__ import annotations

import logging
import secrets
from datetime import timedelta
from typing import ClassVar

from django.conf import settings
from django.utils.timezone import now

from apps.hosts.models import Host
from apps.tasks.models import Task
from apps.tasks.refusals import refused_actions
from apps.tasks.spec import _DAY_ALIASES, schedule_window_active

from .models import BenchmarkProfile, ComplianceScan, host_os

logger = logging.getLogger("vigil.compliance")

#: The action name the agent's dispatch table knows.
ACTION = "cis_scan"

#: How long a benchmark scan may take on the agent before the server calls it
#: lost. The Linux path budgets 30 minutes for a STIG profile on slow disk; the
#: grace covers an agent that was offline for most of it.
TASK_TTL_SECONDS = 45 * 60

#: Feature each OS's scan needs from the agent. Mirrors the agent's own
#: ``cis.FEATURE`` / ``cis_builtin.WINDOWS_FEATURE`` / ``MACOS_FEATURE`` — the
#: server never imports agent code, so the three strings are restated here and
#: pinned to the seeded profiles by a test.
FEATURES = {"linux": "cis_linux", "windows": "cis_windows", "macos": "cis_macos"}

#: The weekly default (spec: "per tag, weekly by default"). Days follow the
#: task-language convention the dispatcher's own window check uses — Python's,
#: 0 = Monday, so `"sun"` is 6 — and the window is when a scan may *start*, not
#: how long it runs.
DEFAULT_SCHEDULE: ClassVar[dict] = {
    "days": [6],
    "start_hour": 2,
    "start_minute": 0,
    "end_hour": 5,
    "end_minute": 0,
}


def enabled() -> bool:
    """Whether the benchmark schedule runs at all. Off means a fleet that nobody
    scans, which is what an operator who has not opted in expects."""
    return bool(getattr(settings, "VIGIL_COMPLIANCE_SCHEDULE_ENABLED", True))


def tag_schedule(tag: str) -> dict:
    """This tag's schedule, or the weekly default.

    Read at dispatch time rather than stored on a row: an operator changing the
    window in ``settings.py`` changes when the next scan starts, with nothing to
    re-save anywhere. Days follow the task language's own convention — names
    (`"sun"`, `"mon"`) or indices 0..6 with Monday first — so a compliance
    window and a playbook's ``schedule.window`` are written the same way.
    """
    schedules = getattr(settings, "VIGIL_COMPLIANCE_SCHEDULES", None) or {}
    entry = schedules.get(str(tag).lower()) if isinstance(schedules, dict) else None
    if not isinstance(entry, dict):
        return dict(DEFAULT_SCHEDULE)
    merged = dict(DEFAULT_SCHEDULE)
    for key in ("days", "start_hour", "start_minute", "end_hour", "end_minute"):
        if key in entry:
            merged[key] = entry[key]
    try:
        merged["days"] = _day_indices(entry.get("days"))
    except (TypeError, ValueError) as exc:
        # A typo in a settings file is not a reason to stop scanning the fleet,
        # and it is a reason to say so loudly in the log.
        logger.warning("ignoring the compliance schedule for %r: %s", tag, exc)
        merged["days"] = list(DEFAULT_SCHEDULE["days"])
    return merged


def _day_indices(raw) -> list[int]:
    """Schedule days as weekday indices: accepts names or 0..6, Monday first."""
    if raw is None:
        return list(DEFAULT_SCHEDULE["days"])
    if not isinstance(raw, (list, tuple)) or not raw:
        raise TypeError("days must be a non-empty list of names or 0..6")
    out: set[int] = set()
    for entry in raw:
        if isinstance(entry, bool):
            raise TypeError(f"day entry must be a name or 0..6, got {entry!r}")
        if isinstance(entry, int):
            if not 0 <= entry <= 6:
                raise ValueError(f"day index must be 0..6, got {entry}")
            out.add(entry)
            continue
        key = str(entry).strip().lower()
        if key not in _DAY_ALIASES:
            raise ValueError(f"unknown day {entry!r} — expected mon..sun or 0..6")
        out.add(_DAY_ALIASES[key])
    return sorted(out)


def window_open(schedule: dict, *, weekday: int, hour: int, minute: int = 0) -> bool:
    """Is *weekday*/*hour*:*minute* inside this schedule's window?

    This is the task dispatcher's own ``schedule.window`` check, so a weekly
    benchmark lands in a maintenance window the way a patch policy does: the
    after-midnight part of a window belongs to the day the window opened.
    """
    if not schedule.get("days"):
        return False
    return schedule_window_active({"window": schedule}, weekday=weekday,
                                  hour=hour, minute=minute)


def profile_for_os(os_key: str) -> BenchmarkProfile | None:
    """The enabled profile for an OS key, or None when there is none."""
    if not os_key:
        return None
    return BenchmarkProfile.objects.filter(os=os_key, enabled=True).first()


def pending_scan(host) -> Task | None:
    """The host's in-flight `cis_scan` task, if it has one."""
    return _pending().filter(host=host).order_by("-created_at").first()


def _pending():
    return Task.objects.filter(
        action=ACTION,
        state__in=[Task.State.PENDING, Task.State.DISPATCHED, Task.State.EXECUTING])


def scan_refusal(host, profile: BenchmarkProfile | None = None) -> str | None:
    """Why this host cannot be scanned now, or None when it can.

    Ordered by how actionable the answer is: an agent that has not advertised
    the feature is a version problem the operator fixes once for the whole
    fleet; an allowlist that refuses the action is a per-host config choice; a
    scan already in flight is nothing to fix at all, just wait.
    """
    profile = profile or profile_for_os(host_os(host))
    return _refusal(host, profile, running=pending_scan(host) is not None)


def scan_refusals(hosts) -> dict[str, str | None]:
    """``scan_refusal`` for many hosts, by host id, in two queries instead of two each."""
    profiles = {profile.os: profile for profile in BenchmarkProfile.objects.filter(enabled=True)}
    running = set(_pending().filter(host__in=hosts).values_list("host_id", flat=True))
    return {str(host.pk): _refusal(host, profiles.get(host_os(host)), running=host.pk in running)
            for host in hosts}


def _refusal(host, profile: BenchmarkProfile | None, *, running: bool) -> str | None:
    if profile is None:
        return "no CIS benchmark profile covers this host's operating system"
    feature = profile.feature or FEATURES.get(profile.os, "")
    if feature and feature not in set(host.agent_features or []):
        return f"needs agent 2027.1 (the {feature} feature) — update the agent"
    if host.mode == Host.Mode.MONITOR or refused_actions(host, {ACTION}):
        return "this host's agent allowlist refuses the cis_scan action"
    if running:
        return "a benchmark scan is already running on this host"
    return None


def dispatch_scan(host, *, user=None, profile: BenchmarkProfile | None = None,
                  via_schedule=False) -> Task:
    """Queue one benchmark scan on *host*.

    Raises ``ValueError`` carrying the refusal's reason: the API surfaces it as
    a 400, the schedule loop catches it per host so one unreachable host cannot
    stop the fleet.
    """
    profile = profile or profile_for_os(host_os(host))
    if refused := scan_refusal(host, profile):
        raise ValueError(refused)
    params: dict = {}
    # The Linux agent takes a profile id; the shipped Windows/macOS content
    # ignores everything (a task must not be able to choose what runs there), so
    # an empty profile means "your own default" on both paths.
    if profile.profile_id:
        params["profile"] = profile.profile_id
    task = Task.objects.create(
        host=host, requested_by=user,
        step_label=f"CIS benchmark scan ({profile.name})",
        action=ACTION, params=params,
        risk_level=Task.RiskLevel.LOW, state=Task.State.PENDING,
        ttl_seconds=TASK_TTL_SECONDS,
        nonce=secrets.token_hex(32),
    )
    logger.info("queued cis_scan on %s via %s", host.hostname,
                "schedule" if via_schedule else "request")
    return task


# ── scheduled sweep ──────────────────────────────────────────────────────────

#: How long a host may go without a benchmark before the schedule picks it up.
#: Slightly under a week: a host that missed its window gets scanned on a later
#: pass through it rather than waiting out a whole second week.
STALE_AFTER_DAYS = 6


def scannable_hosts() -> list[Host]:
    """Live managed hosts a benchmark exists for.

    Monitor-mode and unapproved hosts are excluded on the same grounds an
    automation excludes them: they cannot run the action, so they would only
    generate refusals.
    """
    hosts = (Host.objects.exclude(status=Host.Status.PENDING)
             .exclude(status=Host.Status.REJECTED)
             .exclude(mode=Host.Mode.MONITOR)
             .order_by("hostname"))
    known = set(FEATURES)
    return [h for h in hosts if host_os(h) in known]


def scan_targets(hosts) -> dict[str, list[Host]]:
    """Group *hosts* by the schedule that governs them: ``{tag: [host, …]}``.

    A tag's own setting wins over the fleet default; a host carrying two tags
    with different schedules belongs to the alphabetically-first one, so it is
    scanned once a week rather than once per tag it happens to wear. Hosts with
    no custom-tagged host falls under the ``""`` key, which always carries the
    weekly default window.
    """
    grouped: dict[str, list[Host]] = {}
    for host in hosts:
        tags = sorted({str(t).lower() for t in (host.tags or []) if str(t).strip()})
        key = ""
        for tag in tags:
            if tag_schedule(tag) != DEFAULT_SCHEDULE:
                key = tag
                break
        grouped.setdefault(key, []).append(host)
    return grouped


def due_hosts(at=None) -> list[Host]:
    """Hosts whose weekly scan has not run recently.

    Two filters, both necessary: the window must be open *now* (the job runs
    often so a host that missed its night is picked up within the hour), and the
    host's last finished scan must predate the week. A host that has never been
    scanned has no such row, so it is due the first time its window opens.
    """
    at = at or now()
    hosts = scannable_hosts()
    recent = {
        str(pk) for pk in ComplianceScan.objects.filter(
            finished_at__gte=at - timedelta(days=STALE_AFTER_DAYS))
        .values_list("host_id", flat=True)
    }
    due: list[Host] = []
    for tag, members in scan_targets(hosts).items():
        if not window_open(tag_schedule(tag), weekday=at.weekday(),
                           hour=at.hour, minute=at.minute):
            continue
        due.extend(h for h in members if str(h.pk) not in recent)
    return due


def schedule_summary(at=None) -> dict:
    """What the schedule would do right now. No UI reads it in this phase; the
    tests and an operator with a shell are its whole audience."""
    at = at or now()
    grouped = scan_targets(scannable_hosts())
    return {
        "enabled": enabled(),
        "due": sorted(h.hostname for h in due_hosts(at)),
        "open_tags": sorted(
            tag for tag, _ in grouped.items()
            if window_open(tag_schedule(tag), weekday=at.weekday(),
                           hour=at.hour, minute=at.minute)),
    }


def run_weekly_scans(*, at=None) -> str:
    """Dispatch a scan to every host whose weekly window is open and stale.

    One refusal per host, logged and skipped: a fleet of 200 with four agents
    that never updated still gets 196 scans. The return value is the summary
    line celery keeps.
    """
    if not enabled():
        return "disabled"
    dispatched, refused = 0, 0
    for host in due_hosts(at):
        try:
            dispatch_scan(host, via_schedule=True)
            dispatched += 1
        except ValueError as exc:
            refused += 1
            logger.info("compliance schedule skipped %s: %s", host.hostname, exc)
    return f"dispatched:{dispatched} skipped:{refused}"
