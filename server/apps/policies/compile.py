"""Compile a policy to an ordinary task definition.

A policy never acts on its own. Each save (and each run, so the patch lists
are current) writes a TaskDefinition called ``Policy: <name>`` through the
normal YAML → ``parse_and_validate`` path, and every dispatch signs it like
any other task. An admin can open that definition, read exactly what will
run, and copy its steps into a task of their own.
"""

from __future__ import annotations

import re
import zoneinfo
from datetime import UTC, datetime, time, timedelta

import yaml
from django.utils.timezone import now

from apps.software.guards import source_guard
from apps.tasks.models import TaskDefinition
from apps.tasks.spec import parse_and_validate

from .models import UpdatePolicy
from .patch import patch_steps

_PLAIN_INT = re.compile(r"^\d{1,2}$")


def definition_name(policy: UpdatePolicy) -> str:
    return f"Policy: {policy.name}"[:120]


def app_steps(policy: UpdatePolicy) -> list[dict]:
    steps = []
    for n, rule in enumerate(policy.app_rules.all(), start=1):
        params = {"app": rule.app, "state": rule.state}
        if rule.source:
            params["source"] = rule.source
        if rule.version:
            params["version"] = rule.version
        step = {"id": f"app-{n}", "type": "app_ensure"}
        # A rule for one package manager is skipped on hosts without it,
        # instead of failing there (apps/software/guards.py).
        if guard := source_guard(rule.source):
            step["when"] = guard
        step["params"] = params
        steps.append(step)
    return steps


def policy_tz(tz_name: str | None = None):
    """The zone the policy's window is told in — the instance's, and UTC when
    that name does not resolve (the same fallback the other window code uses)."""
    from django.conf import settings

    from apps.instance.config import setting as instance_setting

    try:
        return zoneinfo.ZoneInfo(tz_name or instance_setting("VIGIL_TIMEZONE")
                                 or settings.VIGIL_TIMEZONE)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError):
        return UTC


def next_window(policy: UpdatePolicy, started=None):
    """When the tasks a run created at *started* (now, when it has none) can next
    be handed to a host — its policy's window opening, as an aware datetime.

    A moment in or before a window names that window; past it, the next one.
    Either way the tasks wait for it instead of going out on the host's next
    check-in, which is what Beat has always arranged: it fires a policy as its
    window opens, so an unattended run lands on tonight's and holds its tasks to
    that window's close — *started* plus its hours, where they have always been
    held. Approving a change at noon for a policy whose window opens at two now
    waits until tonight too, instead of rebooting hosts in the working day: the
    gate holding the task would refuse them until then anyway (issue #119).

    Read in the instance's timezone and in the shape ``window_schedule`` writes,
    so this names the moment that gate compares against. None when the cron has
    no expressible window; the caller falls back as it always did.
    """
    opened = _window_at(policy, started)
    return None if opened is None else opened.astimezone(UTC)


def window_close(policy: UpdatePolicy, started=None):
    """When a task created at *started* (now, when it has none) stops being
    dispatchable: the close of ``next_window``'s window.

    Beat fires a policy as that window opens and an immediate run starts now, so
    for both this is *started* plus the policy's hours — where an unattended run's
    tasks have always been held. A task created outside the window waits through
    to the end of the next one; an hour from now it would die long before the
    window it was queued for opens. None when its cron has no expressible one, and
    the caller keeps the hours it has always used.
    """
    opened = _window_at(policy, started)
    return None if opened is None else max(opened.astimezone(UTC), started or now()) \
        + timedelta(hours=policy.window_hours)


def _window_at(policy: UpdatePolicy, started=None):
    """The opening — in the policy's own timezone — of the window a task created
    at *started* goes out in, searching from that moment through the coming week.
    That moment itself while the gate would still hand the task out; None when
    there is no expressible window or no day left to open on."""
    bounds = _gate_window(policy)
    if bounds is None:
        return None
    start, end, days = bounds
    tz = policy_tz()
    moment = (started or now()).astimezone(tz)
    minutes = moment.hour * 60 + moment.minute
    for day in range(8):
        if not _window_on(days, moment.weekday() + day):
            continue
        opened = datetime.combine(moment.date(), time(start // 60, start % 60),
                                  tzinfo=tz) + timedelta(days=day)
        # A window named for a later day is ahead of us either way. One opened
        # today holds until its close by the clock, which is also what the gate
        # stops at; past it — as at noon — the task waits for the next opening,
        # the point of issue #119. A window still running from yesterday evening
        # reaches that point this morning, hours when a task would go out ahead
        # of Beat's own run for tonight and on a day the policy does not name;
        # those wait too.
        if day or moment < opened or start <= minutes <= _gate_close(end):
            return opened
    return None


def _gate_close(end: int) -> int:
    """The minute of today the gate stops handing tasks out in: a window closing
    tomorrow is only told to it as that clock time on its own day."""
    return end % (24 * 60) if end > 24 * 60 else end


def _window_on(days, weekday: int) -> bool:
    """Is *weekday* — counting back before Sunday from a negative — a day this
    policy's window opens on? No days at all means every day."""
    return days is None or weekday % 7 in set(days)


def _gate_window(policy: UpdatePolicy) -> tuple[int, int, list | None] | None:
    """The policy's window in the shape the checkin gate reads it as: opening and
    closing minute-of-day — a closing hour counting through its last minute, which
    is what ``schedule_window_active`` does, pushed past midnight when the window
    runs that far — and its weekdays. Same conditions as ``window_schedule``,
    which writes exactly this."""
    schedule = window_schedule(policy)
    if schedule is None:
        return None
    window = schedule["window"]
    start = window["start_hour"] * 60 + window["start_minute"]
    end = (window["end_hour"] * 60 + window["end_minute"] + 59
           if window["start_minute"] == 0 == window["end_minute"]
           else window["end_hour"] * 60 + window["end_minute"])
    return start, end + 24 * 60 if end < start else end, window.get("days")


def window_schedule(policy: UpdatePolicy) -> dict | None:
    """The policy's window as a task ``schedule.window``, when the cron is
    simple enough to say as one (a single hour and minute, plain weekdays).

    A wave rollout carries it because its later waves are dispatched hours or
    days after the run started; an approved change carries it so its tasks wait
    for the window instead of going out on the next check-in.
    """
    if policy.window_hours >= 24:
        return None
    if not (_PLAIN_INT.match(policy.cron_minute) and _PLAIN_INT.match(policy.cron_hour)):
        return None
    hour, minute = int(policy.cron_hour), int(policy.cron_minute)
    if hour > 23 or minute > 59:
        return None
    last = (hour * 60 + minute + policy.window_hours * 60 - 1) % (24 * 60)
    end_hour, end_minute = divmod(last, 60)
    if end_minute == 59:
        end_minute = 0          # "through :59" is spelled end_minute 0
    elif end_minute == 0:
        # An exact :00 end cannot be spelled (0 means through :59); end a
        # minute early instead of nearly an hour late.
        end_hour, end_minute = (end_hour - 1) % 24, 59
    window = {"start_hour": hour, "start_minute": minute,
              "end_hour": end_hour, "end_minute": end_minute}
    if policy.cron_dow != "*":
        parts = policy.cron_dow.split(",")
        if not all(_PLAIN_INT.match(p) and int(p) <= 7 for p in parts):
            return None
        # cron counts from Sunday (0 or 7); the task window from Monday.
        window["days"] = sorted({(int(p) + 6) % 7 for p in parts})
    return {"window": window}


def policy_yaml(policy: UpdatePolicy) -> str | None:
    """The definition's YAML, or None when the policy has nothing to do."""
    actions = app_steps(policy) + patch_steps(policy)
    if not actions:
        return None
    risk = "standard"
    if any(a["type"] == "reboot" for a in actions):
        risk = "high"
    doc = {
        "name": definition_name(policy),
        "description": (f"Generated from the policy {policy.name!r}. Edit the "
                        f"policy, not this task — it is rewritten on every save."),
        "risk": risk,
    }
    if policy.wave_group_tag:
        schedule = window_schedule(policy)
        if schedule:
            doc["schedule"] = schedule
    doc["actions"] = actions
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)


def compile_policy(policy: UpdatePolicy) -> TaskDefinition | None:
    """Write (or refresh) the policy's task definition and return it.

    Raises SpecError if the YAML does not validate — validation.py refuses
    every policy that could produce one, so that is a bug, not user error.
    """
    source = policy_yaml(policy)
    if source is None:
        return policy.task_definition
    spec = parse_and_validate(source)
    definition = policy.task_definition or TaskDefinition(
        owner=policy.created_by, visibility=TaskDefinition.Visibility.PRIVATE)
    definition.yaml_source = source
    definition.parsed_spec = spec
    definition.name = spec["name"]
    definition.description = spec["description"]
    definition.relevance = spec["relevance"]
    definition.risk_level = spec["risk"]
    definition.save()
    if policy.task_definition_id != definition.pk:
        policy.task_definition = definition
        policy.save(update_fields=["task_definition"])
    return definition
