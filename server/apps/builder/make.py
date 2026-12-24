"""Switching a plan on: its tasks, one playbook, and what runs that playbook.

All of it is made in one transaction, so a plan that fails halfway leaves nothing
behind. What comes out is ordinary: every part can be opened and changed on the
page it belongs to, and the builder is not needed again to run it.
"""

from __future__ import annotations

from dataclasses import dataclass

from django.db import transaction

from apps.baselines import apply as baselines
from apps.baselines.models import Baseline
from apps.playbooks.models import Playbook
from apps.tasks.models import TaskRun
from vigil import scoping

from .plan import PlanError, Reading, authored_steps, on_the_same_machine


@dataclass
class Made:
    playbook: Playbook
    kind: str
    id: str | None


def _refused(response) -> None:
    """Raise what one of the pages' own checks answered."""
    if response is not None:
        raise PlanError(str(response.data.get("detail") or response.data))


def _playbook(user, plan: dict, reading: Reading) -> Playbook:
    from apps.playbooks.views import _validate_and_set_steps

    for definition in reading.definitions:
        if definition._state.adding:
            definition.save()
    playbook = Playbook.objects.create(
        name=plan["name"].strip(), description=plan["description"].strip(), created_by=user,
        # The code that was just given covers the high-risk steps of this playbook.
        allow_high_risk=bool(reading.risky_steps))
    scoping.place(playbook, plan.get("site_id"))
    _refused(_validate_and_set_steps(playbook, authored_steps(plan, reading.definitions)))
    return playbook


def _run_now(user, plan, playbook, reading) -> str:
    """One run over every machine, so that History shows it as one thing."""
    from apps.tasks.dispatch import build_playbook_steps, create_chain

    built = build_playbook_steps(playbook, user=user)
    run = TaskRun.objects.create(
        source=TaskRun.Source.PLAYBOOK, playbook=playbook, name_snapshot=playbook.name[:120],
        requested_by=user, host_count=len(reading.hosts), step_count=len(built))
    for host in reading.hosts:
        create_chain(run, host, built, requested_by=user, label=f"playbook: {playbook.name}")
    return str(run.pk)


def _roll_out(user, plan, playbook, reading) -> str:
    from apps.tasks.rollout import start_rollout, start_rollout_batch

    groups = plan["wave_groups"]
    hosts = [str(host.pk) for host in reading.hosts]
    if len(groups) > 1:
        return str(start_rollout_batch(user=user, playbook=playbook, group_tags=groups, host_ids=hosts)[0].pk)
    return str(start_rollout(user=user, playbook=playbook, wave_group_tag=groups[0] if groups else "",
                             host_ids=hosts, site_id=plan.get("site_id")).pk)


def _keep(user, plan, playbook, reading) -> str:
    """A baseline: the playbook on every machine that should have it."""
    from apps.baselines.validation import BaselineError
    from apps.baselines.views import apply_fields

    baseline = Baseline(site_id=plan.get("site_id"))
    schedule = plan.get("schedule") or {}
    try:
        rules = apply_fields(baseline, {
            "name": plan["name"], "description": plan["description"], "enabled": True,
            "mode": plan["mode"] if plan["checks"] else "audit", "max_tries": plan["max_tries"],
            "target": plan["target"], "target_site": plan.get("target_site"),
            "target_tags": plan["target_tags"], "target_hosts": plan["target_hosts"],
            "playbook": str(playbook.pk), "rules": plan["checks"],
            "cron_minute": schedule.get("minute", "0"), "cron_hour": schedule.get("hour", "2"),
            "cron_dow": schedule.get("dow", "*"),
        }, user)
    except BaselineError as exc:
        raise PlanError(str(exc)) from exc
    baselines.store(baseline, rules, user=user)
    return str(baseline.pk)


def _automate(user, plan, playbook, reading) -> str:
    """An automation, started by an event or a clock."""
    from apps.automations.models import Automation
    from apps.automations.tasks import sync_periodic_task
    from apps.automations.views import apply_fields

    event, site_id, target = plan.get("event") or {}, plan.get("site_id"), plan["target"]
    if on_the_same_machine(plan):
        target = Automation.Target.EVENT_HOST
    elif target == "site":
        # An automation that belongs to a site reaches that site's machines only.
        site_id, target = plan["target_site"], Automation.Target.ALL
    automation = Automation(created_by=user, allow_high_risk=playbook.allow_high_risk)
    schedule = plan.get("schedule") or {}
    wrong = apply_fields(automation, {
        "name": plan["name"], "enabled": True, "trigger": event.get("trigger", "schedule"),
        "event": event.get("event", ""), "min_severity": event.get("min_severity", ""),
        "match_text": event.get("match_text", ""),
        "cron": {"minute": schedule.get("minute", "0"), "hour": schedule.get("hour", "2"),
                 "dow": schedule.get("dow", "*"), "dom": schedule.get("dom", "*"),
                 "month": schedule.get("month", "*")},
        "action_kind": "playbook", "playbook_name": playbook.name,
        "target": target, "target_tags": plan["target_tags"], "target_hosts": plan["target_hosts"],
    })
    if wrong:
        raise PlanError(wrong)
    automation.save()
    scoping.place(automation, site_id)
    sync_periodic_task(automation)
    return str(automation.pk)


#: What each answer to "when" makes besides the playbook.
_MAKERS = {"now": ("run", _run_now), "waves": ("rollout", _roll_out),
           "always": ("baseline", _keep), "event": ("automation", _automate),
           "later": ("playbook", lambda _user, _plan, playbook, _reading: str(playbook.pk))}


def make(user, plan: dict, reading: Reading) -> Made:
    """Make what *plan* describes. *reading* is ``plan.read``'s, without problems;
    the caller has asked for the code if it needs one."""
    kind, maker = _MAKERS[plan["when"]]
    try:
        with transaction.atomic():
            playbook = _playbook(user, plan, reading)
            return Made(playbook, kind, maker(user, plan, playbook, reading))
    except PlanError:
        raise
    except (ValueError, TypeError) as exc:
        # What the rollout and dispatch code refuses, in its own words.
        raise PlanError(str(exc)) from exc
