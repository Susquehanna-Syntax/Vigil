"""Running the playbooks of baselines, and saying how each machine stands.

A baseline's playbook runs on a machine for one of two reasons:

* the machine has not had it yet. That happens once: a run that failed is not
  repeated until someone asks for it.
* a check found that the machine drifted (``request_fix``). That happens at most
  ``max_tries`` times in a row, on at most ``MAX_AT_ONCE`` machines at a time.

Everything but the first run on a newly approved machine starts from one sweep,
``apply_playbooks``, so that two passes at once cannot send the same work twice.
"""

import logging

from django.db import transaction
from django.db.models import F, Q

from apps.hosts.models import Host
from apps.playbooks.models import IN_FLIGHT_STATES, dispatch_to_host, outcomes_for
from apps.tasks.models import Task
from vigil import hooks, scoping
from vigil.locks import advisory_lock

from .models import Baseline, BaselineHost, BaselineResult, BaselineRule
from .targeting import FEATURE, baseline_hosts, covered_by, dispatch_baseline

logger = logging.getLogger("vigil.baselines")

#: Machines one baseline may be fixing at the same moment.
MAX_AT_ONCE = 25


def _applying():
    """The baselines that have a playbook to run."""
    return (Baseline.objects.filter(enabled=True, playbook__archived_at__isnull=True, playbook__isnull=False)
            .select_related("playbook", "created_by").order_by("created_at"))


def _has_had(playbook, host, outcome) -> bool:
    """Whether *playbook* is done on *host*. Its tag says so when it sets one, and
    taking the tag off asks for another run. Without a tag its last run does."""
    if playbook.completion_tag:
        return playbook.has_completed_on(host)
    return outcome == "ok"


# ── The sweep ────────────────────────────────────────────────────────────


def apply_playbooks(limit: int | None = None) -> int:
    """Run every baseline's playbook where it is due, on at most *limit* machines."""
    with advisory_lock("playbooks.reconcile") as acquired:
        if not acquired:
            logger.info("a sweep is already running, skipping this one")
            return 0
        started = 0
        for baseline in _applying():
            for host, again in _due(baseline):
                if limit is not None and started >= limit:
                    logger.info("the sweep reached its limit of %d machines", limit)
                    return started
                started += _run(baseline, host, again=again)
        return started


def _due(baseline) -> list[tuple]:
    """``(host, again)`` for each machine the playbook should run on now."""
    from apps.alerts.maintenance import hosts_in_maintenance

    playbook = baseline.playbook
    hosts = scoping.prime_site_ids(baseline_hosts(baseline, capable_only=False).prefetch_related("tag_rows"))
    outcomes = outcomes_for([playbook]).get(playbook.pk, {})
    idle = [host for host in hosts if outcomes.get(host.pk) != "in_flight"]
    first = [host for host in idle if outcomes.get(host.pk) != "failed" and playbook.reaches(host)
             and not _has_had(playbook, host, outcomes.get(host.pk))]
    wanted = set(BaselineHost.objects.filter(
        baseline=baseline, wanted=True, tries__lt=baseline.max_tries).values_list("host_id", flat=True))
    # A machine that is off, or being worked on, is fixed when that is over.
    drifted = [host for host in idle if host.pk in wanted and host.status == Host.Status.ONLINE]
    busy = hosts_in_maintenance(drifted)
    drifted = [host for host in drifted if host.pk not in busy][:_room(baseline)]
    fixing = {host.pk for host in drifted}
    return ([(host, True) for host in drifted]
            + [(host, False) for host in first if host.pk not in fixing])


def _room(baseline) -> int:
    """How many more machines may be fixed now. One that is switched off takes up no room."""
    busy = (Task.objects.filter(run__baseline=baseline, state__in=IN_FLIGHT_STATES, host__status=Host.Status.ONLINE)
            .values("host").distinct().count())
    return max(0, MAX_AT_ONCE - busy)


def _run(baseline, host, *, again: bool) -> int:
    if again:
        # Counted whether or not it starts: a playbook that cannot be built must
        # end in an alert, not in an attempt every five minutes.
        BaselineHost.objects.filter(baseline=baseline, host=host).update(wanted=False, tries=F("tries") + 1)
    return dispatch_to_host(host, [baseline.playbook], baseline=baseline, again=again)


def enrol(host) -> int:
    """Run the playbooks a newly approved *host* should have, without waiting for the sweep."""
    return sum(_run(baseline, host, again=False) for baseline in _applying() if covered_by(baseline, host))


# ── Drift ────────────────────────────────────────────────────────────────


def request_fix(baseline, host) -> bool:
    """Have the playbook run again on *host*. False when it has been tried often enough."""
    state, _ = BaselineHost.objects.get_or_create(baseline=baseline, host=host)
    if state.tries >= baseline.max_tries:
        return False
    if not state.wanted:
        BaselineHost.objects.filter(pk=state.pk).update(wanted=True)
    return True


def in_order(baseline, host) -> None:
    """A check found nothing wrong with *host*: its next drift gets every try again."""
    BaselineHost.objects.filter(Q(wanted=True) | Q(tries__gt=0), baseline=baseline, host=host).update(
        wanted=False, tries=0)


def start_over(baseline) -> None:
    """Forget earlier tries. The baseline has changed, or was off."""
    BaselineHost.objects.filter(baseline=baseline).delete()


def fix_now(baseline, hosts) -> int:
    """Someone asked for the playbook to run again on *hosts*, whatever came before."""
    with transaction.atomic():
        for host in hosts:
            BaselineHost.objects.update_or_create(
                baseline=baseline, host=host, defaults={"wanted": True, "tries": 0})
    return len(hosts)


def on_task_finished(task=None, host=None, **_) -> None:
    """Once the playbook is through on a machine, look whether that was enough."""
    run = task.run if task is not None else None
    if run is None or run.baseline_id is None or not run.baseline.rules.exists():
        return
    if Task.objects.filter(run=run, host=host, state__in=IN_FLIGHT_STATES).exists():
        return
    dispatch_baseline(run.baseline, only=host, scheduled=True)


# ── How each machine stands ──────────────────────────────────────────────


def standings(baseline, hosts, outcomes=None) -> dict:
    """``{host id: state}`` for each of *hosts*:

    * ``good``: it has had the playbook, and no check says otherwise
    * ``running``: the playbook is on its way or going on there
    * ``waiting``: it has not had the playbook, or has not been checked
    * ``drift``: a check says it is not as it should be
    * ``failed``: the playbook failed there
    * ``stuck``: it keeps drifting, and Vigil has stopped trying
    * ``unknown``: it cannot be checked
    """
    playbook = baseline.playbook
    if playbook is None:
        outcomes = {}
    elif outcomes is None:
        outcomes = outcomes_for([playbook]).get(playbook.pk, {})
    checks: dict = {}
    for host_id, state in BaselineResult.objects.filter(
            rule__baseline=baseline, host__in=hosts).values_list("host_id", "state"):
        checks.setdefault(host_id, set()).add(state)
    tries = {row.host_id: row for row in BaselineHost.objects.filter(baseline=baseline, host__in=hosts)}
    has_rules = bool(baseline.rules.all())
    return {host.pk: _standing(baseline, host, outcomes.get(host.pk), checks.get(host.pk, set()),
                               tries.get(host.pk), has_rules) for host in hosts}


def _standing(baseline, host, outcome, checks, tried, has_rules) -> str:
    playbook = baseline.playbook
    if outcome == "in_flight" or (tried and tried.wanted):
        return "running"
    if BaselineResult.State.DRIFT in checks:
        gave_up = playbook and baseline.enforcing and tried and tried.tries >= baseline.max_tries
        return "stuck" if gave_up else "drift"
    if outcome == "failed":
        return "failed"
    if playbook and not _has_had(playbook, host, outcome):
        return "waiting"
    if not has_rules:
        return "good"
    if BaselineResult.State.ERROR in checks or (not checks and FEATURE not in (host.agent_features or [])):
        return "unknown"
    return "good" if checks else "waiting"


# ── The old switch on a playbook ─────────────────────────────────────────


def set_auto_enroll(playbook, on: bool, *, user=None) -> None:
    """``auto_enroll`` of the playbook API, which 2027.1 turned into baselines.

    On makes, or switches back on, a baseline that covers the playbook's own
    tags; off switches off every baseline that runs it."""

    if not on:
        for baseline in playbook.baselines.filter(enabled=True):
            switch_off(baseline, user=user)
        return
    if playbook.baselines.filter(enabled=True).exists():
        return
    baseline = playbook.baselines.filter(rules__isnull=True).order_by("created_at").first()
    change = "changed" if baseline else "created"
    baseline = baseline or Baseline(name=playbook.name, playbook=playbook, created_by=user or playbook.created_by,
                                    site_id=scoping.site_id_of(playbook))
    baseline.enabled = True
    aim_like(baseline, playbook)
    baseline.save()
    start_over(baseline)
    hooks.emit("baseline_changed", baseline=baseline, user=user, change=change)


def switch_off(baseline, *, user=None) -> None:
    from .alerts import resolve_departed

    baseline.enabled = False
    baseline.save(update_fields=["enabled", "updated_at"])
    resolve_departed(baseline)
    hooks.emit("baseline_changed", baseline=baseline, user=user, change="changed")


def aim_like(baseline, playbook) -> None:
    """Cover the machines the playbook's own tags name."""
    baseline.target_tags = list(playbook.target_tags or [])
    baseline.target = Baseline.Target.TAGS if baseline.target_tags else Baseline.Target.ALL


def _replace_rules(baseline: Baseline, rules: list[dict]) -> None:
    """Make *rules* the baseline's rules. One that stays as it was keeps its row,
    and with it what every host last reported about it."""
    kept = list(baseline.rules.all())
    for wanted in rules:
        same = next((rule for rule in kept if (rule.kind, rule.os, rule.params)
                     == (wanted["kind"], wanted["os"], wanted["params"])), None)
        if same is None:
            BaselineRule.objects.create(baseline=baseline, **wanted)
            continue
        kept.remove(same)
        BaselineRule.objects.filter(pk=same.pk).update(order=wanted["order"])
    BaselineRule.objects.filter(pk__in=[rule.pk for rule in kept]).delete()


def store(baseline: Baseline, rules: list[dict] | None, *, user) -> None:
    """Save *baseline*, with *rules* when it is given new ones, and start it off:
    every host is up to be looked at again."""
    new = baseline._state.adding
    if new:
        baseline.created_by = user
    with transaction.atomic():
        baseline.save()
        if rules is not None:
            _replace_rules(baseline, rules)
        start_over(baseline)
    hooks.emit("baseline_changed", baseline=baseline, user=user, change="created" if new else "changed")
    dispatch_baseline(baseline, user=user)
