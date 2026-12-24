"""Keep what an agent reports about a baseline, without trusting its ids."""

import json
import logging

from django.db import transaction
from django.utils.timezone import now

from . import alerts, apply
from .models import Baseline, BaselineChange, BaselineResult, BaselineRule, cap_observed
from .targeting import ACTION, APPLY, covered_by, dispatch_fixes

logger = logging.getLogger("vigil.baselines")


def record_baseline_results(task) -> int:
    """Store the latest result of each rule this task was sent with, for its host.
    A report that cannot be stored never costs the task its own result."""
    if task.action not in (ACTION, APPLY):
        return 0
    try:
        with transaction.atomic():
            return _store(task)
    except Exception:  # noqa: BLE001
        logger.exception("baseline results of task %s were not stored", task.pk)
        return 0


def _rows(task) -> list:
    try:
        rows = json.loads(task.result_output or "")
    except ValueError:
        return []
    return rows if isinstance(rows, list) else []


def _store(task) -> int:
    params = task.params or {}
    sent = {str(rule["id"]) for rule in params.get("rules") or []}
    baseline = Baseline.objects.filter(pk=params.get("baseline_id")).first()
    if baseline is None:
        return 0
    rules = {str(rule.pk): rule for rule in BaselineRule.objects.filter(baseline=baseline, pk__in=sent)}
    stored, drifted, failed = 0, [], ""
    for row in _rows(task):
        rule = rules.pop(str(row.get("id")), None) if isinstance(row, dict) else None
        if rule is None or row.get("state") not in BaselineResult.State.values:
            continue
        observed = row.get("after" if task.action == APPLY else "observed")
        BaselineResult.objects.update_or_create(
            host=task.host, rule=rule,
            defaults={"state": row["state"], "observed": cap_observed(observed or {}),
                      "checked_at": now()})
        stored += 1
        if row["state"] == BaselineResult.State.DRIFT:
            rule.baseline = baseline
            drifted.append(rule)
        if task.action == APPLY:
            failed = _record_change(task, rule, row) or failed
    if task.action == APPLY:
        alerts.sync(baseline, task.host, failed=failed or ("" if stored else "the host refused or failed the task"))
    elif baseline.playbook_id:
        _follow_up(task, baseline, stored, drifted)
    elif not (dispatch_fixes(task, drifted) and _last_fix_ended(task, baseline)):
        alerts.sync(baseline, task.host)
    return stored


def _follow_up(check, baseline, stored, drifted) -> None:
    """What a check means for a baseline that has a playbook: run it again, for as
    long as there are tries left, and say so once there are none."""
    failed = ""
    if drifted and (check.params or {}).get("fix") and baseline.enforcing and covered_by(baseline, check.host):
        if apply.request_fix(baseline, check.host):
            return      # Drift that is being fixed is no news.
        failed = f"it keeps drifting after {baseline.max_tries} runs of {baseline.playbook.name}"
    elif stored and not BaselineResult.objects.filter(rule__baseline=baseline, host=check.host, state__in=(
            BaselineResult.State.DRIFT, BaselineResult.State.ERROR)).exists():
        apply.in_order(baseline, check.host)
    alerts.sync(baseline, check.host, failed=failed)


def _record_change(task, rule, row) -> str:
    """Write down what was done for one rule; returns why it failed, if it did."""
    error = cap_observed({"error": str(row.get("error") or "")[:500]})["error"]
    if row.get("changed") is True or error:
        BaselineChange.objects.create(
            baseline=rule.baseline, host=task.host, kind=rule.kind, params=rule.params, task=task,
            before=cap_observed(row.get("before") or {}), after=cap_observed(row.get("after") or {}),
            changed=row.get("changed") is True, error=error)
    return error


def _last_fix_ended(check, baseline) -> bool:
    """Drift that is being fixed right now is no news. It is once an earlier fix
    never came back."""
    from apps.tasks.models import Task

    earlier = Task.objects.filter(host=check.host, action=APPLY, created_at__lt=check.created_at,
                                  params__baseline_id=str(baseline.pk)).order_by("-created_at").first()
    return earlier is None or earlier.state == Task.State.COMPLETED
