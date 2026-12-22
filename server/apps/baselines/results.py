"""Keep what an agent reports about a baseline, without trusting its ids."""

import json
import logging

from django.db import transaction
from django.utils.timezone import now

from .models import BaselineResult, BaselineRule, cap_observed

logger = logging.getLogger("vigil.baselines")


def record_baseline_results(task) -> int:
    """Store the latest result of each rule this task was sent with, for its host.
    A report that cannot be stored never costs the task its own result."""
    if task.action != "baseline_check":
        return 0
    try:
        with transaction.atomic():
            return _store(task)
    except Exception:  # noqa: BLE001
        logger.exception("baseline results of task %s were not stored", task.pk)
        return 0


def _store(task) -> int:
    try:
        rows = json.loads(task.result_output or "")
    except ValueError:
        return 0
    params = task.params or {}
    sent = {str(rule["id"]) for rule in params.get("rules") or []}
    rules = {str(rule.pk): rule for rule in BaselineRule.objects.filter(
        baseline_id=params.get("baseline_id"), pk__in=sent)}
    stored = 0
    for row in rows if isinstance(rows, list) else []:
        rule = rules.pop(str(row.get("id")), None) if isinstance(row, dict) else None
        if rule is None or row.get("state") not in BaselineResult.State.values:
            continue
        BaselineResult.objects.update_or_create(
            host=task.host, rule=rule,
            defaults={"state": row["state"], "observed": cap_observed(row.get("observed") or {}),
                      "checked_at": now()})
        stored += 1
    return stored
