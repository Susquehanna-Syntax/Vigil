"""Plans that begin from something that is already there: a playbook, a ready-made
example, an earlier run, what a hunt found, machines that drifted, or
vulnerabilities to fix. Each answers ``(plan, note)`` and changes nothing but the
tasks a vulnerability's fix needs. What the person may not see is not found.
"""

from __future__ import annotations

import re
import uuid

from apps.playbooks.models import Playbook
from apps.tasks.models import HuntMatch, TaskDefinition, TaskRun
from vigil import scoping

from .plan import PlanError

_LOOKS_BACK = re.compile(r'steps\.(\w+)\.status == "failed"|steps\.(\w+)\.result\.\w+ == True')


def _task_step(definition, inputs=None, run="worked") -> dict:
    return {"kind": "task", "definition_id": str(definition.pk), "name": definition.name,
            "risk": definition.risk_level, "inputs": dict(inputs or {}), "run": run}


def _uuid(text) -> uuid.UUID:
    try:
        return uuid.UUID(str(text))
    except ValueError as exc:
        raise PlanError("Not found") from exc


def _playbook(user, playbook_id) -> Playbook:
    playbook = (scoping.filter_by_site(Playbook.objects.all(), user, cascade_global=True)
                .filter(pk=_uuid(playbook_id)).first())
    if playbook is None:
        raise PlanError("That playbook was not found")
    return playbook


def steps_of(playbook) -> list[dict]:
    """A playbook's steps for the builder, which knows one line of steps where each
    may look at the one before it. Anything more needs the flow editor."""
    if playbook.inputs:
        raise PlanError(f"{playbook.name} asks for input, which only the flow editor can show.")
    steps = list(playbook.steps.select_related("definition").order_by("order"))
    by_id = {step.step_id: step for step in steps}
    line = playbook.flow or [{"step": step.step_id} for step in steps]
    out: list[dict] = []
    before = None
    for node in line:
        run = "always" if before is not None and before.on_failure == "continue" else "worked"
        if "if" in node:
            asks = _LOOKS_BACK.fullmatch(node["if"].strip())
            arm = node.get("then") or []
            simple = (asks and before is not None and (asks[1] or asks[2]) == before.step_id and len(arm) == 1
                      and "step" in arm[0] and not node.get("else") and not node.get("elif"))
            if not simple:
                raise PlanError(f"{playbook.name} has branches of its own, which only the flow editor can show.")
            run, node = "failed" if asks[1] else "changed", arm[0]
        if "step" not in node:
            raise PlanError(f"{playbook.name} jumps between steps, which only the flow editor can show.")
        step = by_id[node["step"]]
        out.append(_task_step(step.definition, step.inputs, run))
        before = step
    return out


def from_playbook(user, ids):
    playbook = _playbook(user, ids[0])
    return {"name": f"{playbook.name} (copy)"[:120], "description": playbook.description,
            "steps": steps_of(playbook)}, f"A copy of {playbook.name}."


def from_library(user, ids):
    """One of the examples that come with Vigil."""
    from apps.playbooks.community_yaml import parse, resolve_steps
    from apps.playbooks.views import _library_texts
    from vigil.contentyaml import ContentYamlError

    text = _library_texts().get(ids[0])
    if text is None:
        raise PlanError("That example was not found")
    try:
        parsed = parse(text)
        steps = resolve_steps(parsed["steps"], TaskDefinition.objects.filter(owner=None, archived_at__isnull=True))
    except ContentYamlError as exc:
        raise PlanError(str(exc)) from exc
    if parsed["inputs"]:
        raise PlanError(f"{parsed['name']} asks for input. Use it from Playbooks, New from an example.")
    plan = {"name": parsed["name"], "description": parsed["description"],
            "steps": [_task_step(s["definition"], s.get("inputs"))
                      for s in sorted(steps, key=lambda s: s["order"])]}
    return plan, "Filled in from an example that comes with Vigil."


def _run(user, run_id) -> TaskRun:
    from apps.tasks.authz import run_visible

    run = TaskRun.objects.select_related("definition", "playbook").filter(pk=_uuid(run_id)).first()
    if run is None or not run_visible(user, run):
        raise PlanError("That run was not found")
    return run


def _picked(hosts) -> dict:
    return {"target": "hosts", "target_hosts": sorted({str(host) for host in hosts})}


def from_run(user, ids):
    """What an earlier run did, on the machines it did it on."""
    from apps.tasks.authz import visible_tasks
    from apps.tasks.models import Task

    run = _run(user, ids[0])
    if run.playbook is not None:
        steps = steps_of(_playbook(user, run.playbook_id))
    elif run.definition is not None:
        steps = [_task_step(run.definition)]
    else:
        raise PlanError("What that run did is no longer in Vigil.")
    hosts = visible_tasks(Task.objects.filter(run=run), user).values_list("host_id", flat=True)
    return {"name": "", "steps": steps, **_picked(hosts)}, f"Made from the run “{run.name_snapshot}”."


def from_hunt(user, ids):
    """The machines a hunt found something on. What to do about it is still to say."""
    run = _run(user, ids[0])
    found = scoping.filter_by_site(HuntMatch.objects.filter(run=run), user, path="host__")
    hosts = set(found.values_list("host_id", flat=True))
    if not hosts:
        raise PlanError("That hunt found nothing, so there is no machine to do something about.")
    return {"name": "", "steps": [], **_picked(hosts)}, f"For the machines the hunt “{run.name_snapshot}” found."


def from_drift(user, ids):
    """The machines that are not as their baseline wants them: ids are the
    baseline's, then those of the machines, if only some."""
    from apps.accounts.permissions import is_admin_of
    from apps.baselines.apply import standings
    from apps.baselines.models import Baseline
    from apps.baselines.targeting import baseline_hosts

    baseline = scoping.filter_by_site_field(Baseline.objects.all(), user).filter(pk=_uuid(ids[0])).first()
    if baseline is None:
        raise PlanError("That baseline was not found")
    hosts = [host for host in scoping.prime_site_ids(baseline_hosts(baseline, capable_only=False))
             if is_admin_of(user, host)]
    off = {str(pk) for pk, state in standings(baseline, hosts).items() if state in ("drift", "failed", "stuck")}
    wanted = off & set(ids[1:]) if ids[1:] else off
    if not wanted:
        raise PlanError("None of these machines is off.")
    steps = steps_of(baseline.playbook) if baseline.playbook else []
    return ({"name": f"Put right: {baseline.name}"[:120], "steps": steps, **_picked(wanted)},
            f"For the machines that drifted from {baseline.name}.")


def from_fixes(user, ids):
    """One step for each vulnerability fix, for the machines that need any of them."""
    from apps.vulns.fixview import fix_definition

    steps, hosts = [], set()
    for key in ids:
        definition, needing = fix_definition(user, key)
        if definition is None:
            continue
        # One app that will not update is no reason to leave the others.
        steps.append(_task_step(definition, run="always" if steps else "worked"))
        hosts |= set(needing)
    if not steps:
        raise PlanError("Vigil has no fix for any of these.")
    left = len(ids) - len(steps)
    note = "Made from the vulnerabilities you picked."
    if left:
        note += f" Vigil has no fix for {left} of them, so they are not in here."
    return {"name": "Fix selected vulnerabilities", "steps": steps, "when": "waves", **_picked(hosts)}, note


STARTS = {"playbook": from_playbook, "library": from_library, "run": from_run, "hunt": from_hunt,
          "drift": from_drift, "fixes": from_fixes}
