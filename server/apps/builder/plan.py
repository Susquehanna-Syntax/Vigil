"""What a plan comes down to: its tasks, how they follow one another, the machines
it reaches, and everything that keeps it from being switched on.

``check`` answers all of that without writing anything, so the page can say it
before somebody commits. ``make.make`` starts from the same reading of the plan.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import yaml

from apps.hosts.targets import aimed_hosts
from apps.playbooks.models import Playbook, eligible
from apps.tasks.authz import fleet_runner_denied, runnable
from apps.tasks.models import TaskDefinition
from apps.tasks.registry import ACTION_REGISTRY
from apps.tasks.spec import SpecError, coerce_inputs, parse_and_validate
from vigil import scoping

from .cards import offered, typed

#: Outputs that say an action did change something.
CHANGED = ("changed", "updated")


#: How the task checker says where it is, which means nothing beside a step's form.
_WHERE = re.compile(r"^action #\d+(?: \([a-z_]+\))?:? ")


class PlanError(ValueError):
    """Something about the plan that its writer can put right."""


@dataclass
class Aim:
    """The plan's machines, in the fields every targeted thing has."""

    target: str
    target_site: str | None
    target_tags: list
    target_hosts: list


@dataclass
class Reading:
    """A plan, understood. ``problems`` holds ``(step or None, sentence)``."""

    definitions: list = field(default_factory=list)
    problems: list = field(default_factory=list)
    risky_steps: list = field(default_factory=list)
    hosts: list = field(default_factory=list)
    outside_waves: int = 0
    needs_code: bool = False


def _task_yaml(step: dict) -> str:
    """One action as a task of its own, named after what it does to what."""
    action, params = step.get("action") or "", typed(step.get("action") or "", step.get("params") or {})
    label = ACTION_REGISTRY[action]["label"]
    about = next((str(params[name]) for name in ACTION_REGISTRY[action]["required"] if params.get(name)), "")
    about = about.splitlines()[0] if about else ""
    return yaml.safe_dump({
        "name": (f"{label}: {about}" if about else label)[:120],
        "risk": ACTION_REGISTRY[action]["risk"],
        "actions": [{"id": "run", "type": action, "params": params}],
    }, sort_keys=False, allow_unicode=True)


def _known_task(user, definition_id):
    """The task *definition_id*, if this person may use it: their own, a shared
    one, or one in a playbook they can see."""
    definition = TaskDefinition.objects.filter(pk=definition_id).first() if definition_id else None
    if definition is None:
        return None
    if definition.visibility == TaskDefinition.Visibility.COMMUNITY or definition.owner_id == user.id:
        return definition
    theirs = scoping.filter_by_site(Playbook.objects.all(), user, cascade_global=True)
    return definition if theirs.filter(steps__definition=definition).exists() else None


def _definition(user, step: dict) -> TaskDefinition:
    """The task a step runs. For an action or a text it is the person's own task
    with exactly that content, or a new one that is not saved yet."""
    if step["kind"] == "task":
        definition = _known_task(user, step.get("definition_id"))
        if definition is None:
            raise PlanError("That task was not found")
        try:
            coerce_inputs((definition.parsed_spec or {}).get("inputs") or [],
                          {k: v for k, v in (step.get("inputs") or {}).items() if v != ""})
        except SpecError as exc:
            raise PlanError(str(exc)) from exc
        return definition

    if step["kind"] == "action":
        if not offered(step.get("action") or ""):
            raise PlanError(f"There is no action called {step.get('action')!r}")
        params = typed(step["action"], step.get("params") or {})
        missing = [name for name in ACTION_REGISTRY[step["action"]]["required"] if name not in params]
        if missing:
            raise PlanError("Fill in " + ", ".join(name.replace("_", " ") for name in missing))
        source = _task_yaml(step)
    else:
        source = step.get("yaml") or ""

    same = TaskDefinition.objects.filter(owner=user, yaml_source=source, archived_at__isnull=True).first()
    if same is not None:
        return same
    from apps.tasks.views._common import _save_definition_from_yaml

    definition = TaskDefinition(owner=user, visibility=TaskDefinition.Visibility.PRIVATE)
    try:
        _save_definition_from_yaml(definition, source)
    except SpecError as exc:
        said = _WHERE.sub("", str(exc)) if step["kind"] == "action" else str(exc)
        raise PlanError(said[:1].upper() + said[1:]) from exc
    return definition


def _outputs(definition) -> set[str]:
    from apps.playbooks.flow import task_outputs

    return set(task_outputs(definition))


def authored_steps(plan: dict, definitions: list) -> list[dict]:
    """The steps as the playbook API takes them. "worked" is how a playbook goes on
    by itself; the others look at how the step before ended, which must then not
    stop the playbook."""
    out = []
    steps = plan["steps"]
    for i, (step, definition) in enumerate(zip(steps, definitions, strict=True)):
        follows = steps[i + 1]["run"] if i + 1 < len(steps) else "worked"
        node = {"definition_id": str(definition.pk), "id": f"s{i + 1}",
                "inputs": {k: v for k, v in (step.get("inputs") or {}).items() if v != ""},
                "on_failure": "continue" if follows in ("always", "failed") else "stop"}
        if i and step["run"] == "failed":
            node = {"if": f'steps.s{i}.status == "failed"', "then": [node]}
        elif i and step["run"] == "changed":
            says = next(name for name in CHANGED if name in _outputs(definitions[i - 1]))
            node = {"if": f"steps.s{i}.result.{says} == True", "then": [node]}
        out.append(node)
    return out


def _read_steps(user, plan: dict, reading: Reading) -> None:
    for i, step in enumerate(plan["steps"]):
        try:
            definition = _definition(user, step)
            ok, why = eligible(definition, allow_high_risk=True)
            if not ok:
                raise PlanError(why)
            before = reading.definitions[i - 1] if i else None
            if i and step["run"] == "changed" and before is not None and not _outputs(before) & set(CHANGED):
                raise PlanError("The step before it does not say whether it changed something")
        except PlanError as exc:
            reading.problems.append((i, str(exc)))
            reading.definitions.append(None)
            continue
        reading.definitions.append(definition)
        if definition.risk_level == TaskDefinition.RiskLevel.HIGH:
            reading.risky_steps.append(i)
    if not plan["steps"]:
        reading.problems.append((None, "Add at least one step."))


def reached(user, plan: dict) -> list:
    """The machines the plan takes in now that this person may run tasks on."""
    aim = Aim(plan["target"], plan.get("target_site"), plan["target_tags"], [str(h) for h in plan["target_hosts"]])
    return runnable(user, scoping.prime_site_ids(aimed_hosts(aim, plan.get("site_id"))))


def on_the_same_machine(plan: dict) -> bool:
    event = plan.get("event") or {}
    return plan["when"] == "event" and event.get("trigger") == "event" and event.get("same_host", False)


def _in_waves(plan: dict) -> set[str]:
    """The machines the chosen wave groups carry, or those of every wave."""
    from apps.tasks.models import rollout_wave_plan
    from apps.tasks.rollout import _waves_in_group

    found: set[str] = set()
    for tag in plan["wave_groups"] or [""]:
        waves = list(_waves_in_group(tag, plan.get("site_id")).order_by("order", "id"))
        found |= {str(host) for hosts in rollout_wave_plan(waves).values() for host in hosts}
    return found


def _read_name(plan: dict, reading: Reading) -> None:
    name = plan["name"].strip()
    if not name:
        reading.problems.append((None, "Give it a name."))
    elif Playbook.objects.unscoped(reason="playbook names are unique across the install").filter(
            name__iexact=name).exists():
        reading.problems.append((None, f"There is already a playbook called {name}. Choose another name."))


def _wrong_site(user, plan: dict) -> bool:
    """Whether the plan names a site this person may not write in, or one that is
    not the plan's own. An automation is placed in the site it names."""
    wanted, denied = scoping.site_for_write(user, plan["target_site"])
    own = plan.get("site_id")
    return denied is not None or (own is not None and str(own) != str(wanted))


def _read_when(user, plan: dict, reading: Reading) -> None:
    needs = {"site": ("target_site", "Choose a site."), "tags": ("target_tags", "Choose at least one tag."),
             "hosts": ("target_hosts", "Choose at least one machine.")}
    if plan["when"] == "later":
        return
    if not on_the_same_machine(plan):
        field_name, ask = needs.get(plan["target"], ("", ""))
        if field_name and not plan.get(field_name):
            reading.problems.append((None, ask))
            return
        if plan["target"] == "site" and _wrong_site(user, plan):
            reading.problems.append((None, "Choose a site of your own, the same as the one this belongs to."))
            return
        reading.hosts = reached(user, plan)
    if plan["when"] == "waves":
        if fleet_runner_denied(user) is not None:
            reading.problems.append((None, "Waves reach every site, and your role covers only some."))
            return
        carried = _in_waves(plan)
        inside = [host for host in reading.hosts if str(host.pk) in carried]
        reading.outside_waves = len(reading.hosts) - len(inside)
        reading.hosts = inside
        if not inside:
            reading.problems.append((None, "None of these machines is in a wave you chose."))
    elif plan["when"] == "now" and not reading.hosts:
        reading.problems.append((None, "No machine matches."))
    elif plan["when"] == "event":
        event = plan.get("event") or {}
        if event.get("trigger") == "event" and not event.get("event"):
            reading.problems.append((None, "Choose what sets it off."))
    if plan["when"] == "always" and plan["checks"]:
        from apps.baselines.validation import BaselineError, clean_rules
        try:
            clean_rules(plan["checks"])
        except BaselineError as exc:
            reading.problems.append((None, str(exc)))


def read(user, plan: dict) -> Reading:
    """Everything there is to know about *plan* before it is switched on."""
    reading = Reading()
    _read_name(plan, reading)
    _read_steps(user, plan, reading)
    _read_when(user, plan, reading)
    # Sending work out by hand always takes a code. What runs by itself takes one
    # when it may do high-risk things, or put machines back on its own.
    fixes = plan["when"] == "always" and bool(plan["checks"]) and plan["mode"] == "enforce"
    reading.needs_code = plan["when"] in ("now", "waves") or fixes or bool(reading.risky_steps)
    return reading
