"""Wizards that make what the builder makes: a playbook, and what runs it.

The template of such a wizard is a builder plan (``apps.builder.serializers``),
with two additions that a template needs: a step may hold its task as a ``task``
mapping instead of YAML text, so an answer in it stays a value, and ``machines``
takes the answer to a machines question as a whole.

``judge`` and ``make`` read the plan with the builder's own code, as the person who
answers. ``wizard_from_plan`` goes the other way: it turns a plan somebody built
into a wizard that asks for the parts they picked.
"""

from __future__ import annotations

import re
from typing import Any, NamedTuple

import yaml
from rest_framework import status
from rest_framework.response import Response

from apps.builder import cards
from apps.builder.make import make as make_plan
from apps.builder.plan import PlanError, _known_task, read
from apps.builder.serializers import PlanSerializer
from apps.hosts.targets import TARGET_FIELDS
from apps.tasks.models import TaskDefinition
from vigil import scoping


class Judged(NamedTuple):
    """A rendered plan as the builder reads it."""

    document: dict
    plan: dict | None = None
    reading: Any = None
    errors: tuple = ()
    denied: Response | None = None

    @property
    def needs_code(self) -> bool:
        return bool(self.reading and self.reading.needs_code)


def _answered(values: Any) -> dict:
    """A step's fields without the questions that were left empty."""
    if not isinstance(values, dict):
        return {}
    return {name: value for name, value in values.items() if value is not None}


def _as_text(value: Any) -> str:
    return str(value).lower() if isinstance(value, bool) else str(value)


def document_of(rendered: dict) -> dict:
    """The rendered template as a plan the builder can open."""
    document = {key: value for key, value in rendered.items() if key != "machines" and value is not None}
    if isinstance(rendered.get("machines"), dict):
        document |= rendered["machines"]
    steps = []
    for step in rendered.get("steps") or []:
        step = dict(step)
        if "task" in step:
            step["yaml"] = yaml.safe_dump(step.pop("task"), sort_keys=False, allow_unicode=True)
        if "params" in step:
            step["params"] = _answered(step["params"])
        if "inputs" in step:
            step["inputs"] = {name: _as_text(value) for name, value in _answered(step["inputs"]).items()}
        steps.append(step)
    return document | {"steps": steps}


def _sentences(errors: Any, path: str = "") -> list[str]:
    """What a serializer refused, one line for each field."""
    if isinstance(errors, dict):
        return [line for key, value in errors.items()
                for line in _sentences(value, f"{path}.{key}" if path else str(key))]
    if isinstance(errors, list) and any(isinstance(item, dict) for item in errors):
        return [line for i, item in enumerate(errors) for line in _sentences(item, f"{path}[{i}]")]
    return [f"{path}: {error}" for error in errors]


def judge(user, rendered: dict) -> Judged:
    """What the builder would say about the plan. Writes nothing."""
    document = document_of(rendered)
    checked = PlanSerializer(data=document)
    if not checked.is_valid():
        return Judged(document, errors=tuple(_sentences(checked.errors)))
    plan = checked.validated_data
    plan["site_id"], denied = scoping.site_for_write(user, plan.get("site_id"))
    if denied is not None:
        return Judged(document, errors=("Choose a site of your own.",), denied=denied)
    reading = read(user, plan)
    many = len(plan["steps"]) > 1
    errors = tuple(text if step is None or not many else f"Step {step + 1}: {text}"
                   for step, text in reading.problems)
    return Judged(document, plan, reading, errors)


def make(request, rendered: dict):
    """Switch the plan on, or give the refusal, as the builder's own page does."""
    from apps.accounts.totp import require_totp_confirmation

    judged = judge(request.user, rendered)
    if judged.denied is not None:
        return judged.denied
    if judged.errors:
        return Response({"errors": list(judged.errors)}, status=status.HTTP_400_BAD_REQUEST)
    if judged.needs_code and (error := require_totp_confirmation(request.user, request.data)):
        return Response({"detail": error, "needs_totp": True}, status=status.HTTP_401_UNAUTHORIZED)
    try:
        made = make_plan(request.user, judged.plan, judged.reading)
    except PlanError as exc:
        return Response({"errors": [str(exc)]}, status=status.HTTP_400_BAD_REQUEST)
    return (made.kind, made.id, {"id": made.id, "kind": made.kind, "name": made.playbook.name,
                                 "playbook_id": str(made.playbook.pk)})


# --- a wizard from a plan --------------------------------------------------------

#: The parts of a plan, besides the fields of its steps, that a wizard can ask for.
MACHINES, WHEN, CLOCK = "machines", "when", "clock"
_WHEN_WORDS = {"now": "Now, once", "waves": "In waves, a few machines first",
               "always": "Always, on new machines too"}
#: Longest value a text question takes; a script asks for this much.
_LONGEST = 4000


def _literal(value: Any) -> Any:
    """*value* as the template must write it to come out unchanged."""
    if isinstance(value, dict):
        return {key: _literal(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_literal(item) for item in value]
    return {"$text": value} if isinstance(value, str) and "{{" in value else value


def _task_form(definition) -> list[dict]:
    """The inputs of a saved task, in the shape an action's form has."""
    kinds = {"select": "choice", "boolean": "yesno", "textarea": "long"}
    return [{"name": item["id"], "label": item.get("label") or item["id"], "hint": item.get("description") or "",
             "required": bool(item.get("required")) and item.get("default") in (None, ""),
             "kind": kinds.get(item.get("type"), "text"), "default": item.get("default"),
             "choices": [str(c["value"] if isinstance(c, dict) else c) for c in item.get("choices") or []]}
            for item in (definition.parsed_spec or {}).get("inputs") or []]


def _question(field: dict, now: Any, field_id: str, yes_as_text: bool) -> dict:
    """One field of a step's form as a question, answered with what the plan holds."""
    question = {"id": field_id, "label": field["label"], "required": field["required"]}
    if field["hint"]:
        question["help"] = field["hint"]
    given = now not in (None, "")
    if field["kind"] == "choice" or (field["kind"] == "yesno" and yes_as_text):
        options = field["choices"] or ["true", "false"]
        question |= {"type": "choice", "options": options}
        if not field["choices"]:
            question["labels"] = {"true": "Yes", "false": "No"}
        if given and _as_text(now) in options:
            question["default"] = _as_text(now)
    elif field["kind"] == "yesno":
        question |= {"type": "bool", "default": _as_text(now) == "true"}
    elif field["kind"] == "number":
        question["type"] = "number"
        if given and re.fullmatch(r"-?\d{1,15}", str(now)):
            question["default"] = int(now)
    else:
        question |= {"type": "text", "max_length": _LONGEST if field["kind"] == "long" or not yes_as_text else 500}
        if field["kind"] == "long":
            question["multiline"] = True
        if given:
            question["default"] = str(now)
    return question


def _free_id(name: str, taken: set[str]) -> str:
    base = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_") or "answer"
    base = (base if base[0].isalpha() else f"a_{base}")[:36]
    found = base
    for n in range(2, 1000):
        if found not in taken:
            break
        found = f"{base}_{n}"
    taken.add(found)
    return found


class _Writer:
    """Collects the questions while the template is written around them."""

    def __init__(self, user, plan: dict, ask: set[str]):
        self.user, self.plan, self.ask = user, plan, ask
        # These four ids are the plan's own; a field of the same name gets another.
        self.taken = {"name", "site", MACHINES, WHEN, CLOCK}
        self.steps: list[dict] = []

    def page(self, title: str, fields: list[dict]) -> None:
        self.steps.append({"id": f"s{len(self.steps) + 1}", "title": title, "fields": fields})

    def step(self, i: int, step: dict) -> dict:
        """Step *i* of the plan as the template writes it."""
        out: dict[str, Any] = {"kind": step["kind"], "run": step["run"]}
        if step["kind"] == "action":
            card = next((c for c in cards.cards() if c["action"] == step.get("action")), None)
            if card is None:
                raise PlanError(f"Step {i + 1}: there is no action called {step.get('action')!r}")
            out["action"], title, form, key = step["action"], card["label"], card["form"], "params"
        elif step["kind"] == "task":
            definition = _known_task(self.user, step.get("definition_id"))
            if definition is None:
                raise PlanError(f"Step {i + 1}: that task was not found")
            title, form, key = definition.name, _task_form(definition), "inputs"
            if definition.visibility == TaskDefinition.Visibility.COMMUNITY:
                out["definition_id"] = str(definition.pk)
            else:
                # Others cannot use a private task, so the wizard carries what it does.
                out |= {"kind": "yaml", "yaml": _literal(definition.yaml_source)}
        else:
            return out | {"yaml": _literal(step.get("yaml") or "")}
        out[key] = self.fields(i, title, form, step.get(key) or {}, as_text=key == "inputs")
        return out

    def fields(self, i: int, title: str, form: list[dict], values: dict, *, as_text: bool) -> dict:
        written, questions = {}, []
        for field in form:
            now = values.get(field["name"])
            if f"{i}.{field['name']}" in self.ask:
                now = field.get("default") if now in (None, "") else now
                question = _question(field, now, _free_id(field["name"], self.taken), as_text)
                questions.append(question)
                written[field["name"]] = "{{ answers.%s }}" % question["id"]
            elif now not in (None, ""):
                written[field["name"]] = _literal(now)
            elif field["required"]:
                raise PlanError(f"Step {i + 1} needs “{field['label']}”: fill it in, or let the wizard ask for it.")
        if questions:
            self.page(title[:200], questions)
        return written

    def template(self) -> dict:
        plan = self.plan
        if not plan["steps"]:
            raise PlanError("Add at least one step first.")
        out: dict[str, Any] = {
            "name": "{{ answers.name }}", "description": _literal(plan["description"]),
            "site_id": "{{ answers.site }}",
            "steps": [self.step(i, step) for i, step in enumerate(plan["steps"])]}
        self.who(out)
        self.when(out)
        out |= {key: _literal(plan[key]) for key in ("wave_groups", "checks", "mode", "max_tries")}
        self.page("Name", [
            {"id": "name", "type": "text", "label": "Name", "max_length": 120,
             "help": "Say what is true when it is done.",
             **({"default": plan["name"].strip()} if plan["name"].strip() else {})},
            {"id": "site", "type": "site", "label": "Site", "required": False,
             "help": "Which site it belongs to."}])
        return out

    def who(self, out: dict) -> None:
        if MACHINES in self.ask:
            self.page("Machines", [{"id": MACHINES, "type": "machines", "label": "Which machines is this for?"}])
            out["machines"] = "{{ answers.machines }}"
            return
        for key in TARGET_FIELDS:
            value = self.plan.get(key)
            if value:
                out[key] = [str(item) for item in value] if isinstance(value, list) else str(value)

    def when(self, out: dict) -> None:
        now, schedule, event = self.plan["when"], self.plan.get("schedule"), self.plan.get("event")
        questions = []
        out["when"] = now
        if WHEN in self.ask and now in _WHEN_WORDS:
            questions.append({"id": WHEN, "type": "choice", "label": "When should it run?", "default": now,
                              "options": list(_WHEN_WORDS), "labels": _WHEN_WORDS})
            out["when"] = "{{ answers.when }}"
        if event:
            out["event"] = {key: _literal(value) for key, value in event.items()}
        if schedule:
            out["schedule"] = dict(schedule)
        if CLOCK in self.ask and schedule and now == "event" and (event or {}).get("trigger") == "schedule":
            parts = {"minute": "minute", "hour": "hour", "dom": "day", "month": "month", "dow": "weekday"}
            questions.append({"id": CLOCK, "type": "schedule", "label": "Schedule",
                              "default": {part: schedule[key] for key, part in parts.items()}})
            out["schedule"] = {key: "{{ answers.clock.%s }}" % part for key, part in parts.items()}
        if questions:
            self.page("When", questions)


def wizard_from_plan(user, plan: dict, ask: list[str]) -> tuple[list[dict], str]:
    """``(steps, template)`` of a wizard that makes *plan* and asks for *ask*:
    ``"<step>.<field>"``, ``machines``, ``when`` or ``clock``. The name and the site
    are always asked, because each use of the wizard makes something of its own."""
    writer = _Writer(user, plan, set(ask))
    template = writer.template()
    return writer.steps, yaml.safe_dump(template, sort_keys=False, allow_unicode=True)
