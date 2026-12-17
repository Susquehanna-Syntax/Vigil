"""Validation of a wizard's ``steps`` definition.

A wizard is a flat list of steps, each holding a flat list of fields, and a
step or a field may only appear depending on an answer already given. The
editor posts this shape as JSON and the renderer only ever sees what survives
here, so everything the form builder needs is settled on the raw payload:
answer keys that are stable and unique, one type per field so exactly one
picker is drawn for it, the bounds a widget can enforce, and ``show_if``
references that point backwards at a question the wizard has already asked.

Every rejection names the JSON path of the offending node — that path is the
only thing the editor can anchor an inline error to. The first problem found
wins: a node whose shape is broken carries no trustworthy ids, so no later
rule can be evaluated against it anyway.
"""
from __future__ import annotations

import math
import re
from typing import Any, NoReturn

MAX_STEPS = 20
MAX_FIELDS = 30

STEP_KEYS = frozenset({"id", "title", "help", "fields", "show_if"})
COMMON_FIELD_KEYS = frozenset({"id", "type", "label", "help", "required", "show_if"})

MAX_LABEL = 200
MAX_HELP = 2000
MAX_OPTIONS = 200

#: The config each field type takes beyond the common keys; the pickers, whose
#: value comes from this install, take nothing at all — not even a default.
TYPE_CONFIG: dict[str, frozenset[str]] = {
    "text": frozenset({"min_length", "max_length", "regex", "default"}),
    "number": frozenset({"min", "max", "default"}),
    "duration": frozenset({"min", "max", "default"}),
    "choice": frozenset({"options", "labels", "default"}),
    "multi_choice": frozenset({"options", "labels", "default"}),
    "bool": frozenset({"default"}),
    "host": frozenset(),
    "hosts": frozenset(),
    "site": frozenset(),
    "tag": frozenset(),
    "credential": frozenset(),
    "task": frozenset(),
    "policy": frozenset(),
    "schedule": frozenset({"default"}),
}

CHOICE_TYPES = frozenset({"choice", "multi_choice"})
NUMBER_TYPES = frozenset({"number", "duration"})

FIELD_ID = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
CONDITION_KEYS = frozenset({"field", "equals", "in", "not_empty"})
CONDITION_OPERATORS = ("equals", "in", "not_empty")


class StepsError(ValueError):
    """A step definition no wizard can render, named by its JSON path."""


def validate_steps(steps: Any) -> None:
    """Check a whole step list, raising ``StepsError`` at the first problem."""
    if not isinstance(steps, list):
        _fail("steps", "must be a list of steps")
    if not steps:
        _fail("steps", "must declare at least one step")
    if len(steps) > MAX_STEPS:
        _fail(f"steps[{MAX_STEPS}]", f"must hold at most {MAX_STEPS} steps")

    step_ids: set[str] = set()
    # What a later show_if may rest on: the fields of every step before the
    # one being read, plus the earlier fields of that one.
    known_field_ids: set[str] = set()
    work = 0.0

    for index, entry in enumerate(steps):
        path = f"steps[{index}]"
        fields = _validate_step(entry, path, step_ids, known_field_ids)
        for field_index, field in enumerate(fields):
            field_path = f"{path}.fields[{field_index}]"
            known_field_ids.add(_validate_field(field, known_field_ids, field_path))
            # One request answers every field, so the patterns share one limit.
            if "regex" in field:
                work += _regex_work(field["regex"])
                if work > _REGEX_WORK:
                    _fail(f"{field_path}.regex", "makes the wizard's patterns too slow together; "
                                                 "starting a pattern with ^ makes it faster")


def _validate_step(entry: Any, path: str, step_ids: set[str],
                   known_field_ids: set[str]) -> list[Any]:
    """Check one step's own keys, returning its field list for the caller."""
    if not isinstance(entry, dict):
        _fail(path, "a step must be an object")
    _reject_unknown_keys(entry, STEP_KEYS, path, "step")

    step_id = entry.get("id")
    if not isinstance(step_id, str) or not step_id:
        _fail(f"{path}.id", "must be a non-empty string")
    if step_id in step_ids:
        _fail(path, f"duplicate step id {step_id!r}")
    step_ids.add(step_id)

    title = entry.get("title")
    if not isinstance(title, str) or not title:
        _fail(f"{path}.title", "must be a non-empty string")
    if len(title) > MAX_LABEL:
        _fail(f"{path}.title", f"is longer than {MAX_LABEL} characters")
    _validate_wording(entry, path)

    fields = entry.get("fields")
    if not isinstance(fields, list) or not fields:
        _fail(f"{path}.fields", "must be a non-empty list of fields")
    if len(fields) > MAX_FIELDS:
        _fail(f"{path}.fields[{MAX_FIELDS}]", f"max {MAX_FIELDS} fields per step")

    if "show_if" in entry:
        _validate_condition(entry["show_if"], f"{path}.show_if", known_field_ids)
    return fields


def _validate_wording(node: dict, path: str) -> None:
    for key, longest in (("label", MAX_LABEL), ("help", MAX_HELP)):
        if key not in node:
            continue
        if not isinstance(node[key], str):
            _fail(f"{path}.{key}", "must be a string")
        if len(node[key]) > longest:
            _fail(f"{path}.{key}", f"is longer than {longest} characters")


def _validate_field(field: Any, known_field_ids: set[str], path: str) -> str:
    """Check one field, returning its id so the caller can record the answer."""
    if not isinstance(field, dict):
        _fail(path, "a field must be an object")

    field_id = field.get("id")
    if not isinstance(field_id, str) or not FIELD_ID.fullmatch(field_id):
        _fail(f"{path}.id", "must match ^[a-z][a-z0-9_]{0,39}$")
    if field_id in known_field_ids:
        _fail(path, f"duplicate field id {field_id!r}")

    field_type = field.get("type")
    if not isinstance(field_type, str) or field_type not in TYPE_CONFIG:
        _fail(f"{path}.type", f"must be one of {', '.join(sorted(TYPE_CONFIG))}")
    _reject_unknown_keys(
        field, COMMON_FIELD_KEYS | TYPE_CONFIG[field_type], path, f"{field_type} field"
    )

    _validate_wording(field, path)
    if "required" in field and not isinstance(field["required"], bool):
        _fail(f"{path}.required", "must be true or false")

    if field_type == "text":
        _validate_text(field, path)
    elif field_type in NUMBER_TYPES:
        _validate_number(field, field_type, path)
    elif field_type in CHOICE_TYPES:
        _validate_options(field, f"{path}.options")
        _validate_labels(field, f"{path}.labels")

    if "default" in field:
        # The rules an answer meets, so a default can never be refused later.
        from .render import check_value

        if message := check_value(field, field["default"]):
            _fail(f"{path}.default", message)

    if "show_if" in field:
        _validate_condition(field["show_if"], f"{path}.show_if", known_field_ids)
    return field_id


#: How many times a varying part may repeat, the longest text an answer is
#: matched against, how often anything may repeat in all, how long a pattern may
#: be, and the most single comparisons a match may come to.
_REGEX_COMBINATIONS = 16
_REGEX_TEXT = 255
_REGEX_REPEATS = 1000
_REGEX_LENGTH = 500
_REGEX_WORK = 200_000_000


def _regex_work(pattern: str) -> float:
    """The most comparisons *pattern* can cost on one unlucky answer, infinite for
    one whose cost cannot be told. Python has no match timeout, so only the parts of the language whose worst case can be
    worked out are accepted: text, character sets, anchors, groups, alternatives
    and repeats. Flags, look-arounds, back-references and the rest are refused."""
    from re import _constants as sre
    from re import _parser

    simple = (sre.LITERAL, sre.NOT_LITERAL, sre.ANY, sre.IN, sre.AT)
    never = float("inf")
    # The choices of each repeat that is inside no other. Every round of these
    # takes a character, so together they can only share out one answer's length.
    shared: list[int] = []

    def worst(nodes, outer):
        """Upper bounds for *nodes* inside *outer* repeats: the ways they can
        match, and the comparisons one way takes."""
        ways, steps = 1, 0
        for op, arg in nodes:
            if op in simple:
                steps += 1
            elif op in (sre.MAX_REPEAT, sre.MIN_REPEAT):
                low, high, body = arg
                high = never if high == sre.MAXREPEAT else high
                if low * outer > _REGEX_REPEATS or (high > 1 and body.getwidth()[0] == 0):
                    return never, never
                if low != high:
                    if outer > 1 and outer * high > _REGEX_COMBINATIONS:
                        return never, never
                    rounds = min(high, _REGEX_TEXT) - min(low, _REGEX_TEXT) + 1
                    if outer == 1 and high > 1:
                        shared.append(rounds)
                    else:
                        ways *= rounds ** outer
                more, each = worst(body, outer * max(high, 1))
                ways *= more
                # Beyond its minimum, every further round is a way of its own.
                steps += each * max(low, 1)
            elif op is sre.BRANCH:
                if outer <= _REGEX_COMBINATIONS:
                    ways *= len(arg[1]) ** outer
                elif _branches_overlap(arg[1]):
                    return never, never
                for branch in arg[1]:
                    more, each = worst(branch, outer)
                    ways *= more
                    steps += each
            elif op is sre.SUBPATTERN and not arg[1] and not arg[2]:
                more, each = worst(arg[3], outer)
                ways *= more
                steps += each
            else:
                return never, never
        return ways, steps

    tree = _parser.parse(pattern)
    if tree.state.flags & ~re.UNICODE:
        return never
    anchored = len(tree) and tree[0] in ((sre.AT, sre.AT_BEGINNING), (sre.AT, sre.AT_BEGINNING_STRING))
    ways, steps = worst(tree, 1)
    ways *= min(math.prod(shared), math.comb(_REGEX_TEXT + len(shared), len(shared)))
    return ways * max(steps, 1) * (1 if anchored else _REGEX_TEXT)


def _branches_overlap(branches) -> bool:
    """Could two alternatives start on the same text? Only plain words that do
    not begin one another are known not to."""
    from re import _constants as sre

    words = []
    for branch in branches:
        if any(op is not sre.LITERAL for op, _ in branch):
            return True
        words.append("".join(chr(arg) for _, arg in branch))
    return any(left.startswith(right) for i, left in enumerate(words)
               for j, right in enumerate(words) if i != j)


def _validate_text(field: dict, path: str) -> None:
    min_length = _whole_number(field, "min_length", f"{path}.min_length", 0)
    max_length = _whole_number(field, "max_length", f"{path}.max_length", 1)
    if min_length is not None and max_length is not None and min_length > max_length:
        _fail(f"{path}.max_length", "must be at least min_length")

    if "regex" in field:
        regex = field["regex"]
        if not isinstance(regex, str):
            _fail(f"{path}.regex", "must be a string")
        # Before anything reads it: compiling a long one is itself slow.
        if len(regex) > _REGEX_LENGTH:
            _fail(f"{path}.regex", f"is longer than {_REGEX_LENGTH} characters")
        try:
            re.compile(regex)
            work = _regex_work(regex)
        except (re.error, OverflowError, RecursionError):
            _fail(f"{path}.regex", "must compile as a regular expression")
        if work > _REGEX_WORK:
            _fail(f"{path}.regex", "may use only text, sets, groups, alternatives and repeats, "
                                    "and no open-ended repeat inside another")


def _validate_number(field: dict, field_type: str, path: str) -> None:
    for key in ("min", "max"):
        if key not in field:
            continue
        value = field[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            _fail(path, f"{key} must be a number")
        if field_type == "duration":
            if not isinstance(value, int):
                _fail(path, f"{key} must be a whole number")
            if value < 0:
                _fail(path, f"{key} must be zero or more")

    low, high = field.get("min"), field.get("max")
    if low is not None and high is not None and low > high:
        _fail(path, "min must be at most max")


def _validate_options(field: dict, path: str) -> None:
    if "options" not in field:
        _fail(path, "is required")
    options = field["options"]
    if not isinstance(options, list) or not options:
        _fail(path, "must be a non-empty list")
    if len(options) > MAX_OPTIONS:
        _fail(path, f"must hold at most {MAX_OPTIONS} options")

    seen: set[str] = set()
    for option in options:
        if not isinstance(option, str) or not option:
            _fail(path, "must hold non-empty strings only")
        if option in seen:
            _fail(path, f"duplicate option {option!r}")
        seen.add(option)


def _validate_labels(field: dict, path: str) -> None:
    """``labels`` says what to show for an option whose value is not for reading."""
    labels = field.get("labels", {})
    if not isinstance(labels, dict):
        _fail(path, "must map an option to the words shown for it")
    for option, label in labels.items():
        if option not in field["options"]:
            _fail(path, f"{option!r} is not one of the options")
        if not isinstance(label, str) or not label or len(label) > MAX_LABEL:
            _fail(path, f"each must be text of at most {MAX_LABEL} characters")


def _validate_condition(condition: Any, path: str, known_field_ids: set[str]) -> None:
    """``{"field": id}`` plus exactly one of ``equals`` / ``in`` / ``not_empty``."""
    if not isinstance(condition, dict):
        _fail(path, "must be an object")
    _reject_unknown_keys(condition, CONDITION_KEYS, path, "condition")

    target = condition.get("field")
    if not isinstance(target, str) or not target:
        _fail(path, 'must name an earlier field with "field"')

    operators = [operator for operator in CONDITION_OPERATORS if operator in condition]
    if len(operators) != 1:
        _fail(path, f"must have exactly one of {', '.join(CONDITION_OPERATORS)}")

    operator = operators[0]
    value = condition[operator]
    if operator == "in" and not (isinstance(value, list) and value):
        _fail(path, '"in" must be a non-empty list')
    if operator == "not_empty" and not isinstance(value, bool):
        _fail(path, '"not_empty" must be a bool')

    if target not in known_field_ids:
        _fail(path, f'"field" names {target!r}, which is not an answer yet')


def _whole_number(field: dict, key: str, path: str, minimum: int) -> int | None:
    if key not in field:
        return None
    value = field[key]
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        _fail(path, f"must be a whole number of {minimum} or more")
    return value


def _reject_unknown_keys(node: dict, allowed: frozenset[str], path: str,
                         what: str) -> None:
    unknown = sorted(set(node) - allowed)
    if unknown:
        _fail(path, f"{what} takes no {', '.join(unknown)}")


def _fail(path: str, reason: str) -> NoReturn:
    raise StepsError(f"{path}: {reason}")
