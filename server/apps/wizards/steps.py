"""Validation of a wizard's ``steps`` definition (wiz.1).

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

import re
from typing import Any, NoReturn

MAX_STEPS = 20
MAX_FIELDS = 30

STEP_KEYS = frozenset({"id", "title", "help", "fields", "show_if"})
COMMON_FIELD_KEYS = frozenset({"id", "type", "show_if"})

#: The config each field type takes beyond id / type / show_if; the pickers,
#: whose value comes from Vigil itself, take nothing at all.
TYPE_CONFIG: dict[str, frozenset[str]] = {
    "text": frozenset({"min_length", "max_length", "regex"}),
    "number": frozenset({"min", "max"}),
    "duration": frozenset({"min", "max"}),
    "choice": frozenset({"options"}),
    "multi_choice": frozenset({"options"}),
    "bool": frozenset(),
    "host": frozenset(),
    "hosts": frozenset(),
    "site": frozenset(),
    "tag": frozenset(),
    "credential": frozenset(),
    "schedule": frozenset(),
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

    for index, entry in enumerate(steps):
        path = f"steps[{index}]"
        fields = _validate_step(entry, path, step_ids, known_field_ids)
        for field_index, field in enumerate(fields):
            field_path = f"{path}.fields[{field_index}]"
            known_field_ids.add(_validate_field(field, known_field_ids, field_path))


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
    if "help" in entry and not isinstance(entry["help"], str):
        _fail(f"{path}.help", "must be a string")

    fields = entry.get("fields")
    if not isinstance(fields, list) or not fields:
        _fail(f"{path}.fields", "must be a non-empty list of fields")
    if len(fields) > MAX_FIELDS:
        _fail(f"{path}.fields[{MAX_FIELDS}]", f"max {MAX_FIELDS} fields per step")

    if "show_if" in entry:
        _validate_condition(entry["show_if"], f"{path}.show_if", known_field_ids)
    return fields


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

    if field_type == "text":
        _validate_text(field, path)
    elif field_type in NUMBER_TYPES:
        _validate_number(field, field_type, path)
    elif field_type in CHOICE_TYPES:
        _validate_options(field, f"{path}.options")

    if "show_if" in field:
        _validate_condition(field["show_if"], f"{path}.show_if", known_field_ids)
    return field_id


def _regex_is_catastrophic(pattern: str) -> bool:
    try:
        from re import _parser as _regex_parser

        root = _regex_parser.parse(pattern, 0)
    except Exception:
        return True
    return _regex_is_catastrophic_ast(root)


def _regex_kind(node: Any) -> str:
    kind = node[0]
    return str(getattr(kind, "name", kind))


def _regex_children(node: Any) -> list[Any]:
    if isinstance(node, list) or type(node).__name__ == "SubPattern":
        return list(node)
    if not isinstance(node, tuple) or not node:
        return []

    kind, value = _regex_kind(node), node[1]
    if kind == "SUBPATTERN":
        return list(value[3])
    if kind == "BRANCH":
        return [child for branch in value[1] for child in branch]
    return []


def _regex_is_catastrophic_ast(node: Any) -> bool:
    if isinstance(node, tuple) and node:
        kind, value = _regex_kind(node), node[1]
        if kind in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            return (_regex_has_repeat(value[2]) or
                    _regex_has_ambiguous_branch(value[2]))
    return any(_regex_is_catastrophic_ast(child) for child in _regex_children(node))


def _regex_has_repeat(node: Any) -> bool:
    if isinstance(node, tuple) and node:
        if _regex_kind(node) in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            return True
    return any(_regex_has_repeat(child) for child in _regex_children(node))


def _regex_has_ambiguous_branch(node: Any) -> bool:
    if isinstance(node, tuple) and node and _regex_kind(node) == "BRANCH":
        literals = [_regex_literal_alternative(branch) for branch in node[1][1]]
        if any(literal is None for literal in literals):
            return False
        for left in literals:
            for right in literals:
                if left != right and (left.startswith(right) or
                                      right.startswith(left)):
                    return True
    return any(_regex_has_ambiguous_branch(child)
               for child in _regex_children(node))


def _regex_literal_alternative(nodes: Any) -> str | None:
    if isinstance(nodes, list) or type(nodes).__name__ == "SubPattern":
        pass
    elif isinstance(nodes, tuple) and nodes:
        nodes = list(nodes)
    else:
        return None
    if not nodes:
        return ""
    chars = []
    for node in nodes:
        if not isinstance(node, tuple) or not node or _regex_kind(node) != "LITERAL":
            return None
        chars.append(chr(node[1]))
    return "".join(chars)


def _validate_text(field: dict, path: str) -> None:
    min_length = _whole_number(field, "min_length", f"{path}.min_length", 0)
    max_length = _whole_number(field, "max_length", f"{path}.max_length", 1)
    if min_length is not None and max_length is not None and min_length > max_length:
        _fail(f"{path}.max_length", "must be at least min_length")

    if "regex" in field:
        regex = field["regex"]
        if not isinstance(regex, str):
            _fail(f"{path}.regex", "must be a string")
        try:
            re.compile(regex)
        except re.error:
            _fail(f"{path}.regex", "must compile as a regular expression")
        if _regex_is_catastrophic(regex):
            _fail(f"{path}.regex", "must not allow catastrophic backtracking")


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

    seen: set[str] = set()
    for option in options:
        if not isinstance(option, str) or not option:
            _fail(path, "must hold non-empty strings only")
        if option in seen:
            _fail(path, f"duplicate option {option!r}")
        seen.add(option)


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
