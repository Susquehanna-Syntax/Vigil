"""The wizard answer/template engine.

Takes already-validated steps (apps.wizards.steps is the contract for those;
this module never re-validates the definition itself) plus raw answers and
produces either a resolved answer set or a rendered template payload.

The template is parsed as YAML first and substituted into the parsed tree,
so answers can never inject YAML structure.
"""
import copy
import math
import re
import uuid

import yaml

from apps.hosts.models import Host, Tag
from apps.hosts.targets import MAX_HOSTS as MAX_MACHINES
from apps.hosts.targets import MAX_TAGS, TARGET_FIELDS
from apps.stacks.models import GitCredential

_DROP = object()

MAX_TEMPLATE = 64 * 1024
MAX_HOSTS = 500
MAX_TEXT = 4000
#: Text matched against a wizard's own pattern: short enough that even a slow
#: pattern ends.
MAX_PATTERN_TEXT = 255

#: Types whose answer has parts, and the parts ``{{ answers.<id>.<attr> }}`` may read.
_PICKER_ATTRS = {
    "host": ("id", "name", "hostname"),
    "site": ("id", "name"),
    "credential": ("id", "name"),
    "tag": ("name",),
    "task": ("id", "name"),
    "policy": ("id", "name"),
    "schedule": ("minute", "hour", "day", "month", "weekday"),
    "machines": TARGET_FIELDS,
}

#: Field types ``$each`` may iterate.
_LIST_TYPES = ("hosts", "multi_choice")

_SCHEDULE_KEYS = frozenset({"minute", "hour", "day", "month", "weekday"})
_SCHEDULE_VALUE = re.compile(r"[0-9*,/\-]+")
_PLACEHOLDER = re.compile(r"\{\{\s*([^{}]*?)\s*\}\}")


class RenderError(ValueError):
    """One or more answer/template problems, each with its JSON-ish path."""

    def __init__(self, errors):
        self.errors = list(errors)
        super().__init__(self.errors[0] if self.errors else "")


def _field_map(steps):
    """Every declared field by id, whichever step declares it (ids are
    unique per the steps contract)."""
    fields = {}
    for step in steps or []:
        for field in step.get("fields") or []:
            fid = field.get("id")
            if fid and fid not in fields:
                fields[fid] = field
    return fields


def _condition_active(condition, answers):
    """``show_if`` and ``$if`` against the raw answers of the questions asked."""
    if not isinstance(condition, dict) or not condition:
        return True
    fid = condition.get("field")
    if "equals" in condition:
        return answers.get(fid) == condition["equals"]
    if "in" in condition:
        try:
            return answers.get(fid) in condition["in"]
        except TypeError:
            return False
    if "not_empty" in condition:
        return bool(answers.get(fid)) == bool(condition["not_empty"])
    return True


def _host_row(host_id, user):
    if user is None:
        return Host.objects.filter(pk=host_id).first()
    from vigil import scoping
    return scoping.visible_host(user, host_id)


def _resolve_host(value, user):
    """(host dict, None) or (None, message) for one host uuid string."""
    if not isinstance(value, str):
        return None, "must name a host"
    try:
        host_id = uuid.UUID(value)
    except ValueError:
        return None, "must name a host"
    host = _host_row(host_id, user)
    if host is None:
        return None, "no such host"
    return {"id": str(host.id), "name": host.hostname,
            "hostname": host.hostname}, None


def _resolve_site(value, user):
    if not isinstance(value, str):
        return None, "must name a site"
    try:
        site_id = uuid.UUID(value)
    except ValueError:
        return None, "must name a site"
    from vigil import scoping
    mods = scoping._sites_models()
    name = ""
    if mods is not None:
        site = mods.Site.objects.filter(pk=site_id).first()
        if user is not None:
            from apps.accounts.permissions import visible_site_ids
            ids = visible_site_ids(user)
            if site is None or (ids is not None and site.pk not in ids):
                return None, "no such site"
        if site is not None:
            name = site.name
    return {"id": str(site_id), "name": name}, None


def _resolve_tag(value, user):
    if not isinstance(value, str):
        return None, "must name a tag"
    qs = Tag.objects.all()
    if user is not None:
        from vigil import scoping
        qs = scoping.filter_by_site_field(qs, user, field="site_id")
    tag = qs.filter(key=Tag.canonical_key(value)).first()
    if tag is None:
        return None, "no such tag"
    return {"name": tag.name}, None


def _resolve_credential(value, user):
    if not isinstance(value, str):
        return None, "must name a credential"
    try:
        cred_id = uuid.UUID(value)
    except ValueError:
        return None, "must name a credential"
    qs = GitCredential.objects.all()
    if user is not None:
        from vigil import scoping
        qs = scoping.filter_by_site_field(qs, user, field="site_id")
    cred = qs.filter(pk=cred_id).first()
    if cred is None:
        return None, "no such credential"
    return {"id": str(cred.id), "name": cred.name}, None


def _resolve_named(rows, value, what):
    """(id and name, None) of the row *value* names among *rows*, or (None, message)."""
    try:
        row = rows.filter(pk=uuid.UUID(value)).first() if isinstance(value, str) else None
    except ValueError:
        row = None
    if row is None:
        return None, f"no such {what}"
    return {"id": str(row.pk), "name": row.name}, None


def _resolve_task(value, user):
    """A task the user could pick by hand: their own, or a shared one."""
    from django.db.models import Q

    from apps.tasks.models import TaskDefinition
    rows = TaskDefinition.objects.filter(archived_at__isnull=True)
    if user is not None:
        rows = rows.filter(Q(owner=user) | Q(visibility=TaskDefinition.Visibility.COMMUNITY))
    return _resolve_named(rows, value, "task")


def _resolve_policy(value, user):
    from apps.policies.models import UpdatePolicy
    rows = UpdatePolicy.objects.all()
    if user is not None:
        from vigil import scoping
        rows = scoping.filter_by_site_field(rows, user)
    return _resolve_named(rows, value, "update policy")


def check_value(field, value):
    """What is wrong with *value* as an answer to *field*, or None. For the
    types whose values do not name a row."""
    return _validate_field(field, value, None)[1]


def _validate_text_answer(field, value, user):
    if not isinstance(value, str):
        return None, "must be text"
    if "\x00" in value:
        return None, "must not contain a NUL character"
    if len(value) > MAX_TEXT:
        return None, f"too long (maximum {MAX_TEXT})"
    min_length = field.get("min_length")
    if min_length is not None and len(value) < min_length:
        return None, f"too short (minimum {min_length})"
    max_length = field.get("max_length")
    if max_length is not None and len(value) > max_length:
        return None, f"too long (maximum {max_length})"
    pattern = field.get("regex")
    if pattern is not None and len(value) > MAX_PATTERN_TEXT:
        return None, f"too long (maximum {MAX_PATTERN_TEXT})"
    if pattern is not None and not re.search(pattern, value):
        return None, "does not match the required pattern"
    return value, None


def _validate_number_answer(field, value, user):
    if (isinstance(value, bool) or not isinstance(value, (int, float))
            or not math.isfinite(value)):
        return None, "must be a number"
    minimum = field.get("min")
    if minimum is not None and value < minimum:
        return None, f"below minimum ({minimum})"
    maximum = field.get("max")
    if maximum is not None and value > maximum:
        return None, f"above maximum ({maximum})"
    return value, None


def _validate_bool_answer(field, value, user):
    if not isinstance(value, bool):
        return None, "must be true or false"
    return value, None


def _validate_choice_answer(field, value, user):
    if value not in (field.get("options") or []):
        return None, "must be one of the options"
    return value, None


def _validate_multi_choice_answer(field, value, user):
    options = field.get("options") or []
    if not isinstance(value, list):
        return None, "must be a list of options"
    if any(not isinstance(item, str) for item in value):
        return None, "every option must be text"
    if len(set(value)) != len(value):
        return None, "must not repeat an option"
    if any(item not in options for item in value):
        return None, "must be one of the options"
    return list(value), None


def _validate_host_answer(field, value, user):
    return _resolve_host(value, user)


def _validate_hosts_answer(field, value, user):
    if not isinstance(value, list):
        return None, "must be a list of hosts"
    if len(value) > MAX_HOSTS:
        return None, f"too many hosts (maximum {MAX_HOSTS})"
    out = []
    for item in value:
        host, message = _resolve_host(item, user)
        if message is not None:
            return None, message
        if host in out:
            return None, "must not repeat a host"
        out.append(host)
    return out, None


def _picked_machines(value, user):
    """The ids among *value* of machines the person can see, or what is wrong."""
    if not isinstance(value, list) or not value:
        return None, "choose at least one machine"
    if len(value) > MAX_MACHINES:
        return None, f"too many machines (maximum {MAX_MACHINES})"
    try:
        wanted = {uuid.UUID(item) for item in value if isinstance(item, str)}
    except ValueError:
        return None, "must name machines"
    rows = Host.objects.filter(pk__in=wanted)
    if user is not None:
        from vigil import scoping
        rows = scoping.filter_by_site(rows, user)
    found = sorted(str(pk) for pk in rows.values_list("pk", flat=True))
    return (found, None) if len(found) == len(value) else (None, "no such machine")


def _validate_machines_answer(field, value, user):
    """Which machines, as every targeted thing says it (apps.hosts.targets). Only
    the part the choice uses is kept."""
    if not isinstance(value, dict) or not set(value) <= set(TARGET_FIELDS):
        return None, "must say which machines"
    target, out = value.get("target"), {"target_site": None, "target_tags": [], "target_hosts": []}
    if target not in ("all", "site", "tags", "hosts"):
        return None, "must say which machines"
    if target == "site":
        site, message = _resolve_site(value.get("target_site"), user)
        if message is not None:
            return None, "choose a site" if not value.get("target_site") else message
        out["target_site"] = site["id"]
    elif target == "tags":
        tags = value.get("target_tags")
        if not isinstance(tags, list) or not tags:
            return None, "choose at least one tag"
        if len(tags) > MAX_TAGS or any(not isinstance(tag, str) or not 0 < len(tag) <= 120 for tag in tags):
            return None, "must be a list of tags"
        out["target_tags"] = list(tags)
    elif target == "hosts":
        out["target_hosts"], message = _picked_machines(value.get("target_hosts"), user)
        if message is not None:
            return None, message
    return {"target": target, **out}, None


def _validate_site_answer(field, value, user):
    return _resolve_site(value, user)


def _validate_tag_answer(field, value, user):
    return _resolve_tag(value, user)


def _validate_credential_answer(field, value, user):
    return _resolve_credential(value, user)


def _validate_task_answer(field, value, user):
    return _resolve_task(value, user)


def _validate_policy_answer(field, value, user):
    return _resolve_policy(value, user)


def _validate_schedule_answer(field, value, user):
    if not isinstance(value, dict) or not value:
        return None, "must be a schedule"
    if not set(value) <= _SCHEDULE_KEYS:
        return None, "unknown schedule key"
    for part in value.values():
        if not isinstance(part, str) or not _SCHEDULE_VALUE.fullmatch(part):
            return None, "schedule parts must be cron fields"
    return dict(value), None


def _validate_duration_answer(field, value, user):
    if isinstance(value, bool) or not isinstance(value, int):
        return None, "must be a whole number of seconds"
    if value < 0:
        return None, "must be 0 seconds or more"
    minimum = field.get("min")
    if minimum is not None and value < minimum:
        return None, f"below minimum ({minimum})"
    maximum = field.get("max")
    if maximum is not None and value > maximum:
        return None, f"above maximum ({maximum})"
    return value, None


# How to check an answer to each type of field. The field's own definition is
# checked in steps.py.
_ANSWER_FIELD_CHECKERS = {
    "text": _validate_text_answer,
    "number": _validate_number_answer,
    "bool": _validate_bool_answer,
    "choice": _validate_choice_answer,
    "multi_choice": _validate_multi_choice_answer,
    "host": _validate_host_answer,
    "hosts": _validate_hosts_answer,
    "machines": _validate_machines_answer,
    "site": _validate_site_answer,
    "tag": _validate_tag_answer,
    "credential": _validate_credential_answer,
    "task": _validate_task_answer,
    "policy": _validate_policy_answer,
    "schedule": _validate_schedule_answer,
    "duration": _validate_duration_answer,
}


def _validate_field(field, value, user):
    """(resolved value, None) or (None, message) for one active field."""
    field_type = field.get("type")
    checker = _ANSWER_FIELD_CHECKERS.get(field_type) if isinstance(field_type, str) else None
    return checker(field, value, user) if checker else (value, None)


class Resolved(dict):
    """Answers by field id, pickers looked up. ``raw`` keeps the same answers as
    submitted, holding only the questions that were asked: what conditions
    compare, and what a run records."""

    def __init__(self):
        super().__init__()
        self.raw = {}


def _is_empty(value):
    return value is None or value in ("", [], {})


def validate_answers(steps, answers, user=None):
    """Resolve raw answers against already-validated steps.

    Raises RenderError carrying every message when anything is unknown,
    missing or of the wrong shape. A question nobody was asked is dropped with
    its answer, and an optional one left empty resolves to None (or no items).
    """
    answers = answers if isinstance(answers, dict) else {}
    fields = _field_map(steps)
    errors = [f"answers.{key}: unknown field" for key in answers if key not in fields]
    resolved = Resolved()
    for step in steps or []:
        if not _condition_active(step.get("show_if"), resolved.raw):
            continue
        for field in step.get("fields") or []:
            fid = field["id"]
            if not _condition_active(field.get("show_if"), resolved.raw):
                continue
            value = answers.get(fid, field.get("default"))
            if _is_empty(value):
                if field.get("required", True):
                    errors.append(f"answers.{fid}: required")
                else:
                    resolved[fid] = [] if field["type"] in _LIST_TYPES else None
                continue
            resolved.raw[fid] = value
            resolved[fid], message = _validate_field(field, value, user)
            if message is not None:
                errors.append(f"answers.{fid}: {message}")
    if errors:
        raise RenderError(errors)
    return resolved


class _Expanded:
    """A rendered ``$each``: several list items standing in for one."""

    def __init__(self, items):
        self.items = items


def load_document(text, limit=MAX_TEMPLATE):
    """Parse one YAML document a person wrote, or raise ValueError saying why
    not. Aliases are refused: a few lines of them can stand for billions of
    nodes."""
    if len(text) > limit:
        raise ValueError(f"is longer than {limit // 1024} KiB")
    try:
        if any(isinstance(event, yaml.AliasEvent)
               for event in yaml.parse(text, Loader=yaml.SafeLoader)):
            raise yaml.YAMLError("aliases")
        return yaml.safe_load(text)
    except (yaml.YAMLError, ValueError, RecursionError):
        # ValueError: a date that is none, such as 2026-13-45.
        raise ValueError("invalid YAML") from None


def _load_yaml(template_text):
    """The template as a tree, or the single template error. Parsing first is
    what keeps answers from injecting YAML structure."""
    try:
        return load_document(template_text)
    except ValueError as exc:
        raise RenderError([f"template: {exc}"]) from None


def _typed(field, value):
    """The render value of a resolved answer for ``{{ answers.<id> }}``."""
    if value is None:
        return None
    ftype = field.get("type")
    if ftype == "host":
        return value["hostname"]
    if ftype == "hosts":
        return [host["id"] for host in value]
    if ftype == "site":
        return value["id"]
    if ftype in ("credential", "task", "policy"):
        return value["id"]
    if ftype == "tag":
        return value["name"]
    return value


def _flatten(value):
    """How a typed value reads inside mixed text."""
    return "" if value is None else str(value)


def _lookup(expr, path, fields, resolved, each, errors):
    """(ok, value) for one placeholder expression. In static mode (resolved
    is None) the checks run and value is None."""
    parts = expr.split(".")
    if parts[0] == "answers" and len(parts) >= 2 and all(parts[1:]):
        if len(parts) > 3:
            errors.append(f"{path}: bad placeholder '{expr}'")
            return False, None
        fid = parts[1]
        if fid not in fields:
            errors.append(f"{path}: unknown answer '{fid}'")
            return False, None
        if resolved is not None and fid not in resolved:
            errors.append(f"{path}: no answer for '{fid}'")
            return False, None
        field = fields[fid]
        if len(parts) == 2:
            if resolved is None:
                return True, None
            return True, _typed(field, resolved[fid])
        attr = parts[2]
        allowed = _PICKER_ATTRS.get(field.get("type"))
        if allowed is None:
            errors.append(f"{path}: answers.{fid} is not a picker, "
                          f"so it has no attributes")
            return False, None
        if attr not in allowed:
            errors.append(f"{path}: unknown attribute '{attr}' on answers.{fid}")
            return False, None
        if resolved is None:
            return True, None
        return True, resolved[fid] and resolved[fid].get(attr, "*")
    if each is not None and parts[0] == each["name"] and all(parts):
        element = each.get("element")
        if each["kind"] == "hosts":
            if len(parts) == 1 or (len(parts) == 2 and parts[1] in _PICKER_ATTRS["host"]):
                if element is None:
                    return True, None
                attr = "hostname" if len(parts) == 1 else parts[1]
                return True, element[attr]
        elif each["kind"] == "multi_choice" and len(parts) == 1:
            return True, element
        errors.append(f"{path}: '{expr}' is not available inside this $each")
        return False, None
    errors.append(f"{path}: unknown answer '{expr}'")
    return False, None


def _walk_string(text, path, fields, resolved, each, errors):
    matches = list(_PLACEHOLDER.finditer(text))
    if not matches:
        return text
    values = []
    ok = True
    for match in matches:
        good, value = _lookup(match.group(1), path, fields, resolved, each, errors)
        values.append(value)
        ok = ok and good
    if resolved is None:
        return text
    if len(matches) == 1 and matches[0].group(0) == text:
        # A copy: one list used twice would be written as a YAML alias.
        return copy.deepcopy(values[0]) if ok else None
    out = []
    last = 0
    for match, value in zip(matches, values):
        out.append(text[last:match.start()])
        out.append(_flatten(value))
        last = match.end()
    out.append(text[last:])
    return "".join(out)


def _if_result(condition, path, fields, resolved, errors):
    """True/False for a ``$if``; None when the directive itself is bad.
    Static mode only checks shape."""
    if not isinstance(condition, dict):
        errors.append(f"{path}.$if: must be a mapping with a 'field'")
        return None
    fid = condition.get("field")
    if not isinstance(fid, str) or fid not in fields:
        errors.append(f"{path}.$if: unknown answer '{fid}'")
        return None
    allowed = {"field", "equals", "in", "not_empty"}
    unknown = sorted(set(condition) - allowed)
    if unknown:
        errors.append(f"{path}.$if: unknown keys {', '.join(unknown)}")
        return None
    operators = [op for op in ("equals", "in", "not_empty") if op in condition]
    if len(operators) != 1:
        errors.append(f"{path}.$if: needs exactly one of equals, in or not_empty")
        return None
    if resolved is None:
        return True
    if operators[0] == "in" and not isinstance(condition["in"], list):
        errors.append(f"{path}.$if: 'in' needs a list to test against")
        return None
    return _condition_active(condition, resolved.raw)


def _walk_each(node, path, fields, resolved, each, errors, in_list):
    bind = None
    source = node.get("$each")
    if not isinstance(source, str) or not source.startswith("answers."):
        errors.append(f"{path}: $each must name an answers field, got {source!r}")
    else:
        parts = source.split(".")
        if len(parts) != 2 or not parts[1]:
            errors.append(f"{path}: $each must be 'answers.<field>', got {source!r}")
        elif parts[1] not in fields:
            errors.append(f"{path}: $each: unknown answer '{parts[1]}'")
        elif fields[parts[1]].get("type") not in _LIST_TYPES:
            errors.append(f"{path}: $each needs a hosts or multi_choice field, "
                          f"'{parts[1]}' is '{fields[parts[1]].get('type')}'")
        else:
            bind = parts[1]
    alias = node.get("$as")
    if "$as" not in node:
        errors.append(f"{path}: $each needs $as to name each element")
        bind = None
    elif not isinstance(alias, str) or not alias.isidentifier():
        errors.append(f"{path}: $as must be a name")
        bind = None
    if not in_list:
        errors.append(f"{path}: $each is only allowed on a mapping inside a list")
        bind = None
    if each is not None:
        errors.append(f"{path}: $each cannot sit inside another $each")
        bind = None
    if bind is None:
        return {}
    kind = fields[bind].get("type")
    base = {key: value for key, value in node.items() if key not in ("$each", "$as")}
    if resolved is None:
        return _walk_mapping(base, path, fields, None,
                             {"name": alias, "kind": kind}, errors)
    items = []
    for element in resolved.get(bind) or []:
        rendered = _walk_mapping(base, path, fields, resolved,
                                 {"name": alias, "kind": kind, "element": element},
                                 errors)
        if rendered is _DROP:
            continue
        items.append(rendered)
    return _Expanded(items)


def _walk_mapping(node, path, fields, resolved, each, errors, in_list=False):
    if "$text" in node:
        # Text that is not looked into, such as a task with placeholders of its own.
        if len(node) != 1 or not isinstance(node["$text"], str):
            errors.append(f"{path}: $text takes one text and nothing beside it")
            return None
        return node["$text"]
    if "$if" in node:
        keep = _if_result(node["$if"], path, fields, resolved, errors)
        if not keep:
            return _DROP
        node = {key: value for key, value in node.items() if key != "$if"}
    if "$each" in node:
        return _walk_each(node, path, fields, resolved, each, errors, in_list)
    out = {}
    for key, value in node.items():
        if not isinstance(key, str):
            errors.append(f"{path}: the key {key!r} must be text; put it in quotes")
            continue
        if key.startswith("$"):
            errors.append(f"{path}: unknown directive '{key}'")
            continue
        child = _walk(value, f"{path}.{key}", fields, resolved, each, errors)
        if child is _DROP:
            continue
        if isinstance(child, _Expanded):
            child = child.items
        out[key] = child
    return out


def _walk(node, path, fields, resolved, each, errors, in_list=False):
    if isinstance(node, dict):
        return _walk_mapping(node, path, fields, resolved, each, errors, in_list)
    if isinstance(node, list):
        out = []
        for index, item in enumerate(node):
            child = _walk(item, f"{path}[{index}]", fields, resolved, each,
                          errors, in_list=True)
            if child is _DROP:
                continue
            if child is None and item is not None:
                continue  # an optional question left empty adds no item
            if isinstance(child, _Expanded):
                out.extend(child.items)
            else:
                out.append(child)
        return out
    if isinstance(node, str):
        return _walk_string(node, path, fields, resolved, each, errors)
    return node


def render_template(template_text, steps, answers, user=None):
    """The object a wizard makes from these answers; see render()."""
    return render(template_text, steps, answers, user)[0]


def render(template_text, steps, answers, user=None):
    """``(object, the answers it was made from)``: render a wizard template from steps + raw answers.

    The YAML is parsed first, answers are validated second, and substitution
    walks the parsed tree, so an answer is always a value, never structure.
    Directive nodes (``$if`` / ``$each`` + ``$as``) prune and repeat as they
    go; every error names its node path.
    """
    tree = _load_yaml(template_text)
    resolved = validate_answers(steps, answers, user)
    fields = _field_map(steps)
    errors = []
    rendered = _walk(tree, "template", fields, resolved, None, errors)
    if errors:
        raise RenderError(errors)
    if isinstance(rendered, _Expanded):
        rendered = rendered.items
    return rendered, resolved.raw


def static_validate_template(template_text, steps):
    """Check a template against the step definitions with no answers:
    placeholder ids and attributes, ``$each``/``$as`` shape and targets,
    ``$if`` fields and unknown directives. [] means valid."""
    try:
        tree = load_document(template_text)
    except ValueError as exc:
        return [f"template: {exc}"]
    fields = _field_map(steps)
    errors = []
    _walk(tree, "template", fields, None, None, errors)
    return errors
