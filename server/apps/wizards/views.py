"""The wizard API: authoring CRUD, preview, create and YAML interchange.

Every create runs the *same* code path the manual editors run — the task
definition spec loader, the automation and policy editors' own save helpers —
so a wizard-created object is the same kind of row a human writes by hand:
same validation, same site scoping, same high-risk TOTP gate, same
compile/sync side effects. ``WizardRun`` then records who answered what, under
which wizard version; pickers are stored as ids, never as what they name,
which is what keeps stored credentials out of the audit trail.
"""
import logging
import re

import yaml
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import Max
from django.http import HttpResponse
from django.shortcuts import get_object_or_404
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.models import Role
from apps.accounts.permissions import OWNER, can, role_of
from apps.builder.plan import PlanError
from apps.tasks.authz import author_denied
from apps.tasks.models import TaskDefinition
from apps.tasks.serializers import TaskDefinitionSerializer
from apps.tasks.spec import SpecError, parse_and_validate
from apps.tasks.views._common import _save_definition_from_yaml
from vigil import scoping
from vigil.contentyaml import slugify

from . import plans
from .api_schema import (
    WizardCreateRequestSerializer,
    WizardCreateResponseSerializer,
    WizardDetailSerializer,
    WizardErrorSerializer,
    WizardErrorsSerializer,
    WizardFromPlanSerializer,
    WizardImportSerializer,
    WizardListSerializer,
    WizardPreviewRequestSerializer,
    WizardPreviewSerializer,
    WizardRefusalSerializer,
    WizardSerializer,
    WizardTryRequestSerializer,
    WizardWriteSerializer,
)
from .models import Wizard, WizardRun
from .render import RenderError, load_document, render, render_template, static_validate_template
from .steps import StepsError, validate_steps

logger = logging.getLogger("apps.wizards")

#: The portable document: everything except the run-only ``builtin`` flag.
EXPORT_KEYS = ("name", "slug", "description", "icon", "target", "enabled", "steps", "template")

#: Longest value each text field takes; the first three are column widths.
MAX_LENGTH = {"name": 120, "slug": 120, "icon": 64, "description": 2000}
MAX_IMPORT = 512 * 1024


def _row(wizard: Wizard, user) -> dict:
    return {
        "can_run": _run_denied(user, wizard) is None,
        "id": wizard.pk,
        "name": wizard.name,
        "slug": wizard.slug,
        "description": wizard.description,
        "icon": wizard.icon,
        "target": wizard.target,
        "enabled": wizard.enabled,
        "builtin": wizard.builtin,
        "version": wizard.version,
        "steps": wizard.steps or [],
        "template": wizard.template,
        "created_by": wizard.created_by.username if wizard.created_by_id else None,
        "updated_at": wizard.updated_at.isoformat() if wizard.updated_at else None,
    }


def _run_row(run: WizardRun) -> dict:
    return {
        "id": run.pk,
        "wizard": run.wizard_id,
        "wizard_version": run.wizard_version,
        "status": run.status,
        "created_type": run.created_type,
        "created_id": run.created_id,
        "answers": run.answers,
        "user": run.user.username,
    }


# --- permissions ------------------------------------------------------------


def _view_denied(user) -> Response | None:
    if can(user, None, "wizards", "view"):
        return None
    return Response({"error": "Your role may not view wizards"}, status=status.HTTP_403_FORBIDDEN)


def can_manage_wizards(user) -> bool:
    """Wizards belong to every site, so writing one takes ``wizards:manage``
    and, like any global item, authority over the whole install: whoever runs
    it later may hold more than its author. The page asks this same question
    to decide what it shows."""
    return bool(can(user, None, "wizards", "manage") and scoping.site_for_write(
        user, None, "wizards", "manage")[1] is None)


def _manage_denied(user) -> Response | None:
    if can_manage_wizards(user):
        return None
    return Response({"error": "Only an administrator of the whole install may change wizards"},
                    status=status.HTTP_403_FORBIDDEN)


def _run_denied(user, wizard: Wizard) -> Response | None:
    """Answering a wizard takes ``wizards:run`` and the role its target's own
    editor asks for: a wizard never makes what its runner could not make by
    hand. Which site it may go in is for the editor's code to refuse."""
    if not wizard.enabled:
        return Response({"error": "This wizard is not enabled"},
                        status=status.HTTP_403_FORBIDDEN)
    if can(user, None, "wizards", "run"):
        if wizard.target == Wizard.Target.TASK:
            return author_denied(user)
        if role_of(user) in (Role.ADMIN, OWNER):
            return None
    return Response({"error": "Your role may not run this wizard"},
                    status=status.HTTP_403_FORBIDDEN)


# --- authoring validation ----------------------------------------------------


def _body(request) -> dict | None:
    data = request.data
    return data if isinstance(data, dict) else None


def _has_nul(value) -> bool:
    """PostgreSQL stores a NUL character in neither text nor JSON."""
    if isinstance(value, str):
        return "\x00" in value
    if isinstance(value, dict):
        return any(_has_nul(key) or _has_nul(item) for key, item in value.items())
    return isinstance(value, list) and any(_has_nul(item) for item in value)


def _validate_wizard_body(body: dict, wizard: Wizard | None) -> tuple[dict, list[str], str]:
    """Authoring validation shared by create, import and update.

    Returns the fields to write, a list of ``path: message`` errors, and a
    slug-conflict message. The structural problems (name, target, steps,
    template) come first; the uniqueness check only runs against an otherwise
    valid body, so a half-built wizard never hides behind a slug collision —
    and it stays its own singular answer, because it names an existing row
    rather than a path in the submitted one.
    """
    base = wizard or Wizard(target="", steps=[], template="")
    errors: list[str] = []
    slug_error = ""
    fields: dict = {}
    for key in ("slug", "description", "icon", "template"):
        if key in body:
            value = body[key]
            if not isinstance(value, str):
                errors.append(f"{key}: must be a string")
                continue
            fields[key] = value

    name = body.get("name") if "name" in body else base.name
    if not isinstance(name, str) or not name.strip():
        errors.append("name: required")
        name = ""
    fields["name"] = name.strip()
    fields["slug"] = fields.get("slug") or base.slug or slugify(fields["name"])
    if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", fields["slug"]):
        errors.append("slug: use lowercase letters, digits and single hyphens")
    for key, longest in MAX_LENGTH.items():
        if len(fields.get(key, "")) > longest:
            errors.append(f"{key}: is longer than {longest} characters")
    for key in ("name", "description", "icon", "template", "steps"):
        if _has_nul(body.get(key)):
            errors.append(f"{key}: must not contain a NUL character")

    target = body.get("target") if "target" in body else base.target
    if target not in Wizard.Target.values:
        errors.append(f"target: must be one of {', '.join(Wizard.Target.values)}")
    else:
        fields["target"] = target

    steps = body.get("steps") if "steps" in body else (base.steps or [])
    try:
        validate_steps(steps)
        fields["steps"] = steps
    except StepsError as exc:
        errors.append(str(exc))

    template = fields.get("template", base.template or "")
    fields["template"] = template
    if "steps" in fields:
        errors.extend(static_validate_template(template, steps))

    if "enabled" in body:
        if isinstance(body["enabled"], bool):
            fields["enabled"] = body["enabled"]
        else:
            errors.append("enabled: must be true or false")

    if not errors:
        clash = Wizard.objects.filter(slug=fields["slug"])
        if wizard is not None:
            clash = clash.exclude(pk=wizard.pk)
        if clash.exists():
            slug_error = f"a wizard with slug '{fields['slug']}' already exists"
    return fields, errors, slug_error


def _refusal(errors: list[str], slug_error: str) -> Response | None:
    if errors:
        return Response({"errors": errors}, status=status.HTTP_400_BAD_REQUEST)
    if slug_error:
        return Response({"error": slug_error}, status=status.HTTP_400_BAD_REQUEST)
    return None


def _write_wizard(fields: dict, wizard: Wizard | None, user) -> Wizard:
    wizard = wizard or Wizard(created_by=user)
    for key, value in fields.items():
        setattr(wizard, key, value)
    wizard.save()
    return wizard


# --- target editors -----------------------------------------------------------


def _mapping_error() -> Response:
    return Response({"errors": ["template: the rendered payload must be a mapping"]},
                    status=status.HTTP_400_BAD_REQUEST)


def _policy_row(policy_id):
    """Resolve a policy reference without ever faulting on a malformed id."""
    from apps.policies.models import UpdatePolicy
    try:
        return UpdatePolicy.objects.filter(pk=policy_id).first()
    except (ValidationError, ValueError):
        return None


def _app_rule_errors(rendered: dict) -> list[str]:
    from apps.policies.validation import PolicyError, clean_rules
    policy = _policy_row(rendered.get("policy"))
    if policy is None:
        return ["policy: no such update policy"]
    raw = {key: rendered.get(key, "") for key in ("app", "source", "state", "version")}
    try:
        rule = clean_rules([raw])[0]
    except PolicyError as exc:
        return [str(exc)]
    if policy.app_rules.filter(app=rule["app"], source=rule["source"]).exists():
        return [f"app: {policy.name} already has a rule for {rule['app']}"]
    return []


#: What an editor raises on a value of a type its own form never sends, such as
#: a number where a name belongs. A template can produce any type.
_WRONG_TYPE = (TypeError, AttributeError, ValueError, ValidationError)
_WRONG_TYPE_MESSAGE = "template: a value has the wrong type for this kind of object"


def _target_errors(target: str, rendered) -> list[str]:
    """What the target editor would object to; nothing is saved."""
    try:
        return _editor_errors(target, rendered)
    except _WRONG_TYPE:
        logger.info("wizard preview: the editor could not read the object", exc_info=True)
        return [_WRONG_TYPE_MESSAGE]


def _preview(user, target: str, rendered) -> Response:
    needs_code, hosts = False, None
    if target == Wizard.Target.PLAN and isinstance(rendered, dict):
        try:
            judged = plans.judge(user, rendered)
        except _WRONG_TYPE:
            logger.info("wizard preview: the builder could not read the plan", exc_info=True)
            errors = [_WRONG_TYPE_MESSAGE]
        else:
            rendered, errors, needs_code = judged.document, list(judged.errors), judged.needs_code
            hosts = len(judged.reading.hosts) if judged.reading else None
    else:
        errors = _target_errors(target, rendered)
        needs_code = isinstance(rendered, dict) and rendered.get("allow_high_risk") is True
    return Response({"object": rendered, "errors": errors, "needs_code": needs_code, "hosts": hosts,
                     "yaml": yaml.safe_dump(rendered, sort_keys=False, allow_unicode=True)})


def _editor_errors(target: str, rendered) -> list[str]:
    if not isinstance(rendered, dict):
        return ["template: the rendered payload must be a mapping"]
    if target == Wizard.Target.TASK:
        try:
            parse_and_validate(yaml.safe_dump(rendered))
        except SpecError as exc:
            return [str(exc)]
        return []
    if target == Wizard.Target.AUTOMATION:
        from apps.automations import views as automation_views
        from apps.automations.models import Automation
        return [error for error in (automation_views.apply_fields(Automation(), rendered),) if error]
    if target == Wizard.Target.UPDATE_POLICY:
        from apps.policies.models import UpdatePolicy
        from apps.policies.validation import PolicyError, apply_fields, clean_rules
        try:
            apply_fields(UpdatePolicy(), rendered)
            if "app_rules" in rendered:
                clean_rules(rendered["app_rules"])
        except PolicyError as exc:
            return [str(exc)]
        return []
    return _app_rule_errors(rendered)


def _make_task(request, rendered):
    """A wizard-built task definition is exactly an editor-built one: the
    same spec loader, owner and visibility a hand-pasted YAML gets."""
    if not isinstance(rendered, dict):
        return _mapping_error()
    if denied := author_denied(request.user):
        return denied
    definition = TaskDefinition(owner=request.user,
                                visibility=TaskDefinition.Visibility.PRIVATE)
    try:
        _save_definition_from_yaml(definition, yaml.safe_dump(rendered, sort_keys=False))
    except SpecError as exc:
        return Response({"errors": [str(exc)]}, status=status.HTTP_400_BAD_REQUEST)
    definition.save()
    return ("task_definition", str(definition.pk), TaskDefinitionSerializer(definition).data)


def _make_automation(request, rendered):
    """Mirrors apps.automations.views.automation_index POST: site scoping,
    the editor's own validation and the allow_high_risk TOTP gate all run
    exactly as they do for a hand-made automation. The wizard request carries
    the code at top level, which is what the gate reads."""
    from apps.automations import views as automation_views
    from apps.automations.models import Automation
    from apps.automations.tasks import sync_periodic_task
    if not isinstance(rendered, dict):
        return _mapping_error()
    site_id, denied = scoping.site_for_write(request.user, rendered.get("site_id"))
    if denied is not None:
        return denied
    automation = Automation(created_by=request.user,
                            trigger=rendered.get("trigger", "event"),
                            action_kind=rendered.get("action_kind", "task"))
    if error := automation_views.apply_fields(automation, rendered):
        return Response({"errors": [error]}, status=status.HTTP_400_BAD_REQUEST)
    if gate := automation_views._high_risk_gate(request, automation,
                                                rendered.get("allow_high_risk")):
        return gate
    with transaction.atomic():
        automation.save()
        scoping.place(automation, site_id)
        sync_periodic_task(automation)
    return ("automation", str(automation.pk), automation_views._row(automation))


def _make_update_policy(request, rendered):
    """apps.policies.views._save owns the whole editor path — scoping, the
    high-risk confirmation, rule validation, compile and the beat sync. Its
    refusals pass through unchanged; a plain validation detail is reframed as
    the wizard's ``errors`` list so one shape reaches the form."""
    from apps.policies import views as policy_views
    from apps.policies.models import UpdatePolicy
    if not isinstance(rendered, dict):
        return _mapping_error()
    policy = UpdatePolicy()
    response = policy_views._save(request, policy, rendered)
    if response is not None:
        if (response.status_code == status.HTTP_400_BAD_REQUEST
                and isinstance(response.data, dict) and "detail" in response.data):
            return Response({"errors": [str(response.data["detail"])]},
                            status=status.HTTP_400_BAD_REQUEST)
        return response
    return ("update_policy", str(policy.pk), policy_views._row(policy))


def _make_app_rule(request, rendered):
    """One rule appended to an existing policy. Normal policy editing
    replaces a policy's whole rule set; a wizard adds a single rule ordered
    after the current ones, then recompiles exactly like the editor."""
    from apps.policies.compile import compile_policy
    from apps.policies.models import AppRule
    from apps.policies.tasks import sync_periodic_task
    from apps.policies.validation import PolicyError, clean_rules
    if not isinstance(rendered, dict):
        return _mapping_error()
    if errors := _app_rule_errors(rendered):
        return Response({"errors": errors}, status=status.HTTP_400_BAD_REQUEST)
    policy = _policy_row(rendered["policy"])
    if denied := scoping.write_denied(request.user, policy):
        return denied
    raw = {key: rendered.get(key, "") for key in ("app", "source", "state", "version")}
    try:
        rule = clean_rules([raw])[0]
    except PolicyError as exc:
        return Response({"errors": [str(exc)]}, status=status.HTTP_400_BAD_REQUEST)
    with transaction.atomic():
        rule.pop("order", None)
        last = policy.app_rules.aggregate(last=Max("order"))["last"]
        row = AppRule.objects.create(policy=policy,
                                     order=(last or 0) + 1, **rule)
        compile_policy(policy)
        sync_periodic_task(policy)
    return ("app_rule", str(row.pk), {"id": str(row.pk), "name": str(row),
                                      "app": row.app, "state": row.state,
                                      "policy": str(policy.pk)})


def _make_plan(request, rendered):
    """A playbook and what runs it, made by the builder's own code."""
    return plans.make(request, rendered) if isinstance(rendered, dict) else _mapping_error()


_TARGET_CREATORS = {
    Wizard.Target.PLAN: _make_plan,
    Wizard.Target.TASK: _make_task,
    Wizard.Target.AUTOMATION: _make_automation,
    Wizard.Target.UPDATE_POLICY: _make_update_policy,
    Wizard.Target.APP_RULE: _make_app_rule,
}


# --- endpoints ----------------------------------------------------------------


@extend_schema(methods=["GET"], responses={200: WizardListSerializer,
                                           403: WizardErrorSerializer})
@extend_schema(methods=["POST"], request=WizardWriteSerializer,
               responses={201: WizardSerializer, 400: WizardRefusalSerializer,
                          403: WizardErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
def wizard_index(request):
    """The wizard library: everyone with ``wizards:view`` reads it, only
    authors with ``wizards:manage`` add to it."""
    if request.method == "GET":
        if denied := _view_denied(request.user):
            return denied
        return Response({"results": [_row(wizard, request.user) for wizard
                                     in Wizard.objects.select_related("created_by")]})
    if denied := _manage_denied(request.user):
        return denied
    body = _body(request)
    if body is None:
        return Response({"errors": ["body: expected a JSON object"]},
                        status=status.HTTP_400_BAD_REQUEST)
    fields, errors, slug_error = _validate_wizard_body(body, None)
    if refusal := _refusal(errors, slug_error):
        return refusal
    return Response(_row(_write_wizard(fields, None, request.user), request.user),
                    status=status.HTTP_201_CREATED)


@extend_schema(request=WizardImportSerializer,
               responses={201: WizardSerializer, 400: WizardRefusalSerializer,
                          403: WizardErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def wizard_import(request):
    """Create a wizard from a document produced by export. A ``builtin`` key
    is dropped: an import is always an ordinary, editable wizard."""
    if denied := _manage_denied(request.user):
        return denied
    body = _body(request)
    text = body.get("yaml") if body is not None else None
    if not isinstance(text, str) or not text.strip():
        return Response({"error": "a 'yaml' string is required"}, status=status.HTTP_400_BAD_REQUEST)
    try:
        document = load_document(text, MAX_IMPORT)
    except ValueError as exc:
        return Response({"error": f"The file {exc}" if "longer" in str(exc) else f"The file is {exc}"},
                        status=status.HTTP_400_BAD_REQUEST)
    if not isinstance(document, dict):
        return Response({"error": "expected a YAML mapping"}, status=status.HTTP_400_BAD_REQUEST)
    document.pop("builtin", None)
    fields, errors, slug_error = _validate_wizard_body(document, None)
    if refusal := _refusal(errors, slug_error):
        return refusal
    return Response(_row(_write_wizard(fields, None, request.user), request.user),
                    status=status.HTTP_201_CREATED)


@extend_schema(request=WizardFromPlanSerializer,
               responses={201: WizardSerializer, 400: WizardRefusalSerializer,
                          403: WizardErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def wizard_from_plan(request):
    """Turn what somebody built in the builder into a wizard others can answer."""
    if denied := _manage_denied(request.user):
        return denied
    wanted = WizardFromPlanSerializer(data=request.data)
    wanted.is_valid(raise_exception=True)
    asked = wanted.validated_data
    try:
        steps, template = plans.wizard_from_plan(request.user, asked["plan"], asked["ask"])
    except PlanError as exc:
        return Response({"errors": [str(exc)]}, status=status.HTTP_400_BAD_REQUEST)
    fields, errors, _ = _validate_wizard_body(
        {"name": asked["name"], "description": asked["description"], "target": Wizard.Target.PLAN,
         "slug": _free_slug(asked["name"]), "steps": steps, "template": template}, None)
    if refusal := _refusal(errors, ""):
        return refusal
    return Response(_row(_write_wizard(fields, None, request.user), request.user),
                    status=status.HTTP_201_CREATED)


def _free_slug(name: str) -> str:
    base = slugify(name)[:110] or "wizard"
    taken = set(Wizard.objects.filter(slug__startswith=base).values_list("slug", flat=True))
    return next(slug for slug in [base, *(f"{base}-{n}" for n in range(2, len(taken) + 3))] if slug not in taken)


@extend_schema(methods=["GET"], responses={200: WizardSerializer,
                                           403: WizardErrorSerializer,
                                           404: WizardDetailSerializer})
@extend_schema(methods=["PUT"], request=WizardWriteSerializer,
               responses={200: WizardSerializer, 400: WizardRefusalSerializer,
                          403: WizardErrorSerializer, 404: WizardDetailSerializer})
@extend_schema(methods=["DELETE"], responses={204: None, 403: WizardErrorSerializer,
                                              404: WizardDetailSerializer})
@api_view(["GET", "PUT", "DELETE"])
@permission_classes([IsAuthenticated])
def wizard_detail(request, pk: int):
    """One wizard. Built-ins are read-only here — copy one through import
    instead, so an install update never overwrites a local edit."""
    if request.method == "GET":
        if denied := _view_denied(request.user):
            return denied
        return Response(_row(get_object_or_404(Wizard, pk=pk), request.user))
    if denied := _manage_denied(request.user):
        return denied
    wizard = get_object_or_404(Wizard, pk=pk)
    if wizard.builtin:
        return Response({"error": "Built-in wizards cannot be edited here; import a copy instead"},
                        status=status.HTTP_403_FORBIDDEN)
    if request.method == "DELETE":
        wizard.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)
    body = _body(request)
    if body is None:
        return Response({"errors": ["body: expected a JSON object"]},
                        status=status.HTTP_400_BAD_REQUEST)
    fields, errors, slug_error = _validate_wizard_body(body, wizard)
    if refusal := _refusal(errors, slug_error):
        return refusal
    return Response(_row(_write_wizard(fields, wizard, request.user), request.user))


@extend_schema(request=WizardPreviewRequestSerializer,
               responses={200: WizardPreviewSerializer, 400: WizardErrorsSerializer,
                          403: WizardErrorSerializer, 404: WizardDetailSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def wizard_preview(request, pk: int):
    """Render the wizard with these answers and show what the target editor
    would say about the result. Nothing is saved; the answers never leave the
    request."""
    wizard = get_object_or_404(Wizard, pk=pk)
    if denied := _run_denied(request.user, wizard):
        return denied
    body = _body(request)
    answers = body.get("answers") if body is not None else None
    if not isinstance(answers, dict):
        answers = {}
    try:
        rendered = render_template(wizard.template, wizard.steps or [], answers, request.user)
    except RenderError as exc:
        return Response({"errors": exc.errors}, status=status.HTTP_400_BAD_REQUEST)
    return _preview(request.user, wizard.target, rendered)


@extend_schema(request=WizardTryRequestSerializer,
               responses={200: WizardPreviewSerializer, 400: WizardRefusalSerializer,
                          403: WizardErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def wizard_try(request):
    """The builder's preview of a wizard that is not saved yet. The definition
    goes through the same checks a save runs, then renders and is judged by the
    target editor exactly as ``wizard_preview`` does. Nothing is written."""
    if denied := _manage_denied(request.user):
        return denied
    body = _body(request)
    if body is None:
        return Response({"errors": ["body: expected a JSON object"]},
                        status=status.HTTP_400_BAD_REQUEST)
    target = body.get("target")
    if denied := _run_denied(request.user, Wizard(
            target=target if isinstance(target, str) else "", enabled=True)):
        return denied
    definition = {"name": "Try", "target": target, "steps": body.get("steps"),
                  "template": body.get("template", "")}
    fields, errors, _ = _validate_wizard_body(definition, None)
    if errors:
        return Response({"errors": errors}, status=status.HTTP_400_BAD_REQUEST)
    answers = body.get("answers")
    if not isinstance(answers, dict):
        answers = {}
    try:
        rendered = render_template(fields["template"], fields["steps"], answers, request.user)
    except RenderError as exc:
        return Response({"errors": exc.errors}, status=status.HTTP_400_BAD_REQUEST)
    return _preview(request.user, fields["target"], rendered)


@extend_schema(request=WizardCreateRequestSerializer,
               responses={201: WizardCreateResponseSerializer, 400: WizardErrorsSerializer,
                          401: WizardDetailSerializer, 403: WizardErrorSerializer,
                          404: WizardDetailSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def wizard_create(request, pk: int):
    """Answer the wizard for real: render, hand the document to the target
    editor, and record a WizardRun. The editor's refusals surface unchanged —
    site scoping, the high-risk TOTP ask, validation errors — and nothing is
    written when it refuses."""
    wizard = get_object_or_404(Wizard, pk=pk)
    if denied := _run_denied(request.user, wizard):
        return denied
    body = _body(request) or {}
    answers = body.get("answers")
    if not isinstance(answers, dict):
        answers = {}
    try:
        rendered, asked = render(wizard.template, wizard.steps or [], answers, request.user)
    except RenderError as exc:
        return Response({"errors": exc.errors}, status=status.HTTP_400_BAD_REQUEST)
    run_fields = {"wizard": wizard, "wizard_version": wizard.version,
                  "user": request.user, "answers": asked}
    try:
        # No transaction around this: rolling back would also forget that a
        # two-factor code was used, and it could be used again.
        made = _TARGET_CREATORS[wizard.target](request, rendered)
    except _WRONG_TYPE:
        logger.info("wizard create: the editor could not read the object", exc_info=True)
        made = Response({"errors": [_WRONG_TYPE_MESSAGE]}, status=status.HTTP_400_BAD_REQUEST)
    if isinstance(made, Response):
        if made.status_code == status.HTTP_401_UNAUTHORIZED:
            return made  # the editor asks for a code; nothing has failed yet
        WizardRun.objects.create(**run_fields, status=WizardRun.Status.FAILED)
        return made
    created_type, created_id, created = made
    run = WizardRun.objects.create(**run_fields, status=WizardRun.Status.CREATED,
                                   created_type=created_type, created_id=created_id)
    return Response({"run": _run_row(run), "created": created}, status=status.HTTP_201_CREATED)


@extend_schema(methods=["GET"],
               responses={(200, "application/x-yaml"): OpenApiTypes.STR,
                          403: WizardErrorSerializer, 404: WizardDetailSerializer})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def wizard_export(request, pk: int):
    """The wizard as the YAML document ``wizard_import`` reads back."""
    if denied := _view_denied(request.user):
        return denied
    wizard = get_object_or_404(Wizard, pk=pk)
    document = {key: getattr(wizard, key) for key in EXPORT_KEYS}
    document["steps"] = wizard.steps or []
    response = HttpResponse(yaml.safe_dump(document, sort_keys=False),
                            content_type="application/x-yaml")
    response["Content-Disposition"] = f'attachment; filename="{wizard.slug}.yaml"'
    return response
