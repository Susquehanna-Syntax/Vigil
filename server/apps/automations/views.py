import uuid

from django.shortcuts import get_object_or_404
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin
from apps.playbooks.models import Playbook
from apps.hosts.models import Host
from apps.tasks.registry import only_by_hand
from apps.tasks.models import TaskDefinition
from vigil import scoping
from vigil.hooks import KNOWN_EVENTS

from . import conditions
from .api_schema import (
    AutomationDetailErrorSerializer,
    AutomationFromYamlRequestSerializer,
    AutomationIndexSerializer,
    AutomationRowSerializer,
    AutomationRunNowSerializer,
    AutomationTotpErrorSerializer,
    AutomationWriteRequestSerializer,
    AutomationYamlSerializer,
)
from .models import Automation
from .tasks import sync_periodic_task

# Events an automation can trigger on, with human labels.
EVENT_LABELS = {
    "alert_sent": "An alert is sent",
    "alert_refired": "An alert re-fires (flapping, not sent)",
    "host_approved": "A host is approved",
    "host_rejected": "A host is rejected",
    "task_completed": "A task completes",
    "insight_created": "An insight is created",
    "log_review_finding": "An AI log review finds something",
}


def _row(a: Automation) -> dict:
    return {
        "id": str(a.id), "name": a.name, "enabled": a.enabled,
        "site_id": str(sid) if (sid := scoping.row_site_id(a)) else None,
        "allow_high_risk": a.allow_high_risk,
        "trigger": a.trigger,
        "event": a.event, "min_severity": a.min_severity, "event_tags": a.event_tags,
        "event_rule": str(a.event_rule_id) if a.event_rule_id else None,
        "event_rule_name": a.event_rule.name if a.event_rule_id else None,
        "event_host": str(a.event_host_id) if a.event_host_id else None,
        "event_host_name": a.event_host.hostname if a.event_host_id else None,
        "match_text": a.match_text,
        "match_field": a.match_field,
        "match_mode": a.match_mode,
        "condition_logic": a.condition_logic,
        "conditions": a.conditions or [],
        "cron": {"minute": a.cron_minute, "hour": a.cron_hour, "dom": a.cron_dom,
                 "month": a.cron_month, "dow": a.cron_dow},
        "cron_display": a.cron_display,
        "action_kind": a.action_kind,
        "dispatch_mode": a.dispatch_mode,
        "task_definition": str(a.task_definition_id) if a.task_definition_id else None,
        "task_auto_sync": a.task_auto_sync,
        # The task changed since this automation was given it (item 16).
        "task_stale": a.task_stale,
        "task_name": a.task_definition.name if a.task_definition_id else None,
        # Still a name in the JSON: the UI works in names, and the FK is an
        # internal correctness concern.
        "playbook_name": a.playbook.name if a.playbook_id else "",
        "params_override": a.params_override or {},
        "inputs": a.inputs or {},
        "target": a.target, "target_tags": a.target_tags,
        "target_host": str(a.target_host_id) if a.target_host_id else None,
        "target_hosts": a.target_hosts,
        "last_run": a.last_run.isoformat() if a.last_run else None,
        "run_count": a.run_count,
    }


def _high_risk_gate(request, automation: Automation, requested) -> "Response | None":
    """Authorize a change to *automation*'s allow_high_risk flag.

    The same shape as apps/playbooks/views.py:_high_risk_gate, and for the same
    reason: turning it ON costs a fresh TOTP code, and that one confirmation
    authorizes every future unattended dispatch of this automation's high-risk
    steps. Turning it OFF is unguarded — removing an authorization needs no
    authorization.

    An automation and an auto-enrolling playbook are the same class of thing.
    Playbooks asked; automations did not ask at all.
    """
    if requested is None or bool(requested) == automation.allow_high_risk:
        return None
    if not requested:
        automation.allow_high_risk = False
        return None

    from apps.accounts.totp import require_totp_confirmation

    if error := require_totp_confirmation(request.user, request.data):
        return Response(
            {"detail": f"Allowing high-risk steps needs confirmation: {error}",
             "needs_totp": True},
            status=status.HTTP_401_UNAUTHORIZED)
    automation.allow_high_risk = True
    return None


def _apply_inputs(a: Automation, data) -> str | None:
    """Set and validate ``data["inputs"]`` against the target's declarations.

    An automation runs unattended, so its values are checked when it is saved:
    a playbook input nobody ever fills in is a bug fixed in the form, not a
    task that expires mid-rollout. Returns an error string or None.
    """
    if "inputs" not in data:
        return None
    from apps.tasks.spec import SpecError, coerce_inputs

    raw = data["inputs"] or {}
    if not isinstance(raw, dict) or len(raw) > 16 or not all(
        isinstance(k, str) and isinstance(v, (str, int, float, bool))
        for k, v in raw.items()
    ):
        return "inputs must be a mapping of input id to value"
    try:
        if a.action_kind == Automation.ActionKind.PLAYBOOK and a.playbook_id:
            from apps.playbooks.inputs import playbook_values
            from apps.playbooks.models import Playbook

            playbook = Playbook.objects.filter(pk=a.playbook_id).first()
            if playbook is not None:
                playbook_values(playbook, raw)
        elif a.task_definition_id:
            coerce_inputs((a.task_definition.parsed_spec or {}).get("inputs") or [], raw)
    except (SpecError, ValueError) as exc:
        return str(exc)
    a.inputs = raw
    return None


def _apply_identity(a: Automation, data) -> None:
    if "name" in data:
        a.name = (data["name"] or "").strip()
    if "enabled" in data:
        a.enabled = bool(data["enabled"])


def _apply_event_fields(a: Automation, data) -> str | None:
    if "trigger" in data:
        if data["trigger"] not in Automation.Trigger.values:
            return "invalid trigger"
        a.trigger = data["trigger"]
    if "event" in data:
        if data["event"] and data["event"] not in KNOWN_EVENTS:
            return f"unknown event {data['event']!r}"
        a.event = data["event"] or ""
    if "min_severity" in data:
        a.min_severity = data["min_severity"] or ""
    if "event_rule" in data:
        from apps.alerts.models import AlertRule
        a.event_rule = (AlertRule.objects.filter(pk=data["event_rule"]).first()
                        if data["event_rule"] else None)
    if "event_tags" in data:
        a.event_tags = [t.strip() for t in (data["event_tags"] or []) if t.strip()]
    if "event_host" in data:
        from apps.hosts.models import Host
        a.event_host = (Host.objects.filter(pk=data["event_host"]).first()
                        if data["event_host"] else None)
    if "match_text" in data:
        a.match_text = (data["match_text"] or "").strip()[:200]
    return None


def _apply_matching(a: Automation, data) -> str | None:
    if "match_field" in data:
        if data["match_field"] not in Automation.MatchField.values:
            return "invalid match_field"
        a.match_field = data["match_field"]
    if "match_mode" in data:
        if data["match_mode"] not in Automation.MatchMode.values:
            return "invalid match_mode"
        a.match_mode = data["match_mode"]
    if "condition_logic" in data:
        if data["condition_logic"] not in Automation.ConditionLogic.values:
            return "invalid condition_logic"
        a.condition_logic = data["condition_logic"]
    if "conditions" in data:
        clean, err = conditions.validate(data["conditions"])
        if err:
            # Refused, not silently dropped: an automation running wider than
            # the person who saved it believes is the bad outcome here.
            return err
        a.conditions = clean
    return None


def _apply_cron(a: Automation, data) -> None:
    cron = data.get("cron") or {}
    for k, field in (("minute", "cron_minute"), ("hour", "cron_hour"),
                     ("dom", "cron_dom"), ("month", "cron_month"), ("dow", "cron_dow")):
        if k in cron:
            setattr(a, field, str(cron[k]).strip() or "*")


def _apply_action(a: Automation, data) -> str | None:
    if "dispatch_mode" in data:
        if data["dispatch_mode"] not in Automation.DispatchMode.values:
            return "dispatch_mode must be 'direct' or 'rollout'"
        a.dispatch_mode = data["dispatch_mode"]
    if "action_kind" in data:
        if data["action_kind"] not in Automation.ActionKind.values:
            return "invalid action_kind"
        a.action_kind = data["action_kind"]
    return None


def _apply_task_definition(a: Automation, data) -> None:
    if "task_definition" not in data:
        return
    chosen = (TaskDefinition.objects.filter(pk=data["task_definition"]).first()
              if data["task_definition"] else None)
    if chosen is None or chosen.pk != a.task_definition_id or a.task_snapshot is None:
        # Given a task (or a different one): keep that version (item 16).
        from apps.tasks.pinning import snapshot
        a.task_snapshot = snapshot(chosen)
    a.task_definition = chosen


def _apply_task_auto_sync(a: Automation, data) -> str | None:
    if "task_auto_sync" not in data:
        return None
    want = bool(data["task_auto_sync"])
    # Following edits runs whatever the task becomes, so it needs what a
    # sync needs: a high-risk task only with Allow high-risk (item 16).
    if want and not a.task_auto_sync and a.task_definition is not None \
            and a.task_definition.risk_level == "high" and not a.allow_high_risk:
        return (f"The latest {a.task_definition.name} is high risk: turn on Allow "
                "high-risk in this automation before following its edits")
    a.task_auto_sync = want
    return None


def _apply_playbook(a: Automation, data):
    wanted_playbook = None
    if "playbook_name" in data:
        wanted_playbook = (data["playbook_name"] or "").strip()
        a.playbook = (Playbook.objects.filter(name__iexact=wanted_playbook).first()
                      if wanted_playbook else None)
    if "params_override" in data:
        a.params_override = data["params_override"] or {}
    return wanted_playbook


def _apply_target(a: Automation, data) -> str | None:
    if "target" in data:
        if data["target"] not in Automation.Target.values:
            return "invalid target"
        a.target = data["target"]
    if "target_tags" in data:
        a.target_tags = [t.strip() for t in (data["target_tags"] or []) if t.strip()]
    if "target_host" in data:
        a.target_host = (Host.objects.filter(pk=data["target_host"]).first()
                         if data["target_host"] else None)
    if "target_hosts" in data:
        try:
            a.target_hosts = sorted({str(uuid.UUID(str(one))) for one in data["target_hosts"] or []})
        except (TypeError, ValueError):
            return "target_hosts must be a list of host ids"
    if a.target == Automation.Target.HOSTS and not a.target_hosts:
        return "choose at least one host"
    return None


def _validate_automation(a: Automation, wanted_playbook) -> str | None:
    if not a.name:
        return "name is required"
    if a.trigger == Automation.Trigger.EVENT and not a.event:
        return "an event trigger needs an event"
    if a.action_kind == Automation.ActionKind.TASK and not a.task_definition_id:
        return "pick a task definition"
    if a.action_kind == Automation.ActionKind.PLAYBOOK:
        if a.playbook_id is None:
            return (f"no playbook named {wanted_playbook!r}" if wanted_playbook
                    else "pick a playbook")
        a.params_override = {}  # per-step inputs live on the playbook itself
    elif a.params_override and a.task_definition_id:
        from apps.tasks.spec import validate_params_override
        err = validate_params_override(
            a.task_definition.parsed_spec or {}, a.params_override)
        if err is not None:
            return err
    # A scheduled automation can't target "the event host" — there is no event.
    if a.trigger == Automation.Trigger.SCHEDULE and a.target == Automation.Target.EVENT_HOST:
        return "a scheduled automation needs a concrete target (tags, a host, or all)"
    return None


def apply_fields(a: Automation, data) -> str | None:
    """Set fields from *data*; returns an error string or None.

    Deliberately does NOT set allow_high_risk: that one is 2FA-guarded and goes
    through _high_risk_gate, which needs the request. Setting it here would
    make the YAML import path the way around the gate — the exact hole the
    playbook importer has a comment about avoiding.
    """
    _apply_identity(a, data)
    if err := _apply_event_fields(a, data):
        return err
    if err := _apply_matching(a, data):
        return err
    _apply_cron(a, data)
    if err := _apply_action(a, data):
        return err
    _apply_task_definition(a, data)
    if a.task_definition is not None and (err := only_by_hand(a.task_definition)):
        return f"{a.task_definition.name}: {err}"
    if err := _apply_task_auto_sync(a, data):
        return err
    wanted_playbook = _apply_playbook(a, data)
    if (err := _apply_inputs(a, data)) is not None:
        return err
    if err := _apply_target(a, data):
        return err
    return _validate_automation(a, wanted_playbook)


@extend_schema(methods=["GET"], responses={200: AutomationIndexSerializer})
@extend_schema(methods=["POST"], request=AutomationWriteRequestSerializer,
               responses={201: AutomationRowSerializer,
                          400: AutomationDetailErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def automation_index(request):
    if request.method == "GET":
        return Response({
            "automations": [_row(a) for a in scoping.with_sites(scoping.filter_by_site(
                Automation.objects.select_related("task_definition", "target_host"),
                request.user, cascade_global=True))],
            "events": EVENT_LABELS,
            "condition_meta": conditions.meta(),
        })
    site_id, denied = scoping.site_for_write(request.user, request.data.get("site_id"))
    if denied:
        return denied
    a = Automation(created_by=request.user, trigger=request.data.get("trigger", "event"),
                   action_kind=request.data.get("action_kind", "task"))
    err = apply_fields(a, request.data)
    if err:
        return Response({"detail": err}, status=400)
    if denied := _high_risk_gate(request, a, request.data.get("allow_high_risk")):
        return denied
    a.save()
    scoping.place(a, site_id)
    sync_periodic_task(a)
    return Response(_row(a), status=status.HTTP_201_CREATED)


@extend_schema(methods=["PATCH"], request=AutomationWriteRequestSerializer,
               responses={200: AutomationRowSerializer,
                          400: AutomationDetailErrorSerializer,
                          401: AutomationTotpErrorSerializer})
@extend_schema(methods=["DELETE"], request=None,
               responses={204: None, 404: AutomationDetailErrorSerializer})
@api_view(["PATCH", "DELETE"])
@permission_classes([IsAuthenticated, IsAdmin])
def automation_detail(request, automation_id):
    a = get_object_or_404(
        scoping.filter_by_site(Automation.objects.all(), request.user,
                               cascade_global=True),
        pk=automation_id)
    if denied := scoping.write_denied(request.user, a):
        return denied
    new_site = None
    if "site_id" in request.data:
        new_site, denied = scoping.site_for_write(request.user, request.data["site_id"])
        if denied:
            return denied
    if request.method == "DELETE":
        from .tasks import _disable_task
        _disable_task(a)
        a.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)
    err = apply_fields(a, request.data)
    if err:
        return Response({"detail": err}, status=400)
    if denied := _high_risk_gate(request, a, request.data.get("allow_high_risk")):
        return denied
    a.save()
    if "site_id" in request.data:
        scoping.place(a, new_site)
    sync_periodic_task(a)
    return Response(_row(a))


@extend_schema(request=None,
               responses={200: AutomationRunNowSerializer,
                          404: AutomationDetailErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def automation_run_now(request, automation_id):
    """Fire a scheduled/event automation on demand (test button)."""
    from .engine import run_automation

    a = get_object_or_404(
        scoping.filter_by_site(Automation.objects.all(), request.user,
                               cascade_global=True),
        pk=automation_id)
    why: list[str] = []
    n = run_automation(a, why=why, narrow_to=request.user)
    return Response({"dispatched": n, "reason": why[0] if why else ""})


@extend_schema(request=None, responses={200: AutomationRowSerializer,
                                        400: AutomationDetailErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def automation_sync_task(request, automation_id):
    """Sync latest: run the current version of the automation's task from now on.

    A task that has grown a high-risk step goes through the same TOTP gate as
    turning on Allow high-risk, so syncing is never the way around it.
    """
    from apps.tasks.pinning import snapshot

    a = get_object_or_404(
        scoping.filter_by_site(Automation.objects.all(), request.user, cascade_global=True),
        pk=automation_id)
    if denied := scoping.write_denied(request.user, a):
        return denied
    if a.task_definition is None:
        return Response({"detail": "this automation runs no task"}, status=400)
    if a.task_definition.risk_level == "high" and not a.allow_high_risk:
        return Response({"detail": f"The latest {a.task_definition.name} is high risk: turn on "
                                   "Allow high-risk in this automation first"}, status=400)
    a.task_snapshot = snapshot(a.task_definition)
    a.save(update_fields=["task_snapshot"])
    return Response(_row(a))


# ── Community YAML ───────────────────────────────────────────────────────────
#
# Import funnels the parsed document through _apply, the same setter the JSON
# API uses, rather than assigning fields directly. That keeps one set of rules
# about what a valid automation is — the event must be known, a scheduled one
# cannot target the event host, a playbook action cannot carry per-task
# overrides — instead of a second, quietly diverging set for YAML.


@extend_schema(responses={200: AutomationYamlSerializer,
                                        400: AutomationDetailErrorSerializer})
@api_view(["GET"])
@permission_classes([IsAuthenticated, IsAdmin])
def automation_yaml(request, automation_id):
    from datetime import date

    from vigil.contentyaml import ContentYamlError, slugify

    from .community_yaml import to_yaml

    automation = get_object_or_404(
        scoping.filter_by_site(
            Automation.objects.select_related("task_definition", "playbook"),
            request.user, cascade_global=True),
        pk=automation_id)
    author = (request.user.get_full_name() or "").strip() or request.user.username
    try:
        text = to_yaml(automation, author=author, created=date.today())
    except ContentYamlError as exc:
        # The unshareable cases — a specific target host, a specific watched
        # host — are a 400 with the reason, not a 500. The message tells the
        # operator what to change to make it shareable.
        return Response({"detail": str(exc)}, status=400)
    return Response({
        "yaml": text,
        "filename": f"{slugify(automation.name, fallback='automation')}.yaml",
    })


@extend_schema(request=AutomationFromYamlRequestSerializer,
               responses={201: AutomationRowSerializer,
                          400: AutomationDetailErrorSerializer,
                          404: AutomationDetailErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def automation_from_yaml(request):
    """Create or replace an automation from community YAML."""
    from vigil.contentyaml import ContentYamlError

    from .community_yaml import parse, resolve_action

    try:
        parsed = parse(request.data.get("yaml") or "")
    except ContentYamlError as exc:
        return Response({"detail": str(exc)}, status=400)

    definitions = scoping.filter_by_site(
        TaskDefinition.objects.all(), request.user, cascade_global=True)
    playbooks = scoping.filter_by_site(
        Playbook.objects.all(), request.user, cascade_global=True)
    from apps.tasks.views import community_names_by_slug

    try:
        definition, playbook = resolve_action(
            parsed, definitions=definitions, playbooks=playbooks,
            task_names_by_slug=community_names_by_slug("tasks"),
            playbook_names_by_slug=community_names_by_slug("playbooks"))
    except ContentYamlError as exc:
        return Response({"detail": str(exc)}, status=400)

    automation_id = request.data.get("automation_id")
    automation = None
    if automation_id:
        automation = get_object_or_404(
            scoping.filter_by_site(Automation.objects.all(), request.user,
                                   cascade_global=True),
            pk=automation_id)
        if denied := scoping.write_denied(request.user, automation):
            return denied
        new_site = None
    if automation is None:
        new_site, denied = scoping.site_for_write(request.user, request.data.get("site_id"))
        if denied:
            return denied
        automation = Automation(created_by=request.user)

    data = {
        "name": parsed["name"],
        "enabled": parsed["enabled"],
        "trigger": parsed["trigger"],
        "event": parsed["event"],
        "min_severity": "",
        "event_tags": [],
        # A shared file may still carry the old fixed filters. Fold them in
        # rather than storing them, or the import would land a filter that
        # applies but appears nowhere in the editor.
        "match_text": "",
        "match_field": parsed["match_field"],
        "match_mode": parsed["match_mode"],
        "condition_logic": parsed["condition_logic"],
        "conditions": parsed["conditions"] + conditions.fold_legacy(
            min_severity=parsed["min_severity"],
            event_tags=parsed["event_tags"],
            match_text=parsed["match_text"],
            match_field=parsed["match_field"],
            match_mode=parsed["match_mode"],
        ),
        "cron": parsed["cron"],
        "action_kind": parsed["action_kind"],
        "params_override": parsed["params_override"],
        "target": parsed["target"],
        "target_tags": parsed["target_tags"],
        # Shared files never name a specific machine, so an import must clear
        # any host pinned on the automation it is replacing. Leaving a stale
        # host id behind would silently keep targeting it.
        "target_host": None,
        "event_host": None,
    }
    if parsed["action_kind"] == "task":
        data["task_definition"] = str(definition.id)
        data["playbook_name"] = ""
    else:
        data["task_definition"] = None
        data["playbook_name"] = playbook.name

    created = automation._state.adding
    if err := apply_fields(automation, data):
        return Response({"detail": err}, status=400)
    # Keep the catalog's identity, for the same reason playbooks do.
    if parsed.get("uid"):
        automation.community_uid = parsed["uid"]
    automation.save()
    if created:
        scoping.place(automation, new_site)
    sync_periodic_task(automation)
    return Response(_row(automation),
                    status=status.HTTP_201_CREATED if created
                    else status.HTTP_200_OK)
