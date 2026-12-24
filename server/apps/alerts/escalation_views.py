"""Escalation policies API (issue #95 phase 3).

Admins attach an ordered set of escalation steps to one alert rule, or to one
device-alert kind. Validation is the model's own (``EscalationPolicy.clean`` ->
``validate_escalation_policy``): exactly one of rule/device_kind, 1-10 strictly
increasing steps, and only channels that exist and share the policy's site. The
views turn a ``ValidationError`` into the same ``{field: [message]}`` 400 the
channel API uses.
"""
import uuid

from django.core.exceptions import ValidationError
from django.shortcuts import get_object_or_404
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin
from vigil import scoping

from .api_schema import (EscalationPolicySerializer,
                         EscalationPolicyWriteSerializer)
from .models import AlertRule, EscalationPolicy


def _visible(user):
    """The policies of every site, and those on the user's own sites' rules."""
    return scoping.filter_by_site_field(
        EscalationPolicy.objects.select_related("rule"), user, field="rule__target_site_id")


def _write_refused(request, rule):
    """A policy decides who is paged, so it takes the authority its rule does:
    one for every site is an install admin's."""
    _sid, denied = scoping.site_for_write(request.user, rule.target_site_id if rule else None)
    return denied


def _enabled_or_error(raw):
    if isinstance(raw, bool):
        return raw, None
    return None, Response({"enabled": ["enabled must be true or false."]}, status=400)


def _row(policy: EscalationPolicy, request) -> dict:
    return {
        "id": str(policy.id),
        "name": policy.name,
        "enabled": policy.enabled,
        "rule": str(policy.rule_id) if policy.rule_id else None,
        "device_kind": policy.device_kind or "",
        "steps": policy.steps or [],
        "created_at": policy.created_at.isoformat(),
        "can_change": _write_refused(request, policy.rule) is None,
    }


def _rule_or_error(raw):
    """``(AlertRule | None, None)`` when *raw* names a rule or is empty; the
    FK is set only for a host-alert policy."""
    if raw in (None, "", []):
        return None, None
    try:
        rule_id = uuid.UUID(str(raw))
    except (TypeError, ValueError):
        return None, Response({"rule": [f"{raw!r} is not a rule id (a UUID)."]}, status=400)
    rule = AlertRule.objects.filter(pk=rule_id).first()
    if rule is None:
        return None, Response({"rule": [f"unknown rule {raw!r}."]}, status=400)
    return rule, None


def _clean_or_error(policy: EscalationPolicy):
    """Run the model's own validation, mapping a failure to a 400."""
    try:
        policy.full_clean(exclude=["id", "created_at"])
    except ValidationError as exc:
        return Response(exc.message_dict, status=400)
    return None


@extend_schema(methods=["GET"], responses=EscalationPolicySerializer(many=True))
@extend_schema(methods=["POST"], request=EscalationPolicyWriteSerializer,
               responses={201: EscalationPolicySerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def policy_index(request):
    if request.method == "GET":
        return Response([_row(p, request) for p in _visible(request.user).order_by("name")])

    data = request.data
    rule, err = _rule_or_error(data.get("rule"))
    if err:
        return err
    if denied := _write_refused(request, rule):
        return denied
    enabled, err = _enabled_or_error(data.get("enabled", True))
    if err:
        return err
    policy = EscalationPolicy(
        name=str(data.get("name") or "").strip(),
        enabled=enabled,
        rule=rule,
        device_kind=str(data.get("device_kind") or "").strip(),
        steps=data.get("steps") or [],
    )
    if err := _clean_or_error(policy):
        return err
    policy.save()
    return Response(_row(policy, request), status=status.HTTP_201_CREATED)


@extend_schema(methods=["GET"], responses=EscalationPolicySerializer)
@extend_schema(methods=["PATCH"], request=EscalationPolicyWriteSerializer,
               responses=EscalationPolicySerializer)
@extend_schema(methods=["DELETE"], responses={204: None})
@api_view(["GET", "PATCH", "DELETE"])
@permission_classes([IsAuthenticated, IsAdmin])
def policy_detail(request, policy_id):
    policy = get_object_or_404(_visible(request.user), pk=policy_id)
    if request.method == "GET":
        return Response(_row(policy, request))
    if denied := _write_refused(request, policy.rule):
        return denied
    if request.method == "DELETE":
        policy.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)

    data = request.data
    if "name" in data:
        policy.name = str(data["name"] or "").strip()
    if "enabled" in data:
        policy.enabled, err = _enabled_or_error(data["enabled"])
        if err:
            return err
    if "device_kind" in data:
        policy.device_kind = str(data["device_kind"] or "").strip()
    if "rule" in data:
        rule, err = _rule_or_error(data["rule"])
        if err:
            return err
        if denied := _write_refused(request, rule):
            return denied
        policy.rule = rule
    if "steps" in data:
        policy.steps = data["steps"] or []
    # A policy naming a channel deleted since must still turn off.
    if {"rule", "device_kind", "steps"} & set(data) or policy.enabled:
        if err := _clean_or_error(policy):
            return err
    elif not policy.name or len(policy.name) > 200:
        return Response({"name": ["A policy needs a name of at most 200 characters."]}, status=400)
    policy.save()
    return Response(_row(policy, request))
