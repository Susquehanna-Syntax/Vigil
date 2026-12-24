"""Configuration baselines: what they ask for, and how far each host has it.

For admins, as the Policies page is. What a rule observes can say much about a host."""

from django.db import transaction
from django.shortcuts import get_object_or_404
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin, is_admin_of
from apps.accounts.totp import require_totp_confirmation
from apps.hosts.models import Host
from vigil import hooks, scoping

from .alerts import resolve_departed
from .api_schema import (
    BaselineChangesSerializer, BaselineErrorSerializer, BaselineListSerializer, BaselineResultsSerializer,
    BaselineRunSerializer, BaselineSerializer, BaselineWriteSerializer,
)
from .models import Baseline, BaselineChange, BaselineResult, BaselineRule
from .targeting import FEATURE, baseline_hosts, can_fix, dispatch_baseline
from .validation import BaselineError, clean_cron, clean_rules

_ERRORS = {400: BaselineErrorSerializer, 403: BaselineErrorSerializer, 404: BaselineErrorSerializer}


def _visible(request):
    return scoping.filter_by_site_field(
        Baseline.objects.prefetch_related("rules"), request.user)


def _admin_hosts(user, hosts) -> list:
    hosts = scoping.prime_site_ids(hosts)
    return [host for host in hosts if is_admin_of(user, host)]


def _row(baseline: Baseline, user) -> dict:
    states = list(BaselineResult.objects.filter(
        rule__baseline=baseline, host__in=_admin_hosts(user, baseline_hosts(baseline, capable_only=False)),
    ).exclude(state=BaselineResult.State.NA).values_list("state", flat=True))
    return {
        "id": str(baseline.id), "name": baseline.name,
        "description": baseline.description, "enabled": baseline.enabled,
        "mode": baseline.mode,
        "target_tags": baseline.target_tags or [],
        "site_id": str(baseline.site_id) if baseline.site_id else None,
        "cron_minute": baseline.cron_minute, "cron_hour": baseline.cron_hour,
        "cron_dow": baseline.cron_dow,
        "rules": [{"id": str(rule.id), "kind": rule.kind, "params": rule.params or {}, "os": rule.os}
                  for rule in baseline.rules.all()],
        "checked": len(states), "compliant": states.count(BaselineResult.State.COMPLIANT),
    }


def _apply(baseline: Baseline, data: dict) -> list[dict] | None:
    """Set the fields *data* names, and return its rules when it has any."""
    if "name" in data or not baseline.name:
        baseline.name = str(data.get("name") or "").strip()
        if not baseline.name or len(baseline.name) > 120:
            raise BaselineError("name is required, with at most 120 characters")
    if "description" in data:
        baseline.description = str(data["description"] or "")[:4000]
    if "enabled" in data:
        if not isinstance(data["enabled"], bool):
            raise BaselineError("enabled must be true or false")
        baseline.enabled = data["enabled"]
    if "mode" in data:
        if data["mode"] not in Baseline.Mode.values:
            raise BaselineError("mode must be audit or enforce")
        baseline.mode = data["mode"]
    if "target_tags" in data:
        tags = data["target_tags"] or []
        if not isinstance(tags, list) or len(tags) > 50:
            raise BaselineError("target_tags must be a list of at most 50 tags")
        baseline.target_tags = [str(tag).strip()[:120] for tag in tags if str(tag).strip()]
    for field in ("cron_minute", "cron_hour", "cron_dow"):
        if field in data:
            setattr(baseline, field, clean_cron(data[field], field))
    return clean_rules(data["rules"]) if "rules" in data else None


def _replace_rules(baseline: Baseline, rules: list[dict]) -> None:
    """Make *rules* the baseline's rules. One that stays as it was keeps its row,
    and with it what every host last reported about it."""
    kept = list(baseline.rules.all())
    for wanted in rules:
        same = next((rule for rule in kept if (rule.kind, rule.os, rule.params)
                     == (wanted["kind"], wanted["os"], wanted["params"])), None)
        if same is None:
            BaselineRule.objects.create(baseline=baseline, **wanted)
            continue
        kept.remove(same)
        BaselineRule.objects.filter(pk=same.pk).update(order=wanted["order"])
    BaselineRule.objects.filter(pk__in=[rule.pk for rule in kept]).delete()


def _save(request, baseline: Baseline) -> Response:
    new = baseline._state.adding
    data = request.data
    if not new and (denied := scoping.write_denied(request.user, baseline)):
        return denied
    if new or "site_id" in data:
        baseline.site_id, denied = scoping.site_for_write(request.user, data.get("site_id"))
        if denied:
            return denied
    try:
        rules = _apply(baseline, data)
    except BaselineError as exc:
        return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    # Whatever is saved here is what Vigil will write to those hosts as root, so
    # it takes a code every time, not only when fixing is turned on.
    if baseline.enforcing and (error := require_totp_confirmation(request.user, data)):
        return Response({"detail": error, "needs_totp": True}, status=status.HTTP_401_UNAUTHORIZED)
    if new:
        baseline.created_by = request.user
    with transaction.atomic():
        baseline.save()
        if rules is not None:
            _replace_rules(baseline, rules)
    baseline = _visible(request).get(pk=baseline.pk)
    hooks.emit("baseline_changed", baseline=baseline, user=request.user,
               change="created" if new else "changed")
    dispatch_baseline(baseline, user=request.user)
    return Response(_row(baseline, request.user),
                    status=status.HTTP_201_CREATED if new else status.HTTP_200_OK)


@extend_schema(methods=["GET"], responses={200: BaselineListSerializer})
@extend_schema(methods=["POST"], request=BaselineWriteSerializer,
               responses={201: BaselineSerializer, **_ERRORS})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def baseline_index(request):
    if request.method == "POST":
        return _save(request, Baseline())
    return Response({"results": [_row(baseline, request.user) for baseline in _visible(request)]})


@extend_schema(methods=["GET"], responses={200: BaselineSerializer, **_ERRORS})
@extend_schema(methods=["PATCH"], request=BaselineWriteSerializer,
               responses={200: BaselineSerializer, **_ERRORS})
@extend_schema(methods=["DELETE"], request=None, responses={204: None, **_ERRORS})
@api_view(["GET", "PATCH", "DELETE"])
@permission_classes([IsAuthenticated, IsAdmin])
def baseline_detail(request, baseline_id):
    baseline = get_object_or_404(_visible(request), pk=baseline_id)
    if request.method == "PATCH":
        return _save(request, baseline)
    if request.method == "DELETE":
        if denied := scoping.write_denied(request.user, baseline):
            return denied
        hooks.emit("baseline_changed", baseline=baseline, user=request.user, change="deleted")
        resolve_departed(baseline)
        baseline.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)
    return Response(_row(baseline, request.user))


@extend_schema(request=None, responses={202: BaselineRunSerializer, **_ERRORS})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def baseline_run(request, baseline_id):
    """Check every covered host now. It changes nothing on them."""
    baseline = get_object_or_404(_visible(request), pk=baseline_id)
    if denied := scoping.write_denied(request.user, baseline):
        return denied
    return Response({"dispatched": dispatch_baseline(baseline, user=request.user)},
                    status=status.HTTP_202_ACCEPTED)


@extend_schema(responses={200: BaselineResultsSerializer, **_ERRORS})
@api_view(["GET"])
@permission_classes([IsAuthenticated, IsAdmin])
def baseline_results(request, baseline_id):
    baseline = get_object_or_404(_visible(request), pk=baseline_id)
    hosts = _admin_hosts(request.user, baseline_hosts(baseline, capable_only=False))
    by_host = {}
    for result in BaselineResult.objects.filter(rule__baseline=baseline, host__in=hosts):
        by_host.setdefault(result.host_id, []).append(result)
    return Response({"hosts": [{
        "host_id": str(host.pk), "hostname": host.hostname,
        "needs_agent": FEATURE not in (host.agent_features or []),
        "can_fix": can_fix(host),
        "checked_at": max((r.checked_at for r in by_host.get(host.pk, [])), default=None),
        "results": [{"rule_id": str(r.rule_id), "state": r.state, "observed": r.observed}
                    for r in by_host.get(host.pk, [])],
    } for host in hosts]})


@extend_schema(responses={200: BaselineChangesSerializer, **_ERRORS})
@api_view(["GET"])
@permission_classes([IsAuthenticated, IsAdmin])
def baseline_changes(request, baseline_id):
    """What Vigil changed on hosts to meet this baseline, newest first."""
    baseline = get_object_or_404(_visible(request), pk=baseline_id)
    hosts = _admin_hosts(request.user, Host.objects.filter(baseline_changes__baseline=baseline).distinct())
    changes = BaselineChange.objects.filter(baseline=baseline, host__in=hosts).select_related("host")[:100]
    return Response({"results": [{
        "host_id": str(change.host_id), "hostname": change.host.hostname, "kind": change.kind,
        "params": change.params, "before": change.before, "after": change.after,
        "changed": change.changed, "error": change.error, "created_at": change.created_at,
    } for change in changes]})
