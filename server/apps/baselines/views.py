"""Baselines: what a group of hosts should have, and how far each of them is.

For admins, as the Policies page is. What a rule observes can say much about a host."""

import uuid

from django.core.exceptions import ValidationError
from django.shortcuts import get_object_or_404
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin, is_admin_of
from apps.accounts.totp import require_totp_confirmation
from apps.hosts.models import Host
from apps.hosts.targets import TARGET_FIELDS
from apps.playbooks.models import Playbook, outcomes_for
from apps.tasks.authz import runnable
from vigil import hooks, scoping

from . import apply
from .alerts import resolve_departed
from .api_schema import (
    BaselineChangesSerializer, BaselineErrorSerializer, BaselineFixSerializer, BaselineListSerializer,
    BaselineResultsSerializer, BaselineRuleStandingsSerializer, BaselineRunSerializer, BaselineSerializer, BaselineTargetSerializer,
    BaselineWriteSerializer,
)
from .models import TRIES, Baseline, BaselineChange, BaselineResult
from .targeting import FEATURE, baseline_hosts, can_fix, dispatch_baseline, send_fix
from .validation import BaselineError, clean_cron, clean_rules

_ERRORS = {400: BaselineErrorSerializer, 403: BaselineErrorSerializer, 404: BaselineErrorSerializer}


def _visible(request):
    return scoping.filter_by_site_field(
        Baseline.objects.select_related("playbook").prefetch_related("rules"), request.user)


def _admin_hosts(user, hosts) -> list:
    hosts = scoping.prime_site_ids(hosts)
    return [host for host in hosts if is_admin_of(user, host)]


def _row(baseline: Baseline, user, outcomes=None) -> dict:
    hosts = _admin_hosts(user, baseline_hosts(baseline, capable_only=False))
    if outcomes is not None:
        outcomes = outcomes.get(baseline.playbook_id, {})
    states = list(apply.standings(baseline, hosts, outcomes).values())
    return {
        "id": str(baseline.id), "name": baseline.name,
        "description": baseline.description, "enabled": baseline.enabled,
        "mode": baseline.mode,
        "target": baseline.target, "target_site": baseline.target_site and str(baseline.target_site),
        "target_tags": baseline.target_tags, "target_hosts": baseline.target_hosts,
        "playbook": baseline.playbook_id and str(baseline.playbook_id),
        "playbook_name": baseline.playbook.name if baseline.playbook else "",
        "max_tries": baseline.max_tries,
        "site_id": str(baseline.site_id) if baseline.site_id else None,
        "cron_minute": baseline.cron_minute, "cron_hour": baseline.cron_hour,
        "cron_dow": baseline.cron_dow,
        "rules": [{"id": str(rule.id), "kind": rule.kind, "params": rule.params or {}, "os": rule.os}
                  for rule in baseline.rules.all()],
        "hosts": len(states), "good": states.count("good"),
        "waiting": states.count("waiting") + states.count("running"),
    }


def _aim(baseline: Baseline, data: dict) -> None:
    """Set which machines it covers. Tags alone are enough to say "these tags"."""
    wanted = {field: data[field] for field in TARGET_FIELDS if field in data}
    if "target_tags" in wanted and "target" not in wanted:
        wanted["target"] = "tags" if wanted["target_tags"] else "all"
    elif baseline._state.adding and not wanted:
        wanted["target"] = "all"
    if not wanted:
        return
    chosen = BaselineTargetSerializer(baseline, data=wanted, partial=True)
    if not chosen.is_valid():
        [problem, *_] = chosen.errors.values()
        raise BaselineError(str(problem[0]))
    for field, value in chosen.validated_data.items():
        setattr(baseline, field, value)
    if baseline.target == Baseline.Target.SITE and baseline.site_id not in (None, baseline.target_site):
        raise BaselineError("This baseline belongs to one site, so it cannot cover another")


def _choose_playbook(baseline: Baseline, playbook_id, user) -> None:
    if not playbook_id:
        baseline.playbook = None
        return
    try:
        playbook = scoping.filter_by_site(Playbook.objects.filter(archived_at__isnull=True), user,
                                          cascade_global=True).filter(pk=playbook_id).first()
    except ValidationError:
        playbook = None
    if playbook is None:
        raise BaselineError("That playbook was not found")
    if scoping.site_id_of(playbook) not in (None, baseline.site_id):
        raise BaselineError("That playbook belongs to another site")
    if any(i.get("type", "text") == "text" and i.get("required") and not i.get("default")
           for i in playbook.inputs or []):
        raise BaselineError(f"{playbook.name} asks for input, and nobody is there to give it. "
                            "Give each of its required inputs a default first.")
    baseline.playbook = playbook


def apply_fields(baseline: Baseline, data: dict, user) -> list[dict] | None:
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
    if "max_tries" in data:
        if data["max_tries"] not in TRIES:
            raise BaselineError("max_tries must be 1, 3 or 5")
        baseline.max_tries = data["max_tries"]
    _aim(baseline, data)
    if "playbook" in data:
        _choose_playbook(baseline, data["playbook"], user)
    for field in ("cron_minute", "cron_hour", "cron_dow"):
        if field in data:
            setattr(baseline, field, clean_cron(data[field], field))
    return clean_rules(data["rules"]) if "rules" in data else None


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
        rules = apply_fields(baseline, data, request.user)
    except BaselineError as exc:
        return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    # Whatever is saved here is what Vigil will do to those hosts as root, so it
    # takes a code every time, not only when it is turned on.
    risky = baseline.enabled and baseline.playbook is not None and baseline.playbook.allow_high_risk
    if (baseline.enforcing or risky) and (error := require_totp_confirmation(request.user, data)):
        return Response({"detail": error, "needs_totp": True}, status=status.HTTP_401_UNAUTHORIZED)
    apply.store(baseline, rules, user=request.user)
    baseline = _visible(request).get(pk=baseline.pk)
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
    baselines = list(_visible(request))
    outcomes = outcomes_for([b.playbook for b in baselines if b.playbook])
    return Response({"results": [_row(baseline, request.user, outcomes) for baseline in baselines]})


@extend_schema(parameters=[OpenApiParameter("host", OpenApiTypes.UUID, description="Only the checks of this host, "
                                            "with what was found there")],
               responses={200: BaselineRuleStandingsSerializer, **_ERRORS})
@api_view(["GET"])
@permission_classes([IsAuthenticated, IsAdmin])
def rule_index(request):
    """Every check of every baseline, and on how many hosts it holds."""
    host = None
    if wanted := request.query_params.get("host"):
        try:
            uuid.UUID(wanted)
        except ValueError:
            return Response({"detail": "host must be a host id"}, status=status.HTTP_400_BAD_REQUEST)
        host, denied = scoping.host_or_404(request, wanted)
        if denied:
            return denied
        if not is_admin_of(request.user, host):
            return Response({"detail": "You are not an admin of this host"}, status=status.HTTP_403_FORBIDDEN)
    rows = []
    for baseline in _visible(request):
        hosts = _admin_hosts(request.user, baseline_hosts(baseline, capable_only=False))
        if host is not None:
            hosts = [covered for covered in hosts if covered.pk == host.pk]
            if not hosts:
                continue
        rows += _rule_rows(baseline, hosts, host)
    return Response({"results": rows})


def _rule_rows(baseline: Baseline, hosts, host=None) -> list[dict]:
    by_rule: dict = {}
    for result in BaselineResult.objects.filter(rule__baseline=baseline, host__in=hosts):
        by_rule.setdefault(result.rule_id, []).append(result)
    rows = []
    for rule in baseline.rules.all():
        results = by_rule.get(rule.id, [])
        states = [result.state for result in results]
        row = {"id": str(rule.id), "kind": rule.kind, "params": rule.params or {}, "os": rule.os,
               "baseline": str(baseline.id), "baseline_name": baseline.name, "enabled": baseline.enabled,
               "hosts": len(hosts), "passed": states.count(BaselineResult.State.COMPLIANT),
               "failed": states.count(BaselineResult.State.DRIFT)}
        if host is not None:
            row["state"] = states[0] if states else None
            row["observed"] = results[0].observed if results else {}
        rows.append(row)
    return rows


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


@extend_schema(request=BaselineFixSerializer, responses={202: BaselineRunSerializer, **_ERRORS})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def baseline_fix(request, baseline_id):
    """Put the named hosts right now, whatever the baseline does by itself."""
    baseline = get_object_or_404(_visible(request), pk=baseline_id)
    if denied := scoping.write_denied(request.user, baseline):
        return denied
    asked = BaselineFixSerializer(data=request.data)
    asked.is_valid(raise_exception=True)
    if not baseline.enabled:
        return Response({"detail": "This baseline is off. Switch it on first."}, status=status.HTTP_400_BAD_REQUEST)
    if error := require_totp_confirmation(request.user, request.data):
        return Response({"detail": error, "needs_totp": True}, status=status.HTTP_401_UNAUTHORIZED)
    hosts = _admin_hosts(request.user, runnable(request.user, baseline_hosts(baseline, capable_only=False).filter(
        pk__in=asked.validated_data["hosts"])))
    return Response({"dispatched": fix_now(baseline, hosts, request.user)}, status=status.HTTP_202_ACCEPTED)


def fix_now(baseline: Baseline, hosts, user) -> int:
    """Put *hosts* right. Returns on how many something was started."""
    sent = apply.fix_now(baseline, hosts) if baseline.playbook else _fix_rules(baseline, hosts)
    if sent:
        hooks.emit("baseline_changed", baseline=baseline, user=user, change="fixed")
    return sent


def _fix_rules(baseline: Baseline, hosts) -> int:
    """Without a playbook the agent puts each drifted rule right, where it may."""
    sent = 0
    for host in filter(can_fix, hosts):
        drifted = list(baseline.rules.filter(results__host=host, results__state=BaselineResult.State.DRIFT))
        if drifted:
            send_fix(baseline, host, drifted)
            sent += 1
    return sent


@extend_schema(responses={200: BaselineResultsSerializer, **_ERRORS})
@api_view(["GET"])
@permission_classes([IsAuthenticated, IsAdmin])
def baseline_results(request, baseline_id):
    baseline = get_object_or_404(_visible(request), pk=baseline_id)
    hosts = _admin_hosts(request.user, baseline_hosts(baseline, capable_only=False))
    by_host = {}
    for result in BaselineResult.objects.filter(rule__baseline=baseline, host__in=hosts):
        by_host.setdefault(result.host_id, []).append(result)
    states = apply.standings(baseline, hosts)
    return Response({"hosts": [{
        "host_id": str(host.pk), "hostname": host.hostname, "state": states[host.pk],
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
