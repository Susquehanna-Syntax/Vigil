"""Log watch rules API (issue #100).

Admins edit here the rules the server pushes to agents advertising the
feature for each kind in the check-in response (apps/alerts/logwatch.py).
Site rules are the maintenance
windows' pattern — a plain ``site_id`` column, null meaning global.
"""
from django.shortcuts import get_object_or_404
from drf_spectacular.utils import OpenApiParameter, extend_schema
from django.db.models import Q
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin
from apps.hosts.models import Host
from vigil import scoping

from .api_schema import (
    AlertErrorSerializer,
    LogWatchRuleRowSerializer,
    LogWatchRuleWriteSerializer,
    LogWatchWatchersSerializer,
)
from .logwatch import feature_for_kind, has_rule_feature
from .models import LogWatchRule
from .serializers import MAX_RULES_PER_SCOPE, LogWatchRuleSerializer

#: Fields a PATCH may carry; ``site_id`` moves the rule and goes through
#: scoping.site_for_write before reaching the serializer.
_WRITABLE = {"name", "kind", "target_tags", "enabled", "params"}
#: Changes that re-ask "does a watching host exist for this targeting?" —
#: a bare enabled/name edit must not, or a host that is down would freeze
#: its rules.
_RETARGETING = {"kind", "target_tags"}


def _visible(user):
    return scoping.filter_by_site_field(LogWatchRule.objects.all(), user)


def _row(rule: LogWatchRule) -> dict:
    return {
        "id": str(rule.id),
        "name": rule.name,
        "kind": rule.kind,
        "target_tags": list(rule.target_tags or []),
        "site_id": str(rule.site_id) if rule.site_id else None,
        "enabled": rule.enabled,
        "params": dict(rule.params or {}),
    }


def _stored(rule: LogWatchRule) -> dict:
    """The writable fields of a stored rule, in the shape a request sends."""
    return {
        "name": rule.name,
        "kind": rule.kind,
        "target_tags": list(rule.target_tags or []),
        "enabled": rule.enabled,
        "params": dict(rule.params or {}),
    }


def _err(sentence):
    return Response({"error": sentence}, status=400)


def _serializer_errors(serializer) -> Response:
    parts = []
    for field, messages in serializer.errors.items():
        message = messages[0] if isinstance(messages, list) and messages else messages
        parts.append(f"{field}: {message}")
    return _err("; ".join(parts))


def _watchers(user, site_id, tags, kind=LogWatchRule.Kind.EVENTLOG) -> list:
    """Hosts visible to *user* that can run a rule of *kind*.

    Tags match whole values, never substrings, as in logwatch.matches_host.
    """
    feature = feature_for_kind(kind)
    if feature is None:
        return []
    hosts = list(scoping.filter_by_site(Host.objects.all(), user))
    if hosts:
        scoping.prime_site_ids(hosts)
    wanted = [str(tag).lower() for tag in (tags or [])]
    out = []
    for host in hosts:
        if not has_rule_feature(host, kind):
            continue
        if site_id is not None and scoping.site_id_of(host) != site_id:
            continue
        if wanted:
            names = {str(t).lower() for t in (host.tags or [])}
            if not any(tag in names for tag in wanted):
                continue
        out.append(host.hostname)
    return sorted(out)


def _name_taken(name, site_id, exclude=None) -> bool:
    """Whether a host this rule could reach already gets a rule of this name.

    A host receives the global rules and its own site's, and the agent
    reports one count per name, so a name is unique across those (case
    ignored); a global rule's name across every site."""
    rows = LogWatchRule.objects.filter(name__iexact=name)
    if site_id is not None:
        rows = rows.filter(Q(site_id__isnull=True) | Q(site_id=site_id))
    if exclude is not None:
        rows = rows.exclude(pk=exclude.pk)
    return rows.exists()


def _over_cap(site_id, exclude=None) -> bool:
    rows = LogWatchRule.objects.filter(site_id=site_id)
    if exclude is not None:
        rows = rows.exclude(pk=exclude.pk)
    return rows.count() >= MAX_RULES_PER_SCOPE


@extend_schema(methods=["GET"], responses=LogWatchRuleRowSerializer(many=True))
@extend_schema(methods=["POST"], request=LogWatchRuleWriteSerializer,
               responses={201: LogWatchRuleRowSerializer, 400: AlertErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def logwatch_rule_index(request):
    if request.method == "GET":
        rows = _visible(request.user).order_by("-created_at")
        return Response([_row(rule) for rule in rows])

    data = request.data
    site_id, denied = scoping.site_for_write(request.user, data.get("site_id"))
    if denied:
        return denied
    serializer = LogWatchRuleSerializer(data=data)
    if not serializer.is_valid():
        return _serializer_errors(serializer)
    values = serializer.validated_data
    if _over_cap(site_id):
        return _err(f"A site may hold at most {MAX_RULES_PER_SCOPE} log watch rules.")
    if _name_taken(values["name"], site_id):
        return _err("A log watch rule with this name already reaches these hosts; "
                    "each needs its own name, because the count is reported by name.")
    if not _watchers(request.user, site_id, values.get("target_tags"), values["kind"]):
        return _err(f"No host this rule targets reports the "
                    f"{feature_for_kind(values['kind'])} feature; no rule would ever run.")
    rule = LogWatchRule(site_id=site_id, **values)
    rule.save()
    return Response(_row(rule), status=status.HTTP_201_CREATED)


@extend_schema(methods=["GET"], parameters=[
    OpenApiParameter("tags", str, required=False,
                     description="Comma-separated host tags; a host matches when it "
                                 "carries one of them as a whole tag value."),
    OpenApiParameter("kind", str, required=False,
                     description="Rule kind: eventlog (default) or logwatch."),
], responses=LogWatchWatchersSerializer)
@api_view(["GET"])
@permission_classes([IsAuthenticated, IsAdmin])
def logwatch_rule_watchers(request):
    """Hosts that can run the requested kind; optional ``?tags=a,b``.

    The default remains eventlog for compatibility with the phase 1 editor.
    """
    kind = request.query_params.get("kind", LogWatchRule.Kind.EVENTLOG)
    if feature_for_kind(kind) is None:
        return _err("kind must be 'eventlog' or 'logwatch'.")
    tags = [tag for tag in (request.query_params.get("tags") or "").split(",")
            if tag.strip()]
    hosts = _watchers(request.user, None, tags, kind)
    return Response({"hosts": hosts, "count": len(hosts)})


@extend_schema(methods=["GET"], responses=LogWatchRuleRowSerializer)
@extend_schema(methods=["PATCH", "PUT"], request=LogWatchRuleWriteSerializer,
               responses={200: LogWatchRuleRowSerializer, 400: AlertErrorSerializer})
@extend_schema(methods=["DELETE"], responses={204: None})
@api_view(["GET", "PATCH", "PUT", "DELETE"])
@permission_classes([IsAuthenticated, IsAdmin])
def logwatch_rule_detail(request, rule_id):
    rule = get_object_or_404(_visible(request.user), pk=rule_id)
    if request.method == "GET":
        return Response(_row(rule))
    if denied := scoping.write_denied(request.user, rule):
        return denied
    if request.method == "DELETE":
        rule.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)

    data = request.data
    site_id = rule.site_id
    moved = False
    if "site_id" in data:
        site_id, denied = scoping.site_for_write(request.user, data["site_id"])
        if denied:
            return denied
        moved = site_id != rule.site_id

    merged = {**_stored(rule), **{k: v for k, v in data.items() if k in _WRITABLE}}
    serializer = LogWatchRuleSerializer(data=merged)
    if not serializer.is_valid():
        return _serializer_errors(serializer)
    values = serializer.validated_data

    if moved and _over_cap(site_id, exclude=rule):
        return _err(f"A site may hold at most {MAX_RULES_PER_SCOPE} log watch rules.")
    if _name_taken(values["name"], site_id, exclude=rule):
        return _err("A log watch rule with this name already reaches these hosts; "
                    "each needs its own name, because the count is reported by name.")
    if moved or _RETARGETING & set(data):
        if not _watchers(request.user, site_id, values.get("target_tags"), values["kind"]):
            return _err(f"No host this rule targets reports the "
                        f"{feature_for_kind(values['kind'])} feature; no rule would ever run.")

    for field, value in values.items():
        setattr(rule, field, value)
    rule.site_id = site_id
    rule.save()
    return Response(_row(rule))
