import math
import re
from datetime import timedelta
from uuid import UUID

from django.db import IntegrityError, transaction
from django.shortcuts import get_object_or_404
from django.utils.timezone import now
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import can
from vigil import scoping

from apps.accounts.permissions import IsAdmin
from apps.hosts.models import Host

from .api_schema import (
    AlertBulkRequestSerializer,
    AlertBulkResultSerializer,
    AlertDurationRequestSerializer,
    AlertErrorSerializer,
    AlertResponseSerializer,
    AlertRuleOverrideSerializer,
    AlertRuleOverrideWriteSerializer,
    AlertRuleRowSerializer,
    AlertRuleSerializer,
    AlertRuleWriteSerializer,
    DeviceAlertAcknowledgeSerializer,
    DeviceAlertResponseSerializer,
)
from .models import Alert, DeviceAlert
from .serializers import AlertSerializer

# ── Acknowledging and silencing ───────────────────────────────────────────────
# docs/rbac.md §4 group 2: a single-object endpoint takes its site from the
# object, and an alert's site is its host's — alerts have no assignment of
# their own, which is also why scoping.write_denied has nothing to read here.

def _acts_in_site(user, host, verb: str) -> bool:
    """May *user* do *verb* ("ack"/"silence") in `host`'s site?"""
    return can(user, scoping.scope_of(host), "alerts", verb)


def _may_act(user, alert, verb: str) -> bool:
    """The same question for one alert. A device alert asks it unscoped: an
    unmanaged device belongs to no site, so per-site roles never apply."""
    host = getattr(alert, "host", None)
    if host is not None:
        return _acts_in_site(user, host, verb)
    return can(user, None, "alerts", verb)


def _refused():
    """The answer for an alert the caller may see and not act on."""
    return Response({"error": "Not permitted"}, status=status.HTTP_403_FORBIDDEN)


def _parse_ack_duration(request):
    """Read an optional ``duration_seconds`` from the request body.

    Returns (acknowledged_until, error_response). Absent/empty means a
    permanent acknowledgement (None); anything else must be a positive
    integer number of seconds.
    """
    raw = request.data.get("duration_seconds")
    if raw is None or raw == "":
        return None, None
    try:
        seconds = int(raw)
    except (TypeError, ValueError):
        return None, Response({"error": "duration_seconds must be an integer"}, status=400)
    if seconds <= 0:
        return None, Response({"error": "duration_seconds must be positive"}, status=400)
    return now() + timedelta(seconds=seconds), None


#: How many alerts a list request returns when the caller does not say. Chosen
#: to be more than an operator will read at once and far less than a year of a
#: flapping host.
DEFAULT_ALERT_PAGE = 200

#: The ceiling, even when a caller asks for more.
MAX_ALERT_PAGE = 500


@extend_schema(
    parameters=[
        OpenApiParameter("state", str, enum=[s.value for s in Alert.State],
                         description="Which alerts to list. Default: firing."),
        OpenApiParameter("limit", int,
                         description=f"How many, newest first. Default {DEFAULT_ALERT_PAGE}, "
                                     f"at most {MAX_ALERT_PAGE}."),
    ],
    responses={200: AlertResponseSerializer(many=True)})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
@scoping.module_view("alerts")
def alert_list(request):
    state = request.query_params.get("state", Alert.State.FIRING)
    alerts = scoping.filter_by_site(
        Alert.objects.filter(state=state).select_related("host", "rule"),
        request.user, path="host__")
    # Always capped. `limit` used to default to 0, so the `if limit > 0` slice
    # never ran and the Firing and Acknowledged tabs — which pass no limit —
    # serialized every row in those states. Nothing prunes alerts_alert, so a
    # month of one flapping host made that an ever-growing payload the worker
    # built in memory on every page load. The Resolved tab was the only one the
    # UI happened to cap, and so the only one that was safe.
    #
    # A page of alerts is what an operator can actually read. The header says
    # how many there really are, so a UI can show "showing 200 of 4,318"
    # instead of implying the list is complete.
    try:
        limit = int(request.query_params.get("limit", DEFAULT_ALERT_PAGE))
    except (TypeError, ValueError):
        limit = DEFAULT_ALERT_PAGE
    limit = max(1, min(limit, MAX_ALERT_PAGE))

    total = alerts.count()
    payload = AlertSerializer(alerts[:limit], many=True).data
    response = Response(payload)
    response["X-Vigil-Total"] = str(total)
    response["X-Vigil-Truncated"] = "1" if total > limit else "0"
    return response


@extend_schema(request=AlertDurationRequestSerializer,
               responses={200: AlertResponseSerializer, 400: AlertErrorSerializer,
                          404: AlertErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def alert_acknowledge(request, alert_id):
    try:
        alert = Alert.objects.get(pk=alert_id)
    except Alert.DoesNotExist:
        return Response({"error": "Alert not found"}, status=404)
    if not scoping.host_in_scope(request.user, alert.host):
        return Response({"error": "Alert not found"}, status=404)
    if not _acts_in_site(request.user, alert.host, "ack"):
        return _refused()
    if alert.state != Alert.State.FIRING:
        return Response({"error": f"Alert is already '{alert.state}'"}, status=400)
    until, err = _parse_ack_duration(request)
    if err is not None:
        return err
    alert.state = Alert.State.ACKNOWLEDGED
    alert.acknowledged_at = now()
    alert.acknowledged_until = until
    alert.save(update_fields=["state", "acknowledged_at", "acknowledged_until"])
    return Response(AlertSerializer(alert).data)


@extend_schema(request=None, responses={200: AlertResponseSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def alert_unacknowledge(request, alert_id):
    """Put an acknowledged alert back into FIRING immediately."""
    try:
        alert = Alert.objects.get(pk=alert_id)
    except Alert.DoesNotExist:
        return Response({"error": "Alert not found"}, status=404)
    if not scoping.host_in_scope(request.user, alert.host):
        return Response({"error": "Alert not found"}, status=404)
    if not _acts_in_site(request.user, alert.host, "ack"):
        return _refused()
    if alert.state != Alert.State.ACKNOWLEDGED:
        return Response({"error": f"Alert is '{alert.state}', not acknowledged"}, status=400)
    alert.state = Alert.State.FIRING
    alert.acknowledged_at = None
    alert.acknowledged_until = None
    alert.save(update_fields=["state", "acknowledged_at", "acknowledged_until"])
    return Response(AlertSerializer(alert).data)


@extend_schema(request=AlertBulkRequestSerializer,
               responses={200: AlertBulkResultSerializer, 400: AlertErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def alert_bulk(request):
    """Acknowledge or un-acknowledge a batch of alerts in one request.

    Body: {"ids": [...], "action": "acknowledge"|"unacknowledge",
    "duration_seconds": <optional, acknowledge only>}. Alerts that aren't in
    the right state for the action are counted as skipped, not errors — the
    console lets a selection span tabs.
    """
    ids = request.data.get("ids")
    action = request.data.get("action")
    if not isinstance(ids, list) or not ids:
        return Response({"error": "ids must be a non-empty list"}, status=400)
    if len(ids) > 200:
        return Response({"error": "Too many ids (max 200)"}, status=400)
    if action not in ("acknowledge", "unacknowledge"):
        return Response({"error": "action must be 'acknowledge' or 'unacknowledge'"}, status=400)

    until = None
    if action == "acknowledge":
        until, err = _parse_ack_duration(request)
        if err is not None:
            return err

    valid_ids = []
    for raw in ids:
        try:
            valid_ids.append(UUID(str(raw)))
        except (TypeError, ValueError):
            pass

    current = now()
    updated = 0
    skipped = len(ids) - len(valid_ids)
    # Same scoping as the list endpoint: ids naming another site's alerts
    # are counted as skipped, never acted on.
    alerts = scoping.filter_by_site(
        Alert.objects.filter(pk__in=valid_ids), request.user, path="host__")
    skipped += len(valid_ids) - alerts.count()
    for alert in alerts:
        # An alert the caller may see and not act on is refused, and a refusal
        # counts as skipped like any other id the action leaves alone.
        if not _acts_in_site(request.user, alert.host, "ack"):
            skipped += 1
            continue
        if action == "acknowledge" and alert.state == Alert.State.FIRING:
            alert.state = Alert.State.ACKNOWLEDGED
            alert.acknowledged_at = current
            alert.acknowledged_until = until
        elif action == "unacknowledge" and alert.state == Alert.State.ACKNOWLEDGED:
            alert.state = Alert.State.FIRING
            alert.acknowledged_at = None
            alert.acknowledged_until = None
        else:
            skipped += 1
            continue
        alert.save(update_fields=["state", "acknowledged_at", "acknowledged_until"])
        updated += 1

    return Response({"updated": updated, "skipped": skipped})


def _device_alert_out(alert) -> dict:
    return {
        "id": str(alert.id),
        "device_id": str(alert.device_id),
        "device_name": alert.device.name,
        "check_id": str(alert.device_check_id) if alert.device_check_id else None,
        "state": alert.state,
        "severity": alert.severity,
        "message": alert.message,
        "fired_at": alert.fired_at,
        "acknowledged_at": alert.acknowledged_at,
        "resolved_at": alert.resolved_at,
    }


@extend_schema(
    parameters=[OpenApiParameter(
        "state", str, enum=["open", "resolved", "all"],
        description="open (the default: firing and acknowledged), resolved, or all.")],
    responses={200: DeviceAlertResponseSerializer(many=True)},
)
@api_view(["GET"])
@permission_classes([IsAuthenticated])
@scoping.module_view("alerts")
def device_alert_list(request):
    """Device alerts (S9 04b), newest first. Open by default; ?state=all for every one."""
    state = request.query_params.get("state", "open")
    qs = DeviceAlert.objects.all()
    if state == "open":
        qs = qs.filter(state__in=[DeviceAlert.State.FIRING, DeviceAlert.State.ACKNOWLEDGED])
    elif state == "resolved":
        qs = qs.filter(state=DeviceAlert.State.RESOLVED)
    return Response([_device_alert_out(a) for a in qs.select_related("device")[:200]])


@extend_schema(request=None,
               responses={200: DeviceAlertAcknowledgeSerializer,
                          400: AlertErrorSerializer,
                          404: AlertErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def device_alert_acknowledge(request, alert_id):
    """Acknowledge a firing device alert. Like a host alert's acknowledge, anyone
    who can see the alert may. The manager scopes by device site, so one of
    another site's devices is not found."""
    try:
        alert = DeviceAlert.objects.select_related("device").get(pk=alert_id)
    except DeviceAlert.DoesNotExist:
        return Response({"error": "Alert not found"}, status=status.HTTP_404_NOT_FOUND)
    if not _may_act(request.user, alert, "ack"):
        return _refused()
    if alert.state != DeviceAlert.State.FIRING:
        return Response({"error": "Only a firing alert can be acknowledged."},
                        status=status.HTTP_400_BAD_REQUEST)
    alert.state = DeviceAlert.State.ACKNOWLEDGED
    alert.acknowledged_at = now()
    alert.acknowledged_by = request.user
    alert.save(update_fields=["state", "acknowledged_at", "acknowledged_by"])
    return Response({"id": str(alert.id), "state": alert.state})


@extend_schema(request=AlertDurationRequestSerializer,
               responses={200: AlertResponseSerializer, 400: AlertErrorSerializer,
                          404: AlertErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def alert_silence(request, alert_id):
    try:
        alert = Alert.objects.get(pk=alert_id)
    except Alert.DoesNotExist:
        return Response({"error": "Alert not found"}, status=404)
    if not scoping.host_in_scope(request.user, alert.host):
        return Response({"error": "Alert not found"}, status=404)
    if not _acts_in_site(request.user, alert.host, "silence"):
        return _refused()
    if alert.state == Alert.State.RESOLVED:
        return Response({"error": "Cannot silence a resolved alert"}, status=400)
    until, err = _parse_ack_duration(request)
    if err is not None:
        return err
    alert.state = Alert.State.ACKNOWLEDGED
    if not alert.acknowledged_at:
        alert.acknowledged_at = now()
    alert.acknowledged_until = until
    alert.save(update_fields=["state", "acknowledged_at", "acknowledged_until"])
    return Response(AlertSerializer(alert).data)


_MAX_TARGET_TAG_LEN = 100


def _rule_err(sentence):
    return Response({"error": sentence}, status=status.HTTP_400_BAD_REQUEST)


def _number(raw):
    """*raw* as a float, or None when it is no number to compare with: nan and
    infinity would save a rule that can never fire, or never stop."""
    try:
        value = None if isinstance(raw, bool) else float(raw)
    except (TypeError, ValueError, OverflowError):
        return None
    return value if value is not None and math.isfinite(value) else None


def _rule_denied(request):
    """Rules shape every site's paging, so only an admin may write one — but
    the picker list stays open to everyone, so this gates the write methods
    alone rather than the whole view."""
    if IsAdmin().has_permission(request, rule_list):
        return None
    return Response({"error": IsAdmin.message}, status=status.HTTP_403_FORBIDDEN)


def _rule_row(rule) -> dict:
    return {
        "id": str(rule.id), "name": rule.name, "category": rule.category,
        "metric": rule.metric, "operator": rule.operator,
        "threshold": rule.threshold, "severity": rule.severity,
        "duration_seconds": rule.duration_seconds, "enabled": rule.enabled,
        "is_default": rule.is_default,
        "target_tags": list(rule.target_tags or []),
        "target_site_id": str(rule.target_site_id) if rule.target_site_id else None,
        "target_hosts": [str(h) for h in rule.target_hosts.values_list("pk", flat=True)],
        "labels": dict(rule.labels or {}),
    }


#: A series label a rule may filter on (issue #100): {"rule": "backup-fail"}.
_LABEL_KEY = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
_MAX_LABELS = 5


def _clean_rule_fields(data, user, partial):
    """Validated field values and target-host rows for create/partial update.

    Returns ``(values, hosts, error_response)``; *hosts* is None when the
    request did not name hosts, else the resolved rows. The target scope is
    checked against what the caller may see, so a rule can never point at a
    host or site on someone else's side of a multi-tenant install.
    """
    from .models import AlertRule
    from .tasks import OPERATOR_MAP

    values = {}
    hosts = None

    def want(field):
        return field in data or not partial

    if want("name"):
        name = str(data.get("name") or "").strip()
        if not name:
            return values, hosts, _rule_err("A rule needs a name.")
        values["name"] = name[:255]

    if want("category"):
        category = str(data.get("category") or "").strip()
        if not category:
            return values, hosts, _rule_err("A rule needs a category.")
        values["category"] = category[:50]

    if want("metric"):
        metric = str(data.get("metric") or "").strip()
        if not metric:
            return values, hosts, _rule_err("A rule needs a metric.")
        values["metric"] = metric[:100]

    if want("operator"):
        operator = str(data.get("operator") or "").strip()
        if operator not in OPERATOR_MAP:
            return values, hosts, _rule_err(
                "operator is one of " + ", ".join(sorted(OPERATOR_MAP)) + ".")
        values["operator"] = operator

    if want("threshold"):
        values["threshold"] = _number(data.get("threshold"))
        if values["threshold"] is None:
            return values, hosts, _rule_err("threshold must be a number.")

    if want("severity"):
        severity = str(data.get("severity") or "").strip()
        if severity not in AlertRule.Severity.values:
            return values, hosts, _rule_err(
                "severity is one of " + ", ".join(AlertRule.Severity.values) + ".")
        values["severity"] = severity

    if "duration_seconds" in data:
        raw = data.get("duration_seconds")
        if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
            return values, hosts, _rule_err("duration_seconds must be a whole number of seconds.")
        values["duration_seconds"] = raw

    if "enabled" in data:
        values["enabled"] = bool(data["enabled"])

    if "labels" in data:
        raw = data["labels"]
        if raw is None:
            raw = {}
        if not (isinstance(raw, dict) and len(raw) <= _MAX_LABELS
                and all(isinstance(k, str) and _LABEL_KEY.fullmatch(k) and "__" not in k
                        and isinstance(v, str) and len(v) <= 120
                        for k, v in raw.items())):
            return values, hosts, _rule_err(
                f"labels must map at most {_MAX_LABELS} lowercase names to text of "
                "at most 120 characters, e.g. {\"rule\": \"backup-fail\"}.")
        values["labels"] = dict(raw)

    if "target_tags" in data:
        raw = data["target_tags"]
        if not isinstance(raw, list):
            return values, hosts, _rule_err("target_tags must be a list of tag names.")
        for tag in raw:
            if not isinstance(tag, str) or len(tag) > _MAX_TARGET_TAG_LEN:
                return values, hosts, _rule_err(
                    f"Each tag must be at most {_MAX_TARGET_TAG_LEN} characters.")
        values["target_tags"] = list(raw)

    if "target_site_id" in data:
        raw = data["target_site_id"]
        if raw in (None, ""):
            values["target_site_id"] = None
        else:
            try:
                sid = UUID(str(raw))
            except (TypeError, ValueError):
                return values, hosts, _rule_err("target_site_id must be a site id.")
            visible = scoping.viewing_site_ids(user)
            if visible is not None and sid not in visible:
                return values, hosts, _rule_err(f"Unknown site: {sid}")
            values["target_site_id"] = sid

    if "target_hosts" in data:
        raw = data["target_hosts"]
        if raw is None:
            hosts = []
        elif not isinstance(raw, list):
            return values, hosts, _rule_err("target_hosts must be a list of host ids.")
        else:
            ids = set()
            for raw_id in raw:
                try:
                    ids.add(UUID(str(raw_id)))
                except (TypeError, ValueError):
                    return values, hosts, _rule_err(f"Unknown host: {raw_id}")
            if ids:
                found = list(scoping.filter_by_site(Host.objects.filter(pk__in=ids), user))
                if missing := ids - {h.pk for h in found}:
                    return values, hosts, _rule_err(f"Unknown host: {min(missing)}")
                hosts = found
            else:
                hosts = []

    return values, hosts, None


@extend_schema(methods=["GET"], responses=AlertRuleRowSerializer(many=True))
@extend_schema(methods=["POST"], request=AlertRuleWriteSerializer,
               responses={201: AlertRuleSerializer, 400: AlertErrorSerializer, 403: AlertErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
def rule_list(request):
    """Alert rules: the picker list, and (admins only) the create endpoint."""
    from .models import AlertRule

    if request.method == "GET":
        rows = AlertRule.objects.order_by("name")
        return Response([_rule_row(r) for r in rows])

    if denied := _rule_denied(request):
        return denied
    values, hosts, err = _clean_rule_fields(request.data, request.user, partial=False)
    if err is not None:
        return err
    # A rule with no site pages every site: only an install admin writes one.
    _sid, denied = scoping.site_for_write(request.user, values.get("target_site_id"))
    if denied:
        return denied
    rule = AlertRule(**values)
    rule.is_default = False
    rule.save()
    if hosts:
        rule.target_hosts.set(hosts)
    return Response(_rule_row(rule), status=status.HTTP_201_CREATED)


@extend_schema(methods=["GET"], responses=AlertRuleSerializer)
@extend_schema(methods=["PATCH"], request=AlertRuleWriteSerializer,
               responses={200: AlertRuleSerializer, 400: AlertErrorSerializer, 403: AlertErrorSerializer})
@api_view(["GET", "PATCH"])
@permission_classes([IsAuthenticated])
def rule_detail(request, rule_id):
    """One rule: the picker detail read, and (admins only) the update."""
    from .models import AlertRule

    rule = get_object_or_404(AlertRule, pk=rule_id)
    if request.method == "GET":
        return Response(_rule_row(rule))

    if denied := _rule_denied(request):
        return denied
    values, hosts, err = _clean_rule_fields(request.data, request.user, partial=True)
    if err is not None:
        return err
    # The rule's site before and after the change must both be one the
    # caller may write in; an unpinned rule is an install admin's.
    for sid in {rule.target_site_id, values.get("target_site_id", rule.target_site_id)}:
        _sid, denied = scoping.site_for_write(request.user, sid)
        if denied:
            return denied
    for field, value in values.items():
        setattr(rule, field, value)
    rule.save()
    if hosts is not None:
        rule.target_hosts.set(hosts)
    return Response(_rule_row(rule))


def _override_row(o) -> dict:
    return {
        "id": str(o.id), "rule": str(o.rule_id),
        "host": str(o.host_id) if o.host_id else None,
        "hostname": o.host.hostname if o.host_id else None,
        "tag": o.tag or None,
        "threshold": o.threshold,
        "duration_seconds": o.duration_seconds,
        "enabled": o.enabled,
    }


def _reachable_host(request, pk):
    """The host *pk* when this caller may see it, else None. A host on the
    far side of the site boundary answers the same as one that is not there."""
    return scoping.filter_by_site(Host.objects.filter(pk=pk), request.user).first()


def _tag_override_denied(request, rule):
    """A tag row moves the line for every host in the rule's scope carrying the
    tag, so it takes the rule's own write authority: an install-wide rule stays
    an install admin's, as it is for the rule's scope fields. None when the
    caller may write."""
    _sid, denied = scoping.site_for_write(request.user, rule.target_site_id)
    return denied


@extend_schema(methods=["GET"], responses=AlertRuleOverrideSerializer(many=True))
@extend_schema(methods=["POST"], request=AlertRuleOverrideWriteSerializer,
               responses={201: AlertRuleOverrideSerializer,
                          400: AlertErrorSerializer, 403: AlertErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAdmin])
def rule_overrides(request, rule_id):
    """Per-host / per-tag overrides for one alert rule (issue #96 phase 2).

    GET lists those for tags and for hosts the caller can reach; POST creates one. Admin only (overrides shape
    paging as much as the rule itself), and a site's own admin is held to what
    stays inside their sites: a host they can reach, or a tag on a rule they
    may write.
    """
    from .models import AlertRule, AlertRuleOverride

    rule = get_object_or_404(AlertRule, pk=rule_id)

    if request.method == "GET":
        rows = list(AlertRuleOverride.objects.filter(rule_id=rule_id)
                    .select_related("host").order_by("tag", "host__hostname", "pk"))
        reachable = set(scoping.filter_by_site(
            Host.objects.filter(pk__in=[o.host_id for o in rows if o.host_id]),
            request.user).values_list("pk", flat=True))
        return Response([_override_row(o) for o in rows
                         if not o.host_id or o.host_id in reachable])

    data = request.data
    host_raw = data.get("host")
    tag_raw = str(data.get("tag") or "").strip()
    has_host = host_raw not in (None, "")

    if has_host == bool(tag_raw):
        return _rule_err("Set exactly one of host or tag.")

    host_obj = None
    if has_host:
        try:
            host_obj = _reachable_host(request, UUID(str(host_raw)))
        except (TypeError, ValueError):
            host_obj = None
        if host_obj is None:
            return _rule_err(f"Unknown host: {host_raw}")
        # Seeing a host is not enough: this can switch its alerts off.
        if denied := scoping.write_denied(request.user, host_obj):
            return denied
        if AlertRuleOverride.objects.filter(rule_id=rule_id, host=host_obj).exists():
            return _rule_err("This rule already has an override for that host.")
    else:
        if data.get("tag") is not None and not isinstance(data.get("tag"), str):
            return _rule_err("tag must be a tag name.")
        if len(tag_raw) > 120:
            return _rule_err("tag must be at most 120 characters.")
        if denied := _tag_override_denied(request, rule):
            return denied
        if AlertRuleOverride.objects.filter(rule_id=rule_id, tag__iexact=tag_raw).exists():
            return _rule_err("This rule already has an override for that tag.")

    values = {}
    if data.get("threshold") not in (None, ""):
        values["threshold"] = _number(data["threshold"])
        if values["threshold"] is None:
            return _rule_err("threshold must be a number.")

    if data.get("duration_seconds") not in (None, ""):
        raw = data.get("duration_seconds")
        if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
            return _rule_err(
                "duration_seconds must be a non-negative whole number.")
        values["duration_seconds"] = raw

    if data.get("enabled") is not None:
        if not isinstance(data["enabled"], bool):
            return _rule_err("enabled must be true, false or null.")
        values["enabled"] = data["enabled"]

    try:
        with transaction.atomic():
            override = AlertRuleOverride.objects.create(
                rule_id=rule_id, host=host_obj, tag=tag_raw, **values)
    except IntegrityError:   # the same override, saved twice at once
        return _rule_err("This rule already has an override for that host or tag.")
    return Response(_override_row(override), status=status.HTTP_201_CREATED)


@extend_schema(methods=["DELETE"], responses={204: None, 403: AlertErrorSerializer})
@api_view(["DELETE"])
@permission_classes([IsAdmin])
def rule_override_detail(request, rule_id, override_id):
    """Remove one override; the next evaluation pass reverts to the higher level.

    The same reach as POST: a row aimed at a host needs that host, a tag row
    needs the rule's own write authority.
    """
    from .models import AlertRule, AlertRuleOverride

    rule = get_object_or_404(AlertRule, pk=rule_id)
    override = get_object_or_404(AlertRuleOverride, pk=override_id, rule_id=rule_id)
    if override.host_id is not None:
        host = _reachable_host(request, override.host_id)
        if host is None:
            return Response(status=status.HTTP_404_NOT_FOUND)
        if denied := scoping.write_denied(request.user, host):
            return denied
    elif denied := _tag_override_denied(request, rule):
        return denied
    override.delete()
    return Response(status=status.HTTP_204_NO_CONTENT)
