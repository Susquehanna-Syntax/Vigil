from datetime import timedelta
from uuid import UUID

from django.utils.timezone import now
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import can
from vigil import scoping

from .api_schema import (
    AlertBulkRequestSerializer,
    AlertBulkResultSerializer,
    AlertDurationRequestSerializer,
    AlertErrorSerializer,
    AlertResponseSerializer,
    AlertRuleRowSerializer,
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


@extend_schema(responses={200: AlertRuleRowSerializer(many=True)})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def rule_list(request):
    """Alert rules, for the automation 'specific rule' selector."""
    from .models import AlertRule

    rows = AlertRule.objects.order_by("name")
    return Response([
        {"id": str(r.id), "name": r.name, "category": r.category,
         "severity": r.severity, "metric": r.metric}
        for r in rows
    ])
