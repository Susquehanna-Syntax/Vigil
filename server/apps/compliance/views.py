"""The compliance API: what was scanned, and what an operator excused.

Reads follow the module's own scoping (``@scoping.module_view("compliance")``);
writes need the authority named in the spec — **an exception is a Policies
decision**, so granting one needs ``policies:edit``, which for a site admin is
their Admin role and for an operator is an explicit grant. A Viewer is refused
by the verb, not by a special case here.

"Scan now" is a task dispatch, so it is authorized as one (``tasks:run`` on the
host) and asks for a TOTP code like every other deploy: the scan reads every
config file on the machine, and an accidental click should not start that.
"""
from __future__ import annotations

import uuid
from datetime import timedelta

from django.core.exceptions import ValidationError
from django.db import models, transaction
from django.utils.dateparse import parse_datetime
from django.utils.timezone import now
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import can
from apps.hosts.models import Host
from vigil import scoping

from .api_schema import (
    ComplianceDetailSerializer,
    ComplianceErrorResponse,
    ComplianceExceptionListSerializer,
    ComplianceExceptionSerializer,
    ComplianceExceptionWriteSerializer,
    ComplianceFleetSerializer,
    ComplianceScanCreateResponseSerializer,
    ComplianceRuleHostsSerializer,
    ComplianceRuleListSerializer,
    ComplianceScanListSerializer,
    ComplianceScanManyResponseSerializer,
    ComplianceScanManySerializer,
)
from .models import (
    BenchmarkProfile,
    ComplianceException,
    ComplianceResult,
    ComplianceScan,
    active_exceptions,
    excepted_pairs,
    host_os,
)
from .schedule import ACTION, dispatch_scan, scan_refusal, scan_refusals

#: Failed rules listed per host. A STIG profile fails more than this; the point
#: of the list is what to fix first, and cis.2d paginates the rest.
MAX_RULES_SHOWN = 500

#: How many hosts one "Scan" may start, and one exception may name.
MAX_HOSTS = 1000

#: How many exception rows one listing reads. The cap exists so a walk of the
#: table stays bounded; it is applied before the per-row visibility check, so what
#: is cut off is the oldest expiry, never a row the caller may see.
EXCEPTION_LIST_CAP = 500


def _row(scan: ComplianceScan) -> dict:
    return {
        "id": str(scan.id),
        "host_id": str(scan.host_id),
        "hostname": scan.host.hostname,
        "profile": scan.profile.name if scan.profile_id else None,
        "profile_ref": scan.profile_ref,
        "os": host_os(scan.host),
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
        "score": scan.score,
        "counts": scan.counts or {},
        "excepted_count": scan.excepted_count,
        "omitted_rules": scan.omitted_rules,
        "requested_by": (scan.requested_by.get_username() if scan.requested_by_id else None),
        "requested_via_schedule": scan.requested_via_schedule,
    }


def _exception_row(exc: ComplianceException) -> dict:
    return {
        "id": str(exc.id),
        "rule_id": exc.rule_id,
        "os": exc.os,
        "host": str(exc.host_id) if exc.host_id else None,
        "hostname": exc.host.hostname if exc.host_id else "",
        "tags": list(exc.tags or []),
        "reason": exc.reason,
        "expires_at": exc.expires_at.isoformat() if exc.expires_at else None,
        "active": exc.is_active,
        "created_by": (exc.created_by.get_username() if exc.created_by_id else None),
        "created_at": exc.created_at.isoformat() if exc.created_at else None,
    }


def fleet_hosts(user):
    """The hosts the fleet view counts, narrowed to this caller's.

    The same call every other cross-module host listing makes (the inventory
    page, the search endpoint, a rollout's targets): ``Host.objects`` carries the
    *host* module's scope, so it answers for its own module and not for whoever is
    asking. Wrapping it in ``reading_as("compliance")`` instead would claim a
    company-wide grant of a module that has no host rows, and
    :func:`apps.accounts.permissions.can` refuses an unknown one outright.
    Community installs and unscoped admins get every row — nothing narrows when
    there is no boundary to hold.
    """
    return scoping.filter_by_site(Host.objects.all(), user)


def _latest_by_host(hosts):
    """``{host_id: scan}`` for the newest finished scan of each host.

    One rule with :func:`apps.compliance.scans.latest_scans`, which the export
    reads: the page and its CSV may not disagree about which scan *is* a host's
    current position.
    """
    from .scans import latest_scans

    return latest_scans(hosts)


def _is_uuid(raw) -> bool:
    try:
        uuid.UUID(str(raw))
    except (ValueError, AttributeError, TypeError):
        return False
    return True


@extend_schema(parameters=[
    OpenApiParameter("host", OpenApiTypes.UUID,
                     description="Only this host's scans."),
    OpenApiParameter("limit", int, description="At most this many rows. Default 100."),
], responses={200: ComplianceScanListSerializer})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
@scoping.module_view("compliance")
def scan_list(request):
    """Stored benchmark scans, newest first."""
    qs = ComplianceScan.objects.select_related("host", "profile", "requested_by")
    if raw_host := request.query_params.get("host"):
        # Validated before it reaches the ORM: a UUIDField asked to convert
        # garbage raises a ValueError out of the view rather than answering 404.
        if not _is_uuid(raw_host):
            return Response({"error": "host must be a host id"}, status=400)
        _, denied = scoping.host_or_404(request, raw_host)
        if denied:
            return denied
        qs = qs.filter(host_id=raw_host)
    try:
        limit = int(request.query_params.get("limit", 100))
    except (TypeError, ValueError):
        limit = 100
    limit = max(1, min(limit, 500))
    return Response({"scans": [_row(s) for s in qs[:limit]]})


def _listed_hosts(user) -> list[Host]:
    return list(fleet_hosts(user).exclude(status=Host.Status.REJECTED).order_by("hostname"))


@extend_schema(responses={200: ComplianceFleetSerializer})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
@scoping.module_view("compliance")
def fleet_compliance(request):
    """Every host and its newest scan, and the average of those that have a score.

    A host nobody has scanned has no score. It does not count in the average:
    as 100 % it would make an unscanned fleet look perfect.
    """
    hosts = _listed_hosts(request.user)
    latest = _latest_by_host(hosts)
    refusals = scan_refusals(hosts)
    rows = [_fleet_row(host, latest.get(str(host.pk)), refusals[str(host.pk)]) for host in hosts]
    scored = [row["score"] for row in rows if row["score"] is not None]
    return Response({
        "average_score": round(sum(scored) / len(scored), 4) if scored else None,
        "scanned_hosts": len(latest),
        "host_count": len(hosts),
        "hosts": rows,
    })


def _fleet_row(host, scan, refusal) -> dict:
    counts = (scan.counts or {}) if scan else {}
    return {
        "host_id": str(host.pk),
        "hostname": host.hostname,
        "os": host_os(host),
        "score": scan.score if scan else None,
        "counts": counts,
        "failed": int(counts.get("fail", 0)),
        "excepted_count": scan.excepted_count if scan else 0,
        "scanned_at": scan.finished_at.isoformat() if scan and scan.finished_at else None,
        "refusal": refusal,
    }


def _wants_all(request) -> bool:
    return request.query_params.get("all") in ("1", "true")


_ALL = OpenApiParameter("all", bool, description="Also what passed or was not checked. "
                                                 "Default: only what fails.")


@extend_schema(parameters=[_ALL], responses={200: ComplianceRuleListSerializer})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
@scoping.module_view("compliance")
def failed_rules(request):
    """Every rule that fails somewhere now, and on how many hosts. A host whose
    failure is excused does not count. With ``all``, every rule that was applied,
    with how many hosts pass it and on how many it was not checked."""
    hosts, failing = _failing_now(request.user)
    found: dict[str, dict] = {}
    for result in failing:
        row = found.setdefault(result["rule_id"], {
            "rule_id": result["rule_id"], "title": result["title"], "severity": result["severity"],
            "failed": 0, "excepted": 0})
        row["excepted" if result["excepted"] else "failed"] += 1
    if _wants_all(request):
        for rule in _applied_rules(request.user):
            row = found.setdefault(rule["rule_id"], {**rule, "failed": 0, "excepted": 0})
            row.update(passed=rule["passed"], unchecked=rule["unchecked"])
    return Response({"rules": sorted(found.values(), key=lambda row: (-row["failed"], row["rule_id"])),
                     "scanned_hosts": len(hosts)})


def _applied_rules(user) -> list[dict]:
    """Each rule of the hosts' newest scans, and on how many hosts it passed or was
    not checked."""
    scans = _latest_by_host(_listed_hosts(user)).values()
    return list(ComplianceResult.objects.filter(scan__in=[scan.pk for scan in scans]).order_by()
                .values("rule_id")
                .annotate(title=models.Max("title"), severity=models.Max("severity"),
                          passed=models.Count("pk", filter=models.Q(result="pass")),
                          unchecked=models.Count("pk", filter=~models.Q(result__in=("pass", "fail")))))


@extend_schema(parameters=[_ALL, OpenApiParameter("rule", OpenApiTypes.STR, required=True,
                                                  description="The rule id")],
               responses={200: ComplianceRuleHostsSerializer, 400: ComplianceErrorResponse})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
@scoping.module_view("compliance")
def failed_rule_hosts(request):
    """The hosts one rule fails on now, or with ``all`` every host it was applied to."""
    rule_id = (request.query_params.get("rule") or "").strip()
    if not rule_id:
        return Response({"error": "rule is required"}, status=400)
    only = {} if _wants_all(request) else {"result": "fail"}
    hosts, found = _results_now(request.user, rule_id=rule_id, **only)
    rows = [{"host_id": str(result["scan__host_id"]), "hostname": hosts[result["scan__host_id"]].hostname,
             "os": host_os(hosts[result["scan__host_id"]]), "result": result["result"],
             "excepted": result["excepted"]}
            for result in found]
    return Response({"rule_id": rule_id, "title": found[0]["title"] if found else "",
                     "severity": found[0]["severity"] if found else "",
                     "hosts": sorted(rows, key=lambda row: row["hostname"])})


def _failing_now(user) -> tuple[dict, list[dict]]:
    """The scanned hosts by id, and each failed result of their newest scans."""
    return _results_now(user, result="fail")


def _results_now(user, **only) -> tuple[dict, list[dict]]:
    """The scanned hosts by id, and the results of their newest scans that match
    *only*. ``excepted`` says whether a failure is excused."""
    listed = {host.pk: host for host in fleet_hosts(user).exclude(
        status=Host.Status.REJECTED).prefetch_related("tag_rows")}
    scans = _latest_by_host(list(listed.values()))
    hosts = {scan.host_id: listed[scan.host_id] for scan in scans.values()}
    found = list(ComplianceResult.objects.filter(scan__in=[scan.pk for scan in scans.values()], **only)
                 .values("rule_id", "title", "severity", "result", "scan__host_id"))
    excepted = excepted_pairs(hosts.values(), {result["rule_id"] for result in found if result["result"] == "fail"})
    for result in found:
        result["excepted"] = (result["result"] == "fail"
                              and (result["rule_id"], str(result["scan__host_id"])) in excepted)
    return hosts, found


@extend_schema(parameters=[_ALL], responses={200: ComplianceDetailSerializer})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
@scoping.module_view("compliance")
def host_compliance(request, host_id):
    """One host's latest scan, its failed rules by severity (with ``all``, every
    rule that was applied to it), and its exceptions."""
    host, denied = scoping.host_or_404(request, host_id)
    if denied:
        return denied
    scan = ComplianceScan.objects.filter(host=host).select_related("profile").first()
    rules: list[dict] = []
    if scan is not None:
        covering = active_exceptions(host, at=now())
        for result in _ranked_rules(scan) if _wants_all(request) else _failed_rules(scan):
            exc = covering.get(result.rule_id) if result.result == "fail" else None
            rules.append({
                "rule_id": result.rule_id,
                "title": result.title,
                "severity": result.severity,
                "result": result.result,
                "excepted": bool(exc),
                "exception_expires_at": (exc.expires_at.isoformat() if exc else None),
            })
    exceptions = [_exception_row(e) for e in _host_exceptions(host)]
    return Response({
        "host_id": str(host.pk),
        "hostname": host.hostname,
        "os": host_os(host),
        "scan": _row(scan) if scan else None,
        "features": list(host.agent_features or []),
        "refusal": scan_refusal(host),
        "rules": rules,
        "exceptions": exceptions,
    })


def _failed_rules(scan: ComplianceScan):
    return _ranked_rules(scan).filter(result="fail")[:MAX_RULES_SHOWN]


def _ranked_rules(scan: ComplianceScan):
    """This scan's rules, worst severity first. A scan stores a bounded number of them.

    Ordered in SQL on a rank rather than alphabetically: ``high`` must not sort
    below ``low``, and the same mistake (a string column asked to rank itself) is
    what the findings list annotates around too.
    """
    from django.db.models import Case, IntegerField, Value, When

    return (scan.results
            .annotate(_rank=Case(
                When(severity="high", then=Value(0)),
                When(severity="medium", then=Value(1)),
                When(severity="low", then=Value(2)),
                When(severity="info", then=Value(3)),
                default=Value(4), output_field=IntegerField()))
            .order_by("_rank", "rule_id"))


def _host_exceptions(host):
    """Every exception naming this host, active or expired.

    Expired ones are listed because the UI shows them struck through: a rule
    that quietly stopped being excused last Tuesday reads as a new regression
    otherwise.
    """
    return (ComplianceException.objects
            .filter(host=host)
            .order_by("-expires_at")[:200])


@extend_schema(request=None, responses={
    201: ComplianceScanCreateResponseSerializer,
    400: ComplianceErrorResponse,
    401: ComplianceErrorResponse,
    403: ComplianceErrorResponse,
    404: ComplianceErrorResponse,
})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def scan_create(request, host_id):
    """Dispatch a benchmark scan on one host — "Scan now".

    Authorized as the task it is (``tasks:run`` on the host) and gated with a
    TOTP code, matching a deploy. The refusal reason comes straight from the
    scheduler so a host whose agent predates the feature gets one sentence
    naming the version to install, not an action-rejected task an hour later.
    """
    from apps.accounts.totp import require_totp_confirmation
    from apps.tasks.authz import run_denied

    host, denied = scoping.host_or_404(request, host_id)
    if denied:
        return denied
    if refused := run_denied(request.user, [host]):
        return refused
    if error := require_totp_confirmation(request.user, request.data):
        return Response({"error": error}, status=status.HTTP_401_UNAUTHORIZED)
    try:
        task = dispatch_scan(host, user=request.user)
    except ValueError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    profile = BenchmarkProfile.objects.filter(os=host_os(host)).first()
    return Response({
        "host_id": str(host.pk),
        "hostname": host.hostname,
        "task_id": str(task.id),
        "action": ACTION,
        "profile": profile.name if profile else "",
    }, status=status.HTTP_201_CREATED)


@extend_schema(request=ComplianceScanManySerializer, responses={
    201: ComplianceScanManyResponseSerializer,
    400: ComplianceErrorResponse, 401: ComplianceErrorResponse,
    403: ComplianceErrorResponse, 404: ComplianceErrorResponse})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def scan_many(request):
    """Scan several hosts with one TOTP code. A host that cannot be scanned is
    named with its reason; the others start."""
    from apps.accounts.totp import require_totp_confirmation
    from apps.tasks.authz import run_denied

    hosts, denied = _named_hosts(request, request.data.get("hosts"))
    if denied:
        return denied
    if refused := run_denied(request.user, hosts):
        return refused
    if error := require_totp_confirmation(request.user, request.data):
        return Response({"error": error}, status=status.HTTP_401_UNAUTHORIZED)
    started, skipped = 0, []
    for host in hosts:
        try:
            dispatch_scan(host, user=request.user)
            started += 1
        except ValueError as exc:
            skipped.append({"host_id": str(host.pk), "hostname": host.hostname, "reason": str(exc)})
    return Response({"started": started, "skipped": skipped}, status=status.HTTP_201_CREATED)


def _named_hosts(request, raw) -> tuple[list, Response | None]:
    """The hosts a request names, or a refusal: one that is not there and one this
    person may not see answer alike."""
    if not isinstance(raw, list) or not raw or not all(_is_uuid(item) for item in raw):
        return [], Response({"error": "hosts must be a list of host ids"}, status=400)
    if len(raw) > MAX_HOSTS:
        return [], Response({"error": f"At most {MAX_HOSTS} hosts at once"}, status=400)
    wanted = {str(item) for item in raw}
    hosts = list(fleet_hosts(request.user).filter(pk__in=wanted).order_by("hostname"))
    if len(hosts) < len(wanted):
        return [], Response({"error": "Not found"}, status=status.HTTP_404_NOT_FOUND)
    return hosts, None


@extend_schema(methods=["GET"], parameters=[
    OpenApiParameter("host", OpenApiTypes.UUID, description="Only this host's exceptions."),
    OpenApiParameter("rule", OpenApiTypes.STR, description="Only exceptions for this rule id."),
], responses={200: ComplianceExceptionListSerializer})
@extend_schema(methods=["POST"], request=ComplianceExceptionWriteSerializer,
               responses={201: ComplianceExceptionListSerializer,
                          400: ComplianceErrorResponse,
                          403: ComplianceErrorResponse,
                          404: ComplianceErrorResponse})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
def exception_collection(request):
    """GET the exceptions in force, or POST a new one.

    Both sides are scoped by *object*, not by module: who may see an exception is
    decided per row in :func:`_list_exceptions` (a host-scoped one belongs to
    whoever may see that host; a tag-scoped one names tags rather than machines),
    and the write is authorized per host. Listing rows off other sites' hosts would
    be a leak whatever module name it was filed under, so the read narrows by host
    before it serializes anything.
    """
    if request.method == "POST":
        return _create_exception(request)
    return _list_exceptions(request)


def _list_exceptions(request):
    """Exceptions the caller may see, active first, latest expiry first.

    Scoped by *object*: a host-scoped exception is visible to whoever may see that
    host, and a tag-scoped one — which names tags rather than machines, and reaches
    hosts in every site — only to someone with no site boundary at all. A West-only
    admin reading the fleet list must not learn that Lab excused a rule.

    The host check is per row through ``visible_host`` rather than one narrowed
    queryset, because ``tags`` is a JSON list and Postgres' overlap operator would
    not exist on every install this runs on; an exception list is written by hand
    and short.
    """
    qs = ComplianceException.objects.select_related("host", "created_by")
    if rule := (request.query_params.get("rule") or "").strip():
        qs = qs.filter(rule_id=rule)
    # A host filter narrows the *query*; visibility still decides per row, so an
    # id from another site answers with an empty list rather than a row.
    if wanted_host := request.query_params.get("host"):
        host, denied = scoping.host_or_404(request, wanted_host)
        if denied:
            return denied
        qs = qs.filter(models.Q(host_id=host.pk) | models.Q(host__isnull=True))

    rows = []
    for exc in qs.order_by("-expires_at")[:EXCEPTION_LIST_CAP]:
        if exc.host_id is not None:
            # Not "in my sites" but "may this caller see this host at all": the
            # same helper every per-host endpoint routes through, so an exception
            # never reveals a host the caller cannot reach.
            if scoping.visible_host(request.user, exc.host_id) is None:
                continue
        elif not scoping.is_instance_admin(request.user):
            continue
        rows.append(_exception_row(exc))
    # Those in force first.
    return Response({"exceptions": sorted(rows, key=lambda r: not r["active"])})


def _create_exception(request):
    """Grant an exception: this rule does not count against these hosts.

    Needs ``policies:edit`` — the same authority that changes a policy, because
    an exception is one: it says the benchmark's rule does not apply here, and
    it moves the score of every host it covers without changing a single host.
    """
    data = request.data or {}
    rule_id = str(data.get("rule_id") or "").strip()[:255]
    reason = str(data.get("reason") or "").strip()
    if not rule_id:
        return Response({"error": "rule_id is required"}, status=400)
    if not reason:
        return Response({"error": "A reason is required — an exception without "
                                  "one is a silence, not a decision"}, status=400)

    hosts: list = []
    if data.get("hosts"):
        hosts, denied = _named_hosts(request, data["hosts"])
        if denied:
            return denied
    tags = _clean_tags(data.get("tags"))
    if bool(tags) == bool(hosts):
        # With both, a host would be covered twice: by name and by its tag.
        return Response({"error": "An exception covers hosts or tags: name one of the two"}, status=400)

    expires_at, error = _expiry(data.get("expires_at"))
    if error:
        return Response({"error": error}, status=400)

    os_key = str(data.get("os") or ComplianceException.ANY_OS).strip().lower()
    if os_key not in ("", "any", "linux", "windows", "macos"):
        return Response({"error": "os must be any, linux, windows or macos"}, status=400)

    for host in hosts or [None]:
        if denied := _policy_authority_denied(request.user, host):
            return denied

    values = {"os": os_key or ComplianceException.ANY_OS, "reason": reason,
              "expires_at": expires_at, "created_by": request.user}
    try:
        with transaction.atomic():
            made = ([_excuse_host(rule_id, host, values) for host in hosts]
                    or [_excuse_tags(rule_id, tags, values)])
    except ValidationError as problem:
        return Response({"error": _field_errors(problem)}, status=400)
    return Response({"exceptions": [_exception_row(exc) for exc in made]}, status=status.HTTP_201_CREATED)


def _excuse_host(rule_id, host, values) -> ComplianceException:
    """One host has one exception per rule, so granting it again renews the old one."""
    exc = (ComplianceException.objects.filter(rule_id=rule_id, host=host).first()
           or ComplianceException(rule_id=rule_id, host=host))
    for name, value in values.items():
        setattr(exc, name, value)
    exc.full_clean()
    exc.save()
    return exc


def _excuse_tags(rule_id, tags, values) -> ComplianceException:
    exc = ComplianceException(rule_id=rule_id, tags=tags, **values)
    exc.full_clean()
    exc.save()
    if not exc.tag_rows.exists():
        # The strings became rows on save. With no row it would cover no host at all.
        raise ValidationError({"tags": "Those tags do not exist"})
    return exc


def _clean_tags(raw) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for entry in raw:
        tag = str(entry).strip().lower()[:40]
        if tag and tag not in out:
            out.append(tag)
    return out[:20]


def _expiry(raw):
    """``(expires_at, None)`` or ``(None, error)`` for the requested expiry.

    A date alone ("2027-03-01") is what a person types and means *through the
    end of that day*: stored at its first second, the rule would count against
    the score all day while the operator believes it is excused. An aware value
    is kept exactly as sent; a naive one is read in this install's timezone,
    because "2027-03-01" written by someone in Berlin means Berlin's midnight.
    """
    from datetime import date, datetime

    from django.utils.dateparse import parse_date
    from django.utils.timezone import get_current_timezone, make_aware

    if isinstance(raw, (datetime, date)):
        text = raw.isoformat()
    elif isinstance(raw, str):
        text = raw.strip()
    else:
        return None, "expires_at is required"
    if not text:
        return None, "expires_at is required"

    timestamp = parse_date(text) and _end_of_day(parse_date(text))
    if timestamp is None:
        parsed = parse_datetime(text)
        if parsed is None:
            return None, "expires_at must be a date or timestamp in the future"
        timestamp = parsed if parsed.tzinfo else make_aware(parsed, get_current_timezone())
    if timestamp <= now() + timedelta(minutes=1):
        return None, "expires_at must be in the future"
    horizon = ComplianceException.MAX_DAYS
    if timestamp > now() + timedelta(days=horizon):
        # The model's clean() says the same thing; saying it here names the
        # number instead of echoing a field prefix back at the caller.
        return None, (f"expires_at must be within {horizon} days — there is no "
                      f"permanent exception")
    return timestamp, None


def _end_of_day(day):
    """The last minute of *day*, in this install's timezone."""
    from datetime import datetime, time

    from django.utils.timezone import get_current_timezone, make_aware

    return make_aware(datetime.combine(day, time.max), get_current_timezone())


def _field_errors(error: ValidationError) -> str:
    parts = []
    for field, messages in error.message_dict.items():
        parts.append(f"{field}: {messages[0]}" if field != "__all__" else messages[0])
    return "; ".join(parts) or "invalid exception"


def _policy_authority_denied(user, host):
    """None when *user* may grant benchmark exceptions here, else the response.

    An exception is a Policies decision, so it needs ``policies:edit`` for the
    site it touches: for the Admin role that is the role itself (``can`` answers
    yes), and a Viewer is refused by the verb rather than by a special case here.
    A host-scoped exception therefore needs the authority on *that host's* site —
    which an admin of another site does not have, so their own site is where they
    may write, and nobody else's rules are ever theirs to excuse.
    """
    if can(user, scoping.site_id_of(host) if host is not None else None,
           "policies", "edit"):
        return None
    return Response({"error": "Granting a compliance exception needs the Policies "
                              "edit permission"}, status=status.HTTP_403_FORBIDDEN)


@extend_schema(responses={200: ComplianceExceptionSerializer,
                          403: ComplianceErrorResponse,
                          404: ComplianceErrorResponse})
@api_view(["DELETE"])
@permission_classes([IsAuthenticated])
def exception_delete(request, exception_id):
    """Withdraw an exception early. The rule counts again from now."""
    exc = ComplianceException.objects.filter(
        pk=exception_id).select_related("host").first()
    if exc is None:
        # 404 for "not there" and "not yours to touch" alike, as every other
        # object-scoped route does: an id from another site must not be
        # distinguishable from one that was never granted.
        return Response({"error": "Not found"}, status=status.HTTP_404_NOT_FOUND)
    if exc.host_id is None:
        # A tag-scoped exception reaches hosts in every site, so it is withdrawn
        # with the install's authority rather than any one site's — and holding a
        # different site's id answers 404 before this distinction ever matters.
        if not scoping.is_instance_admin(request.user):
            return Response({"error": "Not found"}, status=status.HTTP_404_NOT_FOUND)
        row = _exception_row(exc)
        exc.delete()
        return Response(row)
    _, denied = scoping.host_or_404(request, str(exc.host_id))
    if denied:
        return denied
    if refused := _policy_authority_denied(request.user, exc.host):
        return refused
    row = _exception_row(exc)
    exc.delete()
    return Response(row)


@extend_schema(responses={200: ComplianceScanListSerializer})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
@scoping.module_view("compliance")
def profile_list(request):
    """The seeded benchmark profiles, and how many hosts each covers."""
    rows = [{
        "id": str(p.id), "name": p.name, "os": p.os, "profile_id": p.profile_id,
        "feature": p.feature, "enabled": p.enabled,
    } for p in BenchmarkProfile.objects.all()]
    return Response({"scans": [], "profiles": rows})
