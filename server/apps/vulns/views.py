from datetime import timedelta

from django.db.models import Avg, Case, F, IntegerField, Value, When
from drf_spectacular.utils import OpenApiParameter, OpenApiTypes, extend_schema
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin, SettingsPage, not_admin_of
from vigil import scoping

from .api_schema import (
    VulnAnvilImportResultSerializer,
    VulnAnvilImportSerializer,
    VulnDataLoadSerializer,
    VulnDataSerializer,
    VulnDetailResponse,
    VulnErrorActiveScanSerializer,
    VulnErrorResponse,
    VulnFixGroupDeployResultSerializer,
    VulnFixGroupDeploySerializer,
    VulnFixGroupListSerializer,
    VulnFleetScoreSerializer,
    VulnScanCreateSerializer,
)
from .models import VulnFinding, VulnScan, VulnScoreHistory, VulnSummary
from .scoring import SEVERITY_RANK
from .serializers import (
    VulnFindingSerializer,
    VulnScanSerializer,
    VulnScoreHistorySerializer,
    VulnSummarySerializer,
)


@extend_schema(parameters=[
    OpenApiParameter("host", OpenApiTypes.UUID, required=True,
                     description="The host whose installed software to match against the vuln feed."),
], responses={200: VulnSummarySerializer(many=True)})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
@scoping.module_view("vulns")
def vuln_list(request):
    """Return vulnerability summaries, optionally filtered by host."""
    # Worst-first: ascending score puts negatives before positives.
    qs = VulnSummary.objects.select_related("host").order_by("score", "-critical", "-high")
    if host_id := request.query_params.get("host"):
        qs = qs.filter(host_id=host_id)
    return Response(VulnSummarySerializer(qs, many=True).data)


@extend_schema(request=None, responses={200: VulnFleetScoreSerializer})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def fleet_score(request):
    """Return the fleet-wide score headline shown on the Vulns tab.

    ``score`` is the host-count-weighted average across every summary.
    ``worst`` points at the lowest-scored host so the UI can deep-link.
    """
    summaries = VulnSummary.objects.select_related("host")
    total = summaries.count()
    if total == 0:
        return Response({"score": 100, "host_count": 0, "worst": None})
    avg = summaries.aggregate(s=Avg("score"))["s"] or 100
    worst = summaries.order_by("score").first()
    return Response({
        "score": int(round(avg)),
        "host_count": total,
        "worst": {
            "host_id": str(worst.host_id),
            "hostname": worst.host.hostname,
            "score": worst.score,
        } if worst and worst.score < 100 else None,
    })


@extend_schema(parameters=[
    OpenApiParameter("host", str, required=True,
                     description="Hosts to list findings for: a comma-separated list of host ids, or "
                                 "the literal all for every open finding."),
    OpenApiParameter("severity", str, enum=list(VulnFinding.Severity),
                     description="Which severities to list. Default critical and high."),
    OpenApiParameter("scanner", str, enum=list(VulnScan.Scanner),
                     description="Only findings from this scanner. Default: any scanner."),
    OpenApiParameter("state", str, enum=list(VulnFinding.State),
                     description="Which findings to list. Default open."),
    OpenApiParameter("sort", str, enum=list(SEVERITY_RANK),
                     description="Sort ascending by this severity instead of by score and age."),
    OpenApiParameter("overdue", str, enum=["1"],
                     description="Set to 1 to list only findings past their remediation SLA."),
    OpenApiParameter("due_within", int,
                     description="With overdue=1, this many days as the SLA instead of the severity default."),
], responses={200: VulnFindingSerializer(many=True), 400: VulnErrorResponse})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
@scoping.module_view("vulns")
def finding_list(request):
    """List vulnerability findings, filterable by host / scanner / severity / state.

    Query params (all optional):
      * ``host=<uuid>`` — limit to one host
      * ``scanner=nessus|greenbone|trivy``
      * ``severity=critical|high|medium|low|info``
      * ``state=open|fixed|suppressed`` (defaults to ``open``)
      * ``overdue=1`` — only findings past their due date, not covered by
        an unexpired exception
      * ``due_within=<days>`` — findings due in the next N days; must be a
        positive integer under 3651 or the request is a 400

    ``sort`` is an explicit allowlist: ``due_date``, ``-due_date``,
    ``severity``, ``-severity``. Anything else is a 400 — the raw value is
    never interpolated into ``order_by()``. Findings without a due date
    sort last in both directions. ``severity`` ranks through
    ``SEVERITY_RANK`` (worst first), never the raw string column, where
    ``"medium" > "critical"`` alphabetically.
    """
    from django.utils.timezone import localdate

    qs = scoping.filter_by_site(
        VulnFinding.objects.select_related("host", "exception").prefetch_related("evidence"),
        request.user,
        path="host__",
    )
    if host_id := request.query_params.get("host"):
        qs = qs.filter(host_id=host_id)
    if scanner := request.query_params.get("scanner"):
        qs = qs.filter(scanner=scanner)
    if severity := request.query_params.get("severity"):
        qs = qs.filter(severity=severity)
    state = request.query_params.get("state", VulnFinding.State.OPEN)
    qs = qs.filter(state=state)

    today = localdate()

    if request.query_params.get("overdue") == "1":
        # Same definition as the finding's ``overdue`` property: past due,
        # still open, not covered by an unexpired exception.
        qs = qs.filter(
            state=VulnFinding.State.OPEN,
            due_date__lt=today,
        ).exclude(exception__expires_on__gte=today)

    due_within = request.query_params.get("due_within")
    if due_within is not None:
        # Validate before touching a timedelta: an unvalidated string here
        # would reach the ORM as a literal.
        if not due_within.isdigit() or not (1 <= int(due_within) < 3651):
            return Response(
                {"error": "due_within must be a positive integer under 3651"},
                status=400,
            )
        qs = qs.filter(
            due_date__gte=today,
            due_date__lte=today + timedelta(days=int(due_within)),
        )

    # severity is a string column ("medium" sorts above "critical"
    # alphabetically), so rank it numerically through SEVERITY_RANK.
    severity_rank = Case(
        *[When(severity=s, then=Value(r)) for s, r in SEVERITY_RANK.items()],
        default=Value(0),
        output_field=IntegerField(),
    )

    sort = request.query_params.get("sort")
    if sort is None:
        # Default: worst severity first, newest first within a tier.
        # The annotation is only needed for the default; the explicit
        # sorts use the rank as an expression directly.
        qs = qs.annotate(_severity_rank=severity_rank).order_by(
            "-_severity_rank", "-last_seen"
        )
    else:
        # Fixed field expression per allowed value — the parameter is only
        # ever a dict key, never part of the ordering itself.
        sort_map = {
            "due_date": [F("due_date").asc(nulls_last=True), F("id")],
            "-due_date": [F("due_date").desc(nulls_last=True), F("id")],
            "severity": [severity_rank.desc(), F("id")],
            "-severity": [severity_rank.asc(), F("id")],
        }
        if sort not in sort_map:
            return Response(
                {"error": "sort must be one of: due_date, -due_date, severity, -severity"},
                status=400,
            )
        qs = qs.order_by(*sort_map[sort])
    return Response(VulnFindingSerializer(qs[:500], many=True).data)


@extend_schema(request=None, parameters=[
    OpenApiParameter("days", int, description="How many days of score history. Default 30, at most 730."),
], responses={200: VulnScoreHistorySerializer(many=True)})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def score_history(request, host_id):
    """Score history for one host — daily snapshots, newest first.

    Defaults to the last 30 days. Powers the sparkline on host detail.
    """
    try:
        days = int(request.query_params.get("days", 30))
    except (TypeError, ValueError):
        days = 30
    days = max(1, min(days, 365))
    # Never fetched the host, so it never checked whether the caller may see
    # it — the score history of any machine was readable by id.
    _, denied = scoping.host_or_404(request, host_id)
    if denied:
        return denied
    qs = VulnScoreHistory.objects.filter(host_id=host_id).order_by("-date")[:days]
    return Response(VulnScoreHistorySerializer(qs, many=True).data)


@extend_schema(request=None, parameters=[
    OpenApiParameter("host", OpenApiTypes.UUID, required=True,
                     description="The host whose scan rows to list, newest first."),
], responses={200: VulnScanSerializer(many=True)})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
@scoping.module_view("vulns")
def scan_list(request):
    """Return recent scan requests / runs, newest first.

    Optionally filter by host with ``?host=<uuid>``. Capped at 100 rows.
    """
    qs = VulnScan.objects.select_related("host", "requested_by")
    if host_id := request.query_params.get("host"):
        qs = qs.filter(host_id=host_id)
    return Response(VulnScanSerializer(qs[:100], many=True).data)


@extend_schema(request=VulnScanCreateSerializer,
               responses={201: VulnScanSerializer, 400: VulnErrorResponse,
                          401: VulnErrorResponse, 403: VulnErrorResponse,
                          404: VulnErrorResponse, 409: VulnErrorActiveScanSerializer,
                          503: VulnErrorResponse})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def scan_create(request, host_id):
    """Queue a network vulnerability scan for ``host_id``.

    2FA-gated (matches task deploy). Returns 409 if there's already an
    active scan for this host — one in-flight scan per host. The actual
    launch happens in the next ``sync_vulns`` cycle (or inline if Celery
    is eager).

    Optional body field ``scanner`` selects the engine (``nessus`` or
    ``greenbone``). When omitted, the first configured engine wins, in
    that order — so Nessus-only and Greenbone-only installs both work
    without the UI having to know which is set up.
    """
    from apps.accounts.totp import require_totp_confirmation

    from .scanners import SCANNER_REGISTRY

    host, denied = scoping.host_or_404(request, host_id)
    if denied:
        return denied
    # A scan is work run against the host from the network: the same right as
    # running a task there (SEC-1), not merely being able to see the host.
    from apps.tasks.authz import run_denied
    if refused := run_denied(request.user, [host]):
        return refused

    network_engines = (VulnScan.Scanner.NESSUS, VulnScan.Scanner.GREENBONE)
    requested = (request.data.get("scanner") or "").strip().lower()
    if requested:
        if requested not in network_engines:
            return Response(
                {"error": f"scanner must be one of: {', '.join(network_engines)}"},
                status=400,
            )
        if not SCANNER_REGISTRY[requested]().configured():
            return Response(
                {"error": f"{requested} is not configured on this server"},
                status=503,
            )
        engine = requested
    else:
        engine = next(
            (e for e in network_engines if SCANNER_REGISTRY[e]().configured()),
            None,
        )
        if engine is None:
            return Response(
                {"error": "No network scanner (Nessus or Greenbone) is configured"},
                status=503,
            )

    error = require_totp_confirmation(request.user, request.data)
    if error:
        return Response({"error": error}, status=401)

    # One active scan per host — block duplicates regardless of engine;
    # two scanners hammering the same box at once helps nobody.
    active = VulnScan.objects.filter(
        host=host,
        state__in=[
            VulnScan.State.REQUESTED,
            VulnScan.State.LAUNCHED,
            VulnScan.State.RUNNING,
        ],
    ).first()
    if active:
        return Response(
            {"error": "Host already has an active scan", "active_scan_id": str(active.id)},
            status=409,
        )

    scan = VulnScan.objects.create(
        host=host,
        scanner=engine,
        target=host.ip_address or "",
        state=VulnScan.State.REQUESTED,
        requested_by=request.user,
        requested_via_task=False,
    )

    # Kick the sync task so the user doesn't wait an hour for the beat.
    try:
        from .tasks import sync_vulns
        sync_vulns.delay()
    except Exception:
        pass  # If broker is down, the next periodic run still picks it up.

    return Response(VulnScanSerializer(scan).data, status=201)


@extend_schema(methods=["GET"], request=None, responses={200: VulnDataSerializer})
@extend_schema(methods=["POST"], request=None,
               responses={200: VulnDataLoadSerializer, 400: VulnDetailResponse,
                          403: VulnDetailResponse})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin, SettingsPage("retention")])
def vuln_data(request):
    """GET: what the local OSV / KEV / EPSS store holds. POST (multipart
    ``bundle``): load an offline bundle — how an air-gapped install updates."""
    import tempfile

    from .models import EpssScore, KevEntry, OsvAdvisory
    from .vulndata import import_bundle

    if request.method == "POST":
        upload = request.FILES.get("bundle")
        if upload is None:
            return Response({"detail": "upload the bundle as 'bundle'"}, status=400)
        suffix = ".tar.gz" if upload.name.endswith((".tar.gz", ".tgz")) else ".zip"
        with tempfile.NamedTemporaryFile(suffix=suffix) as tmp:
            for chunk in upload.chunks():
                tmp.write(chunk)
            tmp.flush()
            try:
                counts = import_bundle(tmp.name)
            except (OSError, ValueError) as exc:
                return Response({"detail": f"could not read the bundle: {exc}"}, status=400)
        return Response({"loaded": counts})
    ecosystems = sorted(set(OsvAdvisory.objects.values_list("affected__ecosystem", flat=True)) - {None})
    return Response({"osv_advisories": OsvAdvisory.objects.count(), "osv_ecosystems": ecosystems,
                     "kev_entries": KevEntry.objects.count(), "epss_scores": EpssScore.objects.count()})


@extend_schema(request=None, parameters=[
    OpenApiParameter("q", str,
                     description="Case-insensitive substring match on the group's title, package, or a CVE."),
], responses={200: VulnFixGroupListSerializer})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
@scoping.module_view("vulns")
def fix_group_list(request):
    """Open findings grouped by the fix that resolves them, worst first."""
    from .fixview import fix_groups

    groups = fix_groups(request.user, q=request.query_params.get("q", "").strip())
    return Response({"count": len(groups), "results": groups[:500]})


@extend_schema(request=VulnFixGroupDeploySerializer,
               responses={200: VulnFixGroupDeployResultSerializer,
                          400: VulnDetailResponse, 403: VulnDetailResponse})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def fix_group_deploy(request):
    """The task that applies one group's fix, and the hosts that need it —
    the UI hands both to the normal deploy dialog (TOTP and all)."""
    from .fixview import fix_definition

    fix_key = str(request.data.get("fix_key") or "")
    definition, host_ids = fix_definition(request.user, fix_key)
    if definition is None:
        return Response({"detail": "this group has no fix Vigil can apply"}, status=400)
    return Response({"definition_id": str(definition.id), "host_ids": host_ids})


@extend_schema(request=VulnAnvilImportSerializer,
               responses={200: VulnAnvilImportResultSerializer,
                          400: VulnDetailResponse})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def anvil_import(request):
    """Import an Anvil record (SARIF 2.1.0 + anvil/*): a JSON body, or a
    multipart ``record`` file. ``host_id`` pins every finding to one host."""
    import json as _json

    from .scanners.anvil import ingest_record
    from .scanners.trivy import ScanIngestError

    host = None
    host_id = request.data.get("host_id") or request.query_params.get("host_id")
    if host_id:
        host, denied = scoping.host_or_404(request, host_id)
        if denied := denied or not_admin_of(request.user, [host]):
            return denied
    upload = request.FILES.get("record")
    try:
        record = _json.loads(upload.read()) if upload is not None else request.data.get("record")
    except ValueError:
        return Response({"detail": "the record is not JSON"}, status=400)
    try:
        counts = ingest_record(record, host=host)
    except ScanIngestError as exc:
        return Response({"detail": str(exc)}, status=400)
    return Response(counts)
