"""The logs API: agent ingest, search, rule CRUD, retention (Spec 3-6)."""
import base64
import binascii
import json
import logging
import time
import uuid
from datetime import datetime, timedelta, timezone as dt_timezone
from types import SimpleNamespace

from django.core.serializers.json import DjangoJSONEncoder
from django.db import transaction
from django.db.models import Q
from django.http import HttpResponse, QueryDict
from django.shortcuts import get_object_or_404
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from apps.accounts.permissions import IsOperator, can
from apps.aisuggest.models import AiProvider
from apps.aisuggest.providers import ProviderError
from apps.aisuggest.views import _no_providers
from apps.hosts.authentication import authenticate_agent
from apps.hosts.models import Host
from vigil import scoping

from . import ai
from .api_schema import (
    LogsErrorSerializer, LogsIngestBodySerializer, LogsIngestResultSerializer,
    LogsContextSerializer, LogsRetentionSerializer, LogsRuleListSerializer,
    LogsRuleSerializer, LogsRuleWriteSerializer, LogsSearchResultSerializer,
    LogsAnalyseBodySerializer, LogsAnalyseErrorSerializer,
    LogAnalysisRunSerializer, LogAnalysesListSerializer,
    LogsReviewListSerializer, LogsReviewQueuedSerializer, LogsReviewSerializer,
    LogsReviewWriteSerializer,
)
from .models import (LogAnalysis, LogEntry, LogRetention, LogReview, LogShipRule,
                     clean_text)
from .rules import DEFAULT_MAX_LINES_PER_MINUTE, matching_rules, permits

logger = logging.getLogger(__name__)

#: One agent POST may not exceed this; a runaway tail must not eat the dashboard.
MAX_BODY_BYTES = 2 * 1024 * 1024
#: And this many entries, whatever their size.
MAX_ENTRIES = 2000
#: Hard ceiling on a page; the default page for an unopinionated caller.
DEFAULT_LIMIT = 100
MAX_LIMIT = 500
#: Cursor values are the agent's own opaque strings; bounded storage only.
MAX_CURSOR_LEN = 512
MAX_CURSORS = 500
#: A key names its source and the file, channel or container it is a place in.
MAX_CURSOR_KEY = 300
#: How far ahead of the server a host's clock may run before its times are ignored.
MAX_CLOCK_AHEAD = timedelta(minutes=5)


def current_minute():
    """The per-minute cap bucket: one UTC minute. Its format is private —
    only equality with the stored value matters."""
    return timezone.now().strftime("%Y%m%dT%H%M")


def _detail(message, code):
    return Response({"detail": message}, status=code)


def _gate(request, verb):
    """None when the user may do logs:<verb>, else the Response to return.

    Anonymous is 401 rather than DRF's default 403: this API has a bearer
    scheme the caller could present, so "provide credentials" is the honest
    answer (the same shape the session-timeout middleware gives)."""
    if not (request.user and request.user.is_authenticated):
        return _detail("Authentication credentials were not provided.",
                       status.HTTP_401_UNAUTHORIZED)
    if not can(request.user, None, "logs", verb):
        return _detail(f"logs:{verb} access required.",
                       status.HTTP_403_FORBIDDEN)
    if verb == "view" and _readable_sites(request.user) == []:
        return _detail("logs:view access required.", status.HTTP_403_FORBIDDEN)
    return None


def _readable_sites(user):
    """The ids of the sites whose lines *user* may read, or None when no site
    role narrows them. ``can(user, None, …)`` answers with a user's strongest
    role anywhere, which says nothing about any one site."""
    roles = scoping.site_roles_for(user)
    if not roles:
        return None
    sites = scoping._sites_models().Site.objects.values_list("pk", flat=True)
    return [pk for pk in sites if can(user, pk, "logs", "view")]


# --- agent ingest -----------------------------------------------------------

def _entry_from(host, item, when, rules):
    """Validate one delivered item, or return None if it is not storeable."""
    if not isinstance(item, dict):
        return None
    source = item.get("source")
    if not isinstance(source, str) or source not in LogEntry.Source.values:
        return None
    if source == LogEntry.Source.VIGIL:
        # The instance's own audit stream is written by the server, from the
        # audit log (Spec 5); an agent-delivered line never owns that source.
        return None
    stream = item.get("stream")
    stream = clean_text(stream)[:200] if isinstance(stream, str) else ""
    severity = LogEntry.normalize_severity(item.get("severity"))
    message = item.get("message", "")
    if message is None:
        message = ""
    elif not isinstance(message, str):
        message = str(message)
    if not permits(rules, source, stream, severity):
        return None
    ts = item.get("ts")
    try:
        ts = parse_datetime(ts) if isinstance(ts, str) else None
    except ValueError:  # shaped like a time, but not one
        ts = None
    if ts is not None and timezone.is_naive(ts):
        ts = ts.replace(tzinfo=dt_timezone.utc)
    # A source that sends no time is timed by the server, and so is one whose
    # clock runs ahead: its lines would top every search and outlive retention.
    if ts is None or ts > when + MAX_CLOCK_AHEAD:
        ts = when
    fields = item.get("fields")
    entry = LogEntry(host=host, source=source, stream=stream,
                     severity=severity, ts=ts, message=message,
                     fields=fields if isinstance(fields, dict) else {})
    entry.normalize_message()
    entry.normalize_fields()
    return entry


@scoping.system_view(reason="agent API: the caller is a host, authenticated by its agent token")
@extend_schema(methods=["POST"], request=LogsIngestBodySerializer,
               responses={200: LogsIngestResultSerializer,
                          400: LogsErrorSerializer, 401: LogsErrorSerializer,
                          403: LogsErrorSerializer, 413: LogsErrorSerializer})
@api_view(["POST"])
@permission_classes([AllowAny])
def agent_logs(request):
    """Store a batch of log lines an agent delivered, under its ship rules.

    Every refusal is per entry, not per request: one malformed line must not
    cost the agent its whole minute of progress. The per-minute cap counts
    stored lines, spans requests, and resets with the wall-clock minute;
    cursors are the agent's own resume points and are stored even when every
    entry of the batch was dropped."""
    host, err = authenticate_agent(request)
    if err:
        return err

    if len(request.body) > MAX_BODY_BYTES:
        return _detail("Body over 2 MiB.", status.HTTP_413_REQUEST_ENTITY_TOO_LARGE)
    try:
        data = json.loads(request.body, parse_constant=lambda _: None)
    except (ValueError, RecursionError):
        return _detail("Body must be JSON.", status.HTTP_400_BAD_REQUEST)
    if not isinstance(data, dict):
        return _detail("Body must be a JSON object.", status.HTTP_400_BAD_REQUEST)

    entries = data.get("entries", [])
    if not isinstance(entries, list):
        return _detail("'entries' must be a list.", status.HTTP_400_BAD_REQUEST)
    if len(entries) > MAX_ENTRIES:
        return _detail(f"More than {MAX_ENTRIES} entries in one request.",
                       status.HTTP_413_REQUEST_ENTITY_TOO_LARGE)
    cursors = data.get("cursors")
    if cursors is not None and not isinstance(cursors, dict):
        return _detail("'cursors' must be an object.", status.HTTP_400_BAD_REQUEST)

    when = timezone.now()
    minute = current_minute()
    with transaction.atomic():
        # One row lock per host: two requests inside a minute must count
        # against one budget, not two.
        host_row = Host.objects.select_for_update(of=("self",)).get(pk=host.pk)
        rules = matching_rules(host_row)
        state = host_row.log_ship_state
        if not isinstance(state, dict) or state.get("minute") != minute:
            state = {"minute": minute, "sent": 0, "dropped": 0}
        budget = min((rule.max_lines_per_minute for rule in rules),
                     default=DEFAULT_MAX_LINES_PER_MINUTE)
        room = max(budget - int(state.get("sent") or 0), 0)

        kept = []
        for item in entries:
            if len(kept) >= room:
                break
            if (entry := _entry_from(host_row, item, when, rules)) is not None:
                kept.append(entry)
        LogEntry.objects.bulk_create(kept, batch_size=500)
        accepted, dropped = len(kept), len(entries) - len(kept)

        state["sent"] = int(state.get("sent") or 0) + accepted
        state["dropped"] = int(state.get("dropped") or 0) + dropped
        host_row.log_ship_state = state
        if isinstance(cursors, dict):
            host_row.log_cursors = {
                clean_text(str(key))[:MAX_CURSOR_KEY]: clean_text(str(value))[:MAX_CURSOR_LEN]
                for key, value in list(cursors.items())[:MAX_CURSORS]}
        host_row.save(update_fields=["log_ship_state", "log_cursors"])

    return Response({"accepted": accepted, "dropped": dropped})


# --- search -----------------------------------------------------------------

#: The cursor is an opaque (time, id) pair — the ordering key of the store.
def _encode_cursor(entry) -> str:
    raw = f"{entry.ts.isoformat()}|{entry.id}"
    return base64.urlsafe_b64encode(raw.encode()).decode()


def _decode_cursor(value):
    raw = base64.urlsafe_b64decode(value.encode()).decode()
    when, _, ident = raw.partition("|")
    ts = datetime.fromisoformat(when)
    if timezone.is_naive(ts):
        raise ValueError("cursor time has no zone")
    return ts, uuid.UUID(ident)


SEARCH_PARAMS = [
    OpenApiParameter("host", str, many=True,
                     description="Host id; repeat for several hosts."),
    OpenApiParameter("site", str, description="Only entries from this site's hosts."),
    OpenApiParameter("tag", str, description="Only entries from hosts carrying this tag."),
    OpenApiParameter("source", str, many=True,
                     description=f"One of: {', '.join(LogEntry.Source.values)}."),
    OpenApiParameter("stream", str, description="Exact stream, e.g. a unit name."),
    OpenApiParameter("severity", int,
                     description="Keep entries at least this severe (severity <= N)."),
    OpenApiParameter("since", str, description="ISO-8601 lower bound on ts (inclusive)."),
    OpenApiParameter("until", str, description="ISO-8601 upper bound on ts (inclusive)."),
    OpenApiParameter("q", str, description="Substring of the message or stream."),
    OpenApiParameter("cursor", str, description="The `next` of the previous page."),
    OpenApiParameter("limit", int,
                     description=f"Page size, default {DEFAULT_LIMIT}, max {MAX_LIMIT}."),
]


def _parse_bound(value, name):
    if not isinstance(value, str) or not value:
        raise ValueError(name)
    ts = parse_datetime(value)
    if ts is None:
        raise ValueError(name)
    if timezone.is_naive(ts):
        ts = timezone.make_aware(ts, dt_timezone.utc)
    return ts


def _visible_entries(user):
    """Every kept line *user* may read, before any filter.

    Search, context and export all start here, so the rule that Vigil's own
    lines stay with the install's administrators lives in one place."""
    qs = LogEntry.objects.all()
    if not scoping.is_instance_admin(user):
        qs = qs.exclude(source=LogEntry.Source.VIGIL)
    readable = _readable_sites(user)
    if readable is not None:
        theirs = Q(host__site_assignment__site_id__in=readable)
        if scoping.global_site_id() in readable:
            # A host in no site counts as the Global site's.
            theirs |= Q(host__site_assignment__isnull=True)
        qs = qs.filter(theirs)
    return qs


def _filtered_entries(user, params, qs=None):
    """``(queryset, None)`` with every filter in *params* applied, or
    ``(None, response)`` naming the first filter that cannot be read.

    Search, export and the cursor paging of search all build on this, so an
    export names exactly the lines the same filters would page through. *qs* is
    for a caller with no user, which says itself what may be read."""
    if any("\x00" in value for _, values in params.lists() for value in values):
        return None, _detail("A filter cannot contain a NUL character.",
                             status.HTTP_400_BAD_REQUEST)
    qs = _visible_entries(user) if qs is None else qs

    host_ids = params.getlist("host")
    if host_ids:
        try:
            ids = {uuid.UUID(value) for value in host_ids}
        except ValueError:
            return None, _detail("'host' must be host ids.", status.HTTP_400_BAD_REQUEST)
        qs = qs.filter(host_id__in=ids)

    site_id = params.get("site")
    if site_id:
        if scoping._sites_models() is None:
            return None, _detail("Site filtering needs the sites app.",
                                 status.HTTP_400_BAD_REQUEST)
        try:
            sid = uuid.UUID(site_id)
        except ValueError:
            return None, _detail("'site' must be a site id.", status.HTTP_400_BAD_REQUEST)
        # Scoped through the caller's own Host visibility: naming a foreign
        # site narrows to nothing, it does not reach it.
        qs = qs.filter(host_id__in=scoping.hosts_in_site(Host.objects.all(), sid)
                       .values("pk"))

    tag = params.get("tag")
    if tag:
        # icontains over the serialised JSON list narrows the query cheaply;
        # exact membership is decided in Python (the hosts search does the
        # same dance — JSON contains is not a SQLite lookup).
        candidates = [pk for pk, tags in
                      Host.objects.filter(tags__icontains=tag).values_list("pk", "tags")
                      if tag in (tags or [])]
        qs = qs.filter(host_id__in=candidates)

    sources = params.getlist("source")
    if sources:
        for source in sources:
            if source not in LogEntry.Source.values:
                return None, _detail(f"Unknown source {source!r}.",
                                     status.HTTP_400_BAD_REQUEST)
        qs = qs.filter(source__in=sources)

    stream = params.get("stream")
    if stream:
        qs = qs.filter(stream=stream)

    severity = params.get("severity")
    if severity is not None and severity != "":
        try:
            severity = int(severity)
        except ValueError:
            return None, _detail("'severity' must be a number 0-7.",
                                 status.HTTP_400_BAD_REQUEST)
        if not 0 <= severity <= 7:
            return None, _detail("'severity' must be a number 0-7.",
                                 status.HTTP_400_BAD_REQUEST)
        qs = qs.filter(severity__lte=severity)  # syslog: lower is worse

    since = params.get("since")
    if since:
        try:
            qs = qs.filter(ts__gte=_parse_bound(since, "since"))
        except ValueError:
            return None, _detail("'since' must be ISO-8601.", status.HTTP_400_BAD_REQUEST)
    until = params.get("until")
    if until:
        try:
            qs = qs.filter(ts__lte=_parse_bound(until, "until"))
        except ValueError:
            return None, _detail("'until' must be ISO-8601.", status.HTTP_400_BAD_REQUEST)

    q = params.get("q")
    if q:
        qs = qs.filter(Q(message__icontains=q) | Q(stream__icontains=q))
    return qs, None


def _entry_row(entry):
    """One line as the API and the export write it."""
    return {
        "id": str(entry.id),
        "host": str(entry.host_id) if entry.host_id else None,
        "hostname": entry.host.hostname if entry.host_id else None,
        "source": entry.source,
        "stream": entry.stream,
        "severity": entry.severity,
        "ts": entry.ts,
        "received_at": entry.received_at,
        "message": entry.message,
        "fields": entry.fields,
    }


@extend_schema(methods=["GET"], parameters=SEARCH_PARAMS,
               responses={200: LogsSearchResultSerializer,
                          400: LogsErrorSerializer, 401: LogsErrorSerializer,
                          403: LogsErrorSerializer})
@api_view(["GET"])
@permission_classes([AllowAny])
def search(request):
    """Search kept log entries, newest first, over one page of filters.

    Scope is the caller's: the store's manager limits entries to the hosts the
    user can see, and no filter can widen that. Vigil's own lines name people,
    hosts and settings of the whole install, so only its administrators read
    them."""
    denied = _gate(request, "view")
    if denied:
        return denied

    params = request.query_params
    qs, refused = _filtered_entries(request.user, params)
    if refused:
        return refused

    cursor = params.get("cursor")
    if cursor:
        try:
            ts, ident = _decode_cursor(cursor)
        except (ValueError, TypeError, binascii.Error, UnicodeDecodeError):
            return _detail("'cursor' is not a cursor this query issued.",
                           status.HTTP_400_BAD_REQUEST)
        # The ordering key of the store is (-ts, -id); walk strictly past it.
        qs = qs.filter(Q(ts__lt=ts) | Q(ts=ts, id__lt=ident))

    try:
        limit = int(params.get("limit") or DEFAULT_LIMIT)
    except ValueError:
        limit = DEFAULT_LIMIT
    limit = max(1, min(limit, MAX_LIMIT))

    # host is joined, not fetched per row: every result line names its host.
    page = list(qs.select_related("host").order_by("-ts", "-id")[:limit + 1])
    has_more = len(page) > limit
    page = page[:limit]
    return Response({"entries": [_entry_row(entry) for entry in page],
                     "next": _encode_cursor(page[-1]) if has_more else None})


#: Context reads this many lines on each side of the one clicked.
CONTEXT_RADIUS = 50


@extend_schema(methods=["GET"],
               responses={200: LogsContextSerializer, 401: LogsErrorSerializer,
                          403: LogsErrorSerializer, 404: LogsErrorSerializer})
@api_view(["GET"])
@permission_classes([AllowAny])
def context(request, entry_id):
    """The lines around one line, from the same host, source and stream,
    newest first.

    The anchor is looked up through the same visibility as search, so a line
    a caller could not find by search is a 404 here too."""
    denied = _gate(request, "view")
    if denied:
        return denied
    anchor = get_object_or_404(_visible_entries(request.user).select_related("host"),
                               pk=entry_id)
    same_stream = _visible_entries(request.user).filter(
        host_id=anchor.host_id, source=anchor.source, stream=anchor.stream)
    newer = list(same_stream.filter(Q(ts__gt=anchor.ts) | Q(ts=anchor.ts, id__gt=anchor.id))
                 .select_related("host").order_by("ts", "id")[:CONTEXT_RADIUS])
    older = list(same_stream.filter(Q(ts__lt=anchor.ts) | Q(ts=anchor.ts, id__lt=anchor.id))
                 .select_related("host").order_by("-ts", "-id")[:CONTEXT_RADIUS])
    rows = [*reversed(newer), anchor, *older]
    return Response({"entries": [_entry_row(entry) for entry in rows], "anchor": str(anchor.id)})


#: An export is built in memory (under ASGI Django collects a streamed body
#: before sending it anyway), so it is bounded in lines and in bytes.
EXPORT_MAX_LINES = 50_000
EXPORT_MAX_BYTES = 32 * 1024 * 1024


@extend_schema(methods=["GET"], parameters=SEARCH_PARAMS,
               responses={(200, "application/x-ndjson"): OpenApiTypes.STR,
                          400: LogsErrorSerializer, 401: LogsErrorSerializer,
                          403: LogsErrorSerializer})
@api_view(["GET"])
@permission_classes([AllowAny])
def export(request):
    """The search's filtered lines as NDJSON, newest first, at most 50,000
    lines or 32 MiB. An export cut short carries ``X-Logs-Truncated: 1``."""
    denied = _gate(request, "view")
    if denied:
        return denied
    qs, refused = _filtered_entries(request.user, request.query_params)
    if refused:
        return refused
    newest = qs.select_related("host").order_by("-ts", "-id")[:EXPORT_MAX_LINES + 1]
    body, truncated = bytearray(), False
    for count, entry in enumerate(newest.iterator(chunk_size=500)):
        line = json.dumps(_entry_row(entry), cls=DjangoJSONEncoder).encode() + b"\n"
        if count == EXPORT_MAX_LINES or len(body) + len(line) > EXPORT_MAX_BYTES:
            truncated = True
            break
        body += line

    response = HttpResponse(bytes(body), content_type="application/x-ndjson")
    response["Content-Disposition"] = 'attachment; filename="vigil-logs.ndjson"'
    if truncated:
        response["X-Logs-Truncated"] = "1"
    return response


# --- ship rules -------------------------------------------------------------

@extend_schema(methods=["GET"], responses={200: LogsRuleListSerializer,
                                           401: LogsErrorSerializer,
                                           403: LogsErrorSerializer})
@extend_schema(methods=["POST"], request=LogsRuleWriteSerializer,
               responses={201: LogsRuleSerializer, 400: LogsErrorSerializer,
                          401: LogsErrorSerializer, 403: LogsErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([AllowAny])
def rules_collection(request):
    """List or create ship rules.

    A site's rule row belongs to its site even when it ships everywhere, so
    a site admin manages their rules and sees nothing of anyone else's."""
    denied = _gate(request, "manage")
    if denied:
        return denied

    if request.method == "POST":
        serializer = LogsRuleWriteSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        # The row's site comes from the writer's authority, never from the
        # body (Spec 2 "follow the existing scoping helpers").
        site_id, refused = scoping.site_for_write(request.user,
                                                  request.data.get("site_id"),
                                                  "logs", "manage")
        if refused:
            return refused
        rule = serializer.save(site_id=site_id)
        return Response(LogsRuleSerializer(rule).data,
                        status=status.HTTP_201_CREATED)

    rules = LogShipRule.objects.all()
    return Response({"rules": LogsRuleSerializer(rules, many=True).data})


@extend_schema(methods=["GET"], responses={200: LogsRuleSerializer,
                                           401: LogsErrorSerializer,
                                           403: LogsErrorSerializer,
                                           404: LogsErrorSerializer})
@extend_schema(methods=["PUT", "PATCH"], request=LogsRuleWriteSerializer,
               responses={200: LogsRuleSerializer, 400: LogsErrorSerializer,
                          401: LogsErrorSerializer, 403: LogsErrorSerializer,
                          404: LogsErrorSerializer})
@extend_schema(methods=["DELETE"], responses={204: None, 401: LogsErrorSerializer,
                                              403: LogsErrorSerializer,
                                              404: LogsErrorSerializer})
@api_view(["GET", "PUT", "PATCH", "DELETE"])
@permission_classes([AllowAny])
def rules_detail(request, rule_id):
    """One ship rule. Reading a foreign site's rule answers 404 — its manager
    never saw the row — so rule ids leak nothing by probing."""
    denied = _gate(request, "manage")
    if denied:
        return denied
    rule = get_object_or_404(LogShipRule.objects.all(), pk=rule_id)

    if request.method != "GET":
        # Reading is the manager's; changing is decided by the row's own
        # site, so a visible-but-foreign row cannot be written.
        refused = scoping.write_denied(request.user, rule, "logs", "manage")
        if refused:
            return refused

    if request.method == "DELETE":
        rule.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)
    if request.method == "GET":
        return Response(LogsRuleSerializer(rule).data)

    serializer = LogsRuleWriteSerializer(
        rule, data=request.data, partial=(request.method == "PATCH"))
    serializer.is_valid(raise_exception=True)
    rule = serializer.save()
    return Response(LogsRuleSerializer(rule).data)


# --- retention ----------------------------------------------------------------

@extend_schema(methods=["GET"], responses={200: LogsRetentionSerializer,
                                           401: LogsErrorSerializer,
                                           403: LogsErrorSerializer})
@extend_schema(methods=["PUT"], request=LogsRetentionSerializer,
               responses={200: LogsRetentionSerializer, 400: LogsErrorSerializer,
                          401: LogsErrorSerializer, 403: LogsErrorSerializer})
@api_view(["GET", "PUT"])
@permission_classes([AllowAny])
def retention(request):
    """How long kept log entries survive before the nightly prune deletes
    them. One number for the instance, like the other storage settings —
    and gated like them: rules and retention are logs:manage on both
    verbs (Spec 8). Shortening it deletes every site's lines, so changing it
    takes an administrator of the whole install."""
    denied = _gate(request, "manage")
    if denied:
        return denied
    if request.method == "PUT" and not scoping.is_instance_admin(request.user):
        return _detail("Only an administrator of the whole install can change this.",
                       status.HTTP_403_FORBIDDEN)
    instance = LogRetention.load()

    if request.method == "PUT":
        serializer = LogsRetentionSerializer(instance, data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(serializer.data)

    return Response(LogsRetentionSerializer(instance).data)


# --- AI analysis --------------------------------------------------------------


#: The search's own filters, and all an analysis keeps of the body.
_ANALYSE_FILTERS = ("host", "site", "tag", "source", "stream", "severity",
                    "since", "until", "q")
#: How many of their earlier analyses the caller gets back.
MAX_ANALYSES = 50


def _analysts(user):
    """The providers *user* may put lines to, by name only: where a provider
    lives and how it is set up is for whoever manages the AI settings."""
    if not IsOperator().has_permission(SimpleNamespace(user=user), None):
        return []
    return [_analyst(p) for p in AiProvider.objects.filter(enabled=True) if p.configured]


def _analyst(provider):
    return {"id": provider.id, "name": provider.name, "model": provider.model}


def _analyse_selection(request):
    """``(entries oldest first, question, error, scope)`` for an analyse body.

    *error* is the response to hand back when the selection is refused;
    *scope* is what the LogAnalysis row will record — never a copy of the
    lines, which age out of the store while the analysis lives on."""
    data = request.data
    question = clean_text(str(data.get("question") or "")[:ai.MAX_QUESTION]).strip()

    ids = data.get("ids")
    if ids is not None:
        if not isinstance(ids, list) or len(ids) > ai.MAX_LINES:
            return None, question, _detail(
                f"'ids' must be a list of at most {ai.MAX_LINES} line ids.",
                status.HTTP_400_BAD_REQUEST), {}
        try:
            wanted = {uuid.UUID(str(value)) for value in ids}
        except ValueError:
            return None, question, _detail("'ids' must be a list of line ids.",
                                           status.HTTP_400_BAD_REQUEST), {}
        rows = list(_visible_entries(request.user).filter(id__in=wanted)
                    .select_related("host").order_by("ts", "id"))
        if wanted - {row.id for row in rows}:
            # Spec's explicit 403: unlike the id-in-URL AI suggest endpoints,
            # here the caller named the ids, so they already know the lines
            # exist in their own search; "what you cannot read" is the honest
            # answer, not a false 404.
            return None, question, _detail(
                "One or more of those lines cannot be analysed.",
                status.HTTP_403_FORBIDDEN), {}
        if not rows:
            return None, question, _detail("nothing to analyse",
                                           status.HTTP_400_BAD_REQUEST), {}
        return rows, question, None, _analyse_scope({"ids": sorted(str(pk) for pk in wanted)}, question)

    filt = data.get("filter")
    if filt is not None:
        if not isinstance(filt, dict):
            return None, question, _detail(
                "'filter' must be an object of search filters.",
                status.HTTP_400_BAD_REQUEST), {}
        unknown = sorted(str(key) for key in filt if key not in _ANALYSE_FILTERS)
        if unknown:
            # Ignored, a misspelt filter would send far more lines than meant.
            return None, question, _detail(
                f"Unknown filter {unknown[0][:40]!r}.", status.HTTP_400_BAD_REQUEST), {}
        params = QueryDict("", mutable=True)
        for key in _ANALYSE_FILTERS:
            value = filt.get(key)
            for item in (value if isinstance(value, list) else [value]):
                if item not in (None, ""):
                    params.appendlist(key, str(item)[:500].encode(errors="replace").decode())
        qs, err = _filtered_entries(request.user, params)
        if err is not None:
            return None, question, err, {}
        # The cap keeps the NEWEST lines (they carry the incident); the
        # prompt then reads them oldest first, so the story is in order.
        rows = list(qs.select_related("host").order_by("-ts", "-id")[:ai.MAX_LINES])
        rows.reverse()
        if not rows:
            return None, question, _detail("no lines match those filters",
                                           status.HTTP_400_BAD_REQUEST), {}
        return rows, question, None, _analyse_scope({"filter": dict(params.lists())}, question)

    return None, question, _detail("ids or filter required",
                                   status.HTTP_400_BAD_REQUEST), {}


def _analyse_scope(base: dict, question: str) -> dict:
    if question:
        base["question"] = question
    return base


@extend_schema(methods=["POST"], request=LogsAnalyseBodySerializer,
               responses={200: LogAnalysisRunSerializer,
                          400: LogsErrorSerializer, 401: LogsErrorSerializer,
                          403: LogsErrorSerializer, 404: LogsErrorSerializer,
                          409: LogsErrorSerializer,
                          502: LogsAnalyseErrorSerializer})
@api_view(["POST"])
@permission_classes([AllowAny])
def analyse(request):
    """One provider's read of lines the caller can already search.

    The permission shape is AI suggest's (an operator ask) standing on the
    logs module's own gate, because everything the model is fed comes from
    the log store: a user may only have analysed what they may have seen."""
    gate = _gate(request, "view")
    if gate is not None:
        return gate
    if not IsOperator().has_permission(request, analyse):
        return _detail(IsOperator.message, status.HTTP_403_FORBIDDEN)
    if not isinstance(request.data, dict):
        return _detail("The body must be an object.", status.HTTP_400_BAD_REQUEST)
    if not AiProvider.objects.filter(enabled=True).exists():
        return _no_providers()
    provider_id = request.data.get("provider_id")
    if not provider_id:
        return _detail("provider_id required", status.HTTP_400_BAD_REQUEST)
    entries, question, err, scope = _analyse_selection(request)
    if err is not None:
        return err
    try:
        provider = AiProvider.objects.get(pk=int(provider_id), enabled=True)
    except (AiProvider.DoesNotExist, TypeError, ValueError, OverflowError):
        return _detail("provider not found or disabled", status.HTTP_404_NOT_FOUND)
    if not provider.configured:
        return _detail(f"{provider.name} is missing a model/URL",
                       status.HTTP_409_CONFLICT)
    started = time.monotonic()

    def failed(exc):
        logger.warning("log analysis via %s failed: %s", provider.name, exc)
        return Response({"provider": _analyst(provider), "error": str(exc),
                         "elapsed_ms": int((time.monotonic() - started) * 1000)},
                        status.HTTP_502_BAD_GATEWAY)

    try:
        out = ai.run_analysis(provider, entries, question)
    except (ProviderError, ai.AnalysisError) as exc:
        return failed(exc)
    row = LogAnalysis.objects.create(
        user=request.user, provider=provider, provider_name=provider.name,
        scope=scope, result={key: out[key] for key in
                             ("analysis", "rejected", "lines", "dropped_lines", "elapsed_ms")})
    return Response({
        "id": str(row.id),
        "provider": _analyst(provider),
        "analysis": out["analysis"],
        "rejected": out["rejected"],
        "lines": out["lines"],
        "dropped_lines": out["dropped_lines"],
        "elapsed_ms": out["elapsed_ms"],
    })


@extend_schema(methods=["GET"], responses={200: LogAnalysesListSerializer,
                                           401: LogsErrorSerializer,
                                           403: LogsErrorSerializer})
@api_view(["GET"])
@permission_classes([AllowAny])
def analyses(request):
    """The caller's own newest analyses, and the AI providers they may ask.

    Private to the asker on purpose: an analysis is a second reading of
    data the asker may see, and a site-confined operator's summary can name
    things a colleague elsewhere must not read back."""
    gate = _gate(request, "view")
    if gate is not None:
        return gate
    return Response({"providers": _analysts(request.user), "analyses": [
        {"id": str(row.id), "created_at": row.created_at,
         "provider": row.provider_name, "scope": row.scope,
         "result": row.result}
        for row in LogAnalysis.objects.filter(user=request.user)[:MAX_ANALYSES]]})


# --- scheduled reviews (logs.6) -------------------------------------------------


def _reviews_gate(request):
    """None for an administrator of the whole install, else the refusal. A review
    reads every site's lines, so a site's own admin may neither steer one nor
    read what it found."""
    denied = _gate(request, "manage")
    if denied is None and not scoping.is_instance_admin(request.user):
        denied = _detail("Only an administrator of the whole install may use log reviews.",
                         status.HTTP_403_FORBIDDEN)
    return denied


def _save_review(request, review=None, partial=False):
    serializer = LogsReviewWriteSerializer(review, data=request.data, partial=partial)
    serializer.is_valid(raise_exception=True)
    review = serializer.save()
    # Counted from now: a new time, or switching it back on, must not make up
    # for an instant that has passed.
    review.next_run_at = review.next_after(timezone.now())
    review.save(update_fields=["next_run_at"])
    return LogsReviewSerializer(review).data


@extend_schema(methods=["GET"], responses={200: LogsReviewListSerializer,
                                           401: LogsErrorSerializer, 403: LogsErrorSerializer})
@extend_schema(methods=["POST"], request=LogsReviewWriteSerializer,
               responses={201: LogsReviewSerializer, 400: LogsErrorSerializer,
                          401: LogsErrorSerializer, 403: LogsErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([AllowAny])
def reviews_collection(request):
    """The scheduled AI reviews and their newest runs, or a new review."""
    denied = _reviews_gate(request)
    if denied:
        return denied
    if request.method == "POST":
        return Response(_save_review(request), status=status.HTTP_201_CREATED)
    runs = LogAnalysis.objects.filter(review__isnull=False).select_related("review")
    return Response({
        "providers": _analysts(request.user),
        "reviews": LogsReviewSerializer(
            LogReview.objects.select_related("provider"), many=True).data,
        "runs": [{"id": str(run.id), "review_id": str(run.review_id),
                  "review_name": run.review.name, "created_at": run.created_at,
                  "provider": run.provider_name, "scope": run.scope,
                  "result": run.result} for run in runs[:MAX_ANALYSES]]})


@extend_schema(methods=["PUT", "PATCH"], request=LogsReviewWriteSerializer,
               responses={200: LogsReviewSerializer, 400: LogsErrorSerializer,
                          401: LogsErrorSerializer, 403: LogsErrorSerializer,
                          404: LogsErrorSerializer})
@extend_schema(methods=["DELETE"], responses={204: None, 401: LogsErrorSerializer,
                                              403: LogsErrorSerializer, 404: LogsErrorSerializer})
@api_view(["PUT", "PATCH", "DELETE"])
@permission_classes([AllowAny])
def reviews_detail(request, review_id):
    """Change a review, or delete it with its runs. Its alerts stay."""
    denied = _reviews_gate(request)
    if denied:
        return denied
    review = get_object_or_404(LogReview, pk=review_id)
    if request.method == "DELETE":
        review.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)
    return Response(_save_review(request, review, partial=request.method == "PATCH"))


@extend_schema(methods=["POST"], request=None,
               responses={202: LogsReviewQueuedSerializer, 401: LogsErrorSerializer,
                          403: LogsErrorSerializer, 404: LogsErrorSerializer,
                          409: LogsErrorSerializer})
@api_view(["POST"])
@permission_classes([AllowAny])
def reviews_run(request, review_id):
    """Run a review now, on a worker. Its schedule is unchanged."""
    from .reviews import is_running
    from .tasks import run_log_review

    denied = _reviews_gate(request)
    if denied:
        return denied
    review = get_object_or_404(LogReview, pk=review_id)
    if is_running(review):
        return _detail("This review is already running.", status.HTTP_409_CONFLICT)
    run_log_review.delay(str(review.pk))
    return Response({"queued": True}, status=status.HTTP_202_ACCEPTED)
