"""Search everything (QA-25) — one box over what the user may already see.

Each kind is filtered exactly the way its own page filters it: hosts and
everything on a host through ``scoping.filter_by_site``, stacks and update
policies for admins only (their APIs are admin-only), task definitions the
user's own plus community ones (what the task library lists).

Two tokens narrow the host group by its lifecycle record instead of matching
text: ``state:retired`` and ``warranty:90d`` (#107). Everything else in the box
is still text, and a filter says nothing about the other kinds, so a query that
is only filters searches hosts alone.
"""
import re
from datetime import timedelta

from django.db.models import Count, Q
from django.utils.timezone import now
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin

from vigil import scoping

from .api_schema import HostsErrorSerializer, HostsSearchSerializer

LIMIT = 8
MAX_QUERY = 100
_IP_PREFIX = re.compile(r"^[0-9a-fA-F:.]+$")
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

#: How far ahead `warranty:` may look. A year covers a refresh plan and a
#: budget year; the cap keeps a typo like `warranty:99999d` from reading as a
#: query for the whole fleet.
MIN_WARRANTY_DAYS = 1
MAX_WARRANTY_DAYS = 3650
_WARRANTY_DAYS = re.compile(r"^(\d+)d$")
#: The keys that take a value rather than being text, and the message each one
#: gives back when its value is not one of ours.
_FILTER_KEYS = ("state", "warranty")


def _state_values():
    from .models import HostLifecycle
    return [c.value for c in HostLifecycle.State]


def _lifecycle_filters(q):
    """Split a query into ``(state, warranty_days, text, error)``.

    Only ``state:`` and ``warranty:`` are read as filters, so an image tag like
    ``nginx:1.25`` stays the text it looks like. But once a token claims one of
    the two keys, a value outside the allowed set is an error rather than text:
    a search that answers "no hosts" to ``warranty:90`` looks like a healthy
    fleet, not like a query nobody wrote correctly.
    """
    state = None
    days = None
    text = []
    error = ""
    for token in q.split():
        key, sep, value = token.partition(":")
        value = value.lower()
        if not sep or key.lower() not in _FILTER_KEYS:
            text.append(token)
            continue
        if key.lower() == "state":
            if value in _state_values():
                state = value
            else:
                error = error or ("state: takes one of: " + ", ".join(_state_values()) + ".")
        else:
            found = _WARRANTY_DAYS.match(value)
            if found and MIN_WARRANTY_DAYS <= int(found.group(1)) <= MAX_WARRANTY_DAYS:
                days = int(found.group(1)) if days is None else min(days, int(found.group(1)))
            else:
                error = error or (f"warranty: takes a whole number of days with a d on the "
                                  f"end, {MIN_WARRANTY_DAYS} to {MAX_WARRANTY_DAYS}, as in "
                                  f"warranty:90d.")
    return state, days, " ".join(text), error


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def _hosts(request, q, state=None, warranty_days=None):
    from .models import Host
    qs = scoping.filter_by_site(Host.objects.exclude(status="rejected"), request.user)
    if q:
        match = Q(hostname__icontains=q) | Q(os__icontains=q) | Q(tags__icontains=q)
        if _IP_PREFIX.match(q):
            match |= Q(ip_address__startswith=q)
        qs = qs.filter(match)
    if state or warranty_days:
        from .models import HostLifecycle
        wanted = Q()
        if state:
            wanted &= Q(lifecycle__state=state)
            if state == HostLifecycle.State.DEPLOYED:
                # What a host is until somebody records otherwise.
                wanted |= Q(lifecycle__isnull=True)
        if warranty_days:
            today = now().date()
            wanted &= Q(lifecycle__warranty_end__gte=today,
                        lifecycle__warranty_end__lte=today + timedelta(days=warranty_days))
        qs = qs.filter(wanted)
    return [{"kind": "host", "id": str(h.id), "title": h.hostname,
             "subtitle": " · ".join(x for x in (h.os, h.ip_address or "") if x)}
            for h in qs.order_by("hostname")[:LIMIT]]


def _containers(request, q):
    from .models import DockerContainer
    qs = (scoping.filter_by_site(DockerContainer.objects.exclude(host__status="rejected"),
                                 request.user, path="host__")
          .filter(Q(name__icontains=q) | Q(image__icontains=q)).select_related("host"))
    return [{"kind": "container", "id": c.name, "host_id": str(c.host_id), "title": c.name,
             "subtitle": f"{c.image} on {c.host.hostname}"}
            for c in qs.order_by("name")[:LIMIT]]


def _stacks(request, q):
    from apps.stacks.models import ManagedStack
    qs = (scoping.filter_by_site(ManagedStack.objects.all(), request.user, path="host__")
          .filter(name__icontains=q).select_related("host"))
    return [{"kind": "stack", "id": str(s.id), "host_id": str(s.host_id), "title": s.name,
             "subtitle": f"on {s.host.hostname} · r{s.revision}"}
            for s in qs.order_by("name")[:LIMIT]]


def _apps(request, q):
    from apps.software.models import SoftwareItem
    qs = (scoping.filter_by_site(SoftwareItem.objects.exclude(host__status="rejected"),
                                 request.user, path="host__")
          .filter(Q(name__icontains=q) | Q(publisher__icontains=q))
          .values("name").annotate(hosts=Count("host", distinct=True)).order_by("-hosts", "name"))
    return [{"kind": "app", "id": row["name"], "title": row["name"],
             "subtitle": "on " + _plural(row["hosts"], "host")}
            for row in qs[:LIMIT]]


def _cves(request, q):
    from apps.vulns.models import VulnFinding
    qs = (scoping.filter_by_site(VulnFinding.objects.filter(state="open").exclude(cve_id=""),
                                 request.user, path="host__")
          .filter(Q(cve_id__icontains=q) | Q(title__icontains=q)))
    ids = list(qs.values("cve_id").annotate(hosts=Count("host", distinct=True))
               .order_by("-hosts", "cve_id")[:LIMIT])
    out = []
    for row in ids:
        findings = list(qs.filter(cve_id=row["cve_id"]).values("severity", "title")[:50])
        worst = min((f["severity"] for f in findings), key=lambda s: _SEVERITY_RANK.get(s, 9))
        title = next((f["title"] for f in findings if f["title"]), "")
        out.append({"kind": "cve", "id": row["cve_id"], "title": row["cve_id"],
                    "subtitle": " · ".join(x for x in (worst, _plural(row["hosts"], "host"), title) if x)})
    return out


def _tasks(request, q):
    from apps.tasks.models import TaskDefinition
    qs = (TaskDefinition.objects.filter(archived_at__isnull=True)
          .filter(Q(owner=request.user) | Q(visibility=TaskDefinition.Visibility.COMMUNITY))
          .filter(Q(name__icontains=q) | Q(description__icontains=q)))
    return [{"kind": "task", "id": str(d.id), "title": d.name, "subtitle": (d.description or "")[:80]}
            for d in qs.order_by("name")[:LIMIT]]


def _playbooks(request, q):
    from apps.playbooks.models import Playbook
    qs = (scoping.filter_by_site(Playbook.objects.filter(archived_at__isnull=True), request.user,
                                 cascade_global=True)
          .filter(Q(name__icontains=q) | Q(description__icontains=q)))
    return [{"kind": "playbook", "id": str(b.id), "title": b.name,
             "subtitle": (b.description or "")[:80]}
            for b in qs.order_by("name")[:LIMIT]]


def _policies(request, q):
    from apps.accounts.permissions import visible_site_ids
    from apps.policies.models import UpdatePolicy
    qs = UpdatePolicy.objects.filter(name__icontains=q)
    # A policy belongs to one site (or none = every site). An admin of one
    # site still counts as an admin, so narrow to the sites they can see.
    sites = visible_site_ids(request.user)
    if sites is not None:
        qs = qs.filter(Q(site_id__isnull=True) | Q(site_id__in=sites))
    return [{"kind": "policy", "id": str(p.id), "title": p.name,
             "subtitle": "enabled" if p.enabled else "disabled"}
            for p in qs.order_by("name")[:LIMIT]]


def _alerts(request, q):
    from apps.alerts.models import Alert
    qs = (scoping.filter_by_site(Alert.objects.filter(state=Alert.State.FIRING), request.user,
                                 path="host__")
          .filter(Q(message__icontains=q) | Q(host__hostname__icontains=q)).select_related("host"))
    return [{"kind": "alert", "id": str(a.id), "title": (a.message or "")[:100],
             "subtitle": f"{a.severity} on {a.host.hostname}"}
            for a in qs.order_by("-fired_at")[:LIMIT]]


#: (kind, label, finder, admin only) — in the order the page shows them.
_KINDS = (
    ("host", "Hosts", _hosts, False),
    ("container", "Containers", _containers, False),
    ("stack", "Stacks", _stacks, True),
    ("app", "Apps", _apps, False),
    ("cve", "Vulnerabilities", _cves, False),
    ("task", "Tasks", _tasks, False),
    ("playbook", "Playbooks", _playbooks, False),
    ("policy", "Update policies", _policies, True),
    ("alert", "Firing alerts", _alerts, False),
)


@extend_schema(parameters=[
    OpenApiParameter("q", str, required=True,
                     description=f"Text to search for, at most {MAX_QUERY} characters. Two "
                                 "tokens filter the host group instead of matching text: "
                                 "state:<state> and warranty:<N>d, a warranty ending within N "
                                 "days; the rest of the query still searches, and a query of "
                                 "filters alone searches hosts alone. At least two characters, "
                                 "or the query returns no groups."),
], responses={200: HostsSearchSerializer, 400: HostsErrorSerializer})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def search(request):
    """One box over everything the user may already see (QA-25), with the
    lifecycle filters of #107."""
    q = request.query_params.get("q", "").strip()[:MAX_QUERY]
    state, warranty_days, text, error = _lifecycle_filters(q)
    if error:
        return Response({"error": error}, status=status.HTTP_400_BAD_REQUEST)
    filters = bool(state or warranty_days)
    if len(text) < 2 and not filters:
        return Response({"query": q, "groups": []})
    admin = IsAdmin().has_permission(request, None)
    groups = []
    for kind, label, find, admin_only in _KINDS:
        if admin_only and not admin:
            continue
        if kind == "host":
            results = find(request, text, state=state, warranty_days=warranty_days)
        elif not text:
            # A lifecycle filter is a fact about a host, not about a container,
            # a CVE or a task — the other kinds have nothing to answer it with.
            continue
        else:
            results = find(request, text)
        if results:
            groups.append({"kind": kind, "label": label, "results": results})
    return Response({"query": q, "groups": groups})
