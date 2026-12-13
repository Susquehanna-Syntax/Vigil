"""Edge proxy + stack domains API (dom.1).

``edge/enable/`` stands the Vigil-owned Caddy stack up on a host; the
per-stack ``domains/`` endpoints edit the routes and, on every change,
re-render the host's whole Caddy config and queue an ``edge_apply`` task.
Enabling and every route change are high-risk signed tasks behind TOTP —
they run as root and open public ports.
"""

from __future__ import annotations

import json

from django.core.exceptions import ValidationError
from django.db import transaction
from django.shortcuts import get_object_or_404
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin
from vigil import hooks, scoping

from . import edge
from .api_schema import (
    StacksDomainQueuedSerializer,
    StacksDomainSerializer,
    StacksDomainsListSerializer,
    StacksEdgeEnableSerializer,
    StacksEdgeStatusSerializer,
    StacksErrorSerializer,
    StacksTaskSerializer,
    StacksTotpSerializer,
)
from .models import ManagedStack, StackDomain, StackRevision
from .views import _confirmed, _dispatch

#: Public ports the edge proxy needs; a container publishing either of these
#: would collide with it at ``docker compose up`` time.
EDGE_PORTS = (80, 443)

NEEDS_AGENT = ("{hostname}'s agent needs agent 2027.1 for domains — "
               "update the agent first")


def _stack_or_404(request, stack_id):
    stack = get_object_or_404(ManagedStack.objects.select_related("host"), pk=stack_id)
    if not scoping.host_in_scope(request.user, stack.host):
        return None
    return stack


def _published_edge_ports(host) -> list[dict]:
    """Containers on this host that already publish 80 or 443 — the Caddy
    stack would refuse to start beside them, so say so before dispatching."""
    from apps.hosts.models import DockerContainer

    taken = []
    # The edge proxy's own Caddy holds 80/443 once it runs; refreshing it must
    # not be refused over the ports it already owns.
    for container in DockerContainer.objects.filter(host=host).exclude(stack=edge.EDGE_STACK):
        for p in container.ports or []:
            if (isinstance(p, dict) and p.get("public") in EDGE_PORTS
                    and (p.get("type") or "tcp") == "tcp"):
                taken.append({"container": container.name, "port": p["public"]})
    return sorted(taken, key=lambda t: (t["port"], t["container"]))


def _edge_stack(host) -> ManagedStack | None:
    return ManagedStack.objects.filter(host=host, name=edge.EDGE_STACK).first()


@extend_schema(
    request=StacksEdgeEnableSerializer,
    responses={200: StacksEdgeStatusSerializer, 201: StacksTaskSerializer,
               400: StacksErrorSerializer, 401: StacksErrorSerializer,
               409: StacksErrorSerializer},
)
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def edge_host(request, host_id):
    """GET: whether the edge proxy runs here and what would block it.
    POST (TOTP): deploy/refresh the vigil-edge stack on this host."""
    host, denied = scoping.host_or_404(request, host_id)
    if denied:
        return denied
    if request.method == "GET":
        return Response(_edge_state(request, host))
    if denied := _confirmed(request):
        return denied
    if "edge_proxy" not in set(host.agent_features or []):
        return Response(
            {"detail": NEEDS_AGENT.format(hostname=host.hostname)},
            status=status.HTTP_400_BAD_REQUEST)
    if taken := _published_edge_ports(host):
        first = taken[0]
        return Response(
            {"detail": f"port {first['port']} is already published by container "
                       f"{first['container']!r} — stop it before enabling domains",
             "ports_taken": taken},
            status=status.HTTP_409_CONFLICT)
    with transaction.atomic():
        stack = _edge_stack(host)
        if stack is None:
            stack = ManagedStack.objects.create(
                host=host, name=edge.EDGE_STACK, compose_yaml=edge.edge_compose_yaml(),
                working_dir=edge.EDGE_WORKING_DIR, created_by=request.user)
        else:
            stack.revision += 1
            stack.compose_yaml = edge.edge_compose_yaml()
            stack.save(update_fields=["compose_yaml", "revision", "updated_at"])
        StackRevision.objects.create(
            stack=stack, number=stack.revision, compose_yaml=stack.compose_yaml,
            env_encrypted=b"", note="edge proxy", created_by=request.user)
        task = _dispatch(
            request, stack,
            [{"id": "deploy", "type": "stack_deploy",
              "params": {"project": stack.name, "compose": stack.compose_yaml,
                         "working_dir": stack.working_dir, "revision": stack.revision}}],
            f"Enable edge proxy on {host.hostname}")
    stack.deployed_revision = stack.revision
    stack.save(update_fields=["deployed_revision"])
    from apps.hosts.models import ContainerStack

    ContainerStack.objects.update_or_create(
        host=host, project=edge.EDGE_STACK,
        defaults={"ownership": ContainerStack.Ownership.MANAGED})
    hooks.emit("edge_enabled", host=host, stack=stack, user=request.user, task=task)
    return Response({"task": str(task.id), "run": str(task.run_id)},
                    status=status.HTTP_201_CREATED)


def _edge_state(request, host) -> dict:
    stack = _edge_stack(host)
    return {
        "enabled": stack is not None,
        "needs_agent": "edge_proxy" not in set(host.agent_features or []),
        "ports_taken": _published_edge_ports(host),
        "dns_hint": (f"point A records at {host.ip_address}" if host.ip_address
                     else "point A records at this host's public IP"),
    }



def _domain_row(domain, host, certs: set[str], enabled: bool) -> dict:
    if not enabled:
        cert_state = "off"
    elif domain.hostname in certs:
        cert_state = "issued"
    elif domain.dns_ok is False:
        cert_state = "dns"
    elif not domain.https:
        cert_state = "none"
    else:
        cert_state = "pending"
    return {
        "id": str(domain.id), "service": domain.service, "port": domain.port,
        "hostname": domain.hostname, "path_prefix": domain.path_prefix,
        "https": domain.https, "redirect_http": domain.redirect_http,
        "dns_ok": domain.dns_ok, "cert_state": cert_state,
        "last_error": domain.last_error,
        "dns_hint": edge.dns_hint(host, domain.hostname),
    }


def _refresh_dns(host, domains) -> None:
    """Resolve every routed name and cache whether it points here — the one
    question the operator can finally act on ("set that A record")."""
    resolved: dict[str, bool | None] = {}
    target = (host.ip_address or "").strip()
    for d in domains:
        if d.hostname not in resolved:
            if not target:
                resolved[d.hostname] = None
            else:
                resolved[d.hostname] = target in edge.resolve_ips(d.hostname)
        if d.dns_ok != resolved[d.hostname]:
            d.dns_ok = resolved[d.hostname]
            d.save(update_fields=["dns_ok", "updated_at"])


@extend_schema(
    request=StacksDomainSerializer,
    responses={200: StacksDomainsListSerializer, 201: StacksDomainQueuedSerializer,
               400: StacksErrorSerializer, 401: StacksErrorSerializer},
)
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def domains(request, stack_id):
    """The routes of one stack. Editing any of them re-renders the whole
    host's Caddy config and queues an edge_apply — routes are per host, so
    the unit of truth is the host's domain rows, not this stack's."""
    stack = _stack_or_404(request, stack_id)
    if stack is None:
        return Response(status=status.HTTP_404_NOT_FOUND)
    host = stack.host
    edge_stack = _edge_stack(host)
    rows = StackDomain.objects.filter(stack=stack).select_related("stack")
    if request.method == "GET":
        all_rows = list(StackDomain.objects.filter(stack__host=host).select_related("stack"))
        _refresh_dns(host, all_rows)
        err = edge.edge_last_error(host)
        for d in all_rows:
            if d.last_error != err:
                d.last_error = err
                d.save(update_fields=["last_error", "updated_at"])
        certs = edge.edge_cert_names(host) if edge_stack else set()
        return Response({"results": [_domain_row(d, host, certs, edge_stack is not None)
                                     for d in rows]})
    if denied := _confirmed(request):
        return denied
    if edge_stack is None:
        return Response(
            {"detail": f"enable domains on {host.hostname} first"},
            status=status.HTTP_400_BAD_REQUEST)
    if "edge_proxy" not in set(host.agent_features or []):
        return Response({"detail": NEEDS_AGENT.format(hostname=host.hostname)},
                        status=status.HTTP_400_BAD_REQUEST)
    try:
        port = int(request.data.get("port"))
    except (TypeError, ValueError):
        return Response({"detail": "port must be a number"},
                        status=status.HTTP_400_BAD_REQUEST)
    domain = StackDomain(
        stack=stack,
        service=str(request.data.get("service") or "").strip(),
        port=port,
        hostname=str(request.data.get("hostname") or "").strip(),
        path_prefix=str(request.data.get("path_prefix") or "").strip(),
        https=bool(request.data.get("https", True)),
        redirect_http=bool(request.data.get("redirect_http", False)),
    )
    try:
        domain.full_clean()
    except ValidationError as exc:
        return Response({"detail": "; ".join(str(m) for m in exc.messages)},
                        status=status.HTTP_400_BAD_REQUEST)
    domain.save()
    task = _apply_routes(request, host, edge_stack)
    hooks.emit("stack_domain_added", stack=stack, domain=str(domain), user=request.user,
               task=task)
    return Response({"id": str(domain.id), "task": str(task.id), "run": str(task.run_id)},
                    status=status.HTTP_201_CREATED)


@extend_schema(
    request=StacksTotpSerializer,
    responses={200: StacksDomainQueuedSerializer, 401: StacksErrorSerializer},
)
@api_view(["DELETE"])
@permission_classes([IsAuthenticated, IsAdmin])
def domain_detail(request, stack_id, domain_id):
    stack = _stack_or_404(request, stack_id)
    if stack is None:
        return Response(status=status.HTTP_404_NOT_FOUND)
    domain = get_object_or_404(StackDomain, pk=domain_id, stack=stack)
    if denied := _confirmed(request):
        return denied
    host = stack.host
    edge_stack = _edge_stack(host)
    domain.delete()
    task = _apply_routes(request, host, edge_stack) if edge_stack else None
    hooks.emit("stack_domain_removed", stack=stack, domain=str(domain), user=request.user)
    return Response({"id": str(domain_id),
                     "task": str(task.id) if task else "",
                     "run": str(task.run_id) if task else ""})


def _apply_routes(request, host, edge_stack):
    """Render this host's whole config and queue one edge_apply for it.

    Always the whole set, never a delta: a load that drops a stale route is
    exactly as important as one that adds the new one."""
    domains_here = StackDomain.objects.filter(stack__host=host).select_related("stack")
    routes = [edge.route_for(d) for d in domains_here]
    # Task params stay primitive (spec language), so the config and the
    # service list travel as JSON text — the agent parses both back.
    params = {
        "config": json.dumps(edge.render_caddy_config(routes), sort_keys=True),
        "services": json.dumps(edge.edge_services(domains_here)),
        "network": edge.EDGE_NETWORK,
        "socket": edge.EDGE_ADMIN_SOCKET,
    }
    return _dispatch(
        request, edge_stack,
        [{"id": "edge", "type": "edge_apply", "params": params}],
        f"Update edge routes for {host.hostname}")
