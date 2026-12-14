"""Edge proxy + stack domains API (dom.1, dom.2).

``edge/enable/`` stands the Vigil-owned Caddy stack up on a host; the
per-stack ``domains/`` endpoints edit the routes and, on every change,
re-render the host's whole Caddy config and queue an ``edge_apply`` task.
Enabling and every route change are high-risk signed tasks behind TOTP —
they run as root and open public ports. dom.2 adds the per-route options
(DNS-01, wildcards, basic auth, allowlists, headers, body limits); the DNS
tokens themselves live in dns_views' credentials and travel only inside the
signed task to a host whose agent advertises ``edge_dns``.
"""

from __future__ import annotations

import json
import re
import secrets

from django.core.exceptions import ValidationError
from django.db import transaction
from django.shortcuts import get_object_or_404
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin
from vigil import hooks, scoping

from . import edge
from .api_schema import (
    StacksAgentEdgeDnsSerializer,
    StacksDomainAuthAddedSerializer,
    StacksDomainAuthAddSerializer,
    StacksDomainAuthRemovedSerializer,
    StacksDomainQueuedSerializer,
    StacksDomainSerializer,
    StacksDomainsListSerializer,
    StacksEdgeEnableSerializer,
    StacksEdgeStatusSerializer,
    StacksErrorSerializer,
    StacksTaskSerializer,
    StacksTotpSerializer,
)
from .models import (
    DnsProviderCredential,
    EdgeDnsTicket,
    ManagedStack,
    StackDomain,
    StackRevision,
)
from .views import _confirmed, _dispatch

#: Public ports the edge proxy needs; a container publishing either of these
#: would collide with it at ``docker compose up`` time.
EDGE_PORTS = (80, 443)

NEEDS_AGENT = ("{hostname}'s agent needs agent 2027.1 for domains — "
               "update the agent first")
NEEDS_AGENT_DNS = ("{hostname}'s agent needs agent 2027.1 for DNS-01 routes — "
                   "update the agent first")

#: Basic-auth usernames: readable, and safe in a Caddy JSON key and in a
#: htpasswd-style line (Caddy itself would take almost anything; we won't).
_AUTH_USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$")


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



def _cert_name(domain) -> str:
    """The name a certificate for this route is issued under — a wildcard row
    is served by its ``*.`` form, which is also what Caddy lists."""
    return f"*.{domain.hostname}" if domain.wildcard else domain.hostname


def _domain_row(domain, host, certs: set[str], enabled: bool) -> dict:
    if not enabled:
        cert_state = "off"
    elif _cert_name(domain) in certs:
        cert_state = "issued"
    elif domain.tls_mode == StackDomain.TlsMode.HTTP01 and domain.dns_ok is False:
        # Only HTTP-01 is gated on the A record; DNS-01 answers at the
        # provider and internal CA names may never resolve publicly.
        cert_state = "dns"
    elif not domain.https:
        cert_state = "none"
    else:
        cert_state = "pending"
    dns_provider = domain.dns_credential.provider if domain.dns_credential_id else ""
    return {
        "id": str(domain.id), "service": domain.service, "port": domain.port,
        "hostname": domain.hostname, "path_prefix": domain.path_prefix,
        "https": domain.https, "redirect_http": domain.redirect_http,
        "tls_mode": domain.tls_mode, "wildcard": domain.wildcard,
        "dns_provider": dns_provider,
        "needs_edge_image": (dns_provider
                             if dns_provider and not edge.image_has_dns_provider(dns_provider)
                             else ""),
        "basic_auth_usernames": [u["username"] for u in domain.basic_auth_users],
        "ip_allowlist": domain.ip_allowlist, "headers": domain.headers,
        "max_body_bytes": domain.max_body_bytes,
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
    rows = StackDomain.objects.filter(stack=stack).select_related("stack", "dns_credential")
    if request.method == "GET":
        all_rows = list(StackDomain.objects.filter(stack__host=host)
                        .select_related("stack", "dns_credential"))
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
    try:
        max_body_bytes = int(request.data.get("max_body_bytes") or 0)
    except (TypeError, ValueError):
        return Response({"detail": "max_body_bytes must be a number of bytes"},
                        status=status.HTTP_400_BAD_REQUEST)
    tls_mode = str(request.data.get("tls_mode") or "http01")
    credential = None
    if cred_id := str(request.data.get("dns_credential") or "").strip():
        try:
            credential = DnsProviderCredential.objects.filter(pk=cred_id).first()
        except ValidationError:
            credential = None
        # Using a credential writes its token onto this host, where the
        # host's own admins can read it: allow only a credential this user
        # could edit, and only one that is install-wide or from the host's
        # own site. Anything else answers as if it did not exist.
        if credential is not None and (
                scoping.write_denied(request.user, credential) is not None
                or credential.site_id not in (None, scoping.row_site_id(host))):
            credential = None
    if tls_mode == StackDomain.TlsMode.DNS01:
        # Writing the token env file is agent-side; without edge_dns the
        # route would render an issuer whose variable is never filled.
        if "edge_dns" not in set(host.agent_features or []):
            return Response({"detail": NEEDS_AGENT_DNS.format(hostname=host.hostname)},
                            status=status.HTTP_400_BAD_REQUEST)
        if credential is None:
            return Response({"detail": "a dns01 route needs a DNS provider credential "
                                       "from stacks/dns-credentials/"},
                            status=status.HTTP_400_BAD_REQUEST)
        if credential.provider == DnsProviderCredential.Provider.ROUTE53 and \
                StackDomain.objects.filter(
                    stack__host=host, tls_mode=StackDomain.TlsMode.DNS01,
                    dns_credential__provider=DnsProviderCredential.Provider.ROUTE53
                ).exclude(dns_credential=credential).exists():
            # Both would write the same AWS_* variables into one dns.env;
            # the later one silently renews the earlier's certificates.
            return Response({"detail": "this host already has a route53 credential — "
                                       "the AWS environment fits one per host"},
                            status=status.HTTP_400_BAD_REQUEST)
    domain = StackDomain(
        stack=stack,
        service=str(request.data.get("service") or "").strip(),
        port=port,
        hostname=str(request.data.get("hostname") or "").strip(),
        path_prefix=str(request.data.get("path_prefix") or "").strip(),
        https=bool(request.data.get("https", True)),
        redirect_http=bool(request.data.get("redirect_http", False)),
        tls_mode=tls_mode,
        wildcard=bool(request.data.get("wildcard", False)),
        dns_credential=credential,
        ip_allowlist=request.data.get("ip_allowlist") or [],
        headers=request.data.get("headers") or {},
        max_body_bytes=max_body_bytes,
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
    domains_here = StackDomain.objects.filter(stack__host=host).select_related(
        "stack", "dns_credential")
    routes = [edge.route_for(d) for d in domains_here]
    # Task params stay primitive (spec language), so the config and the
    # service list travel as JSON text — the agent parses both back.
    params = {
        "config": json.dumps(edge.render_caddy_config(routes), sort_keys=True),
        "services": json.dumps(edge.edge_services(domains_here)),
        "network": edge.EDGE_NETWORK,
        "socket": edge.EDGE_ADMIN_SOCKET,
    }
    if "edge_dns" in set(host.agent_features or []):
        # Task params are readable by anyone who can see the task, so the
        # tokens stay sealed behind a one-time ticket this host redeems for
        # itself (agent_edge_dns). An empty map still goes out: it clears
        # the env file once the last DNS-01 route is gone.
        from datetime import timedelta

        from django.utils.timezone import now

        from apps.hosts.crypto import encrypt_secret

        ticket = EdgeDnsTicket.objects.create(
            host=host,
            entries_encrypted=encrypt_secret(
                json.dumps(edge.dns_env_entries(domains_here), sort_keys=True)),
            expires_at=now() + timedelta(hours=EdgeDnsTicket.TTL_HOURS))
        params["dns_ticket"] = str(ticket.id)
        params["edge"] = json.dumps({"working_dir": edge.EDGE_WORKING_DIR,
                                     "compose_file": edge.EDGE_COMPOSE_FILE})
    return _dispatch(
        request, edge_stack,
        [{"id": "edge", "type": "edge_apply", "params": params}],
        f"Update edge routes for {host.hostname}")


@extend_schema(
    request=StacksDomainAuthAddSerializer,
    responses={201: StacksDomainAuthAddedSerializer,
               400: StacksErrorSerializer, 401: StacksErrorSerializer},
)
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def domain_auth(request, stack_id, domain_id):
    """Put a basic-auth gate on one route. The password is generated here and
    returned exactly once — only its bcrypt hash is stored, and that hash is
    what rides into the reloaded Caddy config."""
    stack = _stack_or_404(request, stack_id)
    if stack is None:
        return Response(status=status.HTTP_404_NOT_FOUND)
    domain = get_object_or_404(StackDomain, pk=domain_id, stack=stack)
    if denied := _confirmed(request):
        return denied
    host = stack.host
    edge_stack = _edge_stack(host)
    if edge_stack is None:
        return Response({"detail": f"enable domains on {host.hostname} first"},
                        status=status.HTTP_400_BAD_REQUEST)
    username = str(request.data.get("username") or "").strip()
    if not _AUTH_USER.match(username):
        return Response({"detail": "username may use letters, digits and . _ @ - "
                                   "and must start with a letter or digit"},
                        status=status.HTTP_400_BAD_REQUEST)
    if any(u["username"] == username for u in domain.basic_auth_users):
        return Response({"detail": f"{username} already guards this route — remove "
                                   f"the user first for a new password"},
                        status=status.HTTP_400_BAD_REQUEST)
    import bcrypt

    password = secrets.token_urlsafe(18)
    users = list(domain.basic_auth_users)
    users.append({"username": username,
                  "hash": bcrypt.hashpw(password.encode(), bcrypt.gensalt(12)).decode()})
    domain.basic_auth_users = users
    domain.save(update_fields=["basic_auth_users", "updated_at"])
    task = _apply_routes(request, host, edge_stack)
    hooks.emit("stack_domain_auth_added", stack=stack, domain=str(domain),
               username=username, user=request.user, task=task)
    return Response({"username": username, "password": password,
                     "task": str(task.id), "run": str(task.run_id)},
                    status=status.HTTP_201_CREATED)


@extend_schema(
    request=StacksTotpSerializer,
    responses={200: StacksDomainAuthRemovedSerializer, 401: StacksErrorSerializer},
)
@api_view(["DELETE"])
@permission_classes([IsAuthenticated, IsAdmin])
def domain_auth_user(request, stack_id, domain_id, username):
    stack = _stack_or_404(request, stack_id)
    if stack is None:
        return Response(status=status.HTTP_404_NOT_FOUND)
    domain = get_object_or_404(StackDomain, pk=domain_id, stack=stack)
    if denied := _confirmed(request):
        return denied
    host = stack.host
    edge_stack = _edge_stack(host)
    kept = [u for u in domain.basic_auth_users if u["username"] != username]
    if len(kept) == len(domain.basic_auth_users):
        return Response(status=status.HTTP_404_NOT_FOUND)
    domain.basic_auth_users = kept
    domain.save(update_fields=["basic_auth_users", "updated_at"])
    task = _apply_routes(request, host, edge_stack) if edge_stack else None
    return Response({"username": username,
                     "task": str(task.id) if task else "",
                     "run": str(task.run_id) if task else ""})


@extend_schema(request=None, responses={200: StacksAgentEdgeDnsSerializer})
@scoping.system_view(
    reason="agent API: the caller is a host, authenticated by its agent token"
)
@api_view(["GET"])
@permission_classes([AllowAny])
def agent_edge_dns(request, ticket_id):
    """The agent redeems an edge_apply's DNS ticket — once, before it
    expires, and only for its own host."""
    from django.utils.timezone import now

    from apps.hosts.authentication import authenticate_agent
    from apps.hosts.crypto import decrypt_secret

    host, err = authenticate_agent(request)
    if err:
        return err
    with transaction.atomic():
        ticket = (EdgeDnsTicket.objects.select_for_update()
                  .filter(pk=ticket_id, host=host).first())
        if ticket is None or ticket.used_at is not None or ticket.expires_at <= now():
            return Response({"detail": "ticket unknown, used or expired"},
                            status=status.HTTP_404_NOT_FOUND)
        ticket.used_at = now()
        ticket.save(update_fields=["used_at"])
        entries = json.loads(decrypt_secret(bytes(ticket.entries_encrypted)) or "{}")
    return Response({"dns": entries})
