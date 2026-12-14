"""The managed edge proxy (dom.1): one Vigil-owned Caddy per host, one route
per stack domain.

The server renders the *whole* Caddy JSON config from the domain rows and
hands it to the agent, which only loads it through Caddy's admin unix socket
(``edge_apply``). Rendering is deterministic — the same rows always produce
the same bytes — so re-applying an unchanged set is a no-op on the host and
the fixtures can pin the shape.

The admin socket lives under ``/var/lib/vigil-edge``, not ``/run``: a stack's
compose may not bind /run (it reaches every engine socket on the host), and
the edge stack is deployed through the same validator as any other.
"""

from __future__ import annotations

import json
import posixpath
import re
import socket

from django.conf import settings

from .validation import StackError

EDGE_STACK = "vigil-edge"
EDGE_NETWORK = "vigil-edge"
EDGE_WORKING_DIR = "/opt/vigil-edge"
EDGE_ADMIN_DIR = "/var/lib/vigil-edge"
EDGE_ADMIN_SOCKET = "/var/lib/vigil-edge/admin.sock"
EDGE_DATA_VOLUME = "vigil_edge_data"

#: Lowercase RFC1123 labels, at least two of them — no bare hostnames, no
#: underscores, no uppercase, no trailing dot. Caddy would fold the case and
#: ACME would not, and the two must agree from the start.
_HOSTNAME_RE = re.compile(r"^(?!-)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
                          r"(\.(?!-)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")


def validate_hostname(value: str) -> str:
    value = (value or "").strip()
    if value != value.lower():
        raise StackError(f"hostname {value!r} must be lowercase")
    if len(value) > 253 or not _HOSTNAME_RE.match(value):
        raise StackError(
            f"{value!r} is not a fully-qualified domain name — like app.example.com, "
            "lowercase, letters/digits/hyphens only")
    return value


def validate_prefix(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    if not value.startswith("/") or ".." in value.split("/"):
        raise StackError(f"path prefix {value!r} must start with / and not climb")
    return posixpath.normpath(value).rstrip("/") or "/"


def caddy_image() -> str:
    return (getattr(settings, "VIGIL_EDGE_CADDY_IMAGE", "") or "").strip() or "caddy:2@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7"


def acme_email() -> str:
    return (getattr(settings, "VIGIL_EDGE_ACME_EMAIL", "") or "").strip()


def _caddy_command() -> str:
    """Start Caddy with its admin API on the unix socket from the first second.

    The image's own Caddyfile puts the admin API on TCP inside the container,
    where the agent cannot reach it, so no config could ever be loaded.
    ``--resume`` prefers the config Caddy autosaved after the last ``/load``,
    so a restart keeps the routes; the seed file only matters on first start.
    A socket left by a killed container is removed first.
    """
    seed = json.dumps({"admin": {"listen": f"unix/{EDGE_ADMIN_SOCKET}"}})
    script = (f"rm -f {EDGE_ADMIN_SOCKET} && printf '%s' '{seed}' > /config/vigil-seed.json"
              " && exec caddy run --resume --config /config/vigil-seed.json")
    return json.dumps(["sh", "-c", script])


def edge_compose_yaml() -> str:
    """The Vigil-owned edge stack: Caddy with 80/443 (plus QUIC) published,
    its certs on a named volume, and its admin socket on a host path the
    agent can reach. No user input ever enters this text."""
    return (
        "services:\n"
        "  caddy:\n"
        f"    image: {caddy_image()}\n"
        f"    command: {_caddy_command()}\n"
        "    restart: unless-stopped\n"
        "    ports: [\"80:80\", \"443:443\", \"443:443/udp\"]\n"
        "    volumes:\n"
        f"      - {EDGE_DATA_VOLUME}:/data\n"
        "      - vigil_edge_config:/config\n"
        f"      - {EDGE_ADMIN_DIR}:{EDGE_ADMIN_DIR}\n"
        "    networks: [vigil-edge]\n"
        "volumes:\n"
        f"  {EDGE_DATA_VOLUME}: {{}}\n"
        "  vigil_edge_config: {}\n"
        "networks:\n"
        "  vigil-edge:\n"
        "    name: vigil-edge\n"
    )


def dial_for(domain) -> str:
    """How the rendered config reaches the service: the project-prefixed
    alias the agent pins on the vigil-edge network, so it resolves whatever
    the engine's own default aliasing happens to be."""
    return f"{domain.stack.name}-{domain.service}:{domain.port}"


def alias_for(domain) -> str:
    return f"{domain.stack.name}-{domain.service}"


def route_for(domain) -> dict:
    return {"hostname": domain.hostname, "path_prefix": domain.path_prefix or "",
            "https": bool(domain.https), "redirect_http": bool(domain.redirect_http),
            "dial": dial_for(domain)}


def _path_match(prefix: str) -> list[str]:
    return [prefix, prefix + "/*"] if prefix else ["/*"]


def render_caddy_config(routes) -> dict:
    """The full Caddy JSON config for one host's routes.

    HTTPS routes share one server on :443 (automatic HTTPS comes free per
    hostname); plain-HTTP routes and any http→https redirects share :80. With
    no routes both servers are simply absent — Caddy holds nothing open.
    """
    https_routes, redirect_routes, plain_routes = [], [], []
    # Caddy tries routes in order and the proxy ends the chain at the first
    # match, so on one host the longest path prefix goes first.
    for r in sorted(routes, key=lambda r: (r["hostname"], -len(r["path_prefix"]),
                                           r["path_prefix"], r["dial"])):
        # A route's match is a list of matcher sets (any one may match).
        route = {"match": [{"host": [r["hostname"]], "path": _path_match(r["path_prefix"])}],
                 "handle": [{"handler": "reverse_proxy",
                             "upstreams": [{"dial": r["dial"]}]}]}
        if r["https"]:
            https_routes.append(route)
            if r["redirect_http"]:
                redirect_routes.append({
                    "match": [{"host": [r["hostname"]]}],
                    "handle": [{"handler": "static_response", "status_code": 308,
                                "headers": {"Location": [
                                    "https://{http.request.host}{http.request.uri}"]}}]})
        else:
            plain_routes.append(route)
    servers = {}
    if redirect_routes or plain_routes:
        servers["vigil-http"] = {"listen": [":80"], "routes": redirect_routes + plain_routes}
    if https_routes:
        servers["vigil-https"] = {"listen": [":443"], "routes": https_routes}
    apps: dict = {"http": {"servers": servers}}
    if email := acme_email():
        # Caddy has no global ACME email: it belongs to an ACME issuer. A
        # policy with no subjects is the catch-all for automatic HTTPS.
        apps["tls"] = {"automation": {"policies": [
            {"issuers": [{"module": "acme", "email": email}]}]}}
    # admin.listen is one address (a string) in Caddy's schema, not a list.
    return {"admin": {"listen": f"unix/{EDGE_ADMIN_SOCKET}"},
            "apps": apps}


def edge_services(domains) -> list[dict]:
    """The agent-side ``services`` parameter: one entry per routed compose
    service (a service with several hostnames appears once)."""
    seen: dict[tuple[str, str], dict] = {}
    for d in domains:
        key = (d.stack.name, d.service)
        if key not in seen:
            seen[key] = {"project": d.stack.name, "service": d.service,
                         "alias": alias_for(d), "working_dir": d.stack.working_dir,
                         "compose_file": d.stack.compose_file}
    return list(seen.values())


def dns_hint(host, hostname: str) -> str:
    ip = getattr(host, "ip_address", "") or ""
    return (f"point an A record for {hostname} at {ip}" if ip
            else f"point an A record for {hostname} at this host's public IP")


def resolve_ips(hostname: str) -> set[str]:
    try:
        return {info[4][0] for info in socket.getaddrinfo(hostname, None)}
    except OSError:
        return set()


def _latest_edge_task(host):
    """The newest task on this host that carried an edge_apply step, or None."""
    from apps.tasks.models import Task

    for task in Task.objects.filter(host=host).order_by("-created_at")[:30]:
        steps = (task.params or {}).get("steps") or []
        if any(isinstance(s, dict) and s.get("action") == "edge_apply" for s in steps) \
                or task.action == "edge_apply":
            return task
    return None


def edge_step_ids(task) -> set[str] | None:
    """Ids of the task's edge_apply steps; None for a bare edge_apply task
    whose step reports carry no ids to filter on."""
    if task.action != "_script":
        return None
    return {s.get("id") for s in (task.params or {}).get("steps") or []
            if isinstance(s, dict) and s.get("action") == "edge_apply"}


def edge_cert_names(host) -> set[str]:
    """Certificates Caddy reported as issued: the newest edge_apply result on
    this host that completed. Empty when nothing has loaded yet."""
    task = _latest_edge_task(host)
    if task is None or task.state != task.State.COMPLETED:
        return set()
    ids = edge_step_ids(task)
    names: set[str] = set()
    for step in (task.result_data or {}).get("steps") or []:
        if ids is not None and step.get("id") not in ids:
            continue
        raw = (step.get("result") or {}).get("certificate_names")
        if isinstance(raw, str):
            names |= {n for n in raw.split(",") if n}
    return names


def edge_last_error(host) -> str:
    """What the newest edge_apply task on this host failed with, if it did."""
    from apps.tasks.models import Task

    task = _latest_edge_task(host)
    if task is not None and task.state == Task.State.FAILED:
        return (task.result_output or "the last edge load failed")[:500]
    return ""
