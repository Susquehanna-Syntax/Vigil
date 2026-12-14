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

DNS-01 (dom.2) needs a provider token, and a loaded Caddy config is plain
JSON — anything in it is readable through the admin socket. So the token
never enters the config: the rendered issuer names an environment variable
(``{env.VIGIL_DNS_CLOUDFLARE_…}``), the token rides to the host only inside
the signed ``edge_apply`` task, and the agent writes it into a 0600 env file
under ``/var/lib/vigil-edge`` (the edge's own host directory, bind-mounted
into the container). The edge compose passes that file with ``env_file``, so
the token reaches Caddy through the container's environment — on disk only
in a file readable by root, never in the config, a task result or a log.
"""

from __future__ import annotations

import json
import posixpath
import re
import socket
import uuid

from django.conf import settings

from .validation import EDGE_DNS_ENV, StackError

EDGE_STACK = "vigil-edge"
EDGE_NETWORK = "vigil-edge"
EDGE_WORKING_DIR = "/opt/vigil-edge"
#: How stack_deploy names the file it writes in the working directory — the
#: edge_apply ``edge`` param points the agent back at it to re-create the
#: container after an env-file change.
EDGE_COMPOSE_FILE = "compose.yaml"
EDGE_ADMIN_DIR = "/var/lib/vigil-edge"
EDGE_ADMIN_SOCKET = "/var/lib/vigil-edge/admin.sock"
EDGE_DATA_VOLUME = "vigil_edge_data"
#: EDGE_DNS_ENV (0600 env file with the DNS provider tokens, in the edge's
#: own directory, referenced by the compose) is imported above — the one
#: outside-stack env_file the validator carves out (see the module
#: docstring). Never anything else.

#: DNS providers the Vigil edge image is built with (edge/Dockerfile) and the
#: credential model offers; ``VIGIL_EDGE_CADDY_DNS_PROVIDERS`` lets an operator
#: on an older image see "needs edge image with <provider>" instead of a
#: renewal that would silently fail.
DNS_PROVIDERS = ("cloudflare", "route53", "digitalocean", "hetzner")

#: Security-header presets a route can toggle (dom.2): the model stores the
#: short key, Caddy gets the real header.
HEADER_PRESETS = (
    ("hsts", "Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("frame", "X-Frame-Options", "DENY"),
    ("nosniff", "X-Content-Type-Options", "nosniff"),
    ("referrer", "Referrer-Policy", "strict-origin-when-cross-origin"),
    ("permissions", "Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
)
HEADER_KEYS = tuple(key for key, _, _ in HEADER_PRESETS)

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


def dns_image_providers() -> list[str]:
    """Providers the configured edge image was built with. Empty by default:
    the stock caddy:2 image has no DNS modules, so a DNS-01 route says
    "needs edge image with <provider>" until an operator points
    VIGIL_EDGE_CADDY_IMAGE at a build from edge/Dockerfile and lists them."""
    return [p.strip() for p in
            (getattr(settings, "VIGIL_EDGE_CADDY_DNS_PROVIDERS", None) or [])
            if p.strip()]


def image_has_dns_provider(provider: str) -> bool:
    return provider in dns_image_providers()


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
        # The DNS-01 tokens (dom.2) arrive here, in the 0600 file the agent
        # keeps current — not through the config loaded on the socket.
        # ``required: false``: the file appears with the first dns01 route.
        "    env_file:\n"
        f"      - path: {EDGE_DNS_ENV}\n"
        "        required: false\n"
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
    route = {"hostname": domain.hostname, "path_prefix": domain.path_prefix or "",
             "https": bool(domain.https), "redirect_http": bool(domain.redirect_http),
             "dial": dial_for(domain)}
    # dom.2 keys stay absent at their default, so a dom.1 route dict and a
    # dom.2 row with plain settings render the same bytes.
    if domain.tls_mode != "http01":
        route["tls_mode"] = domain.tls_mode
    if domain.wildcard:
        route["wildcard"] = True
    if domain.dns_credential_id:
        route["dns_provider"] = domain.dns_credential.provider
        route["dns_credential_id"] = str(domain.dns_credential_id)
    if domain.basic_auth_users:
        route["basic_auth"] = domain.basic_auth_users
    if domain.ip_allowlist:
        route["ip_allowlist"] = domain.ip_allowlist
    if domain.headers:
        route["headers"] = domain.headers
    if domain.max_body_bytes:
        route["max_body_bytes"] = int(domain.max_body_bytes)
    return route


def _path_match(prefix: str) -> list[str]:
    return [prefix, prefix + "/*"] if prefix else ["/*"]


def _host_of(route: dict) -> str:
    return f"*.{route['hostname']}" if route.get("wildcard") else route["hostname"]


def _route_handle(route: dict) -> list[dict]:
    """The handle chain for one proxied route: authentication gates the
    route, then the response headers, then the body-size wall, then the
    proxy itself."""
    handle = []
    if route.get("basic_auth"):
        # Caddy verifies a bcrypt hash given in modular crypt form ($2b$…).
        handle.append({"handler": "authentication", "providers": {"http_basic": {
            "accounts": [{"username": u["username"], "password": u["hash"]}
                         for u in route["basic_auth"]]}}})
    if headers := route.get("headers"):
        set_h = {header: [value] for key, header, value in HEADER_PRESETS if headers.get(key)}
        if set_h:
            handle.append({"handler": "headers", "response": {"set": set_h}})
    if route.get("max_body_bytes"):
        handle.append({"handler": "request_body", "max_size": int(route["max_body_bytes"])})
    handle.append({"handler": "reverse_proxy", "upstreams": [{"dial": route["dial"]}]})
    return handle


def dns_env_var(provider: str, credential_id) -> str:
    """The env name one provider credential's token lives under in dns.env.
    Derived from the credential id, so two rows never share one variable."""
    return f"VIGIL_DNS_{provider.upper()}_{uuid.UUID(str(credential_id)).hex.upper()}"


def dns_env_entries(domains) -> dict[str, str]:
    """The plaintext env map for the agent's 0600 dns.env — the one place the
    decrypted tokens are assembled, and only ever to be JSON-packed into the
    signed ``edge_apply`` for a host that advertises ``edge_dns``.

    route53 fills the standard AWS variables because its library reads those;
    that also means one host cannot use two route53 credentials (the views
    refuse it), while every other provider gets its own per-credential name.
    """
    entries: dict[str, str] = {}
    for d in domains:
        cred = d.dns_credential
        if cred is None or d.tls_mode != "dns01":
            continue
        if cred.provider == "route53":
            entries["AWS_ACCESS_KEY_ID"] = cred.access_key_id
            entries["AWS_SECRET_ACCESS_KEY"] = cred.secret_access_key
            if cred.region:
                entries["AWS_REGION"] = cred.region
        else:
            entries[dns_env_var(cred.provider, cred.id)] = cred.token
    return entries


#: The credential field each DNS provider module reads (libdns/<provider>).
#: route53 takes none: it reads the standard AWS_* environment variables.
_DNS_TOKEN_FIELD = {"cloudflare": "api_token", "digitalocean": "auth_token",
                    "hetzner": "api_token"}


def _issuer_for(route: dict) -> dict | None:
    """The certificate issuer for one HTTPS route, or None for Caddy's
    default (ACME over HTTP-01). A DNS token is referenced by env-var name
    only, so it never appears in the loaded config."""
    mode = route.get("tls_mode") or "http01"
    if mode == "internal":
        return {"module": "internal"}
    if mode != "dns01":
        return None
    provider = route["dns_provider"]
    dns: dict = {"name": provider}
    if field := _DNS_TOKEN_FIELD.get(provider):
        dns[field] = f"{{env.{dns_env_var(provider, route['dns_credential_id'])}}}"
    issuer: dict = {"module": "acme", "challenges": {"dns": {"provider": dns}}}
    if email := acme_email():
        issuer["email"] = email
    return issuer


def _path_and_host(route: dict) -> dict:
    return {"host": [_host_of(route)], "path": _path_match(route["path_prefix"])}


def render_caddy_config(routes) -> dict:
    """The full Caddy JSON config for one host's routes.

    HTTPS routes share one server on :443 (automatic HTTPS comes free per
    hostname); plain-HTTP routes and any http→https redirects share :80. With
    no routes both servers are simply absent — Caddy holds nothing open.

    A route's ``match`` is a list of matcher sets. An IP allowlist is a deny route written
    just before the route it guards: same host and path, ``not`` the allowed
    ranges, answered 403. Per-route options wrap the proxy handler. Routes
    issued by DNS-01 or the internal CA get a TLS automation policy for
    their subject; a catch-all ACME policy carries the account email.
    """
    https_routes, redirect_routes, plain_routes = [], [], []
    policies: list[dict] = []
    # Caddy tries routes in order and the proxy ends the chain at the first
    # match: exact names before wildcards (*.example.com also matches
    # sub.example.com), and on one host the longest path prefix first.
    for r in sorted(routes, key=lambda r: (bool(r.get("wildcard")), r["hostname"],
                                           -len(r["path_prefix"]), r["path_prefix"],
                                           r["dial"])):
        host = _host_of(r)
        target = https_routes if r["https"] else plain_routes
        allow = list(dict.fromkeys(str(c) for c in (r.get("ip_allowlist") or [])))
        if allow:
            target.append({
                "match": [{**_path_and_host(r), "not": [{"remote_ip": {"ranges": allow}}]}],
                "handle": [{"handler": "static_response", "status_code": 403,
                            "body": "forbidden"}],
                "terminal": True})
        target.append({"match": [_path_and_host(r)], "handle": _route_handle(r)})
        if not r["https"]:
            continue
        issuer = _issuer_for(r)
        if issuer is not None and not any(host in p["subjects"] for p in policies):
            policies.append({"subjects": [host], "issuers": [issuer]})
        if r["redirect_http"]:
            redirect_routes.append({
                "match": [{"host": [host]}],
                "handle": [{"handler": "static_response", "status_code": 308,
                            "headers": {"Location": [
                                "https://{http.request.host}{http.request.uri}"]}}]})
    servers = {}
    if redirect_routes or plain_routes:
        servers["vigil-http"] = {"listen": [":80"], "routes": redirect_routes + plain_routes}
    if https_routes:
        servers["vigil-https"] = {"listen": [":443"], "routes": https_routes}
    apps: dict = {"http": {"servers": servers}}
    if email := acme_email():
        # Caddy has no global ACME email: it belongs to an ACME issuer. A
        # policy with no subjects is the catch-all for automatic HTTPS.
        policies.append({"issuers": [{"module": "acme", "email": email}]})
    if policies:
        apps["tls"] = {"automation": {"policies": policies}}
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
