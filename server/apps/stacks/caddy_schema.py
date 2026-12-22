"""A strict check of the Caddy JSON Vigil renders, for the tests.

Caddy loads its config with unknown fields refused, so a key Caddy does not
have fails the whole /load, and every route with it. Nothing in the suite
runs a real Caddy, so this walks a rendered config against the field names
in Caddy's own Go structs (caddyserver/caddy: modules/caddyhttp/app.go,
routes.go, server.go, staticresp.go, headers/headers.go,
requestbody/requestbody.go, caddyauth/, ip_matchers.go; modules/caddytls/
tls.go, automation.go, acmeissuer.go; caddy-dns/* and libdns/* providers).
Only the subset Vigil uses is listed: a key outside it is a test failure
until someone checks it against Caddy and adds it here.
"""

from __future__ import annotations

TOP = {"admin", "apps"}
ADMIN = {"listen", "disabled", "enforce_origin", "origins"}
APPS = {"http", "tls"}
HTTP_APP = {"http_port", "https_port", "grace_period", "shutdown_delay", "servers"}
SERVER = {"listen", "routes", "automatic_https"}
ROUTE = {"group", "match", "handle", "terminal"}
MATCHERS = {"host", "path", "remote_ip", "not"}
REMOTE_IP = {"ranges", "forwarded"}
HANDLERS = {
    "reverse_proxy": {"handler", "upstreams"},
    "static_response": {"handler", "status_code", "headers", "body", "close", "abort"},
    "headers": {"handler", "request", "response"},
    "request_body": {"handler", "max_size"},
    "authentication": {"handler", "providers"},
}
UPSTREAM = {"dial"}
RESP_HEADER_OPS = {"add", "set", "delete", "replace", "require", "deferred"}
HTTP_BASIC = {"accounts", "hash", "realm"}
ACCOUNT = {"username", "password"}
TLS_APP = {"automation", "certificates"}
AUTOMATION = {"policies", "on_demand"}
POLICY = {"subjects", "issuers"}
ISSUERS = {
    "acme": {"module", "ca", "email", "challenges"},
    "internal": {"module", "ca", "lifetime"},
}
CHALLENGES = {"http", "tls-alpn", "dns"}
DNS_CHALLENGE = {"provider", "ttl", "propagation_delay", "propagation_timeout", "resolvers"}
DNS_PROVIDERS = {
    "cloudflare": {"name", "api_token", "zone_token"},
    "digitalocean": {"name", "auth_token"},
    "hetzner": {"name", "api_token"},
    "route53": {"name", "region", "profile", "access_key_id", "secret_access_key",
                "session_token", "hosted_zone_id"},
}


def _keys(out: list[str], obj, allowed, where: str) -> bool:
    if not isinstance(obj, dict):
        out.append(f"{where}: expected an object, got {type(obj).__name__}")
        return False
    for k in set(obj) - allowed:
        out.append(f"{where}: Caddy has no field {k!r}")
    return True


def _matcher_sets(out: list[str], sets, where: str) -> None:
    if not isinstance(sets, list):
        out.append(f"{where}: must be a list of matcher sets, got {type(sets).__name__}")
        return
    for i, ms in enumerate(sets):
        w = f"{where}[{i}]"
        if not _keys(out, ms, MATCHERS, w):
            continue
        for k in ("host", "path"):
            if k in ms and not (isinstance(ms[k], list)
                                and all(isinstance(x, str) for x in ms[k])):
                out.append(f"{w}.{k}: must be a list of strings")
        if ("remote_ip" in ms and _keys(out, ms["remote_ip"], REMOTE_IP, f"{w}.remote_ip")
                and not isinstance(ms["remote_ip"].get("ranges"), list)):
            out.append(f"{w}.remote_ip.ranges: must be a list")
        if "not" in ms:
            _matcher_sets(out, ms["not"], f"{w}.not")


def _reverse_proxy_handler(out: list[str], h: dict, where: str) -> None:
    for j, u in enumerate(h.get("upstreams") or []):
        _keys(out, u, UPSTREAM, f"{where}.upstreams[{j}]")


def _headers_handler(out: list[str], h: dict, where: str) -> None:
    if "response" in h:
        _keys(out, h["response"], RESP_HEADER_OPS, f"{where}.response")


def _authentication_handler(out: list[str], h: dict, where: str) -> None:
    providers = h.get("providers")
    if _keys(out, providers, {"http_basic"}, f"{where}.providers") and "http_basic" in providers:
        basic = providers["http_basic"]
        if _keys(out, basic, HTTP_BASIC, f"{where}.providers.http_basic"):
            for j, acct in enumerate(basic.get("accounts") or []):
                _keys(out, acct, ACCOUNT, f"{where}.providers.http_basic.accounts[{j}]")
                pw = str((acct or {}).get("password") or "")
                if not pw.startswith("$2"):
                    out.append(f"{where}: account {j} password is not a bcrypt hash")


def _request_body_handler(out: list[str], h: dict, where: str) -> None:
    if not isinstance(h.get("max_size"), int):
        out.append(f"{where}.max_size: must be an integer")


_HANDLER_CHECKERS = {
    "reverse_proxy": _reverse_proxy_handler,
    "headers": _headers_handler,
    "authentication": _authentication_handler,
    "request_body": _request_body_handler,
}


def _handler(out: list[str], h, where: str) -> None:
    kind = h.get("handler") if isinstance(h, dict) else None
    if kind not in HANDLERS:
        out.append(f"{where}: unknown handler {kind!r}")
        return
    _keys(out, h, HANDLERS[kind], where)
    checker = _HANDLER_CHECKERS.get(kind)
    if checker is not None:
        checker(out, h, where)


def _dns_challenge(out: list[str], dns, where: str) -> None:
    if not _keys(out, dns, DNS_CHALLENGE, where):
        return
    prov = dns.get("provider") or {}
    name = prov.get("name") if isinstance(prov, dict) else None
    if name not in DNS_PROVIDERS:
        out.append(f"{where}.provider: unknown provider {name!r}")
    else:
        _keys(out, prov, DNS_PROVIDERS[name], f"{where}.provider")


def _issuer(out: list[str], iss, where: str) -> None:
    mod = iss.get("module") if isinstance(iss, dict) else None
    if mod not in ISSUERS:
        out.append(f"{where}: unknown issuer module {mod!r}")
        return
    _keys(out, iss, ISSUERS[mod], where)
    ch = iss.get("challenges")
    if ch is None:
        return
    if _keys(out, ch, CHALLENGES, f"{where}.challenges") and "dns" in ch:
        _dns_challenge(out, ch["dns"], f"{where}.challenges.dns")


def _http_config(out: list[str], http) -> None:
    if not _keys(out, http, HTTP_APP, "apps.http"):
        return
    for sname, server in (http.get("servers") or {}).items():
        w = f"apps.http.servers.{sname}"
        if not _keys(out, server, SERVER, w):
            continue
        for i, route in enumerate(server.get("routes") or []):
            rw = f"{w}.routes[{i}]"
            if not _keys(out, route, ROUTE, rw):
                continue
            if "match" in route:
                _matcher_sets(out, route["match"], f"{rw}.match")
            for j, h in enumerate(route.get("handle") or []):
                _handler(out, h, f"{rw}.handle[{j}]")


def _tls_config(out: list[str], tls) -> None:
    if not _keys(out, tls, TLS_APP, "apps.tls"):
        return
    auto = tls.get("automation")
    if auto is not None and _keys(out, auto, AUTOMATION, "apps.tls.automation"):
        pols = auto.get("policies")
        if not isinstance(pols, list):
            out.append("apps.tls.automation.policies: must be a list")
        else:
            for i, pol in enumerate(pols):
                pw = f"apps.tls.automation.policies[{i}]"
                if not _keys(out, pol, POLICY, pw):
                    continue
                for j, iss in enumerate(pol.get("issuers") or []):
                    _issuer(out, iss, f"{pw}.issuers[{j}]")


def problems(cfg) -> list[str]:
    """Every place *cfg* departs from Caddy's schema; empty when it loads."""
    out: list[str] = []
    if not _keys(out, cfg, TOP, "config"):
        return out
    _keys(out, cfg.get("admin", {}), ADMIN, "admin")
    apps = cfg.get("apps", {})
    if not _keys(out, apps, APPS, "apps"):
        return out
    http = apps.get("http")
    if http is not None:
        _http_config(out, http)
    tls = apps.get("tls")
    if tls is not None:
        _tls_config(out, tls)
    return out
