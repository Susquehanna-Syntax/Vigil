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


def problems(cfg) -> list[str]:
    """Every place *cfg* departs from Caddy's schema; empty when it loads."""
    out: list[str] = []

    def keys(obj, allowed, where):
        if not isinstance(obj, dict):
            out.append(f"{where}: expected an object, got {type(obj).__name__}")
            return False
        for k in set(obj) - allowed:
            out.append(f"{where}: Caddy has no field {k!r}")
        return True

    def matcher_sets(sets, where):
        if not isinstance(sets, list):
            out.append(f"{where}: must be a list of matcher sets, got {type(sets).__name__}")
            return
        for i, ms in enumerate(sets):
            w = f"{where}[{i}]"
            if not keys(ms, MATCHERS, w):
                continue
            for k in ("host", "path"):
                if k in ms and not (isinstance(ms[k], list)
                                    and all(isinstance(x, str) for x in ms[k])):
                    out.append(f"{w}.{k}: must be a list of strings")
            if ("remote_ip" in ms and keys(ms["remote_ip"], REMOTE_IP, f"{w}.remote_ip")
                    and not isinstance(ms["remote_ip"].get("ranges"), list)):
                out.append(f"{w}.remote_ip.ranges: must be a list")
            if "not" in ms:
                matcher_sets(ms["not"], f"{w}.not")

    def handler(h, where):
        kind = h.get("handler") if isinstance(h, dict) else None
        if kind not in HANDLERS:
            out.append(f"{where}: unknown handler {kind!r}")
            return
        keys(h, HANDLERS[kind], where)
        if kind == "reverse_proxy":
            for j, u in enumerate(h.get("upstreams") or []):
                keys(u, UPSTREAM, f"{where}.upstreams[{j}]")
        elif kind == "headers" and "response" in h:
            keys(h["response"], RESP_HEADER_OPS, f"{where}.response")
        elif kind == "authentication":
            providers = h.get("providers")
            if keys(providers, {"http_basic"}, f"{where}.providers") and "http_basic" in providers:
                basic = providers["http_basic"]
                if keys(basic, HTTP_BASIC, f"{where}.providers.http_basic"):
                    for j, acct in enumerate(basic.get("accounts") or []):
                        keys(acct, ACCOUNT, f"{where}.providers.http_basic.accounts[{j}]")
                        pw = str((acct or {}).get("password") or "")
                        if not pw.startswith("$2"):
                            out.append(f"{where}: account {j} password is not a bcrypt hash")
        elif kind == "request_body" and not isinstance(h.get("max_size"), int):
            out.append(f"{where}.max_size: must be an integer")

    def issuer(iss, where):
        mod = iss.get("module") if isinstance(iss, dict) else None
        if mod not in ISSUERS:
            out.append(f"{where}: unknown issuer module {mod!r}")
            return
        keys(iss, ISSUERS[mod], where)
        ch = iss.get("challenges")
        if ch is None:
            return
        if keys(ch, CHALLENGES, f"{where}.challenges") and "dns" in ch:
            dns = ch["dns"]
            if keys(dns, DNS_CHALLENGE, f"{where}.challenges.dns"):
                prov = dns.get("provider") or {}
                name = prov.get("name") if isinstance(prov, dict) else None
                if name not in DNS_PROVIDERS:
                    out.append(f"{where}.challenges.dns.provider: unknown provider {name!r}")
                else:
                    keys(prov, DNS_PROVIDERS[name], f"{where}.challenges.dns.provider")

    if not keys(cfg, TOP, "config"):
        return out
    keys(cfg.get("admin", {}), ADMIN, "admin")
    apps = cfg.get("apps", {})
    if not keys(apps, APPS, "apps"):
        return out
    http = apps.get("http")
    if http is not None and keys(http, HTTP_APP, "apps.http"):
        for sname, server in (http.get("servers") or {}).items():
            w = f"apps.http.servers.{sname}"
            if not keys(server, SERVER, w):
                continue
            for i, route in enumerate(server.get("routes") or []):
                rw = f"{w}.routes[{i}]"
                if not keys(route, ROUTE, rw):
                    continue
                if "match" in route:
                    matcher_sets(route["match"], f"{rw}.match")
                for j, h in enumerate(route.get("handle") or []):
                    handler(h, f"{rw}.handle[{j}]")
    tls = apps.get("tls")
    if tls is not None and keys(tls, TLS_APP, "apps.tls"):
        auto = tls.get("automation")
        if auto is not None and keys(auto, AUTOMATION, "apps.tls.automation"):
            pols = auto.get("policies")
            if not isinstance(pols, list):
                out.append("apps.tls.automation.policies: must be a list")
            else:
                for i, pol in enumerate(pols):
                    pw = f"apps.tls.automation.policies[{i}]"
                    if not keys(pol, POLICY, pw):
                        continue
                    for j, iss in enumerate(pol.get("issuers") or []):
                        issuer(iss, f"{pw}.issuers[{j}]")
    return out
