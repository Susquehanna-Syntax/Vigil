"""Relay configuration from the environment."""

import json
import os
import re
from dataclasses import dataclass

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
HASH_RE = re.compile(r"^[0-9a-f]{64}$")

_TRUE = ("1", "true", "yes")
_DEFAULT_QUEUE_DIR = "/var/lib/vigil-relay/queue"


@dataclass(frozen=True)
class Config:
    tenants: dict[str, str]          # slug -> sha256 hex of that tenant's relay key
    port: int = 8443
    queue_dir: str = _DEFAULT_QUEUE_DIR
    tls_cert: str = ""
    tls_key: str = ""
    trust_proxy: bool = False
    max_body: int = 10 * 1024 * 1024
    #: The largest frame the dashboard's link may send. An agent binary comes
    #: back through it base64-encoded inside JSON (a third larger than the
    #: file), and 2026.17's Linux build no longer fit the old 2 x max_body:
    #: the relay closed the whole link on it, failing every request in flight
    #: with 503. Matches MAX_MSG_SIZE in the dashboard's apps/relays/link.py.
    link_max_msg: int = 128 * 1024 * 1024
    request_timeout: float = 60.0
    queue_max_bytes: int = 50 * 1024 * 1024
    queue_max_items: int = 10_000
    #: Ordinary agent requests in flight at once, and separately, bodies still
    #: being read. Health and the uplink hold no slot, so a full budget still
    #: answers a probe and keeps the operator's link working.
    max_requests: int = 2000
    #: How many ordinary requests, and how many unfinished bodies, one address
    #: (one IPv6 /64) may have at once. Check-ins are short, so this covers a
    #: large site behind one NAT address; raise it for a bigger one.
    max_per_ip: int = 256
    #: Wake long-polls: one per agent with remote sessions, held up to 25 s. A
    #: budget of their own, so they never take the slots check-ins need.
    max_polls: int = 4000
    #: Live session pipes, held for as long as the session they carry runs.
    max_pipes: int = 512
    #: How long a client may take to finish sending a request body. The read
    #: happens ahead of any slot, so a body that never arrives costs a socket and
    #: this deadline rather than a slot another agent needs.
    body_timeout: float = 30.0


def from_env(env=os.environ) -> Config:
    tenants = _tenants(env)

    queue_dir = env.get("RELAY_QUEUE_DIR", "").strip() or _DEFAULT_QUEUE_DIR
    return Config(
        tenants=tenants,
        port=_int(env, "RELAY_PORT", 8443),
        queue_dir=queue_dir,
        tls_cert=env.get("RELAY_TLS_CERT", "").strip(),
        tls_key=env.get("RELAY_TLS_KEY", "").strip(),
        trust_proxy=env.get("RELAY_TRUST_PROXY", "").strip().lower() in _TRUE,
        link_max_msg=_int(env, "RELAY_LINK_MAX_MSG", 128 * 1024 * 1024),
        request_timeout=_float(env, "RELAY_REQUEST_TIMEOUT", 60.0),
        max_requests=_int(env, "RELAY_MAX_REQUESTS", 2000),
        max_per_ip=_int(env, "RELAY_MAX_PER_IP", 256),
        max_polls=_int(env, "RELAY_MAX_POLLS", 4000),
        max_pipes=_int(env, "RELAY_MAX_PIPES", 512),
        body_timeout=_float(env, "RELAY_BODY_TIMEOUT", 30.0),
    )


def _tenants(env) -> dict[str, str]:
    raw = env.get("RELAY_TENANTS", "").strip()
    if raw:
        try:
            parsed = json.loads(raw)
        except ValueError:
            raise SystemExit("RELAY_TENANTS must be a JSON object of slug -> sha256 hex")
        if not isinstance(parsed, dict) or not parsed:
            raise SystemExit("RELAY_TENANTS must be a non-empty JSON object of slug -> sha256 hex")
    else:
        single = env.get("RELAY_KEY_SHA256", "").strip()
        if not single:
            raise SystemExit(
                "set RELAY_TENANTS (a JSON object of slug -> sha256 hex) "
                "or RELAY_KEY_SHA256 (one relay key hash)"
            )
        parsed = {"default": single}

    tenants: dict[str, str] = {}
    for slug, digest in parsed.items():
        if not isinstance(slug, str) or not SLUG_RE.match(slug):
            raise SystemExit(f"RELAY_TENANTS: invalid tenant slug {slug!r}")
        if not isinstance(digest, str) or not HASH_RE.match(digest.strip()):
            raise SystemExit(
                f"RELAY_TENANTS: tenant {slug!r} has an invalid key hash (want 64 lowercase hex chars)"
            )
        tenants[slug] = digest.strip()
    return tenants


def _int(env, name: str, default: int) -> int:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise SystemExit(f"{name} must be an integer, got {raw!r}")
    if value < _minimum(name):
        raise SystemExit(f"{name} must be at least {_minimum(name)}, got {raw!r}")
    return value


def _minimum(name: str) -> int:
    """A budget of zero would refuse every request, and a negative port is no
    port at all; anything else takes whatever number it is given."""
    return 1 if name.startswith("RELAY_MAX_") else 0


def _float(env, name: str, default: float) -> float:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        raise SystemExit(f"{name} must be a number, got {raw!r}")
    if value <= 0:
        raise SystemExit(f"{name} must be greater than zero, got {raw!r}")
    return value
