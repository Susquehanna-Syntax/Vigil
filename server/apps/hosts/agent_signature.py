"""Verification of an agent's signed request (issue #66).

A bearer token never rotates and every relay on the path holds it, so the token
alone lets anyone on that path act as the host. Each agent therefore also signs
its requests with its own Ed25519 key; the private half stays on the host, and
relays can forward a signature but cannot make one.

Header:  Vigil-Agent-Signature: v1 kid="<key id>" ts="<unix s>" nonce="<32 hex>" sig="<b64>"

Signed bytes (UTF-8, LF-separated, no trailing newline):

    VIGIL-AGENT-SIG-v1
    <METHOD>
    <path with query, exactly as received>
    <hex SHA-256 of the raw body>
    <ts>
    <nonce>

The format is pinned by a conformance vector shared with the agent
(``test_fixtures/agent_sig_v1.json`` and ``agent/tests/fixtures/``). This key is
the agent's; the server's task-signing key in ``vigil/signing.py`` is separate.
"""

import base64
import binascii
import hashlib
import json
import re
import time

from django.core.cache import cache
from django.http.request import RawPostDataException
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from .models import agent_key_id, parse_agent_pubkey

# Not X-Vigil-*: relays and apps/relays/link.py drop that prefix.
HEADER_NAME = "Vigil-Agent-Signature"
HEADER_META = "HTTP_VIGIL_AGENT_SIGNATURE"

SIGNATURE_WINDOW_SECONDS = 300
# Longer than the window: a nonce only needs remembering while its timestamp
# could still pass.
NONCE_TTL_SECONDS = 600

# Stable reason strings (tests and 66.4 use them).
REASON_MALFORMED = "malformed signature"
REASON_UNKNOWN_KID = "unknown key id"
REASON_NO_KEY = "agent key not registered"
REASON_WINDOW = "timestamp outside window"
REASON_REPLAY = "nonce replayed"
REASON_BAD_SIG = "bad signature"

_FIELD_RE = re.compile(r'([A-Za-z]+)="([^"]*)"')
_FIELD_SHAPES = {
    "kid": re.compile(r"[0-9a-f]{16}"),
    "ts": re.compile(r"[0-9]{1,12}"),
    "nonce": re.compile(r"[0-9a-f]{32}"),
    "sig": re.compile(r"[A-Za-z0-9+/]{86}=="),  # 64 bytes, standard base64
}


def canonical_bytes(method: str, path_with_query: str, body: bytes, ts: str, nonce: str) -> bytes:
    """The exact bytes an agent signs."""
    return "\n".join((
        "VIGIL-AGENT-SIG-v1",
        method.upper(),
        path_with_query,
        hashlib.sha256(body or b"").hexdigest(),
        ts,
        nonce,
    )).encode("utf-8")


def canonical_string(method: str, path_with_query: str, body: bytes, ts: str, nonce: str) -> str:
    return canonical_bytes(method, path_with_query, body, ts, nonce).decode("utf-8")


def sign(signing_key, method: str, path_with_query: str, body: bytes, ts: str, nonce: str) -> str:
    """Base64 signature for a request. For tests only: agent private keys never
    reach the server."""
    message = canonical_bytes(method, path_with_query, body, ts, nonce)
    return base64.b64encode(signing_key.sign(message).signature).decode("ascii")


def header_value(kid: str, ts: str, nonce: str, sig_b64: str) -> str:
    return f'v1 kid="{kid}" ts="{ts}" nonce="{nonce}" sig="{sig_b64}"'


def parse_header(value) -> dict | None:
    """``{"kid", "ts", "nonce", "sig"}`` from a header value, or None if it is
    malformed in any way: wrong version, a missing, repeated or unknown field,
    stray text, or a value of the wrong shape. Field names are case-insensitive
    and may come in any order."""
    if not isinstance(value, str):
        return None
    parts = value.strip().split(None, 1)
    if len(parts) != 2 or parts[0] != "v1":
        return None
    rest, fields, pos = parts[1], {}, 0
    for match in _FIELD_RE.finditer(rest):
        gap = rest[pos:match.start()]
        # Fields are separated by whitespace and nothing else.
        if gap.strip() or (pos and not gap):
            return None
        name = match.group(1).lower()
        if name not in _FIELD_SHAPES or name in fields:
            return None
        fields[name] = match.group(2)
        pos = match.end()
    if rest[pos:].strip() or set(fields) != set(_FIELD_SHAPES):
        return None
    for name, shape in _FIELD_SHAPES.items():
        if not shape.fullmatch(fields[name]):
            return None
    return fields


def _first_key(request, host):
    """The (key, id) a signed check-in brings for a host that has none yet, or
    None. A host enrolled before agents had keys is upgraded into exactly this:
    its agent signs from its first request, so the key can only be learned from
    the body it signed. The signature still has to verify against it."""
    if not host.agent_key_enrol_open:
        return None
    try:
        body = json.loads(request.body)
    except (RawPostDataException, ValueError, RecursionError):
        return None
    key = body.get("public_key") if isinstance(body, dict) else None
    if not parse_agent_pubkey(key):
        return None
    kid = agent_key_id(key)
    return None if kid in (host.agent_keys_revoked or []) else (key, kid)


def verify_request(request, host, allow_late: bool = False,
                   may_enrol: bool = False) -> tuple[bool, str]:
    """Check *request*'s agent signature against *host*'s registered key.

    Returns ``(True, key id)`` or ``(False, reason)``.

    *allow_late* is for a check-in a relay buffered while its uplink was down: it
    may be older than the window, never ahead of it, and all else still applies.

    *may_enrol* is for check-in, the one request that may register a host's
    first key (`agent_keys.update_from_checkin` stores it)."""
    pubkey, kid = host.agent_pubkey, host.agent_key_id
    if not pubkey:
        if parse_header(request.META.get(HEADER_META)) is None:
            return False, REASON_MALFORMED
        first = _first_key(request, host) if may_enrol else None
        if first is None:
            return False, REASON_NO_KEY
        pubkey, kid = first
    try:
        body = request.body
    except RawPostDataException:
        # The body was parsed before authentication ran: a caller bug, but
        # refuse rather than verify against the wrong bytes.
        return False, REASON_MALFORMED
    return verify_signature(request.META.get(HEADER_META), pubkey, kid, request.method,
                            request.get_full_path(), body, allow_late=allow_late)


def verify_signature(header, pubkey: str, kid: str, method: str, path_with_query: str,
                     body: bytes, *, allow_late: bool = False) -> tuple[bool, str]:
    """Check a signature header against one key: ``(True, key id)`` or
    ``(False, reason)``.

    The nonce is recorded only after the signature verifies, so a forged request
    cannot use up the nonce of a genuine one in flight."""
    fields = parse_header(header)
    if fields is None:
        return False, REASON_MALFORMED
    if fields["kid"] != kid:
        return False, REASON_UNKNOWN_KID
    age = time.time() - int(fields["ts"])
    if age < -SIGNATURE_WINDOW_SECONDS or (age > SIGNATURE_WINDOW_SECONDS and not allow_late):
        return False, REASON_WINDOW
    message = canonical_bytes(method, path_with_query, body, fields["ts"], fields["nonce"])
    try:
        VerifyKey(base64.b64decode(pubkey)).verify(
            message, base64.b64decode(fields["sig"]))
    except (BadSignatureError, binascii.Error, ValueError):
        return False, REASON_BAD_SIG
    # cache.add is atomic (SETNX on Redis): of two copies, only one passes.
    if not cache.add(f"agentnonce:{fields['kid']}:{fields['nonce']}", True,
                     timeout=NONCE_TTL_SECONDS):
        return False, REASON_REPLAY
    return True, kid
