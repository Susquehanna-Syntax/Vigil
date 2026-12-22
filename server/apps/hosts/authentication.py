"""Who an agent request comes from, and how far to trust it.

An agent has two ways to say who it is:

- its **bearer token**, which every relay and proxy on the path can read and use;
- a **signature** made with a key that never leaves its machine (issue #66),
  which they can pass on but not make.

A signature that is present must verify. What a token *alone* may still do is
the operator's choice, ``VIGIL_AGENT_LEGACY_BEARER``:

- ``all``: everything, as before agents had keys. The 2027.1 default.
- ``unkeyed``: everything, but only for a host with no key on file. A host that
  has one must sign, so a copied token is worth nothing for it.
- ``checkin``: a host with no key may only check in, and gets only the agent
  upgrade back.
- ``off``: nothing. A new agent signs from its first request, so it still enrols.

An agent whose key the server has confirmed sends no token at all: it names
itself with ``Vigil-Agent-Id``, the SHA-256 of its token, and signs.
"""

import re

from django.conf import settings
from rest_framework.response import Response

from .agent_signature import (HEADER_META, REASON_NO_KEY, REASON_UNKNOWN_KID, verify_request,
                              verify_signature)
from .models import Host

#: Names the host when no token is sent. Not ``X-Vigil-*``: relays drop those.
AGENT_ID_META = "HTTP_VIGIL_AGENT_ID"
_FINGERPRINT = re.compile(r"[0-9a-f]{64}")

LEGACY_BEARER_MODES = ("all", "unkeyed", "checkin", "off")

UNSIGNED_ERROR = "Signed agent request required"
TOKEN_REQUIRED = "Agent token required"
UNKNOWN_AGENT = "Invalid agent token"


def _sent_token(authorization: str) -> bool:
    return authorization.startswith("Bearer ")


def _falls_back_to_token(reason: str, authorization: str) -> bool:
    """Whether a signature that could not be checked counts as none, leaving the
    token to decide, rather than as a refusal. Never without a token: an agent id
    is not a secret.

    A key the server does not know is such a case only while a token alone is
    good for everything: anyone could then leave the signature out, so refusing
    it would lock out an agent that lost its key (a container re-created without
    its data) and stop nobody else.
    """
    return _sent_token(authorization) and (
        reason == REASON_NO_KEY
        or (reason == REASON_UNKNOWN_KID and settings.VIGIL_AGENT_LEGACY_BEARER == "all"))


def _find_host(authorization: str, agent_id: str, signed: bool) -> tuple[Host | None, str]:
    """``(host, "")`` or ``(None, error)`` for the headers a request named
    itself with. An id is only worth looking up when a signature backs it."""
    if _sent_token(authorization):
        host = Host.objects.by_token(authorization[7:].strip()).first()
    elif signed and _FINGERPRINT.fullmatch(agent_id):
        host = Host.objects.by_fingerprint(agent_id).exclude(agent_pubkey="").first()
    else:
        return None, TOKEN_REQUIRED
    return (host, "") if host is not None else (None, UNKNOWN_AGENT)


def _token_alone(host, *, checkin: bool, tried_to_sign: bool) -> str:
    """What a request with no usable signature may do: "full", "limited" (a
    check-in that gets only the agent upgrade) or "" for nothing."""
    mode = settings.VIGIL_AGENT_LEGACY_BEARER
    if mode == "all":
        return "full"
    if host.agent_pubkey:
        return ""
    if mode == "unkeyed":
        return "full"
    # With "off", a check-in from an agent that has a key we no longer hold is
    # still told so; otherwise a revoked host could never offer a new one.
    if checkin and (mode == "checkin" or tried_to_sign):
        return "limited"
    return ""


def _refusal(error: str, agent_id: str) -> Response:
    """A 401. With *agent_id*, the SHA-256 an agent named itself by, it also says
    which key the server holds for that agent."""
    from .agent_keys import refusal_statement

    told = refusal_statement(agent_id) if _FINGERPRINT.fullmatch(agent_id) else {}
    return Response({"error": error, **told}, status=401)


def authenticate_agent(request, allow_unapproved: bool = False,
                       allow_late: bool = False, checkin: bool = False):
    """The host behind an agent request: ``(Host, None)`` or
    ``(None, error Response)``.

    Only an approved host passes unless *allow_unapproved*. Registering is open
    by design, so a token alone proves nothing until an admin approves the host:
    without this, a host nobody approved could fetch registry credentials and
    use every other agent endpoint. Check-in is the one caller that opts out,
    since a pending host has to check in to reach the enrolment queue.

    Verification reads the raw body, so this must run before anything parses
    ``request.data``. *allow_late* accepts a signature older than its window;
    only a relay's replayed check-in asks for that. *checkin* is passed by the
    check-in view alone: a host with no key on file is checked there against the
    key its body brings, and a token may be enough there when it is not
    elsewhere.

    Sets on the request:

    - ``vigil_signed_kid``: the id of the key that signed it, "" for none;
    - ``vigil_limited``: the caller may hand out the agent upgrade and nothing
      else. Only ever True for *checkin*.
    """
    request.vigil_signed_kid = ""
    request.vigil_limited = False
    tried_to_sign = request.META.get(HEADER_META) is not None
    authorization = request.META.get("HTTP_AUTHORIZATION", "")
    agent_id = request.META.get(AGENT_ID_META, "")
    host, error = _find_host(authorization, agent_id, tried_to_sign)
    if host is None:
        return None, _refusal(error, agent_id if checkin and error == UNKNOWN_AGENT else "")

    if tried_to_sign:
        ok, detail = verify_request(request, host, allow_late=allow_late, may_enrol=checkin)
        if ok:
            request.vigil_signed_kid = detail
        elif not _falls_back_to_token(detail, authorization):
            return None, _refusal(detail, agent_id if checkin and detail == REASON_UNKNOWN_KID else "")

    if not request.vigil_signed_kid:
        allowed = _token_alone(host, checkin=checkin, tried_to_sign=tried_to_sign)
        if not allowed:
            return None, Response({"error": UNSIGNED_ERROR, "upgrade": "update the agent"},
                                  status=401)
        request.vigil_limited = allowed == "limited"

    if not allow_unapproved and host.status in (Host.Status.PENDING, Host.Status.REJECTED):
        return None, Response({"error": "This host has not been approved"}, status=403)
    return host, None


def authenticate_agent_socket(headers: dict, path_with_query: str) -> Host | None:
    """The approved host opening a session WebSocket, under the same rules as
    :func:`authenticate_agent`, or None. *headers* are ASGI's: lower-case bytes."""
    def header(name: bytes) -> str:
        return headers.get(name, b"").decode("latin-1")

    signature = header(b"vigil-agent-signature")
    authorization = header(b"authorization")
    host, _ = _find_host(authorization, header(b"vigil-agent-id"), bool(signature))
    if host is None or host.status in (Host.Status.PENDING, Host.Status.REJECTED):
        return None
    if signature:
        ok, reason = (verify_signature(signature, host.agent_pubkey, host.agent_key_id,
                                       "GET", path_with_query, b"")
                      if host.agent_pubkey else (False, REASON_NO_KEY))
        if ok:
            return host
        if not _falls_back_to_token(reason, authorization):
            return None
    return host if _token_alone(host, checkin=False, tried_to_sign=bool(signature)) else None
