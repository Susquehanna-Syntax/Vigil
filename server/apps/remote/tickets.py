"""Who may ask for a live docker session, and what it takes to authorise one.

A ``docker`` session is not like a shell: there is no terminal to open, so the
agent needs nothing beyond being told it exists — every operation arrives later,
as an explicit request. What such a request *does* need, whenever it changes
state or reads a secret, is proof that Vigil's server asked just now: a
signature (``sign_docker_op``) over that one operation, made after the
operator's role was checked and their intent logged. A ticket minted when a page
opened would be good for eight hours and authorise anything; these signatures
are good for sixty seconds and one operation each.

The signed bytes are fixed by the protocol — ``agent/vigil_agent/docker_live.py``
re-derives them to verify — so they live here as one small function rather than
being implied by call order. The canonical form is the one task signatures use:
``json.dumps(..., sort_keys=True)`` with Python's default separators and
non-ASCII escaped (see ``docs/wire-protocol.md`` §4).
"""

import base64
import binascii
import json
import secrets
import time

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from vigil import pqsign
from vigil.signing import agent_fingerprint, get_public_key_b64, get_signing_key

TICKET_TTL_SECONDS = 60
TICKET_VERSION = 1
#: The kinds an agent may be handed. ``docker`` (dx.2) opens no local process:
#: it is a channel for requests, gated per request rather than per session.
KINDS = frozenset({"shell", "container", "rdp", "docker", "logtail", "files",
                   "rustdesk"})

#: What an ``auth`` block covers, and how far from now it may be to still count
#: as fresh. The agent refuses anything beyond this window; the server never
#: signs anything older than the moment it was asked.
OP_VERSION = 1
OP_TTL_SECONDS = 60


def make_ticket(session, one_time: dict | None = None) -> dict:
    """The wake payload for *session*: who it is for, what to run, and a
    signature over all of it. ``exp`` is short because the ticket travels
    through the relay; replaying one after 60 s must be useless.

    For a host whose agent advertised ``signed_pq`` the same bytes carry a second,
    ML-DSA-65 signature (pq.3, context ``vigil-ticket-v1``) — and that agent
    refuses a ticket without it. Whether the field is there is decided by the
    agent's last check-in, exactly as it is for the signed lists.

    *one_time* carries the credentials a kind needs and has no row of its own —
    today only ``rustdesk``, whose id and password exist in plaintext just long
    enough to reach the agent that will configure its client with them. They ride
    inside the signature for the same reason the rest of the body does: whoever
    can forge them can tell an agent to open its screen to a stranger.
    """
    body = {
        "sid": str(session.id),
        "host_id": str(session.host_id),
        "agent": session.host.token_fingerprint,
        "kind": session.kind,
        "container": getattr(session, "container", ""),
        "exp": int(time.time()) + TICKET_TTL_SECONDS,
        # A RustDesk session has no stored nonce: its one-time password is the
        # per-session randomness already, and a fresh draw keeps two tickets
        # for one session from ever looking alike.
        "nonce": getattr(session, "nonce", "") or secrets.token_hex(16),
        "v": TICKET_VERSION,
    }
    if one_time:
        body.update(one_time)
    canonical = _canonical(body)
    sig = base64.b64encode(
        get_signing_key().sign(canonical).signature
    ).decode()
    ticket = {**body, "sig": sig}
    if _agent_wants_pq(session):
        # An empty name: a ticket is the response, so its field is `sig_pq` and
        # not the lists' `relays_sig_pq` / `checks_sig_pq` / `scan_sig_pq`.
        pqsign.add_pq_signature(ticket, "", canonical, pqsign.CTX_TICKET)
    return ticket


def _agent_wants_pq(session) -> bool:
    """Whether the agent on the other end of this session asked for ML-DSA too.

    The answer is what that agent reported at its last check-in — a wake request
    carries no feature list of its own, and it arrives from a browser click rather
    than from the agent. A caller handing a stand-in row with no feature list gets
    an ordinary Ed25519 ticket."""
    try:
        return bool(session.host.agent_requests_pq())
    except AttributeError:
        return False


def _canonical(body: dict) -> bytes:
    return json.dumps(body, sort_keys=True).encode()


def verify_ticket(ticket, verify_key_b64: str | None = None,
                  agent_token: str = "", now: float | None = None) -> dict:
    """The check the agent performs. Raises ``ValueError`` on anything that
    should make it refuse; returns the ticket body otherwise."""
    if not isinstance(ticket, dict):
        raise TypeError("ticket is not an object")
    sig = ticket.get("sig")
    if not isinstance(sig, str) or not sig:
        raise ValueError("ticket has no signature")
    # ``sig_pq`` is the second signature over these same bytes (pq.3), so it is
    # out of the body here too; this reference check knows only Ed25519 and stays
    # what an agent without a PQ key sees.
    body = {k: v for k, v in ticket.items() if k not in ("sig", "sig_pq")}
    if body.get("v") != TICKET_VERSION:
        raise ValueError(f"unsupported ticket version {body.get('v')!r}")

    try:
        key = VerifyKey(base64.b64decode(verify_key_b64 or get_public_key_b64()))
        key.verify(_canonical(body), base64.b64decode(sig))
    except BadSignatureError as exc:
        raise ValueError("ticket signature does not verify") from exc
    except binascii.Error as exc:
        raise ValueError("ticket is malformed") from exc

    if body.get("agent") != agent_fingerprint(agent_token):
        raise ValueError("ticket is not for this agent")

    exp = body.get("exp")
    if not isinstance(exp, int) or (now if now is not None else time.time()) >= exp:
        raise ValueError("ticket has expired")

    if body.get("kind") not in KINDS:
        raise ValueError(f"unknown session kind {body.get('kind')!r}")
    return body


def public_key_b64() -> str:
    """What the agent needs to verify tickets — the same key it verifies v2
    task signatures with, so QA-57 needs no new configuration."""
    return get_public_key_b64()


# ---------------------------------------------------------------------------
# Per-operation authority (dx.2)
# ---------------------------------------------------------------------------

def op_payload(session_id, agent_fingerprint_hex: str, op: str, args: dict,
               ts: int, nonce: str) -> bytes:
    """The exact bytes an ``auth`` signature covers — and so the exact bytes the
    agent re-derives to check one.

    The agent is named by its token fingerprint (SHA-256 hex), the identity both
    ends can compute: the server holds only a hash of the token, the agent only
    the token itself. ``v`` is in the payload rather than an argument because it
    identifies the payload itself, and ``ts`` is an integer — the agent refuses
    anything else outright, so a float here would break at the far end.

    ``args`` are signed verbatim: what the server approved is then exactly what
    the agent runs, and neither can be talked into something else in between.
    """
    return _canonical({"sid": str(session_id), "agent": agent_fingerprint_hex,
                       "op": op, "args": args, "ts": int(ts), "nonce": nonce,
                       "v": OP_VERSION})


def sign_docker_op(session, op: str, args: dict) -> dict:
    """The ``auth`` block a privileged docker op must carry: what to run, right
    now, for this session and this agent and nobody else's.

    Single-use by construction — the nonce is fresh per call — so a captured
    auth can only be replayed within its 60 s window, against the same operation
    on the same session, which is what the agent's own nonce set is for.
    """
    # TODO(sec-pq): add ``sig_pq`` (ML-DSA over these bytes, context
    #   ``vigil-docker-op-v1``) once server/vigil/pqsign.py lands and the host
    #   advertises ``signed_pq``. The agent ignores an absent one today.
    ts = int(time.time())
    nonce = secrets.token_hex(16)
    body = op_payload(session.id, session.host.token_fingerprint, op, args, ts, nonce)
    sig = base64.b64encode(get_signing_key().sign(body).signature).decode()
    return {"ts": ts, "nonce": nonce, "sig": sig}


def verify_docker_op(auth, session_id, agent_token: str, op: str, args: dict,
                     verify_key_b64: str | None = None,
                     now: float | None = None) -> None:
    """The check the agent performs on an ``auth`` — the reference for
    ``docker_live._verify_auth``, kept here so both ends are tested against one
    definition. Raises ``ValueError`` with the reason to refuse.

    Deliberately does *not* consult a nonce set: that belongs to one session's
    lifetime on the agent, and a server has no reason to remember what it has
    already authorised.
    """
    if not isinstance(auth, dict):
        raise TypeError("auth is not an object")
    ts, nonce, signature = auth.get("ts"), auth.get("nonce"), auth.get("sig")
    # bool is an int; a True timestamp is somebody's bug and nobody's authority.
    if not isinstance(ts, int) or isinstance(ts, bool):
        raise TypeError("auth has no usable timestamp")
    if not isinstance(nonce, str) or not nonce:
        raise ValueError("auth has no nonce")
    if not isinstance(signature, str) or not signature:
        raise ValueError("auth needs a signature")

    moment = time.time() if now is None else now
    if abs(moment - float(ts)) > OP_TTL_SECONDS:
        raise ValueError(f"auth is more than {OP_TTL_SECONDS}s from now")

    try:
        key = VerifyKey(base64.b64decode(verify_key_b64 or get_public_key_b64()))
        key.verify(op_payload(session_id, agent_fingerprint(agent_token), op, args,
                              ts, nonce), base64.b64decode(signature))
    except BadSignatureError as exc:
        raise ValueError("auth signature does not verify") from exc
    except binascii.Error as exc:
        raise ValueError("auth is malformed") from exc
