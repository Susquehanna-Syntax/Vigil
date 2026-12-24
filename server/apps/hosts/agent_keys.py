"""The life of a host's own signing key: enrol, renew, revoke (issue #66).

An agent signs its requests with an Ed25519 key that never leaves its machine
(``agent_signature``). This module decides which public key the server holds for
a host, and tells the agent, in a statement signed for that agent alone, which
one that is.

Every key stored here was *proven*: whoever offered it signed with its private
half. A public key travels through relays in the clear, so storing one on
somebody's word would let them attach another machine's key to a host of theirs.

- **First key.** Stored by the check-in (or registration) it signed, once, while
  the host's window is open. That shuts the window.
- **Renewal.** An admin asks for it. The agent makes a new key and offers it in a
  check-in signed with the old one; the server swaps them.
- **Revoking.** The key is dropped and remembered as revoked, the host goes back
  to pending, and the window stays shut until an admin opens it. The agent is
  asked for a new key, because the revoked one is never taken again.
"""

import base64
import binascii
import json
import logging
import time

from django.db import transaction
from django.utils.timezone import now
from nacl.exceptions import BadSignatureError
from nacl.public import SealedBox
from nacl.signing import VerifyKey

from vigil import pqsign
from vigil.signing import get_signing_key

from .models import Host, agent_key_id, parse_agent_pubkey

logger = logging.getLogger("vigil.agentkeys")

#: The agent feature that says "I read the ``agent_key`` statement".
FEATURE = "agent_key"

#: How many revoked key ids a host remembers. Far more than anyone revokes.
MAX_REVOKED = 50

#: Opens the alert a changed machine ID raises; also how it is found again.
IDENTITY_ALERT = "Approval needed:"

#: The columns this module owns. Saved together, and read again under the lock
#: by a check-in, which may race an admin revoking the key.
KEY_FIELDS = ("agent_pubkey", "agent_key_id", "agent_key_registered_at",
              "agent_key_enrol_open", "agent_key_rotation_due", "agent_keys_revoked")


def seal_for(host, secret: str) -> str:
    """*secret* so that only this host's agent can read it. Tasks and tickets are
    signed, not secret: every relay on the way sees them."""
    key = VerifyKey(base64.b64decode(host.agent_pubkey)).to_curve25519_public_key()
    return base64.b64encode(SealedBox(key).encrypt(secret.encode())).decode()


def proof_bytes(token_fingerprint: str, public_key: str) -> bytes:
    """What a new key signs to prove its holder offers it, for this host."""
    return "\n".join(("VIGIL-AGENT-KEY-v1", token_fingerprint, public_key)).encode()


def offered_key(host, body) -> str | None:
    """The key a check-in offers in ``next_key``, or None unless its proof
    verifies for this host and it was never revoked here."""
    offer = body.get("next_key") if isinstance(body, dict) else None
    if not isinstance(offer, dict):
        return None
    public_key, proof = offer.get("public_key"), offer.get("proof")
    raw = parse_agent_pubkey(public_key)
    if raw is None or not isinstance(proof, str) or is_revoked(host, public_key):
        return None
    try:
        VerifyKey(raw).verify(proof_bytes(host.token_fingerprint, public_key),
                              base64.b64decode(proof, validate=True))
    except (BadSignatureError, binascii.Error, ValueError):
        return None
    return public_key


def is_revoked(host, public_key: str) -> bool:
    return agent_key_id(public_key) in (host.agent_keys_revoked or [])


def _store(host, public_key: str) -> None:
    host.agent_pubkey = public_key
    host.agent_key_id = agent_key_id(public_key)
    host.agent_key_registered_at = now()
    host.agent_key_enrol_open = False
    host.agent_key_rotation_due = False


def update_from_checkin(host, body, signed_kid: str) -> None:
    """Store the key this check-in may store, if any.

    *signed_kid* is the id of the key whose signature on this very request
    verified, "" when it carried none. *host* must hold the key fields as they
    are under the row lock. Mutates the instance; the caller's save writes it.
    """
    if host.agent_pubkey:
        # Only the key on file may name its successor, and only when an admin
        # asked: someone who stole the key must not be able to swap it for one
        # of their own and lock the real agent out.
        if host.agent_key_rotation_due and signed_kid == host.agent_key_id:
            if new := offered_key(host, body):
                logger.info("host %s renewed its signing key", host.pk)
                _store(host, new)
        return
    if not host.agent_key_enrol_open:
        return
    if new := offered_key(host, body):
        _store(host, new)
        return
    public_key = body.get("public_key") if isinstance(body, dict) else None
    if signed_kid and agent_key_id(public_key) == signed_kid \
            and not is_revoked(host, public_key):
        _store(host, public_key)


def statement(host, *, signed_pq: bool = False) -> dict:
    """``{"agent_key": …}`` for a check-in response, or {} for an agent that
    does not read it. ``key_id`` is the key on file ("" for none). ``renew`` asks
    the agent to make a new key and offer it."""
    if FEATURE not in (host.agent_features or []):
        return {}
    return _signed_statement(host.token_fingerprint, host, signed_pq)


def refusal_statement(fingerprint: str) -> dict:
    """The same for a check-in that is turned away, whoever sent it: an agent that
    stopped sending its token starts again only when the server itself says it does
    not hold the agent's key."""
    return _signed_statement(fingerprint, Host.objects.by_fingerprint(fingerprint).first(), True)


def _signed_statement(fingerprint: str, host, signed_pq: bool) -> dict:
    """Signed for one agent like the relay list, because a relay carries this
    response too: one that could forge it could tell an agent to stop using a
    good key."""
    payload = {
        "v": 1,
        "type": "agent-key",
        "agent": fingerprint,
        "issued": int(time.time()),
        "key_id": host.agent_key_id if host else "",
        "renew": bool(host and (host.agent_key_rotation_due
                                or (not host.agent_pubkey and host.agent_keys_revoked))),
    }
    canonical = json.dumps(payload, sort_keys=True).encode()
    body = {
        "key_id": payload["key_id"],
        "renew": payload["renew"],
        "issued": payload["issued"],
        "sig": base64.b64encode(get_signing_key().sign(canonical).signature).decode(),
    }
    if signed_pq:
        pq_signature = pqsign.sign_pq(canonical, pqsign.CTX_AGENT_KEY)
        if pq_signature is not None:
            body["sig_pq"] = pq_signature
    return {"agent_key": body}


# ── What an admin does ───────────────────────────────────────────────────────


class KeyActionRefused(Exception):
    """The host is not in a state this action applies to; the text says why."""


def _locked(host_id):
    host = Host.objects.select_for_update(of=("self",)).filter(pk=host_id).first()
    if host is None:
        raise KeyActionRefused("This host no longer exists.")
    return host


def request_renewal(host_id):
    """Ask the agent for a new key. It offers one on its next check-ins."""
    with transaction.atomic():
        host = _locked(host_id)
        if not host.agent_pubkey:
            raise KeyActionRefused("This host has no signing key to replace.")
        host.agent_key_rotation_due = True
        host.save(update_fields=["agent_key_rotation_due", "updated_at"])
    return host


def revoke(host_id):
    """Drop the key for good and send the host back for approval."""
    with transaction.atomic():
        host = _locked(host_id)
        if not host.agent_pubkey:
            raise KeyActionRefused("This host has no signing key to revoke.")
        revoked = [k for k in (host.agent_keys_revoked or []) if k != host.agent_key_id]
        host.agent_keys_revoked = (revoked + [host.agent_key_id])[-MAX_REVOKED:]
        forget_key(host, enrol_open=False)
        # A host an admin turned down stays turned down.
        if host.status != Host.Status.REJECTED:
            host.status = Host.Status.PENDING
        host.save(update_fields=[*KEY_FIELDS, "status", "updated_at"])
    end_sessions(host, "the host's signing key was revoked")
    return host


def allow_enrolment(host_id):
    """Let the host's next check-in store a key, once."""
    with transaction.atomic():
        host = _locked(host_id)
        if host.agent_pubkey:
            raise KeyActionRefused("This host already has a signing key. Revoke it first.")
        host.agent_key_enrol_open = True
        host.save(update_fields=["agent_key_enrol_open", "updated_at"])
    return host


def forget_key(host, *, enrol_open: bool) -> None:
    """Clear the key on the instance; the caller saves ``KEY_FIELDS``."""
    host.agent_pubkey = ""
    host.agent_key_id = ""
    host.agent_key_registered_at = None
    host.agent_key_rotation_due = False
    host.agent_key_enrol_open = enrol_open


def end_sessions(host, reason: str) -> None:
    """Close every live session to *host*: it is no longer an approved host."""
    from apps.remote.models import RemoteSession
    from apps.remote.rustdesk import end_for_host
    from apps.remote.tasks import close_matching

    close_matching(RemoteSession.objects.filter(
        host=host, state__in=[RemoteSession.State.PENDING, RemoteSession.State.OPEN]),
        "closed", reason)
    end_for_host(host, reason)


# ── A machine ID that changed ────────────────────────────────────────────────


def raise_identity_alert(host, old: str, new: str) -> None:
    """Say why a working host is waiting for approval again. Without this it
    would simply stop being monitored, and nobody would be told."""
    from apps.alerts.models import Alert

    logger.warning("host %s reported machine ID %s where %s was on file; "
                   "it is waiting for approval", host.pk, new, old)
    if _identity_alerts(host).exists():
        return
    Alert.objects.create(
        host=host, rule=None, state=Alert.State.FIRING, severity="warning",
        message=(f"{IDENTITY_ALERT} {host.hostname} reported a different machine ID. "
                 "It may be a copy, or its system was reinstalled. It gets no tasks and "
                 "stores no metrics until you approve it again."),
        metric_value=None,
        fix_context={"host_id": str(host.id), "hostname": host.hostname})


def resolve_identity_alert(host) -> None:
    from apps.alerts.models import Alert

    _identity_alerts(host).update(state=Alert.State.RESOLVED, resolved_at=now())


def _identity_alerts(host):
    from apps.alerts.models import Alert

    return Alert.objects.filter(
        host=host, rule=None, message__startswith=IDENTITY_ALERT,
        state__in=[Alert.State.FIRING, Alert.State.ACKNOWLEDGED])
