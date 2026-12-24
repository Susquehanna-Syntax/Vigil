"""Ed25519 task signature verification with TOFU public key pinning.

On first contact the agent stores the server's public key (Trust-On-First-Use).
If the server later presents a different key, all tasks are rejected and an error
is logged. Rotation (sprint M3 phase 3) needs no visit to the host: while the server
offers a next key, the check-in carries a statement introducing it, signed by
the key this agent trusts. The agent keeps the next key beside the trusted one
only when that signature verifies, acknowledges it, and moves over when the
server starts presenting it. Each move is kept as a signed link in a chain that
starts at the pinned (or configured) key and is re-verified on every load, so a
file planted in data_dir without the old private key proves nothing.

Post-quantum (2027.1): once the server's ML-DSA-65 key is pinned, every task
needs a valid ML-DSA signature as well as the Ed25519 one. The PQ key is
introduced by the trusted Ed25519 key and rotates with it: each rotation link
carries the next PQ key, signed by the current one. The key in force is worked
out by walking the verified chain from the pin, so there is one pin file and
no second file to keep in step.
"""

import base64
import json
import logging
from pathlib import Path

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

logger = logging.getLogger("vigil.verify")

_PIN_FILENAME = "server_public_key.pin"
_CHAIN_FILENAME = "server_public_key.chain"   # links already moved to, JSON list
_NEXT_FILENAME = "server_public_key.next"     # the next key on offer, JSON object
ROTATION_TYPE = "key-rotation"

# Post-quantum key (must match server/vigil/pqsign.py and signing.py).
PQ_PIN_FILENAME = "server_pq_key.pin"         # {"ed": introduced by, "pq": key}
PQ_BINDING_TYPE = "pq-key"
PQ_CTX_TASK = b"vigil-task-v2"
PQ_CTX_ROTATION = b"vigil-key-rotation-v1"
# The rest of what the server signs for this agent (pq.3). One context per
# payload kind, matching server/vigil/pqsign.py: a relay list's signature must
# never verify as a check list, a scan, or a session ticket.
PQ_CTX_RELAYS = b"vigil-relays-v1"
PQ_CTX_CHECKS = b"vigil-checks-v1"
PQ_CTX_SCAN = b"vigil-scan-v1"
PQ_CTX_TICKET = b"vigil-ticket-v1"
PQ_CTX_AGENT_KEY = b"vigil-agent-key-v1"


class KeyMismatchError(Exception):
    """Raised when the server presents a public key different from the pinned one."""


def resolve_pq_key(pq_key, signature_b64: str | None, payload: bytes,
                   context: bytes) -> bool:
    """Whether a payload's ML-DSA half satisfies this agent's requirement.

    The one place the requirement is expressed, for every payload the server signs
    for this agent — tasks, the three check-in lists, a session ticket. `pq_key`
    is whatever `get_pq_key` handed back: None means no second signature is asked
    of anyone; PQ_UNUSABLE and anything that cannot verify mean the payload is
    refused, because "optional" is what a relay in the middle counts on."""
    if pq_key is None:
        return True
    return _pq_verify(pq_key, signature_b64, payload, context)


def learn_signed_payload(verify_key, canonical: bytes, signature_b64, pq_key,
                         context: bytes, pq_signature_b64=None) -> str | None:
    """Why to ignore a signed check-in payload, or None to accept it.

    Shared by the relay list, the device-check list and the discovery scan
    (`failover`, `poller`, `discovery`): all three are Ed25519-signed for this
    agent alone, and once a PQ key is pinned all three carry a second signature
    over the same bytes. ``None`` means both halves verified — or, for an agent
    that never learned a PQ key, that the one half it can check verified.

    A payload whose Ed25519 half cannot be read (a key or a signature that will
    not decode, as well as a plain bad signature) is treated as what it is: not
    verified."""
    try:
        verify_key.verify(canonical, base64.b64decode(signature_b64))
    except (BadSignatureError, ValueError, TypeError):
        return "does not verify"
    if not resolve_pq_key(pq_key, pq_signature_b64, canonical, context):
        return "has no valid post-quantum signature"
    return None


def _pin_path(data_dir: Path) -> Path:
    return data_dir / _PIN_FILENAME


class KeyRing:
    """The key this agent trusts, plus the next one it has accepted. Duck-types
    nacl's VerifyKey.verify, so every caller (tasks, relay lists, session
    tickets) accepts a signature from either during a rotation."""

    def __init__(self, trusted_b64: str, next_b64: str | None = None):
        self.trusted_b64 = trusted_b64
        self.next_b64 = next_b64
        self._keys = [VerifyKey(base64.b64decode(trusted_b64))]
        if next_b64:
            self._keys.append(VerifyKey(base64.b64decode(next_b64)))

    def __bytes__(self) -> bytes:
        # The trusted key, as VerifyKey gives it: what callers that print or
        # compare "the server's key" mean.
        return base64.b64decode(self.trusted_b64)

    def verify(self, message: bytes, signature: bytes):
        last = None
        for key in self._keys:
            try:
                return key.verify(message, signature)
            except BadSignatureError as exc:
                last = exc
        raise last


def rotation_payload(next_b64: str) -> bytes:
    """Must match server/vigil/signing.py:rotation_payload."""
    return json.dumps({"type": ROTATION_TYPE, "v": 1, "next": next_b64}, sort_keys=True).encode()


def _statement_ok(under_b64: str, statement) -> str | None:
    """The next key a statement introduces, if it is well formed and signed
    by `under_b64`; else None."""
    if not isinstance(statement, dict):
        return None
    nxt, sig = statement.get("next"), statement.get("sig")
    if not (isinstance(nxt, str) and isinstance(sig, str)):
        return None
    try:
        if len(base64.b64decode(nxt, validate=True)) != 32:
            return None
        VerifyKey(base64.b64decode(under_b64)).verify(rotation_payload(nxt),
                                                     base64.b64decode(sig, validate=True))
    except Exception:  # noqa: BLE001 - bad base64, bad key, bad signature: all "no"
        return None
    return nxt


def _read_json(path: Path, default):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return default


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text)
    tmp.chmod(0o600)
    tmp.replace(path)


def _root(data_dir: Path, configured: str) -> str | None:
    if configured:
        return configured.strip()
    pin_file = _pin_path(data_dir)
    return pin_file.read_text().strip() if pin_file.exists() else None


def _walk_links(data_dir: Path, root: str) -> list[dict]:
    """The chain's links that verify, in order. Each must be signed by the key
    the one before introduced; the walk stops at the first that is not."""
    trusted, seen, links = root, [root], []
    raw = _read_json(data_dir / _CHAIN_FILENAME, [])
    for link in raw if isinstance(raw, list) else []:
        nxt = _statement_ok(trusted, link)
        if nxt is None or nxt in seen:
            logger.warning("Ignoring an unverifiable link in %s", data_dir / _CHAIN_FILENAME)
            break
        links.append(link)
        seen.append(nxt)
        trusted = nxt
    return links


def _walk_chain(data_dir: Path, root: str) -> tuple[str, list[str]]:
    """(trusted key, every key before it)."""
    keys = [root] + [link["next"] for link in _walk_links(data_dir, root)]
    return keys[-1], keys[:-1]


def _ring(data_dir: Path, root: str) -> KeyRing:
    trusted, retired = _walk_chain(data_dir, root)
    pending = _statement_ok(trusted, _read_json(data_dir / _NEXT_FILENAME, None))
    if pending in retired or pending == trusted:
        pending = None
    return KeyRing(trusted, pending)


# ── Post-quantum key ─────────────────────────────────────────────────────────


class _UnusablePqKey:
    """Stands in for a PQ key that is required but cannot be used: a pin this
    install's library cannot read, or a rotation the PQ key did not vouch for.
    Every verification fails, so tasks are rejected rather than checked with
    Ed25519 alone."""

    def verify(self, *_args, **_kwargs):
        raise ValueError("post-quantum key required but unusable")


PQ_UNUSABLE = _UnusablePqKey()


def _mldsa_public_key_class():
    # Lazy: an agent on an old `cryptography` must still import this module.
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

    return MLDSA65PublicKey


def pq_available() -> bool:
    """Whether this install's `cryptography` can check ML-DSA-65 signatures."""
    try:
        _mldsa_public_key_class()
    except Exception:  # noqa: BLE001 - ImportError, AttributeError, UnsupportedAlgorithm
        return False
    return True


def _pq_key(pq_b64) -> object | None:
    """An ML-DSA-65 public key from base64, or None (bad bytes, or no ML-DSA here)."""
    if not isinstance(pq_b64, str):
        return None
    try:
        return _mldsa_public_key_class().from_public_bytes(
            base64.b64decode(pq_b64, validate=True))
    except Exception:  # noqa: BLE001 - unusable library or not a key
        return None


def _pq_verify(pq_key, signature_b64, payload: bytes, context: bytes) -> bool:
    if pq_key is None or not isinstance(signature_b64, str) or not signature_b64:
        return False
    try:
        pq_key.verify(base64.b64decode(signature_b64, validate=True), payload, context)
    except Exception:  # noqa: BLE001 - InvalidSignature, bad base64, unusable key
        return False
    return True


def pq_binding_payload(ed_b64: str, pq_b64: str) -> bytes:
    """Must match server/vigil/pqsign.py:binding_payload."""
    return json.dumps({"type": PQ_BINDING_TYPE, "v": 1, "ed": ed_b64, "pq": pq_b64},
                      sort_keys=True).encode()


def rotation_pq_payload(next_b64: str, next_pq_b64: str) -> bytes:
    """Must match server/vigil/signing.py:rotation_pq_payload."""
    return json.dumps({"type": ROTATION_TYPE, "v": 1, "next": next_b64,
                       "next_pq": next_pq_b64}, sort_keys=True).encode()


def _next_pq_ok(current_pq_b64: str, statement: dict) -> bool:
    """Whether `statement` carries a next PQ key that the current one signed."""
    next_pq = statement.get("next_pq")
    if _pq_key(next_pq) is None:
        return False
    return _pq_verify(_pq_key(current_pq_b64), statement.get("next_pq_sig"),
                      rotation_pq_payload(statement["next"], next_pq), PQ_CTX_ROTATION)


def _read_pq_pin(data_dir: Path) -> dict | None:
    """The pin file as written, or None when there is none. A file that exists
    but cannot be parsed still counts as a pin (``{}``): deleting or corrupting
    it must not be a way to drop the post-quantum requirement silently."""
    path = data_dir / PQ_PIN_FILENAME
    if not path.exists():
        return None
    entry = _read_json(path, {})
    return entry if isinstance(entry, dict) else {}


def pq_state(data_dir: Path, configured: str = "") -> tuple[bool, str | None]:
    """(whether a PQ signature is required, the PQ key in force as base64).

    Required as soon as a pin exists. The key in force starts at the pin and
    follows each later rotation link whose next PQ key the previous one signed.
    A link without that breaks the chain: the requirement stays but there is no
    usable key, so every task fails until an operator resets the pin."""
    entry = _read_pq_pin(data_dir)
    if entry is None:
        return False, None
    root = _root(data_dir, configured)
    ed, pq = entry.get("ed"), entry.get("pq")
    if root is None or not isinstance(ed, str) or not isinstance(pq, str):
        return True, None
    current = pq if ed == root else None
    found = ed == root
    for link in _walk_links(data_dir, root):
        if link["next"] == ed:
            current, found = pq, True
        elif current is not None:
            current = link.get("next_pq") if _next_pq_ok(current, link) else None
    return True, (current if found else None)


def get_pq_key(data_dir: Path, configured: str = ""):
    """The PQ key to check tasks with: None when none is required, otherwise the
    ML-DSA-65 key in force, or PQ_UNUSABLE when one is required but cannot be
    used (unreadable here, or the chain to it is broken)."""
    required, current = pq_state(data_dir, configured)
    if not required:
        return None
    return _pq_key(current) or PQ_UNUSABLE


def _pq_key_change_critical(data_dir: Path) -> None:
    logger.critical(
        "SERVER POST-QUANTUM KEY HAS CHANGED WITHOUT A ROTATION. This could indicate "
        "a compromised server. All tasks will be rejected until the key pin is "
        "manually reset. If this is a deliberate reset, delete %s",
        data_dir / PQ_PIN_FILENAME,
    )


def learn_pq_key(data_dir: Path, statement, configured: str = "") -> bool:
    """Take the server's PQ key from the check-in's ``public_key_pq`` statement
    (``{"pq", "sig"}``, where ``sig`` is the trusted Ed25519 key's signature
    over the binding payload). Pins it on first use; after that only a key the
    rotation chain already leads to is accepted. Returns whether the key is
    the one now in force."""
    root = _root(data_dir, configured)
    if root is None or not isinstance(statement, dict):
        return False
    pq, sig = statement.get("pq"), statement.get("sig")
    if _pq_key(pq) is None or not isinstance(sig, str):
        logger.warning("Ignoring a post-quantum key statement this agent cannot read")
        return False
    trusted, _retired = _walk_chain(data_dir, root)
    try:
        VerifyKey(base64.b64decode(trusted)).verify(
            pq_binding_payload(trusted, pq), base64.b64decode(sig, validate=True))
    except Exception:  # noqa: BLE001 - bad signature or bad base64
        logger.warning("Ignoring a post-quantum key statement the trusted key did not sign")
        return False

    required, current = pq_state(data_dir, configured)
    if not required:
        _write_private(data_dir / PQ_PIN_FILENAME, json.dumps({"ed": trusted, "pq": pq}))
        logger.info("Pinned the server's post-quantum key to %s", data_dir / PQ_PIN_FILENAME)
        return True
    if current == pq:
        entry = _read_pq_pin(data_dir) or {}
        if entry.get("ed") != trusted:
            # Shorten the walk: the trusted key now vouches for this key itself.
            _write_private(data_dir / PQ_PIN_FILENAME,
                           json.dumps({"ed": trusted, "pq": pq}))
        return True
    _pq_key_change_critical(data_dir)
    return False


def pin_public_key(data_dir: Path, key_b64: str, configured: str = "") -> KeyRing:
    """Check the key the server presents; return the key ring to verify with.

    With *configured* (the key the installer wrote into agent.yml, SEC-3) that
    key is the root of trust and the pin file is ignored. Without it, trust on
    first use: the first key seen is pinned. Either way the server may present
    the trusted key, or the next key this agent accepted from a signed
    statement (the rotation has happened: move to it). Anything else raises
    KeyMismatchError.
    """
    key_b64 = key_b64.strip()
    root = _root(data_dir, configured)
    if root is None:
        # First contact — pin the key
        _write_private(_pin_path(data_dir), key_b64)
        logger.info("Pinned server public key to %s", _pin_path(data_dir))
        return KeyRing(key_b64)

    ring = _ring(data_dir, root)
    if key_b64 == ring.trusted_b64:
        return ring
    if ring.next_b64 and key_b64 == ring.next_b64:
        statement = _read_json(data_dir / _NEXT_FILENAME, None)
        chain = _read_json(data_dir / _CHAIN_FILENAME, [])
        _write_private(data_dir / _CHAIN_FILENAME, json.dumps(chain + [statement]))
        (data_dir / _NEXT_FILENAME).unlink(missing_ok=True)
        logger.info("The server moved to its next signing key; trusting it from now on")
        return KeyRing(key_b64)
    if configured:
        raise KeyMismatchError(
            "Server public key differs from the one this agent was installed with "
            "(server_public_key in agent.yml) and was not introduced by it. Re-run the "
            "installer if the server's key was replaced without a rotation.")
    raise KeyMismatchError(
        f"Server public key has changed! Pinned key and received key differ, and the "
        f"new one was not introduced by the old. If the server's key was replaced "
        f"without a rotation, delete {_pin_path(data_dir)} and restart the agent."
    )


def learn_rotation(data_dir: Path, statement, configured: str = "") -> str | None:
    """Accept the next key a check-in offers, when the trusted key signed it.
    Returns the accepted next key (what to acknowledge), else None. A key this
    agent trusted before is never taken back."""
    root = _root(data_dir, configured)
    if root is None:
        return None
    trusted, retired = _walk_chain(data_dir, root)
    nxt = _statement_ok(trusted, statement)
    if nxt is None:
        logger.warning("Ignoring a key rotation statement the trusted key did not sign")
        return None
    if nxt == trusted or nxt in retired:
        return None
    accepted = {"next": statement["next"], "sig": statement["sig"]}
    pq_required, pq_current = pq_state(data_dir, configured)
    if pq_required:
        # Under the post-quantum rule the next key must come with its PQ partner,
        # signed by the PQ key in force; otherwise the agent could move to a key
        # whose tasks it has no PQ key to check.
        if pq_current is None or not _next_pq_ok(pq_current, statement):
            logger.warning("Ignoring a key rotation without a valid post-quantum half")
            return None
        accepted.update(next_pq=statement["next_pq"], next_pq_sig=statement["next_pq_sig"])
    current = _read_json(data_dir / _NEXT_FILENAME, None)
    if current != accepted:
        _write_private(data_dir / _NEXT_FILENAME, json.dumps(accepted))
        logger.info("The server offered its next signing key; holding it for the switch")
    return nxt


def pending_next_key(data_dir: Path, configured: str = "") -> str | None:
    """The accepted next key, to acknowledge at check-in."""
    root = _root(data_dir, configured)
    return _ring(data_dir, root).next_b64 if root else None


def get_pinned_key(data_dir: Path, configured: str = "") -> KeyRing | None:
    """The key ring to verify with, or None if no key is pinned yet. The key
    from agent.yml, when there is one, is the root instead of the pin file."""
    root = _root(data_dir, configured)
    return _ring(data_dir, root) if root else None


def agent_fingerprint(agent_token: str) -> str:
    """Must match server/vigil/signing.py:agent_fingerprint."""
    import hashlib
    return hashlib.sha256(agent_token.encode()).hexdigest()


def task_canonical_payload(task: dict, agent_token: str | None = None) -> bytes:
    """The bytes the server signs (server/vigil/signing.py), rebuilt from the
    task; empty when the task must be refused: it is not v2-signed, or a signed
    field is missing. Refused rather than raised, so one unreadable entry in a
    check-in reply does not stop the ones after it being processed."""
    # An absent `params` or `ttl_seconds` takes its signing-time default.
    try:
        fields = {
            "id": task["id"],
            "host_id": task.get("host_id", ""),
            "action": task["action"],
            "params": task.get("params", {}),
            "nonce": task["nonce"],
            "ttl_seconds": task.get("ttl_seconds", 300),
        }
    except KeyError as exc:
        logger.warning("Task %s has no %s to verify", task.get("id"), exc)
        return b""
    if agent_token is not None:
        # This agent advertises signed_v2, so only a v2 signature counts: one
        # covering when the task was sent and that it was sent to this agent.
        # Accepting v1 here would let whoever relays a task strip both.
        if task.get("sig_v") != 2 or not isinstance(task.get("dispatched_at"), str):
            return b""
        fields.update({"dispatched_at": task["dispatched_at"],
                       "agent": agent_fingerprint(agent_token), "v": 2})
    return json.dumps(fields, sort_keys=True).encode()


def verify_task_signature(task: dict, verify_key: VerifyKey, agent_token: str | None = None,
                          pq_key=None) -> bool:
    """Verify a task's Ed25519 signature and, when *pq_key* is given, its
    ML-DSA-65 ``sig_pq`` over the same bytes. Both must pass.

    The canonical payload must match exactly what the server signs
    (see server/vigil/signing.py:sign_task and sign_task_pq).
    """
    signature_b64 = task.get("signature", "")
    if not signature_b64:
        logger.warning("Task %s has no signature — rejecting", task.get("id"))
        return False

    canonical = task_canonical_payload(task, agent_token)
    if not canonical:
        logger.warning("Task %s is incomplete or not v2-signed — rejecting", task.get("id"))
        return False

    try:
        signature = base64.b64decode(signature_b64)
        verify_key.verify(canonical, signature)
    except (BadSignatureError, Exception) as exc:
        logger.warning("Task %s signature verification failed: %s", task.get("id"), exc)
        return False

    if pq_key is not None and not _pq_verify(pq_key, task.get("sig_pq"), canonical,
                                             PQ_CTX_TASK):
        logger.warning("Task %s has no valid post-quantum signature — rejecting",
                       task.get("id"))
        return False
    return True
