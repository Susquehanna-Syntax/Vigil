"""Hybrid post-quantum signing: ML-DSA-65 (FIPS 204) next to the Ed25519 task key.

The PQ private key is *derived* from the Ed25519 seed with HKDF, so an install
needs no new secret and `signing_key rotate` moves both keys at once. Nothing
here replaces Ed25519: ML-DSA adds a second signature over the same bytes, for
agents that advertise ``signed_pq`` (docs/wire-protocol.md section 4).

The PQ public key is never handed out on its own — it travels in a statement the
Ed25519 key signs (`pq_key_statement`), because an agent's trust roots in the key
it pinned, not in a key that appears beside it.

ML-DSA arrives with `cryptography` 46 and FIPS 204 was finalised only in 2024,
so an old venv or a mirrored wheelhouse without it means **no PQ at all**: every
entry point here degrades to ``None`` (a check-in then looks exactly as it did
before this phase) rather than failing a task or a login. Nothing else changes:
an agent that was never given a PQ key keeps verifying Ed25519 alone, which is
the rule in the other direction too — an agent that *has* one refuses without it.

The lazy `cryptography` import is deliberate even on the server: this module's
payload builders are shared by the checks and relay lists pq.3 signs, and a
deployment must not lose its ability to read what it already signed because the
second algorithm is missing from an image.

This module imports `vigil.signing` and nothing imports it at module scope in the
other direction — the two deferred imports in `signing.py` are what keeps that
one-way, so importing either module alone works.
"""
import base64
import json
import logging

from nacl.signing import SigningKey

from vigil import signing

logger = logging.getLogger(__name__)


class PqUnavailable(RuntimeError):
    """No ML-DSA here: an old `cryptography`, or one built without the backend."""


def _mldsa():
    """The private-key class, or `PqUnavailable`.

    ``UnsupportedAlgorithm`` is what a wheel without the Rust crypto backend
    raises out of this import, and it is not an ``ImportError``."""
    from cryptography.exceptions import UnsupportedAlgorithm

    try:
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
    except (ImportError, AttributeError, UnsupportedAlgorithm) as exc:
        raise PqUnavailable(f"cryptography has no ML-DSA support ({exc})") from exc
    return MLDSA65PrivateKey


def pq_supported() -> bool:
    """Whether this install can make or check ML-DSA signatures at all."""
    try:
        _mldsa()
    except PqUnavailable:
        return False
    return True


#: HKDF info label: what the ML-DSA seed is an expansion *of*. Changing it
#: changes every derived key, so agents would read a rotation as a hostile key
#: swap — it is part of the wire contract.
PQ_INFO = b"vigil-task-mldsa65-v1"

#: One context per payload kind. ML-DSA mixes the context into the signature, so
#: a task signature can never verify as a relay list or a rotation statement.
CTX_TASK = b"vigil-task-v2"
CTX_RELAYS = b"vigil-relays-v1"
CTX_CHECKS = b"vigil-checks-v1"
CTX_SCAN = b"vigil-scan-v1"
#: A wake ticket's payload kind (pq.3). The one context here that is not a list:
#: tickets are signed on their way to the agent's long-poll, not at check-in.
CTX_TICKET = b"vigil-ticket-v1"
CTX_ROTATION = b"vigil-key-rotation-v1"
CTX_AGENT_KEY = b"vigil-agent-key-v1"

#: What the binding statement calls itself, so its signature cannot be mistaken
#: for any other document the task key signs.
BINDING_TYPE = "pq-key"

#: Ed25519 public key (base64) -> derived ML-DSA key pair. Deriving expands a
#: key, which is not free, and it happens on every task dispatch; there are two
#: or three entries in here at most (the active seed, the next one, and — for the
#: minutes either side of `signing_key rotate` — the key being retired).
_cache: dict = {}


def _seed_for(ed_key: SigningKey) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=PQ_INFO).derive(bytes(ed_key))


def pq_key_for(ed_key: SigningKey):
    """The ML-DSA-65 key pair derived from an Ed25519 signing key.

    Raises `PqUnavailable` where the library cannot make one."""
    mldsa65 = _mldsa()
    cache_key = base64.b64encode(bytes(ed_key.verify_key)).decode()
    if cache_key not in _cache:
        _cache[cache_key] = mldsa65.from_seed_bytes(_seed_for(ed_key))
    return _cache[cache_key]


def pq_public_b64(ed_key: SigningKey) -> str:
    """The derived public key, base64 (1952 bytes of ML-DSA-65).

    Raises `PqUnavailable` where the library cannot make one."""
    return base64.b64encode(
        pq_key_for(ed_key).public_key().public_bytes_raw()).decode()


def pq_field_name(name: str) -> str:
    """The wire key for one payload kind's PQ half: ``relays`` and a wake ticket's
    unnamed body both become ``*_sig_pq``, the ticket alone is just ``sig_pq``."""
    return f"{name}_sig_pq" if name else "sig_pq"


def add_pq_signature(body: dict, name: str, canonical: bytes, context: bytes) -> None:
    """Add the PQ signature for *name* to a signed response body: ML-DSA-65 over the exact
    bytes its Ed25519 signature covers (pq.3), under the context that names the
    payload kind.

    Silent where this install cannot derive an ML-DSA key — which is what lets one
    call site sign a task, a relay list or a wake ticket without each of them
    having to decide again what a missing PQ half means. An agent with a PQ key
    pinned refuses the payload; an agent with none verifies Ed25519 alone, so
    nothing the old half already covered is quietly lost."""
    signature = sign_pq(canonical, context)
    if signature is not None:
        body[pq_field_name(name)] = signature


def binding_payload(ed_pub_b64: str, pq_pub_b64: str) -> bytes:
    """The bytes the Ed25519 key signs to introduce its PQ partner."""
    return json.dumps({"type": BINDING_TYPE, "v": 1, "ed": ed_pub_b64, "pq": pq_pub_b64},
                      sort_keys=True).encode()


_warned = False


def _unavailable(exc: PqUnavailable) -> None:
    """One line per process, not one per check-in."""
    global _warned
    if not _warned:
        _warned = True
        logger.warning("post-quantum signing unavailable: %s. Agents keep getting "
                       "Ed25519-only signatures; upgrade `cryptography` to 46+ for "
                       "ML-DSA-65.", exc)


def pq_key_statement_for(ed_key: SigningKey) -> dict | None:
    """The ``{"pq", "sig"}`` statement for one Ed25519 key, or None where this
    install cannot make an ML-DSA key."""
    try:
        pq_pub = pq_public_b64(ed_key)
    except PqUnavailable as exc:
        _unavailable(exc)
        return None
    sig = ed_key.sign(binding_payload(signing.public_b64(ed_key), pq_pub)).signature
    return {"pq": pq_pub, "sig": base64.b64encode(sig).decode()}


def pq_key_statement() -> dict | None:
    """``{"pq", "sig"}`` for the check-in response: the active PQ public key and
    the active Ed25519 key's signature over it. An agent verifies ``sig`` with
    the key it already trusts before it stores ``pq``.

    ``None`` on an install with no task-signing key at all — where `public_key`
    is blank and nothing is signed either way.

    Always the epoch-aware active key (`get_signing_key`), the one that signs
    this response's tasks: after `switch_to_next` that is the NEXT seed even
    while .env still names the old one as current."""
    active = signing.get_signing_key()
    return None if active is None else pq_key_statement_for(active)


def check_pq_or_warn() -> bool:
    """True when this install can derive an ML-DSA key from its real signing
    seed. Logs the reason once when it cannot — a deployment that quietly lost
    ML-DSA is worth a line, and this is the one place that asks."""
    # The configured seed, not the epoch-aware key: this runs at startup with no
    # database, and only asks whether ML-DSA works at all.
    active, _next = signing.configured_keys()   # raises if there is no seed
    try:
        pq_public_b64(active)
    except PqUnavailable as exc:
        _unavailable(exc)
        return False
    return True


def sign_pq(payload: bytes, context: bytes) -> str | None:
    """ML-DSA-65 signature by the active key's derived PQ key, base64, or None
    where there is no key to derive one from.

    Unlike Ed25519 this is not deterministic — ML-DSA masks its randomness — so
    re-signing the same bytes gives a different (equally valid) signature.

    Derived from `get_signing_key`, so it always pairs with the Ed25519 key
    signing the same bytes, before and after a switch.
    """
    active = signing.get_signing_key()
    if active is None:
        return None
    try:
        key = pq_key_for(active)
    except PqUnavailable as exc:
        _unavailable(exc)
        return None
    return base64.b64encode(key.sign(payload, context=context)).decode()


def reset_cache() -> None:
    """Forget the derived keys. `signing.reset_cache` calls it: the derived keys
    are only ever as current as the seeds they came from."""
    _cache.clear()
