"""Token verification + key fetch for the Civil SSO callback."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import time
import urllib.request
from datetime import UTC, datetime
from urllib.parse import urlsplit

import jwt
from cryptography.exceptions import InvalidSignature
from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone

from apps.civilsso.models import CachedCivilKey, UsedCivilToken

logger = logging.getLogger("civilsso")

FETCH_TIMEOUT_SECONDS = 5

#: Civil mints 60-second handoff tokens; anything longer-lived is refused.
MAX_TOKEN_LIFETIME_SECONDS = 300
#: Clock skew tolerated between Civil and Vigil.
LEEWAY_SECONDS = 30
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}

#: ML-DSA context string naming what is signed (pq conventions). Must match
#: Civil's pq.1 byte for byte — sign two payloads under one context and the
#: signatures become interchangeable.
PQ_SSO_CONTEXT = b"civil-sso-v1"
#: Per-process one-error flag: an unusable stored PQ key is a deployment
#: problem, so it is reported once instead of on every refused login. Not
#: Django's cache — a deployment may have no Redis, and the in-process cache is
#: flushed between tests.
_PQ_UNAVAILABLE_LOGGED = False


def _db_config():
    from .models import CivilConfig
    try:
        return CivilConfig.current()
    except Exception:  # noqa: BLE001 — pre-migration or DB down: env-only mode
        return None


def civil_url() -> str:
    env = (getattr(settings, "CIVIL_URL", "") or "").rstrip("/")
    if env:
        return env
    cfg = _db_config()
    return (cfg.url.rstrip("/") if cfg and cfg.enabled and cfg.url else "")


def app_slug() -> str:
    cfg = _db_config()
    if cfg and cfg.app_slug:
        return cfg.app_slug
    return getattr(settings, "CIVIL_APP_SLUG", "vigil")


def enabled() -> bool:
    return bool(civil_url())


def _fetch_allowed(url: str) -> bool:
    """True when Civil's signing key may be fetched from *url*.

    HTTPS anywhere; plain HTTP only on a loopback address, for a developer
    running Civil next to Vigil.
    """
    parts = urlsplit(url)
    if parts.scheme == "https":
        return True
    return parts.scheme == "http" and (parts.hostname or "") in _LOOPBACK_HOSTS


def get_public_key(*, force_fetch: bool = False) -> str:
    """The cached Civil public key, fetching once on first use.

    The fetch happens at most once per key lifetime — afterwards login
    verification is fully local, so Civil can be down without affecting
    anyone already mapped. An empty return means "can't verify right now":
    the callback fails closed to the normal local login page.

    Both halves of Civil's signing identity (the Ed25519 PEM and the PQ key)
    are stored from one document, so a rotation replaces them together.
    """
    if not force_fetch:
        cached = CachedCivilKey.current()
        if cached:
            return cached
    url = f"{civil_url()}/api/v1/pubkey/"
    if not _fetch_allowed(url):
        logger.error("refusing to fetch the Civil public key over %s", url)
        return CachedCivilKey.current()
    try:
        with urllib.request.urlopen(url, timeout=FETCH_TIMEOUT_SECONDS) as resp:
            document = json.loads(resp.read().decode())
    except Exception:  # noqa: BLE001 — any failure = can't verify, not an error page
        logger.exception("could not fetch Civil public key from %s", url)
        return CachedCivilKey.current()
    pem = document.get("public_key_pem", "")
    algorithm = document.get("pq_algorithm") or ""
    pq_raw_b64 = document.get("pq_public_key") or ""
    # A key advertised under another algorithm is not one this verifier can
    # use; storing no PQ half keeps the token's classical checks intact.
    if algorithm and algorithm != "ML-DSA-65":
        # Bounded: the name Civil advertises is an unbounded remote string.
        logger.error("Civil advertised an unknown pq_algorithm %.32s; "
                     "ignoring its PQ key", algorithm)
        pq_raw_b64 = ""
    if pq_raw_b64 and not _valid_pq_key(pq_raw_b64):
        # Storing it would refuse every login; keep the keys we already trust.
        logger.error("Civil published a malformed post-quantum key; keeping the cached keys")
        return CachedCivilKey.current()
    if pem:
        previous_pq = CachedCivilKey.objects.values_list("pq_public_key_b64", flat=True).first()
        if previous_pq and not pq_raw_b64:
            logger.warning("Civil no longer publishes a post-quantum key; Civil sign-in "
                           "falls back to Ed25519 alone (set CIVIL_REQUIRE_PQ to refuse)")
        CachedCivilKey.store(pem, url, pq_public_key_b64=pq_raw_b64)
    return pem


#: Raw size of an ML-DSA-65 public key (FIPS 204).
_MLDSA65_PUBLIC_KEY_BYTES = 1952


def _valid_pq_key(raw_b64: str) -> bool:
    """Shape check only, so it works without ML-DSA support installed."""
    try:
        raw = base64.b64decode(raw_b64, validate=True)
    except (ValueError, TypeError):
        return False
    return len(raw) == _MLDSA65_PUBLIC_KEY_BYTES


def _mldsa_public_key(raw_b64: str):
    """The stored PQ key as an ML-DSA public key object.

    Imported lazily (pq conventions): an environment with an old
    `cryptography` raises ImportError here instead of breaking this module at
    import time. A corrupt or foreign key blob raises ValueError/TypeError, so
    an ImportError here is the only thing that means "no PQ support".
    """
    from cryptography.exceptions import UnsupportedAlgorithm

    try:
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
    except UnsupportedAlgorithm as exc:
        raise ImportError(str(exc)) from exc
    return MLDSA65PublicKey.from_public_bytes(base64.b64decode(raw_b64))


def _log_pq_unavailable_once() -> None:
    global _PQ_UNAVAILABLE_LOGGED
    if _PQ_UNAVAILABLE_LOGGED:
        return
    _PQ_UNAVAILABLE_LOGGED = True
    logger.error("Civil's post-quantum key is stored but the ML-DSA primitives "
                 "are unavailable in this Python environment; Civil SSO logins "
                 "are refused until cryptography provides them")


def _verify_pq_sig(pq_raw_b64: str, pq_sig: str, signing_input: bytes) -> bool:
    """True when *pq_sig* is Civil's ML-DSA-65 signature over *signing_input*.

    Every non-True outcome refuses the token: the downgrade rule says a
    verifier holding a PQ key rejects that signer's messages without a valid
    PQ signature, even when the classical half verified.
    """
    if not pq_sig:
        logger.warning("Civil SSO token rejected: no post-quantum signature "
                       "but a post-quantum key is configured")
        return False
    try:
        # The wire carries base64url without padding, so pad it back. Decoding
        # is strict — this is attacker-supplied text and a lenient decoder
        # would silently absorb characters outside the urlsafe alphabet.
        signature = base64.b64decode(
            pq_sig + "=" * (-len(pq_sig) % 4), altchars=b"-_", validate=True)
    except (ValueError, TypeError):
        logger.warning("Civil SSO token rejected: post-quantum signature is not valid base64url")
        return False
    try:
        public = _mldsa_public_key(pq_raw_b64)
    except (ImportError, AttributeError):
        # A `cryptography` too old for ML-DSA must not log its exception text
        # per login; the one-time error names the missing capability.
        _log_pq_unavailable_once()
        return False
    except (ValueError, TypeError):
        # Fail closed: a stored key we cannot load must not degrade to Ed25519-only.
        logger.error("Civil's stored post-quantum key is unusable; refusing the token")
        return False
    try:
        public.verify(signature, signing_input, PQ_SSO_CONTEXT)
    except InvalidSignature:
        logger.warning("Civil SSO token rejected: post-quantum signature did not verify")
        return False
    return True


def _pq_signing_input(token: str) -> bytes:
    """The JWS signing input Civil signs: ``<header>.<payload>``, the token
    minus its final (Ed25519) segment, as ASCII. Must match Civil's pq.1."""
    return token.rsplit(".", 1)[0].encode("ascii")


def verify_sso_token(token: str, expected_state: str = "", pq_sig: str = "") -> dict | None:
    """Verify a Civil SSO token locally. None on any failure — the caller
    redirects to the ordinary login page, never an error page.

    Hybrid post-quantum (pq.4): Ed25519 is always checked; when Vigil holds
    Civil's ML-DSA key the *pq* signature over the same bytes must verify too.
    With no PQ key stored the parameter is ignored — pre-PQ Civils unchanged,
    unless CIVIL_REQUIRE_PQ says even that is not enough.

    Both halves are read once, before any check: store() deletes and inserts, so
    two reads could straddle a rotation and pair one signing epoch's PEM with
    another's PQ key. get_public_key returns the PEM of that same row (the only
    row) without refetching whenever a key is already cached.
    """
    pem = get_public_key()
    if not pem:
        return None
    pq_raw_b64 = CachedCivilKey.objects.order_by("-fetched_at").values_list(
        "pq_public_key_b64", flat=True).first() or ""
    try:
        claims = jwt.decode(
            token, pem, algorithms=["EdDSA"],
            audience=app_slug(), issuer="civil",
            leeway=LEEWAY_SECONDS,
            # PyJWT verifies exp only when the claim is present and requires
            # nothing by default, so a Civil token issued without one was valid
            # forever — and this token arrives as a query parameter, which puts
            # it in the access log, the proxy log and the browser's history.
            # Vigil cannot control what Civil mints, so it requires the claims
            # on its own side.
            options={"require": ["exp", "iat", "sub"]},
        )
    except jwt.PyJWTError as exc:
        # nosemgrep: python-logger-credential-disclosure -- PyJWT errors name the failed check, never the token
        logger.warning("Civil SSO token rejected: %s", exc)
        return None

    if not isinstance(claims["iat"], int) or not isinstance(claims["exp"], int):
        logger.warning("Civil SSO token rejected: non-numeric iat/exp")
        return None
    # Civil mints short-lived handoff tokens; a longer lifetime means the token
    # did not come from the handshake Vigil expects.
    if claims["exp"] - claims["iat"] > MAX_TOKEN_LIFETIME_SECONDS:
        logger.warning("Civil SSO token rejected: lifetime over %ds", MAX_TOKEN_LIFETIME_SECONDS)
        return None
    if claims["iat"] > time.time() + LEEWAY_SECONDS:
        logger.warning("Civil SSO token rejected: issued in the future")
        return None

    sub = claims["sub"]
    if not isinstance(sub, str) or not sub.strip():
        logger.warning("Civil SSO token rejected: missing subject")
        return None

    if "state" in claims:
        if (
            not isinstance(claims["state"], str)
            or not expected_state
            or not hmac.compare_digest(claims["state"], expected_state)
        ):
            logger.warning("Civil SSO token rejected: state claim mismatch")
            return None
    elif getattr(settings, "CIVIL_REQUIRE_TOKEN_STATE", False):
        logger.warning("Civil SSO token rejected: state claim required but absent")
        return None

    # Post-quantum, against the PQ key read above, before the token is marked
    # used: a handoff whose pq parameter was stripped in transit must not burn
    # the token for the real browser.
    if not pq_raw_b64:
        # CIVIL_REQUIRE_PQ is the operator's "no classical-only handoffs" gate:
        # before any key arrived there was nothing to check against, and an
        # old Civil that publishes no PQ key must not sign anyone in.
        if getattr(settings, "CIVIL_REQUIRE_PQ", False):
            # The reason is the operator's own setting, so it is safe to name.
            logger.warning("Civil SSO token rejected: CIVIL_REQUIRE_PQ is set but "
                           "no post-quantum key has been fetched from Civil")
            return None
    elif not _verify_pq_sig(pq_raw_b64, pq_sig, _pq_signing_input(token)):
        # The downgrade rule: holding a PQ key means requiring its signature,
        # even when the classical Ed25519 half verified above.
        return None

    if not _consume(token, claims):
        return None
    return claims


def _consume(token: str, claims: dict) -> bool:
    """Record this token as used. False when it was used before."""
    jti = claims.get("jti")
    # Without a jti, key on the signed part (header.payload), not the raw
    # string: the signature segment has more than one spelling PyJWT accepts
    # (e.g. with base64 "==" padding), while the signed part cannot change
    # without breaking the signature.
    signed_part = token.strip().rsplit(".", 1)[0]
    key = f"jti:{jti}" if isinstance(jti, str) and jti else f"signed:{signed_part}"
    digest = hashlib.sha256(key.encode()).hexdigest()
    now = timezone.now()
    UsedCivilToken.objects.filter(expires_at__lt=now).delete()
    expires = datetime.fromtimestamp(claims["exp"] + LEEWAY_SECONDS, tz=UTC)
    try:
        with transaction.atomic():
            UsedCivilToken.objects.create(digest=digest, expires_at=expires)
    except IntegrityError:
        logger.warning("Civil SSO token already used")
        return False
    return True
