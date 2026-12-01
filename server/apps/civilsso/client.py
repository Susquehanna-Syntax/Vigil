"""Token verification + key fetch for the Civil SSO callback."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
import urllib.request
from datetime import UTC, datetime
from urllib.parse import urlsplit

import jwt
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
            pem = json.loads(resp.read().decode()).get("public_key_pem", "")
    except Exception:  # noqa: BLE001 — any failure = can't verify, not an error page
        logger.exception("could not fetch Civil public key from %s", url)
        return CachedCivilKey.current()
    if pem:
        CachedCivilKey.store(pem, url)
    return pem


def verify_sso_token(token: str, expected_state: str = "") -> dict | None:
    """Verify a Civil SSO token locally. None on any failure — the caller
    redirects to the ordinary login page, never an error page."""
    pem = get_public_key()
    if not pem:
        return None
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
