"""Personal read-only tokens (``vpt_…``) — authentication, permission, throttle.

GitHub #109, phase 109.1: one human, one standing read grant. Home Assistant,
n8n and Grafana want *a* credential; none of them should hold a password or an
MFA-capable session, and Community has no scoped keys. So a personal token
authenticates as its user and the server enforces the read half of the deal:
safe methods only, and never an endpoint that hands out a credential.

Unlike ``jackil.integration_auth`` — a view-listed class for one pair of
endpoints — this one sits in ``DEFAULT_AUTHENTICATION_CLASSES``: it answers
only for its own prefix, so sessions, agent tokens and the Business ``vsk_``
keys all pass through untouched. A ``vpt_`` token that looks real and fails is
refused outright (401), never passed on to whoever's session happens to ride
along on the same request.
"""

from __future__ import annotations

from datetime import timedelta

from django.utils import timezone
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed, PermissionDenied
from rest_framework.permissions import SAFE_METHODS, BasePermission
from rest_framework.settings import api_settings
from rest_framework.throttling import SimpleRateThrottle

from .models import PERSONAL_TOKEN_PREFIX, PersonalToken, hash_personal_token

#: One recorded use per token per minute, exactly like an integration key
#: (``jackil.integration_auth.USE_THROTTLE``): ``last_used_at`` tells the
#: owner whether a token is load-bearing before they revoke it.
USE_THROTTLE = timedelta(minutes=1)

READ_ONLY_ERROR = {"error": "This token is read-only"}
CREDENTIAL_ENDPOINT_ERROR = {
    "error": "This endpoint is not available to read-only tokens"
}

#: The denylist: every endpoint that carries, mints or rotates a credential.
#: The contract is that a missed name is a security bug, so this is not a
#: sample — it is the whole surface, checked name by name against
#: ``server/vigil/urls.py`` and the apps' URL tables.
#:
#: The accounts surface (MFA, sessions, passwords, user administration) is
#: asserted in full against ``apps.accounts.urls`` by
#: ``test_every_accounts_endpoint_denied``; the names listed here are its
#: explicit record.
DENYLIST_URL_NAMES = frozenset(
    {
        # apps/accounts/urls.py — every one of them: totp-* is the second factor
        # itself, security-key-* registers and asserts authenticators,
        # session-* reads and renews the session, users-*/settings-access/
        # capabilities-index are the admin levers over other people's access,
        # my-avatar writes to the account.
        "capabilities-index",
        "settings-access",
        "users-index",
        "user-detail",
        "user-role",
        "totp-status",
        "totp-enroll-start",
        "totp-enroll-confirm",
        "totp-disable",
        "totp-debug-code",
        "security-keys-list",
        "security-key-register-options",
        "security-key-register",
        "security-key-assert-options",
        "security-key-assert",
        "security-key-detail",
        "session-activity",
        "session-status",
        "my-avatar",
        # Fleet local-account reads and mutations are part of the same
        # credential-bearing accounts surface as users and MFA.
        "accounts-local",
        "accounts-local-disable",
        "accounts-local-enable",
        "accounts-local-delete",
        # Phase 109.2 mounted the minting surface under the reserved names: a
        # read grant that could mint, rotate or revoke a token is no read grant.
        "personal-token-list",
        "personal-token-detail",
        "personal-token-regenerate",
        # The agent endpoints that answer with a credential: registry-auth hands
        # out a private-registry username/password, and stack-env reveals a
        # stack's raw environment values — to agents holding their own token, so
        # nothing else should reach them either.
        "agent-registry-auth",
        "agent-stack-env",
        "stack-env-reveal",
    }
)

#: Phase 109.2 mounted the token-management endpoints under these names, and
#: the three it created are in ``DENYLIST_URL_NAMES`` above. The prefix rule
#: stays: a fourth name added to that surface later is denied the moment it
#: exists, before anyone remembers to write it down.
DENYLIST_URL_PREFIXES = ("personal-token",)

#: Endpoint families that carry ``agent_token`` or a ``*_secret`` / ``*_key``
#: value in a response, by URL-name prefix, where the names are generated or
#: grouped (verified against the URL tables on 2026-12-13): nothing core
#: currently needs a prefix rule beyond the reserved token endpoints;
#: hosts/api_schema.py's agent_token and reprovision's are *request* fields,
#: and the settings surfaces answer secrets blank ("" or ``*_set``).
#: Business ``api-key-*`` names never resolve on Community installs, and on
#: Business they mint scoped keys — a credential — so they are reserved too.
EXTRA_DENYLIST_URL_PREFIXES = ("api-key",)


def url_name_denied(url_name: str | None) -> bool:
    """Is this endpoint off-limits to a personal token?"""
    if not url_name:
        return False
    return url_name in DENYLIST_URL_NAMES or url_name.startswith(
        DENYLIST_URL_PREFIXES + EXTRA_DENYLIST_URL_PREFIXES
    )


def token_block(request) -> dict | None:
    """Why this token-bearing request must be refused with 403, or ``None``.

    One function is the whole policy, applied by both enforcement points:
    the authentication class below (which sees every request, including the
    views that override ``permission_classes``) and ``ReadOnlyTokenPermission``.
    """
    resolver_match = getattr(request, "resolver_match", None)
    if url_name_denied(getattr(resolver_match, "url_name", None)):
        return CREDENTIAL_ENDPOINT_ERROR
    if request.method not in SAFE_METHODS:
        return READ_ONLY_ERROR
    return None


class PersonalTokenAuthentication(BaseAuthentication):
    """``Authorization: Bearer vpt_…`` → the token's user, read-only.

    Revocation, expiry and deactivation are re-read on every request;
    nothing about auth state is cached. Role permissions come from the user
    unchanged — the token inherits the role and narrows only the verb.
    """

    def authenticate(self, request):
        header = request.META.get("HTTP_AUTHORIZATION", "")
        scheme, _, presented = header.partition(" ")
        if scheme.lower() != "bearer" or not presented.startswith(
            PERSONAL_TOKEN_PREFIX
        ):
            return None

        token = (
            PersonalToken.objects.select_related("user")
            .filter(key_hash=hash_personal_token(presented))
            .first()
        )
        if token is None or not token.is_active or not token.user.is_active:
            raise AuthenticationFailed("Invalid token")

        # Refuse before recording the use: a denied request should not make
        # a dead-looking token look load-bearing.
        reason = token_block(request)
        if reason is not None:
            raise PermissionDenied(reason)

        _touch(token)
        return token.user, token

    def authenticate_header(self, request):
        # DRF asks only the FIRST authentication class for the 401 challenge,
        # so this answers just for requests actually presenting a vpt_ token:
        # a real-but-invalid token gets 401 with the challenge, while every
        # other request keeps the session-era answer (no header, so DRF's
        # anonymous answer stays 403, exactly as before this class existed).
        header = request.META.get("HTTP_AUTHORIZATION", "")
        scheme, _, presented = header.partition(" ")
        if scheme.lower() == "bearer" and presented.startswith(PERSONAL_TOKEN_PREFIX):
            return 'Bearer realm="vigil-personal"'
        return None


class ReadOnlyTokenPermission(BasePermission):
    """The same read-only contract, expressed as a permission.

    Wired into ``DEFAULT_PERMISSION_CLASSES`` so every view that keeps the
    defaults states it; views that override the list are covered by the check
    the authentication class applies on the way in. A request authenticated
    any other way — session, agent token, scoped key — is untouched.
    """

    def has_permission(self, request, view):
        if not isinstance(request.auth, PersonalToken):
            return True
        reason = token_block(request)
        if reason is not None:
            raise PermissionDenied(reason)
        return True


class PersonalTokenThrottle(SimpleRateThrottle):
    """A scoped throttle keyed on the token id: one abused or looping token
    cannot spend its owner's API, and sessions never match this scope.

    ``get_rate`` reads current settings rather than the import-time snapshot
    DRF's class attribute takes — so the rate (default ``600/min``, decided
    on #109) can be tuned per deployment and overridden in tests.
    """

    scope = "personal_token"

    def get_rate(self):
        return api_settings.DEFAULT_THROTTLE_RATES[self.scope]

    def get_cache_key(self, request, view):
        if isinstance(request.auth, PersonalToken):
            return self.cache_format % {"scope": self.scope, "ident": request.auth.pk}
        return None


class PersonalTokenMintThrottle(SimpleRateThrottle):
    """Mint-rate limit, keyed on the *account*: the 10-token cap bounds how many
    grants exist, this bounds how fast a script — or a stolen session — can
    churn through them, rotating a token nobody asked for.

    Only the write side of the surface is metered: reading the list is how the
    account page opens, and a throttled page shows an empty list. Safe methods
    return early, before any cache key is built or consumed.
    """

    scope = "personal_token_create"

    def get_rate(self):
        return api_settings.DEFAULT_THROTTLE_RATES[self.scope]

    def allow_request(self, request, view):
        if request.method in SAFE_METHODS:
            return True
        return super().allow_request(request, view)

    def get_cache_key(self, request, view):
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            return self.cache_format % {"scope": self.scope, "ident": user.pk}
        return None


def _touch(token) -> None:
    """Record the use, at most once a minute. A conditional UPDATE whose row
    count says whether it was due: one statement, and no write per request."""
    cutoff = timezone.now() - USE_THROTTLE
    due = PersonalToken.objects.filter(
        pk=token.pk, last_used_at__isnull=True
    ) | PersonalToken.objects.filter(pk=token.pk, last_used_at__lt=cutoff)
    if due.update(last_used_at=timezone.now()):
        token.last_used_at = timezone.now()
