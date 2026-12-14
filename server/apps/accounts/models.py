from __future__ import annotations

import hashlib
import secrets
import uuid

from django.conf import settings
from django.db import models
from django.utils import timezone

from apps.hosts.crypto import decrypt_secret, encrypt_secret


class Role(models.TextChoices):
    """Vigil's three roles. Free ships ADMIN + VIEWER (matching the 1-admin +
    1-read-only free tier); assigning OPERATOR requires the Business
    ``rbac_advanced`` feature. Roles are Vigil-local on purpose — Civil (the
    shared identity service) carries who you are, never what you may do."""

    ADMIN = "admin", "Admin"          # everything, incl. settings + enrollment
    OPERATOR = "operator", "Operator"  # deploy + view; no settings, no approvals
    VIEWER = "viewer", "Viewer"        # read-only


class UserProfile(models.Model):
    """Per-user profile — TOTP enrollment state and the user's role."""

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="profile",
    )
    role = models.CharField(max_length=20, choices=Role.choices, default=Role.VIEWER)
    # TOTP secret encrypted at rest with Fernet (see apps/hosts/crypto.py) so a
    # database dump does not expose every admin's 2FA seed. Empty until
    # enrollment begins. Read and written through the ``totp_secret`` property,
    # which transparently decrypts on read and encrypts on write.
    totp_secret_encrypted = models.BinaryField(blank=True, default=b"")
    # Set once the user has verified a code with this secret. Until then the
    # secret is "pending" and TOTP is NOT considered enabled.
    totp_confirmed_at = models.DateTimeField(null=True, blank=True)
    # Replay-protection: the most recent TOTP code consumed by this user and
    # when it was consumed. Reused codes within the validity window are
    # rejected to prevent an intercepted code from being replayed.
    last_totp_code = models.CharField(max_length=12, blank=True, default="")
    last_totp_used_at = models.DateTimeField(null=True, blank=True)
    # The header site switcher (S1 04g): the site ids this user has ticked,
    # as strings. Empty means every site they can see. It narrows what their
    # browser session shows and never widens it; API keys ignore it.
    site_selection = models.JSONField(default=list, blank=True)
    # The user's own picture for the sidebar avatar, as a data: URI (PNG, JPEG
    # or WebP, at most AVATAR_MAX_BYTES once decoded). Empty shows the initial.
    avatar = models.TextField(blank=True, default="")

    @property
    def totp_secret(self) -> str:
        """The base32 TOTP secret in plaintext, decrypted on access."""
        return decrypt_secret(self.totp_secret_encrypted)

    @totp_secret.setter
    def totp_secret(self, value: str) -> None:
        self.totp_secret_encrypted = encrypt_secret(value or "")

    def __str__(self) -> str:
        return f"profile<{self.user_id}>"


class SecurityKey(models.Model):
    """A registered WebAuthn authenticator — security key or platform passkey.

    The credential id and public key are the raw CBOR/COSE bytes the library
    hands back; both are opaque to us and only ever passed back into it.
    ``sign_count`` is what makes a cloned authenticator detectable: the library
    refuses an assertion whose count has not advanced past what we stored.
    """

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE,
                             related_name="security_keys")
    name = models.CharField(max_length=60)
    credential_id = models.BinaryField(unique=True)
    public_key = models.BinaryField()
    sign_count = models.PositiveBigIntegerField(default=0)
    aaguid = models.CharField(max_length=36, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["created_at"]

    def __str__(self) -> str:
        return f"key {self.name!r} <user {self.user_id}>"


class TotpAttempt(models.Model):
    """One TOTP code tried for a user, kept briefly to rate-limit guessing.

    A table of its own, keyed by the user: sharing LoginAttempt let a failed
    *login* typed with the right username land in the same count, so anyone
    could lock a user out of TOTP-gated actions (architect review, 2026-10-08).
    """

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE,
                             related_name="+")
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)


class LoginAttempt(models.Model):
    """A failed console login, kept briefly to rate-limit brute forcing.

    Rows are recorded only for failures, cleared for a username on its next
    successful login, and pruned after 24 hours. DB-backed (rather than a
    per-process cache) so the limit holds across gunicorn workers and
    restarts.
    """

    username = models.CharField(max_length=150, db_index=True)
    ip = models.GenericIPAddressField(null=True, blank=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    def __str__(self) -> str:
        return f"failed login {self.username!r} from {self.ip} at {self.created_at}"


#: Personal read-only tokens (GitHub #109, phase 109.1). The third bearer
#: credential: ``vat_`` agent tokens talk as a host, the Business ``vsk_``
#: keys talk as a scoped service account, and ``vpt_`` talks as one human
#: read-only. Distinct prefixes keep the three disjoint — a class only ever
#: answers for its own.
PERSONAL_TOKEN_PREFIX = "vpt_"
#: Stored-form marker, matching ``hosts.models.TOKEN_PREFIX`` and
#: ``jackil.models.KEY_HASH_PREFIX``: the raw token is never stored, and a
#: leaked hash row cannot be replayed by presenting the hash as a token.
PERSONAL_TOKEN_HASH_PREFIX = "sha256$"


#: How many live personal tokens one account may hold (issue #109, phase 109.2).
#: A cap, not a quota to fill: an account with twenty tokens is an account whose
#: owner cannot say which dashboard is holding which one, and revoking the right
#: one becomes a guess. Retired and expired tokens do not count.
MAX_PERSONAL_TOKENS = 10

#: The expiry choices the account page offers, in days. ``None`` — no expiry —
#: is the default and is always allowed alongside these.
PERSONAL_TOKEN_EXPIRY_DAYS = (30, 90, 365)


def hash_personal_token(raw: str) -> str:
    """The stored form of a plaintext token. Always hashes, so a caller
    holding a stored value cannot present it as if it were the token."""
    return PERSONAL_TOKEN_HASH_PREFIX + hashlib.sha256(str(raw).encode()).hexdigest()


class PersonalToken(models.Model):
    """A personal read-only bearer token for one user.

    Home Assistant, n8n and Grafana need *a* credential for *a* person's
    dashboards; none of them should hold a password, an MFA-capable session,
    or a Business scoped key. So the token carries the user's role read-only
    (writes and every credential-bearing endpoint are refused server-side,
    see ``apps.accounts.api_tokens``) and expires when the user says so.

    ``user`` is the whole authorization story, as with an integration key:
    deactivating the person stops their tokens on the next request, and
    revocation here takes effect on the next request — auth state is never
    cached. The plaintext exists only in the mint response.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE,
                             related_name="personal_tokens")
    name = models.CharField(max_length=80)
    #: The first 8 characters after "vpt_", shown in lists so a user can tell
    #: their tokens apart. Never enough to use.
    prefix = models.CharField(max_length=8)
    key_hash = models.CharField(max_length=80, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    #: Optional self-expiry, decided alongside revoke and regenerate
    #: (issue #109). The create/revoke/rotate surface arrives in 109.2;
    #: enforcement is here, and so is the column, on purpose.
    expires_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]  # noqa: RUF012

    @classmethod
    def mint(cls, *, name: str, user, expires_at=None) -> tuple[PersonalToken, str]:
        """Create a token; return (row, plaintext). The plaintext exists
        only here — like every other Vigil credential."""
        raw = PERSONAL_TOKEN_PREFIX + secrets.token_urlsafe(32)
        row = cls.objects.create(
            name=name, prefix=raw[len(PERSONAL_TOKEN_PREFIX):len(PERSONAL_TOKEN_PREFIX) + 8],
            key_hash=hash_personal_token(raw), user=user, expires_at=expires_at)
        return row, raw

    @property
    def is_active(self) -> bool:
        """A revoked or expired token authenticates as nothing."""
        if self.revoked_at is not None:
            return False
        return self.expires_at is None or self.expires_at > timezone.now()

    def __str__(self) -> str:
        return f"{self.name} (vpt_{self.prefix}…)"
