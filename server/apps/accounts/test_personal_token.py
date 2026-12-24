"""Personal read-only tokens (vpt_…) — phase 109.1 (GitHub #109).

The token is a standing read grant for one human: it authenticates, it reads,
and it reaches nothing that carries a credential. These tests are the contract
for that sentence; the denylist in particular fails closed — a missed endpoint
is a security bug, so the accounts sweep below asserts whole-URL-table
coverage rather than a hand-picked list.
"""

import uuid
from datetime import timedelta

from django.conf import settings
from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from apps.accounts.api_tokens import (
    DENYLIST_URL_NAMES,
    ReadOnlyTokenPermission,
    url_name_denied,
)
from apps.accounts.models import PersonalToken, Role, UserProfile
from apps.accounts.urls import urlpatterns as accounts_urlpatterns

READ_ONLY_MESSAGE = "This token is read-only"


def make_user(username="ops", role=Role.VIEWER, password="pw-for-tests-1"):
    user = User.objects.create_user(username=username, password=password)
    UserProfile.objects.create(user=user, role=role)
    return user


class PersonalTokenTestsBase(TestCase):
    def mint(self, user, name="grafana panel", **kwargs):
        return PersonalToken.mint(name=name, user=user, **kwargs)

    def get(self, path, raw=None, **extra):
        client = APIClient()
        if raw:
            extra.setdefault("HTTP_AUTHORIZATION", f"Bearer {raw}")
        return client.get(path, **extra)


class TokenModelTests(PersonalTokenTestsBase):
    def test_stores_hash_not_raw_token(self):
        """The row holds a hash and an 8-character display prefix; the raw
        token exists only in the mint response, like every other Vigil
        credential."""
        user = make_user()
        row, raw = self.mint(user)
        self.assertTrue(raw.startswith("vpt_"))

        stored = PersonalToken.objects.get(pk=row.pk)
        self.assertTrue(stored.key_hash)
        for field in PersonalToken._meta.fields:
            self.assertNotIn(
                raw,
                str(getattr(stored, field.name) or ""),
                f"raw token leaked into {field.name}",
            )
        self.assertEqual(raw[4:12], stored.prefix)
        self.assertIsNone(stored.last_used_at)
        self.assertIsNone(stored.revoked_at)
        self.assertIsNone(stored.expires_at)
        self.assertTrue(stored.is_active)


class AuthenticationTests(PersonalTokenTestsBase):
    def test_token_reads_hosts(self):
        """A VIEWER's token reads the inventory exactly as their session
        would — role inheritance, no per-site scoping."""
        user = make_user(role=Role.VIEWER)
        _row, raw = self.mint(user)
        response = self.get("/api/v1/hosts/", raw)
        self.assertEqual(response.status_code, 200)

    def test_revoked_or_expired_token_401(self):
        user = make_user()
        row, raw = self.mint(user)
        row.revoked_at = timezone.now()
        row.save(update_fields=["revoked_at"])
        self.assertEqual(self.get("/api/v1/hosts/", raw).status_code, 401)

        row2, raw2 = self.mint(user, expires_at=timezone.now() - timedelta(seconds=1))
        self.assertFalse(row2.is_active)
        self.assertEqual(self.get("/api/v1/hosts/", raw2).status_code, 401)

    def test_deactivated_user_401(self):
        """Revoking the person revokes their tokens on the next request —
        auth state is never cached."""
        user = make_user()
        _row, raw = self.mint(user)
        user.is_active = False
        user.save(update_fields=["is_active"])
        self.assertEqual(self.get("/api/v1/hosts/", raw).status_code, 401)

    def test_bogus_vpt_token_is_401_not_fallthrough(self):
        """A vpt_ token that does not resolve must not fall through to the
        session riding along on the same request."""
        make_user()
        client = APIClient()
        client.force_login(User.objects.get(username="ops"))
        response = client.get(
            "/api/v1/hosts/", HTTP_AUTHORIZATION="Bearer vpt_" + "x" * 40
        )
        self.assertEqual(response.status_code, 401)

    def test_last_used_throttled(self):
        """last_used_at records liveness; one write a minute is enough for
        that, and one per request is not."""
        user = make_user()
        row, raw = self.mint(user)
        self.get("/api/v1/hosts/", raw)
        first = PersonalToken.objects.get(pk=row.pk).last_used_at
        self.assertIsNotNone(first)
        self.get("/api/v1/hosts/", raw)
        self.get("/api/v1/hosts/", raw)
        self.assertEqual(PersonalToken.objects.get(pk=row.pk).last_used_at, first)


class ReadOnlyEnforcementTests(PersonalTokenTestsBase):
    def test_token_cannot_write(self):
        """POST, PATCH and DELETE answer 403 with the read-only message —
        even for an admin's token; the server enforces the read grant."""
        user = make_user(role=Role.ADMIN)
        _row, raw = self.mint(user)
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {raw}")

        response = client.post("/api/v1/tags/", {"name": "by-token"}, format="json")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json(), {"error": READ_ONLY_MESSAGE})

        response = client.patch(
            f"/api/v1/tags/{uuid.uuid4().int % 10**9}/",
            {"name": "renamed"},
            format="json",
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json(), {"error": READ_ONLY_MESSAGE})

        response = client.delete(f"/api/v1/hosts/{uuid.uuid4()}/")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json(), {"error": READ_ONLY_MESSAGE})

    def test_session_requests_unaffected(self):
        """Same writes over a session behave exactly as before."""
        user = make_user(role=Role.ADMIN)
        client = APIClient()
        client.force_login(user)
        response = client.post("/api/v1/tags/", {"name": "by-session"}, format="json")
        self.assertEqual(response.status_code, 201)
        self.assertEqual(client.get("/api/v1/hosts/").status_code, 200)


class DenylistTests(PersonalTokenTestsBase):
    def test_every_accounts_endpoint_denied(self):
        """MFA, sessions, passwords, users: the whole accounts surface is
        credential-bearing. Asserted from the URL table so a new accounts
        route lands in this test before it can land in a breach."""
        for pattern in accounts_urlpatterns:
            self.assertIn(
                pattern.name,
                DENYLIST_URL_NAMES,
                f"accounts endpoint {pattern.name!r} is not denylisted",
            )

    def test_denylisted_endpoints_refuse_token(self):
        user = make_user(role=Role.ADMIN)
        _row, raw = self.mint(user)
        for path in (
            "/api/v1/accounts/totp/",
            "/api/v1/accounts/session/",
            "/api/v1/accounts/security-keys/",
            "/api/v1/agent/registry-auth/?registry=ghcr.io",
            f"/api/v1/stacks/{uuid.uuid4()}/env/reveal/",
        ):
            response = self.get(path, raw)
            self.assertEqual(response.status_code, 403, path)

    def test_token_endpoints_reserved_denied(self):
        """Phase 109.2 has not mounted the management endpoints yet; the
        reservation denies them the moment it does."""
        for name in (
            "personal-token-list",
            "personal-token-detail",
            "personal-token-revoke",
            "personal-token-rotate",
        ):
            self.assertTrue(url_name_denied(name), name)

    def test_permission_class_refuses_write_for_token(self):
        """ReadOnlyTokenPermission carries the same contract as the
        authentication layer that applies it to every request."""
        from rest_framework.exceptions import PermissionDenied
        from rest_framework.test import APIRequestFactory

        user = make_user()
        row, _raw = self.mint(user)
        drf_request = APIRequestFactory().generic("DELETE", "/api/v1/hosts/")
        drf_request.auth = row
        with self.assertRaises(PermissionDenied):
            ReadOnlyTokenPermission().has_permission(drf_request, None)
        drf_get = APIRequestFactory().generic("GET", "/api/v1/hosts/")
        drf_get.auth = row
        self.assertTrue(ReadOnlyTokenPermission().has_permission(drf_get, None))


@override_settings(
    REST_FRAMEWORK={
        **settings.REST_FRAMEWORK,
        "DEFAULT_THROTTLE_RATES": {
            **settings.REST_FRAMEWORK.get("DEFAULT_THROTTLE_RATES", {}),
            "personal_token": "3/min",
        },
    }
)
class ThrottleTests(PersonalTokenTestsBase):
    def test_token_throttle_applies(self):
        """The scoped rate is keyed on the token: over it answers 429, and a
        second token of the same user keeps working."""
        user = make_user()
        _row, raw = self.mint(user)
        _row2, raw2 = self.mint(user, name="second")
        for _ in range(3):
            self.assertEqual(self.get("/api/v1/hosts/", raw).status_code, 200)
        self.assertEqual(self.get("/api/v1/hosts/", raw).status_code, 429)
        self.assertEqual(self.get("/api/v1/hosts/", raw2).status_code, 200)
        # Sessions are not keyed by the token scope: unaffected by the burst.
        client = APIClient()
        client.force_login(user)
        self.assertEqual(client.get("/api/v1/hosts/").status_code, 200)
