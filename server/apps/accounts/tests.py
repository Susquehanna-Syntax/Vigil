from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import LoginAttempt, UserProfile
from apps.accounts.permissions import OWNER
from apps.accounts.totp import (
    consume_totp,
    generate_secret,
    generate_totp,
    verify_totp,
)
from apps.accounts.views import MAX_FAILURES_PER_USERNAME
from apps.alerts.models import NotificationChannel
from apps.hosts.models import Host
from apps.instance.models import SetupChecklist
from vigil.testsupport import requires_business


class TotpSecretEncryptionTests(TestCase):
    """The TOTP secret must never be stored in plaintext."""

    def setUp(self):
        self.user = get_user_model().objects.create_user("alice", password="pw")

    def test_secret_is_encrypted_at_rest(self):
        secret = generate_secret()
        profile = UserProfile.objects.create(user=self.user)
        profile.totp_secret = secret
        profile.save()

        raw = UserProfile.objects.values_list(
            "totp_secret_encrypted", flat=True
        ).get(pk=profile.pk)
        self.assertTrue(bytes(raw), "expected ciphertext to be stored")
        self.assertNotIn(secret.encode(), bytes(raw))

        reloaded = UserProfile.objects.get(pk=profile.pk)
        self.assertEqual(reloaded.totp_secret, secret)

    def test_empty_secret_round_trips(self):
        profile = UserProfile.objects.create(user=self.user)
        self.assertEqual(profile.totp_secret, "")
        profile.totp_secret = "ABCDEFGHIJKLMNOP"
        profile.save()
        profile.totp_secret = ""
        profile.save()
        self.assertEqual(UserProfile.objects.get(pk=profile.pk).totp_secret, "")


class TotpAlgorithmTests(TestCase):
    def test_generate_and_verify(self):
        secret = generate_secret()
        code = generate_totp(secret)
        self.assertTrue(verify_totp(secret, code))
        wrong = "000000" if code != "000000" else "111111"
        self.assertFalse(verify_totp(secret, wrong))

    def test_replay_is_rejected(self):
        user = get_user_model().objects.create_user("bob", password="pw")
        profile = UserProfile.objects.create(user=user)
        profile.totp_secret = generate_secret()
        profile.totp_confirmed_at = now()
        profile.save()
        code = generate_totp(profile.totp_secret)

        ok, err = consume_totp(user, code)
        self.assertTrue(ok, err)
        ok_again, _ = consume_totp(user, code)
        self.assertFalse(ok_again, "a TOTP code must not be accepted twice")


class SetupFlowTests(TestCase):
    """Regression coverage — setup must not authenticate the browser until TOTP
    has been confirmed."""

    def test_step1_creates_account_without_logging_in(self):
        resp = self.client.post(
            "/setup/",
            {"username": "admin", "password": "supersecret1", "confirm": "supersecret1"},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(get_user_model().objects.filter(username="admin").exists())
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertIn("setup_totp_secret", self.client.session)

    def test_step2_logs_in_after_totp_confirmed(self):
        self.client.post(
            "/setup/",
            {"username": "admin", "password": "supersecret1", "confirm": "supersecret1"},
        )
        secret = self.client.session["setup_totp_secret"]
        resp = self.client.post("/setup/", {"totp_code": generate_totp(secret)})
        self.assertEqual(resp.status_code, 302)
        self.assertIn("_auth_user_id", self.client.session)

        profile = UserProfile.objects.get(user__username="admin")
        self.assertIsNotNone(profile.totp_confirmed_at)
        self.assertEqual(profile.totp_secret, secret)


class LoginRateLimitTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("alice", password="correct-horse1")

    def _fail(self, username="alice"):
        return self.client.post("/login/", {"username": username, "password": "wrong"})

    def test_lockout_after_repeated_failures_for_username(self):
        for _ in range(MAX_FAILURES_PER_USERNAME):
            resp = self._fail()
            self.assertEqual(resp.status_code, 200)
        resp = self.client.post(
            "/login/", {"username": "alice", "password": "correct-horse1"}
        )
        self.assertEqual(resp.status_code, 429)

    def test_successful_login_clears_failures(self):
        for _ in range(MAX_FAILURES_PER_USERNAME - 1):
            self._fail()
        resp = self.client.post(
            "/login/", {"username": "alice", "password": "correct-horse1"}
        )
        self.assertEqual(resp.status_code, 302)
        self.assertFalse(LoginAttempt.objects.filter(username="alice").exists())

    def test_old_failures_fall_out_of_window(self):
        for _ in range(MAX_FAILURES_PER_USERNAME):
            self._fail()
        LoginAttempt.objects.update(created_at=now() - timedelta(hours=1))
        resp = self.client.post(
            "/login/", {"username": "alice", "password": "correct-horse1"}
        )
        self.assertEqual(resp.status_code, 302)

    def test_login_rejects_offsite_next_redirect(self):
        resp = self.client.post(
            "/login/?next=https://evil.example.com/",
            {"username": "alice", "password": "correct-horse1"},
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.headers["Location"], "/login/verify/")
        # The offsite target was dropped before it was parked for later.
        self.assertEqual(self.client.session["login_pending"]["next"], "/")


class AdminGateTests(TestCase):
    """Privileged endpoints must check the admin role server-side."""

    def setUp(self):
        self.client = APIClient()
        self.viewer = get_user_model().objects.create_user("viewer", password="pw")

    def test_upload_agent_requires_admin(self):
        self.client.force_authenticate(self.viewer)
        resp = self.client.post("/agent/upload/linux-amd64/")
        self.assertEqual(resp.status_code, 403)

    def test_ad_config_requires_admin(self):
        self.client.force_authenticate(self.viewer)
        self.assertEqual(self.client.get("/api/v1/hosts/ad/").status_code, 403)
        self.assertEqual(self.client.post("/api/v1/hosts/ad/", {}).status_code, 403)

    def test_admin_user_passes_gate(self):
        admin = get_user_model().objects.create_user(
            "admin2", password="pw", is_staff=True
        )
        self.client.force_authenticate(admin)
        self.assertEqual(self.client.get("/api/v1/hosts/ad/").status_code, 200)

    def test_host_approve_requires_admin(self):
        from apps.hosts.models import Host

        host = Host.objects.create(
            hostname="pending-h", agent_token="t" * 32, status=Host.Status.PENDING,
        )
        self.client.force_authenticate(self.viewer)
        resp = self.client.post(f"/api/v1/hosts/{host.id}/approve/", {}, format="json")
        self.assertEqual(resp.status_code, 403)

    def test_host_delete_requires_admin(self):
        from apps.hosts.models import Host

        host = Host.objects.create(
            hostname="h", agent_token="u" * 32, status=Host.Status.ONLINE,
        )
        self.client.force_authenticate(self.viewer)
        resp = self.client.delete(f"/api/v1/hosts/{host.id}/")
        self.assertEqual(resp.status_code, 403)
        self.assertTrue(Host.objects.filter(pk=host.id).exists())
        # Viewing the same host stays open to any authenticated session
        self.assertEqual(self.client.get(f"/api/v1/hosts/{host.id}/").status_code, 200)


# ---------------------------------------------------------------------------
# RBAC + seats
# ---------------------------------------------------------------------------

import base64 as _b64
import json as _json
import time as _time

from django.test import override_settings
from nacl.signing import SigningKey as _SigningKey

from vigil import licensing as _licensing

from .models import Role
from .models import UserProfile as _UP
from .permissions import IsOperator, role_of

_SK = _SigningKey.generate()
_PUB = _b64.b64encode(_SK.verify_key.encode()).decode()


def _blob():
    claims = {
        "instance": _licensing.instance_id(), "org": "t", "seats": 2,
        "sites": None, "exp": int(_time.time()) + 86400, "iat": int(_time.time()),
    }
    payload = _json.dumps(claims, separators=(",", ":"), sort_keys=True).encode()

    def b64u(b):
        return _b64.urlsafe_b64encode(b).decode().rstrip("=")

    return f"{_licensing.PREFIX}.{b64u(payload)}.{b64u(_SK.sign(payload).signature)}"


@override_settings(VIGIL_LICENSE_PUBLIC_KEY=_PUB)
class RbacSeatTests(TestCase):
    def setUp(self):
        User = get_user_model()
        self.admin = User.objects.create_user("root", password="x", is_staff=True)
        self.client.force_login(self.admin)
        _licensing.reload()

    def tearDown(self):
        from apps.licensing.models import StoredLicense
        StoredLicense.replace("")
        _licensing.reload()

    def test_role_of_mapping(self):
        User = get_user_model()
        self.assertEqual(role_of(self.admin), Role.ADMIN)  # staff → admin
        plain = User.objects.create_user("plain", password="x")
        self.assertEqual(role_of(plain), Role.VIEWER)      # no profile → viewer
        _UP.objects.create(user=plain, role=Role.OPERATOR)
        fresh = User.objects.get(pk=plain.pk)  # uncached profile relation
        self.assertEqual(role_of(fresh), Role.OPERATOR)

    def test_viewer_and_admin_roles_are_free(self):
        resp = self.client.post("/api/v1/accounts/users/",
                                {"username": "v", "password": "pw12345!",
                                 "role": "viewer"})
        self.assertEqual(resp.status_code, 201, resp.content)
        resp = self.client.patch(
            f"/api/v1/accounts/users/{resp.json()['id']}/role/",
            {"role": "admin"}, content_type="application/json")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["role"], "admin")

    def test_operator_role_requires_business(self):
        resp = self.client.post("/api/v1/accounts/users/",
                                {"username": "op1", "password": "pw12345!",
                                 "role": "operator"})
        self.assertEqual(resp.status_code, 402)
        self.assertEqual(resp.json()["feature"], "rbac_advanced")
        # the half-created user must not linger
        self.assertFalse(get_user_model().objects.filter(username="op1").exists())
        _licensing.set_license(_blob())
        resp = self.client.post("/api/v1/accounts/users/",
                                {"username": "op1", "password": "pw12345!",
                                 "role": "operator"})
        self.assertEqual(resp.status_code, 201, resp.content)
        self.assertEqual(resp.json()["role"], "operator")

    def test_operator_keeps_working_after_lapse(self):
        _licensing.set_license(_blob())
        self.client.post("/api/v1/accounts/users/",
                         {"username": "op2", "password": "pw12345!",
                          "role": "operator"})
        from apps.licensing.models import StoredLicense
        StoredLicense.replace("")
        _licensing.reload()  # license gone
        op = get_user_model().objects.get(username="op2")
        self.assertTrue(IsOperator().has_permission(
            type("R", (), {"user": op})(), None))

    def test_seat_overage_never_blocks_creation(self):
        _licensing.set_license(_blob())  # 2 seats
        for i in range(4):               # 4 viewers — free, never seats
            resp = self.client.post("/api/v1/accounts/users/",
                                    {"username": f"u{i}", "password": "pw12345!"})
            self.assertEqual(resp.status_code, 201)
        self.assertEqual(_licensing.seats_used(), 1)  # just the logged-in admin
        overage = [b for b in _licensing.banners() if "seats in use" in b["message"]]
        self.assertEqual(len(overage), 0)
        # Promoting two viewers to Admin consumes two real seats → overage.
        for i in range(2):
            u = get_user_model().objects.get(username=f"u{i}")
            resp = self.client.patch(
                f"/api/v1/accounts/users/{u.pk}/role/",
                {"role": "admin"}, content_type="application/json")
            self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(_licensing.seats_used(), 3)
        overage = [b for b in _licensing.banners() if "seats in use" in b["message"]]
        self.assertEqual(len(overage), 1)

    def test_non_admin_cannot_manage_users(self):
        get_user_model().objects.create_user("pleb", password="x")
        c = self.client_class()
        c.login(username="pleb", password="x")
        self.assertEqual(c.get("/api/v1/accounts/users/").status_code, 403)


class UserDeleteTests(TestCase):
    """DELETE /api/v1/accounts/users/<id>/ — admin-only, with self and
    last-admin guards."""

    def setUp(self):
        self.client = APIClient()
        self.admin = get_user_model().objects.create_user(
            "admin", password="pw", is_staff=True
        )
        self.viewer = get_user_model().objects.create_user("viewer", password="pw")

    def _url(self, user):
        return f"/api/v1/accounts/users/{user.pk}/"

    def test_non_admin_forbidden(self):
        self.client.force_authenticate(self.viewer)
        self.assertEqual(self.client.delete(self._url(self.admin)).status_code, 403)
        self.assertTrue(get_user_model().objects.filter(pk=self.admin.pk).exists())

    def test_admin_deletes_viewer(self):
        self.client.force_authenticate(self.admin)
        self.assertEqual(self.client.delete(self._url(self.viewer)).status_code, 204)
        self.assertFalse(get_user_model().objects.filter(pk=self.viewer.pk).exists())

    def test_cannot_delete_self(self):
        self.client.force_authenticate(self.admin)
        resp = self.client.delete(self._url(self.admin))
        self.assertEqual(resp.status_code, 400)
        self.assertTrue(get_user_model().objects.filter(pk=self.admin.pk).exists())

    def test_cannot_delete_last_admin(self):
        # Promote the viewer to admin, then it becomes deletable from the other
        # admin's session; but the *only* admin cannot be removed.
        other = get_user_model().objects.create_user(
            "admin2", password="pw", is_staff=True
        )
        self.client.force_authenticate(other)
        # Deleting one of two admins is fine.
        self.assertEqual(self.client.delete(self._url(self.admin)).status_code, 204)
        # Now `other` is the last admin — deleting it (as itself) is blocked by
        # the self-guard, and by the last-admin guard from any other session.
        self.client.force_authenticate(self.viewer)  # viewer is not admin → 403
        self.assertEqual(self.client.delete(self._url(other)).status_code, 403)
        # Make the viewer an admin so we can prove the last-admin guard, not the
        # self-guard, protects `other`.
        UserProfile.objects.update_or_create(
            user=self.viewer, defaults={"role": "admin"}
        )
        self.viewer.is_staff = True
        self.viewer.save(update_fields=["is_staff"])
        self.client.force_authenticate(self.viewer)
        self.assertEqual(self.client.delete(self._url(other)).status_code, 204)
        # Only the viewer-admin remains; it cannot delete itself (self-guard).
        self.assertEqual(self.client.delete(self._url(self.viewer)).status_code, 400)


class LastSuperuserDeleteTests(TestCase):
    """DELETE /api/v1/accounts/users/<id>/ against a superuser. `role_of`
    answers OWNER for one, so the last-administrator guard alone never fired and
    an admin could delete the install's only superuser (docs/rbac.md §1.2 says
    the last superuser cannot be deleted)."""

    def setUp(self):
        self.client = APIClient()
        self.admin = get_user_model().objects.create_user(
            "admin", password="pw", is_staff=True
        )
        self.root = get_user_model().objects.create_user(
            "root", password="pw", is_superuser=True
        )

    def _url(self, user):
        return f"/api/v1/accounts/users/{user.pk}/"

    def test_admin_cannot_delete_a_superuser(self):
        self.client.force_authenticate(self.admin)
        resp = self.client.delete(self._url(self.root))
        self.assertEqual(resp.status_code, 403)
        self.assertTrue(get_user_model().objects.filter(pk=self.root.pk).exists())

    def test_admin_cannot_delete_the_last_superuser_even_with_two_admins(self):
        # Two administrators, one superuser: the count of admins is no reason to
        # let a superuser go. This is the issue's repro — it used to answer 204
        # and leave the install with no superuser at all.
        get_user_model().objects.create_user("admin2", password="pw", is_staff=True)
        self.client.force_authenticate(self.admin)
        resp = self.client.delete(self._url(self.root))
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(
            get_user_model().objects.filter(is_superuser=True).count(), 1)

    def test_last_superuser_stays_when_only_an_admin_asks(self):
        # Two superusers: deleting one is allowed…
        second = get_user_model().objects.create_user(
            "root2", password="pw", is_superuser=True
        )
        self.client.force_authenticate(second)
        self.assertEqual(self.client.delete(self._url(self.root)).status_code, 204)
        # …so the survivor is now the last one, and an admin's second delete
        # attempt answers 403: nobody above them is left to do it.
        self.client.force_authenticate(self.admin)
        resp = self.client.delete(self._url(second))
        self.assertEqual(resp.status_code, 403)
        self.assertTrue(get_user_model().objects.filter(pk=second.pk).exists())

    def test_superuser_deleting_one_of_two_superusers_leaves_one(self):
        second = get_user_model().objects.create_user(
            "root2", password="pw", is_superuser=True
        )
        self.client.force_authenticate(second)
        # `root` stays a superuser, so there is still someone to log in as.
        self.assertEqual(self.client.delete(self._url(self.root)).status_code, 204)
        self.assertTrue(get_user_model().objects.filter(pk=second.pk).exists())

    def test_superuser_deletes_a_non_superuser(self):
        viewer = get_user_model().objects.create_user("viewer", password="pw")
        self.client.force_authenticate(self.root)
        self.assertEqual(self.client.delete(self._url(viewer)).status_code, 204)
        self.assertFalse(get_user_model().objects.filter(pk=viewer.pk).exists())

    def test_last_admin_check_counts_superusers(self):
        # The superuser is an administrator too, so removing the staff admin
        # cannot leave the install without one — and with a second superuser to
        # do the deleting, there is no "last administrator" at all.
        second = get_user_model().objects.create_user(
            "root2", password="pw", is_superuser=True
        )
        self.client.force_authenticate(second)
        self.assertEqual(self.client.delete(self._url(self.admin)).status_code, 204)
        self.assertEqual(role_of(self.root), OWNER)


def _profile(user) -> UserProfile:
    """The user's profile row, created on first ask — as the views' own
    ``_get_or_create_profile`` does. No signal creates it."""
    profile, _ = UserProfile.objects.get_or_create(user=user)
    return profile


class ApiSchemaShapeTests(TestCase):
    """Phase 41: the responses of the TOTP and user-management endpoints still
    have the keys ``apps/accounts/api_schema.py`` documents. The serializers
    render nothing, so a renamed key would leave the schema quietly wrong."""

    def setUp(self):
        self.client = APIClient()
        self.admin = get_user_model().objects.create_user(
            "root", password="pw", is_staff=True)
        self.client.force_login(self.admin)

    def test_41_responses_match_the_api_schema(self):
        from vigil.schema_check import assert_shape

        from .api_schema import (
            AccountsDetailSerializer,
            AccountsSettingsAccessSerializer,
            AccountsTotpEnrolledSerializer,
            AccountsTotpEnrollStartSerializer,
            AccountsTotpStatusSerializer,
            AccountsUserRowSerializer,
            AccountsUsersIndexSerializer,
        )

        assert_shape(self, self.client.get("/api/v1/accounts/settings-access/").json(),
                     AccountsSettingsAccessSerializer)
        assert_shape(self, self.client.get("/api/v1/accounts/totp/").json(),
                     AccountsTotpStatusSerializer)
        assert_shape(self, self.client.post("/api/v1/accounts/totp/enroll/", {}).json(),
                     AccountsTotpEnrollStartSerializer)

        secret = self.client.post("/api/v1/accounts/totp/enroll/", {}).json()["secret"]
        assert_shape(self, self.client.post(
            "/api/v1/accounts/totp/enroll/confirm/",
            {"code": generate_totp(secret)}, content_type="application/json").json(),
            AccountsTotpEnrolledSerializer)

        created = self.client.post("/api/v1/accounts/users/",
                                   {"username": "sch", "password": "pw12345!",
                                    "role": "viewer"})
        self.assertEqual(created.status_code, 201, created.content)
        # With the new user present, GET lists at least one row: an empty list
        # would check no item shape at all.
        assert_shape(self, self.client.get("/api/v1/accounts/users/").json(),
                     AccountsUsersIndexSerializer)
        assert_shape(self, self.client.patch(
            f"/api/v1/accounts/users/{created.json()['id']}/role/",
            {"role": "admin"}, content_type="application/json").json(),
            AccountsUserRowSerializer)

        # A user-management refusal is {"detail": ...}, not the TOTP views'
        # {"error": ...}: both shapes are documented, so check the pair here.
        assert_shape(self, self.client.patch(
            f"/api/v1/accounts/users/{created.json()['id']}/role/",
            {"role": "wizard"}, content_type="application/json").json(),
            AccountsDetailSerializer)

    def test_41_the_totp_disable_and_debug_code_responses_match(self):
        from vigil.schema_check import assert_shape

        from .api_schema import (
            AccountsErrorSerializer,
            AccountsTotpCodeSerializer,
            AccountsTotpEnrolledSerializer,
        )

        secret = generate_secret()
        profile = _profile(self.admin)
        profile.totp_secret = secret
        profile.totp_confirmed_at = now()
        profile.save()

        # In this suite DEBUG is off, which is what the endpoint refuses with;
        # the code it hands out on a debug build is {"code": ...}.
        assert_shape(self, self.client.post(
            "/api/v1/accounts/totp/debug-code/", {}).json(),
            AccountsErrorSerializer)
        assert_shape(self, {"code": generate_totp(secret)},
                     AccountsTotpCodeSerializer)

        # Re-enrolling over a confirmed secret is the documented refusal...
        assert_shape(self, self.client.post("/api/v1/accounts/totp/enroll/", {}).json(),
                     AccountsErrorSerializer)
        # ...and disabling with a current code answers with the new state.
        resp = self.client.post("/api/v1/accounts/totp/disable/",
                                {"code": generate_totp(secret)},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 200, resp.content)
        assert_shape(self, resp.json(), AccountsTotpEnrolledSerializer)


class ContentSecurityPolicyTests(TestCase):
    """The policy is only worth having if it actually forbids inline script.

    'unsafe-inline' in script-src is the directive that would let an injected
    <script> run, so the whole point of the inline-handler sweep was being able
    to drop it. A future change that puts it back would be silent without this.
    """

    def setUp(self):
        self.user = get_user_model().objects.create_user(
            username="op", password="pw", is_staff=True, is_superuser=True)
        self.client.force_login(self.user)

    def _policy(self):
        resp = self.client.get("/")
        return resp, resp.headers.get("Content-Security-Policy", "")

    def test_script_src_does_not_allow_inline(self):
        _resp, policy = self._policy()
        script = next(d for d in policy.split(";") if d.strip().startswith("script-src"))
        self.assertNotIn("'unsafe-inline'", script)
        self.assertNotIn("'unsafe-eval'", script)

    def test_style_src_allows_no_inline_but_display_none(self):
        import base64
        import hashlib

        _resp, policy = self._policy()
        style = next(d for d in policy.split(";") if d.strip().startswith("style-src"))
        self.assertNotIn("'unsafe-inline'", style)
        self.assertIn("'nonce-", style)
        want = base64.b64encode(hashlib.sha256(b"display:none;").digest()).decode()
        self.assertIn(f"'sha256-{want}'", style)
        self.assertEqual(style.count("'sha256-"), 1, style)

    def test_the_policy_carries_a_nonce_that_matches_the_page(self):
        """The two genuinely inline blocks in base.html run on this nonce; if
        the header and the page disagree, the page silently loses its theme
        bootstrap and every handler registration."""
        import re

        resp, policy = self._policy()
        match = re.search(r"'nonce-([A-Za-z0-9_-]+)'", policy)
        self.assertIsNotNone(match, f"no nonce in policy: {policy}")
        self.assertIn(f'nonce="{match.group(1)}"', resp.content.decode())

    def test_the_nonce_changes_between_requests(self):
        """A fixed nonce is the same as no nonce."""
        import re

        first = re.search(r"'nonce-([A-Za-z0-9_-]+)'",
                          self._policy()[1]).group(1)
        second = re.search(r"'nonce-([A-Za-z0-9_-]+)'",
                           self._policy()[1]).group(1)
        self.assertNotEqual(first, second)

    def test_the_dangerous_directives_are_locked_down(self):
        _resp, policy = self._policy()
        self.assertIn("object-src 'none'", policy)
        self.assertIn("frame-ancestors 'none'", policy)
        self.assertIn("base-uri 'self'", policy)
        self.assertIn("form-action 'self'", policy)

    def test_an_existing_policy_is_not_overwritten(self):
        """An operator fronting Vigil with a proxy that sets a stricter policy
        should win."""
        from apps.accounts.csp import ContentSecurityPolicyMiddleware

        class _Resp(dict):
            def __contains__(self, key):
                return dict.__contains__(self, key)

        existing = _Resp()
        existing["Content-Security-Policy"] = "default-src 'none'"
        mw = ContentSecurityPolicyMiddleware(lambda req: existing)

        class _Req:
            pass

        out = mw(_Req())
        self.assertEqual(out["Content-Security-Policy"], "default-src 'none'")

    def test_pages_switch_off_unused_browser_features(self):
        """ZAP baseline: Permissions-Policy and Cross-Origin-Resource-Policy
        were missing. WebAuthn must stay on: hardware keys use it."""
        resp = self.client.get("/login/")
        policy = resp["Permissions-Policy"]
        self.assertIn("camera=()", policy)
        self.assertIn("publickey-credentials-get=(self)", policy)
        self.assertEqual(resp["Cross-Origin-Resource-Policy"], "same-origin")


class DashboardFirstRunCardTests(TestCase):
    def setUp(self):
        self.admin = get_user_model().objects.create_user("setup-admin", password="pw")
        UserProfile.objects.create(user=self.admin, role=Role.ADMIN)
        self.client.force_login(self.admin)

    def card_shown(self):
        """The page is huge, so return the fact rather than the body."""
        return 'id="first-run-card"' in self.client.get("/").content.decode()

    @override_settings(VIGIL_PUBLIC_URL="")
    def test_card_present_for_admin_with_an_open_step(self):
        self.assertTrue(self.card_shown())
        self.assertIn("Set the public URL", self.client.get("/").content.decode())

    @override_settings(VIGIL_PUBLIC_URL="")
    def test_card_absent_when_dismissed(self):
        checklist = SetupChecklist.load()
        checklist.dismissed_at = now()
        checklist.save()

        self.assertFalse(self.card_shown())

    @override_settings(VIGIL_PUBLIC_URL="https://monitor.example.test")
    def test_card_absent_when_all_steps_done(self):
        Host.objects.create(
            hostname="first-web",
            agent_token="dashboard-first-run-online-token",
            status=Host.Status.ONLINE,
        )
        NotificationChannel.objects.create(
            name="ops webhook",
            kind="webhook",
            config={"url": "https://hooks.example.test/vigil"},
        )
        checklist = SetupChecklist.load()
        checklist.reviewed_default_rules_at = now()
        checklist.save()

        self.assertFalse(self.card_shown())

    @override_settings(VIGIL_PUBLIC_URL="")
    def test_card_absent_for_a_non_admin(self):
        viewer = get_user_model().objects.create_user("setup-viewer", password="pw")
        UserProfile.objects.create(user=viewer, role=Role.VIEWER)
        Host.objects.create(
            hostname="elsewhere",
            agent_token="dashboard-first-run-viewer-token",
            status=Host.Status.ONLINE,
        )

        self.client.force_login(viewer)
        self.assertFalse(self.card_shown())

    @requires_business
    @override_settings(VIGIL_PUBLIC_URL="")
    def test_card_absent_for_an_admin_of_one_site(self):
        from apps_business.sites.models import HostSiteAssignment, Site, UserSiteRole

        west = Site.objects.create(name="West", slug="west")
        HostSiteAssignment.objects.create(
            host=Host.objects.create(
                hostname="west-1",
                agent_token="dashboard-first-run-west-token",
                status=Host.Status.ONLINE,
            ),
            site=west,
        )
        site_admin = get_user_model().objects.create_user("west-admin", password="pw")
        UserProfile.objects.create(user=site_admin, role=Role.VIEWER)
        UserSiteRole.objects.create(user=site_admin, site=west, role=Role.ADMIN)

        self.client.force_login(site_admin)
        self.assertFalse(self.card_shown())
