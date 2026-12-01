"""Civil SSO client tests — hermetic: the "Civil" here is a locally minted
keypair and hand-forged tokens; no network anywhere."""

import json
import time
import uuid
from unittest import mock

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.contrib.auth import get_user_model
from django.test import Client, TestCase, override_settings

from apps.civilsso import client
from apps.civilsso.models import CachedCivilKey, CivilIdentity

KEY = Ed25519PrivateKey.generate()
PRIVATE_PEM = KEY.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption()).decode()
PUBLIC_PEM = KEY.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
).decode()


def forge(
    sub=None, aud="vigil", iss="civil", exp_delta=60, username="alice",
    key=PRIVATE_PEM, drop=(), **extra):
    now = int(time.time())
    claims = {
        "iss": iss, "aud": aud, "sub": sub or str(uuid.uuid4()),
        "preferred_username": username, "email": "a@example.com",
        "name": "Alice Q Example", "orgs": [],
        "iat": now, "exp": now + exp_delta, **extra,
    }
    for claim in drop:
        claims.pop(claim, None)
    return jwt.encode(claims, key, algorithm="EdDSA")


@override_settings(CIVIL_URL="http://civil.test", CIVIL_APP_SLUG="vigil")
class CallbackTests(TestCase):
    def setUp(self):
        CachedCivilKey.store(PUBLIC_PEM, "http://civil.test/api/v1/pubkey/")
        # Vigil's SetupRedirectMiddleware sends everything to /setup/ until an
        # admin exists; SSO tests exercise post-setup behavior.
        get_user_model().objects.create_superuser("setup-admin", password="x")

    def _start_state(self, state="st4te"):
        # login_start would set this; seed the session directly. The second
        # sign-in of a test uses a fresh state, as it does in a real browser.
        session = self.client.session
        session["civilsso_state"] = state
        session.pop("login_pending", None)
        session.save()

    def test_valid_token_provisions_and_logs_in(self):
        self._start_state()
        sub = str(uuid.uuid4())
        resp = self.client.get("/accounts/civil/callback",
                               {"token": forge(sub=sub), "state": "st4te"})
        # Civil vouches for the password; Vigil's own second factor follows.
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], "/login/verify/")
        identity = CivilIdentity.objects.get(civil_id=sub)
        self.assertEqual(identity.user.username, "alice")
        self.assertFalse(identity.user.has_usable_password())
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertEqual(self.client.session["login_pending"]["uid"], identity.user.pk)

    def test_second_login_reuses_mapping(self):
        sub = str(uuid.uuid4())
        for _ in range(2):
            self._start_state()
            # The two visits hand in different tokens, as two sign-ins do.
            self.client.get("/accounts/civil/callback",
                            {"token": forge(sub=sub, jti=str(uuid.uuid4())), "state": "st4te"})
        self.assertEqual(CivilIdentity.objects.count(), 1)
        self.assertEqual(get_user_model().objects.exclude(username="setup-admin").count(), 1)

    def test_username_collision_gets_suffix_not_takeover(self):
        # A pre-existing local "alice" must NOT be claimable via Civil.
        local = get_user_model().objects.create_user("alice", password="x")
        self._start_state()
        self.client.get("/accounts/civil/callback",
                        {"token": forge(), "state": "st4te"})
        identity = CivilIdentity.objects.get()
        self.assertEqual(identity.user.username, "alice-2")
        self.assertNotEqual(identity.user.pk, local.pk)

    def test_state_mismatch_fails_to_login_page(self):
        self._start_state()
        resp = self.client.get("/accounts/civil/callback",
                               {"token": forge(), "state": "WRONG"})
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login/", resp["Location"])
        self.assertEqual(CivilIdentity.objects.count(), 0)

    def test_bad_tokens_fail_closed(self):
        stranger = Ed25519PrivateKey.generate()
        stranger_pem = stranger.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()).decode()
        for label, token in [
            ("wrong audience", forge(aud="sigil")),
            ("wrong issuer", forge(iss="evil")),
            ("expired", forge(exp_delta=-120)),
            ("stranger key", forge(key=stranger_pem)),
            ("garbage", "not.a.jwt"),
        ]:
            self._start_state()
            resp = self.client.get("/accounts/civil/callback",
                                   {"token": token, "state": "st4te"})
            self.assertIn("/login/", resp["Location"], label)
            self.assertEqual(CivilIdentity.objects.count(), 0, label)

    def test_inactive_local_user_cannot_enter(self):
        sub = str(uuid.uuid4())
        user = get_user_model().objects.create_user("bob", password="x", is_active=False)
        CivilIdentity.objects.create(user=user, civil_id=sub)
        self._start_state()
        resp = self.client.get("/accounts/civil/callback",
                               {"token": forge(sub=sub), "state": "st4te"})
        self.assertIn("/login/", resp["Location"])
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_token_without_exp_is_rejected(self):
        self._start_state()
        resp = self.client.get("/accounts/civil/callback",
                               {"token": forge(drop=("exp",)), "state": "st4te"})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], "/login/?civil=failed")
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_token_without_iat_is_rejected(self):
        self._start_state()
        resp = self.client.get("/accounts/civil/callback",
                               {"token": forge(drop=("iat",)), "state": "st4te"})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], "/login/?civil=failed")
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_long_lived_token_is_rejected(self):
        self._start_state()
        resp = self.client.get("/accounts/civil/callback",
                               {"token": forge(exp_delta=3600), "state": "st4te"})
        self.assertEqual(resp["Location"], "/login/?civil=failed")
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_token_from_the_future_is_rejected(self):
        self._start_state()
        token = forge(iat=int(time.time()) + 600, exp_delta=900)
        resp = self.client.get("/accounts/civil/callback", {"token": token, "state": "st4te"})
        self.assertEqual(resp["Location"], "/login/?civil=failed")
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_token_cannot_be_used_twice(self):
        self._start_state()
        token = forge()
        self.client.get("/accounts/civil/callback", {"token": token, "state": "st4te"})
        self.assertIn("login_pending", self.client.session)
        self._start_state("second")
        resp = self.client.get("/accounts/civil/callback", {"token": token, "state": "second"})
        self.assertEqual(resp["Location"], "/login/?civil=failed")
        self.assertNotIn("login_pending", self.client.session)

    def test_respelled_token_is_still_a_repeat(self):
        # PyJWT accepts the signature segment with base64 padding added; that
        # spelling of an already accepted token must count as the same token.
        self._start_state()
        token = forge()
        self.client.get("/accounts/civil/callback", {"token": token, "state": "st4te"})
        self.assertIn("login_pending", self.client.session)
        self._start_state("second")
        resp = self.client.get("/accounts/civil/callback",
                               {"token": token + "==", "state": "second"})
        self.assertEqual(resp["Location"], "/login/?civil=failed")
        self.assertNotIn("login_pending", self.client.session)

    def test_second_browser_is_refused_the_same_token(self):
        self._start_state()
        token = forge()
        self.client.get("/accounts/civil/callback", {"token": token, "state": "st4te"})
        self.assertIn("login_pending", self.client.session)

        other = Client()
        session = other.session
        session["civilsso_state"] = "st4te"
        session.save()
        resp = other.get("/accounts/civil/callback", {"token": token, "state": "st4te"})
        self.assertEqual(resp["Location"], "/login/?civil=failed")
        self.assertNotIn("login_pending", other.session)

    def test_same_jti_twice_is_refused(self):
        jti = str(uuid.uuid4())
        first = forge(jti=jti)
        self._start_state()
        resp = self.client.get("/accounts/civil/callback", {"token": first, "state": "st4te"})
        self.assertEqual(resp.status_code, 302)

        second = forge(jti=jti)
        self._start_state("second")
        resp = self.client.get("/accounts/civil/callback", {"token": second, "state": "second"})
        self.assertEqual(resp["Location"], "/login/?civil=failed")
        self.assertNotIn("login_pending", self.client.session)

    def test_state_claim_must_match(self):
        self._start_state()
        resp = self.client.get("/accounts/civil/callback",
                               {"token": forge(state="other"), "state": "st4te"})
        self.assertEqual(resp["Location"], "/login/?civil=failed")
        self.assertNotIn("login_pending", self.client.session)

        self._start_state()
        resp = self.client.get("/accounts/civil/callback",
                               {"token": forge(state="st4te"), "state": "st4te"})
        self.assertEqual(resp.status_code, 302)
        self.assertIn("login_pending", self.client.session)

    @override_settings(CIVIL_REQUIRE_TOKEN_STATE=True)
    def test_state_claim_required_when_configured(self):
        self._start_state()
        resp = self.client.get("/accounts/civil/callback", {"token": forge(), "state": "st4te"})
        self.assertEqual(resp["Location"], "/login/?civil=failed")
        self.assertNotIn("login_pending", self.client.session)

        self._start_state()
        resp = self.client.get("/accounts/civil/callback",
                               {"token": forge(state="st4te"), "state": "st4te"})
        self.assertEqual(resp.status_code, 302)
        self.assertIn("login_pending", self.client.session)

    def test_callback_is_not_cached_or_leaked(self):
        self._start_state()
        ok = self.client.get("/accounts/civil/callback", {"token": forge(), "state": "st4te"})
        self.assertEqual(ok.status_code, 302)
        self.assertEqual(ok["Cache-Control"], "no-store")
        self.assertEqual(ok["Referrer-Policy"], "no-referrer")

        self._start_state()
        bad = self.client.get("/accounts/civil/callback", {"token": "not.a.jwt", "state": "st4te"})
        self.assertEqual(bad["Location"], "/login/?civil=failed")
        self.assertEqual(bad["Cache-Control"], "no-store")
        self.assertEqual(bad["Referrer-Policy"], "no-referrer")


@override_settings(CIVIL_URL="http://civil.test", CIVIL_APP_SLUG="vigil")
class ClientChecksTests(TestCase):
    """The same checks, at the client boundary: one accepted token per call."""

    def setUp(self):
        CachedCivilKey.store(PUBLIC_PEM, "http://civil.test/api/v1/pubkey/")

    def test_a_token_is_accepted_once(self):
        token = forge(state="st4te")
        self.assertIsNotNone(client.verify_sso_token(token, "st4te"))
        self.assertIsNone(client.verify_sso_token(token, "st4te"))

    def test_a_state_claim_needs_the_browser_state(self):
        self.assertIsNone(client.verify_sso_token(forge(state="st4te")))


@override_settings(CIVIL_URL="http://civil.test")
class KeyFetchTests(TestCase):
    """The public key signs every handoff token, so it must never arrive over a
    channel an on-path attacker can answer. urlopen is patched to prove *when*
    it is attempted — the fetch itself never happens in these tests."""

    class _Reader:
        def __init__(self, body: bytes):
            self._body = body

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self) -> bytes:
            return self._body

    def _serve_pem(self) -> mock.MagicMock:
        """A transport serving PUBLIC_PEM; returned so tests can assert on it."""
        body = json.dumps({"public_key_pem": PUBLIC_PEM}).encode()
        return mock.MagicMock(return_value=self._Reader(body))

    @override_settings(CIVIL_URL="http://civil.example")
    def test_http_key_fetch_is_refused(self):
        urlopen = self._serve_pem()
        with mock.patch("apps.civilsso.client.urllib.request.urlopen", urlopen):
            self.assertEqual(client.get_public_key(force_fetch=True), "")
        urlopen.assert_not_called()

    @override_settings(CIVIL_URL="https://civil.example")
    def test_https_key_fetch_is_allowed(self):
        urlopen = self._serve_pem()
        with mock.patch("apps.civilsso.client.urllib.request.urlopen", urlopen):
            pem = client.get_public_key(force_fetch=True)
        urlopen.assert_called_once()
        self.assertEqual(pem, PUBLIC_PEM)

    @override_settings(CIVIL_URL="http://127.0.0.1:8001")
    def test_loopback_http_is_allowed_for_development(self):
        urlopen = self._serve_pem()
        with mock.patch("apps.civilsso.client.urllib.request.urlopen", urlopen):
            pem = client.get_public_key(force_fetch=True)
        urlopen.assert_called_once()
        self.assertEqual(pem, PUBLIC_PEM)

    @override_settings(CIVIL_URL="http://10.0.0.53:8001")
    def test_plain_http_on_a_lan_host_is_refused(self):
        urlopen = self._serve_pem()
        with mock.patch("apps.civilsso.client.urllib.request.urlopen", urlopen):
            pem = client.get_public_key(force_fetch=True)
        urlopen.assert_not_called()
        self.assertEqual(pem, "")


class DisabledTests(TestCase):
    def setUp(self):
        # With no account at all, SetupRedirectMiddleware sends every page to
        # /setup/ — unless an earlier test in the same process already set its
        # once-per-process flag. A user makes this test about Civil, not order.
        get_user_model().objects.create_user("someone", password="x")

    def test_unconfigured_means_404(self):
        # No CIVIL_URL: the routes simply do not exist for this install.
        self.assertEqual(
            self.client.get("/accounts/civil/login/").status_code, 404)
        self.assertEqual(
            self.client.get("/accounts/civil/callback").status_code, 404)


@override_settings(CIVIL_URL="http://civil.test")
class LoginStartTests(TestCase):
    def setUp(self):
        # An account exists, as on any installed Vigil: otherwise
        # SetupRedirectMiddleware sends the page to /setup/, unless an earlier
        # test in the same process already set its once-per-process flag.
        get_user_model().objects.create_user("someone", password="x")

    def test_redirects_to_civil_with_state_and_callback(self):
        resp = self.client.get("/accounts/civil/login/", {"next": "/"})
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp["Location"].startswith(
            "http://civil.test/sso/authorize?"))
        self.assertIn("app=vigil", resp["Location"])
        self.assertIn("state=", resp["Location"])
        self.assertEqual(self.client.session["civilsso_next"], "/")

    def test_offsite_next_is_dropped(self):
        self.client.get("/accounts/civil/login/",
                        {"next": "https://evil.example.com/"})
        self.assertNotIn("civilsso_next", self.client.session)


class CivilConfigTests(TestCase):
    def setUp(self):
        self.admin = get_user_model().objects.create_superuser("cfgadmin", password="x")
        self.client.force_login(self.admin)

    def test_db_config_enables_feature_without_env(self):
        from . import client
        from .models import CivilConfig
        self.assertFalse(client.enabled())
        resp = self.client.post("/api/v1/civil/settings/",
                                '{"enabled": true, "url": "http://civil.lan:8100/", "app_slug": "vigil"}',
                                content_type="application/json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertTrue(resp.json()["active"])
        self.assertEqual(client.civil_url(), "http://civil.lan:8100")
        cfg = CivilConfig.current()
        self.assertTrue(cfg.enabled)

    @override_settings(CIVIL_URL="http://env-civil.lan")
    def test_env_var_still_wins(self):
        from . import client
        self.client.post("/api/v1/civil/settings/",
                         '{"enabled": true, "url": "http://db-civil.lan"}',
                         content_type="application/json")
        self.assertEqual(client.civil_url(), "http://env-civil.lan")
        resp = self.client.get("/api/v1/civil/settings/")
        self.assertTrue(resp.json()["env_override"])

    def test_settings_require_admin(self):
        get_user_model().objects.create_user("pleb2", password="x")
        c = self.client_class()
        c.login(username="pleb2", password="x")
        self.assertEqual(c.get("/api/v1/civil/settings/").status_code, 403)
