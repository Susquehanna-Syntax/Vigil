"""Civil SSO client tests — hermetic: the "Civil" here is a locally minted
keypair and hand-forged tokens; no network anywhere."""

import base64
import json
import time
import uuid
from unittest import mock

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from django.conf import settings as dj_settings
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

# Civil's PQ half (pq.1): a second key over the same bytes, published as raw
# base64 next to the PEM. Test-only; production never holds a private key here.
PQ_KEY = MLDSA65PrivateKey.generate()
PQ_RAW_B64 = base64.b64encode(PQ_KEY.public_key().public_bytes_raw()).decode()


def _b64url_nopad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def pq_sign(token: str, key=PQ_KEY, context=client.PQ_SSO_CONTEXT) -> str:
    """Civil's ML-DSA signature over the JWS signing input, as the wire sends it."""
    signing_input = token.rsplit(".", 1)[0].encode("ascii")
    return _b64url_nopad(key.sign(signing_input, context))


def store_civil_key(pq_raw_b64: str = "") -> None:
    CachedCivilKey.store(PUBLIC_PEM, "http://civil.test/api/v1/pubkey/",
                         pq_public_key_b64=pq_raw_b64)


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
        # login_start would set this; seed the session directly. Tokens are
        # forged with the default literal, so a test that signs in twice needs
        # a fresh state for its second round — as a real browser would. The
        # claim keeps its literal form so "must contain a period" stays tested.
        if self.client.session.get("civilsso_state") is not None:
            self._state_seq = getattr(self, "_state_seq", 0) + 1
            state = f"st4te.{self._state_seq}"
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


class _MldsaUnavailable(ImportError):
    """Stand-in for an old `cryptography` without the ML-DSA primitives."""


def _no_mldsa():
    def boom(*args, **kwargs):
        raise _MldsaUnavailable()

    return boom


@override_settings(CIVIL_URL="http://civil.test", CIVIL_APP_SLUG="vigil")
class HybridPQVerificationTests(TestCase):
    """pq.4: when Vigil holds Civil's ML-DSA key, the PQ signature over the
    same bytes is required too; without a key nothing changes."""

    def test_stored_pq_key_and_valid_sig_verify(self):
        store_civil_key(PQ_RAW_B64)
        token = forge(state="st4te")
        claims = client.verify_sso_token(token, "st4te", pq_sign(token))
        self.assertIsNotNone(claims)
        # The point is comparing with what the token says; verifying it was the line above.
        said = jwt.decode(token, options={"verify_signature": False})  # nosemgrep: unverified-jwt-decode
        self.assertEqual(claims["sub"], said["sub"])

    def test_stored_pq_key_and_missing_sig_is_refused(self):
        store_civil_key(PQ_RAW_B64)
        token = forge(state="st4te")
        self.assertIsNone(client.verify_sso_token(token, "st4te", ""))

    def test_stored_pq_key_and_invalid_sig_is_refused(self):
        store_civil_key(PQ_RAW_B64)
        token = forge(state="st4te")
        other = MLDSA65PrivateKey.generate()
        self.assertIsNone(client.verify_sso_token(token, "st4te", pq_sign(token, key=other)))

    def test_garbage_pq_sig_is_refused(self):
        store_civil_key(PQ_RAW_B64)
        token = forge(state="st4te")
        self.assertIsNone(client.verify_sso_token(token, "st4te", "not-base64!!"))

    def test_wrong_context_pq_sig_is_refused(self):
        # A signature over the same bytes under a different context string is
        # not the same assertion; it must not verify.
        store_civil_key(PQ_RAW_B64)
        token = forge(state="st4te")
        self.assertIsNone(client.verify_sso_token(
            token, "st4te", pq_sign(token, context=b"civil-sso-v0")))

    def test_pq_sig_over_the_wrong_message_is_refused(self):
        store_civil_key(PQ_RAW_B64)
        token = forge(state="st4te")
        other_token = forge(state="st4te")
        self.assertIsNone(client.verify_sso_token(token, "st4te", pq_sign(other_token)))

    def test_ed25519_failure_still_rejects_even_with_a_valid_pq_sig(self):
        store_civil_key(PQ_RAW_B64)
        stranger = Ed25519PrivateKey.generate()
        stranger_pem = stranger.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()).decode()
        token = forge(state="st4te", key=stranger_pem)
        self.assertIsNone(client.verify_sso_token(token, "st4te", pq_sign(token)))

    def test_no_pq_key_ignores_pq_sig(self):
        store_civil_key("")
        token = forge(state="st4te")
        claims = client.verify_sso_token(token, "st4te", pq_sign(token))
        self.assertIsNotNone(claims)

    def test_malformed_stored_pq_key_fails_closed(self):
        # Right length, wrong bytes: from_public_bytes accepts the shape and a
        # real ML-DSA signature then fails against it.
        store_civil_key(base64.b64encode(b"\x00" * 1952).decode())
        token = forge(state="st4te")
        self.assertIsNone(client.verify_sso_token(token, "st4te", pq_sign(token)))

    def test_a_refused_pq_sig_does_not_use_up_the_token(self):
        # A handoff whose pq parameter was stripped in transit must not burn the
        # token: the real browser, with the signature, still signs in.
        store_civil_key(PQ_RAW_B64)
        token = forge(state="st4te")
        self.assertIsNone(client.verify_sso_token(token, "st4te", ""))
        self.assertIsNotNone(client.verify_sso_token(token, "st4te", pq_sign(token)))

    def test_short_stored_pq_key_fails_closed(self):
        # Wrong size: rejected when the key is loaded, not skipped.
        store_civil_key(base64.b64encode(b"too-short").decode())
        token = forge(state="st4te")
        self.assertIsNone(client.verify_sso_token(token, "st4te", pq_sign(token)))

    def test_pq_unavailable_with_a_stored_key_refuses_and_logs_once(self):
        # The one-error flag is per-process state, so reset it around the run.
        store_civil_key(PQ_RAW_B64)
        client._PQ_UNAVAILABLE_LOGGED = False
        try:
            with (mock.patch.object(client, "_mldsa_public_key", _no_mldsa()),
                  self.assertLogs("civilsso", level="WARNING") as logs):
                for n in range(3):
                    token = forge(state=f"npq-{n}")
                    # A fresh jti each time: the same token twice in a row is
                    # refused by replay protection, not by PQ.
                    self.assertIsNone(client.verify_sso_token(token, f"npq-{n}",
                                                              pq_sign(token)))
            errors = [line for line in logs.output if line.startswith("ERROR")]
            self.assertEqual(len(errors), 1)
        finally:
            client._PQ_UNAVAILABLE_LOGGED = False

    def test_pq_sig_with_foreign_alphabet_is_refused(self):
        # Lenient base64 decoding would turn '+' and '/' into urlsafe bytes and
        # decode a garbage parameter; the strict check must reject it instead.
        store_civil_key(PQ_RAW_B64)
        token = forge(state="st4te")
        self.assertIsNone(client.verify_sso_token(token, "st4te", "a+b/c" * 50))

    def test_pq_unavailable_without_a_stored_key_is_not_an_error(self):
        store_civil_key("")
        token = forge(state="st4te")
        with mock.patch.object(client, "_mldsa_public_key", _no_mldsa()):
            self.assertIsNotNone(client.verify_sso_token(token, "st4te"))


@override_settings(CIVIL_URL="http://civil.test", CIVIL_APP_SLUG="vigil")
class RequirePQSettingTests(TestCase):
    def test_require_pq_without_a_stored_key_refuses(self):
        store_civil_key("")
        token = forge(state="st4te")
        with override_settings(CIVIL_REQUIRE_PQ=True):
            self.assertIsNone(client.verify_sso_token(token, "st4te", pq_sign(token)))

    def test_require_pq_with_a_stored_key_and_valid_sig_verifies(self):
        store_civil_key(PQ_RAW_B64)
        token = forge(state="st4te")
        with override_settings(CIVIL_REQUIRE_PQ=True):
            self.assertIsNotNone(client.verify_sso_token(token, "st4te", pq_sign(token)))

    def test_default_setting_does_not_require_pq(self):
        store_civil_key("")
        token = forge(state="st4te")
        self.assertFalse(getattr(dj_settings, "CIVIL_REQUIRE_PQ", True))
        self.assertIsNotNone(client.verify_sso_token(token, "st4te"))


@override_settings(CIVIL_URL="http://civil.test")
class CallbackPQTests(TestCase):
    """The callback hands the `pq` query parameter to the verifier."""

    def setUp(self):
        get_user_model().objects.create_superuser("setup-admin", password="x")

    def _start_state(self, state):
        # login_start would set this; seed the session directly.
        session = self.client.session
        session["civilsso_state"] = state
        session.pop("login_pending", None)
        session.save()

    def test_callback_passes_the_pq_param(self):
        store_civil_key(PQ_RAW_B64)
        self._start_state("pq-ok")
        token = forge(state="pq-ok")
        resp = self.client.get("/accounts/civil/callback",
                               {"token": token, "state": "pq-ok", "pq": pq_sign(token)})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], "/login/verify/")

    def test_callback_without_the_pq_param_fails(self):
        store_civil_key(PQ_RAW_B64)
        self._start_state("pq-missing")
        resp = self.client.get("/accounts/civil/callback",
                               {"token": forge(state="pq-missing"), "state": "pq-missing"})
        self.assertEqual(resp["Location"], "/login/?civil=failed")


@override_settings(CIVIL_URL="https://civil.example")
class PQKeyFetchTests(TestCase):
    """The pubkey document's pq fields are cached with the PEM and replaced by
    the next fetch, so a rotation moves both halves together."""

    class _Reader:
        def __init__(self, body: bytes):
            self._body = body

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self) -> bytes:
            return self._body

    def _serve(self, payload: dict) -> mock.MagicMock:
        return mock.MagicMock(return_value=self._Reader(json.dumps(payload).encode()))

    def test_fetch_stores_pq_public_key(self):
        urlopen = self._serve({"public_key_pem": PUBLIC_PEM,
                               "pq_algorithm": "ML-DSA-65",
                               "pq_public_key": PQ_RAW_B64})
        with mock.patch("apps.civilsso.client.urllib.request.urlopen", urlopen):
            client.get_public_key(force_fetch=True)
        row = CachedCivilKey.objects.get()
        self.assertEqual(row.public_key_pem, PUBLIC_PEM)
        self.assertEqual(row.pq_public_key_b64, PQ_RAW_B64)

    def test_a_malformed_published_pq_key_keeps_the_cached_keys(self):
        store_civil_key(PQ_RAW_B64)
        for bad in ("not base64!!", base64.b64encode(b"short").decode()):
            with self.subTest(bad=bad):
                urlopen = self._serve({"public_key_pem": "-----new-----",
                                       "pq_algorithm": "ML-DSA-65", "pq_public_key": bad})
                with mock.patch("apps.civilsso.client.urllib.request.urlopen", urlopen):
                    self.assertEqual(client.get_public_key(force_fetch=True), PUBLIC_PEM)
                row = CachedCivilKey.objects.get()
                self.assertEqual((row.public_key_pem, row.pq_public_key_b64),
                                 (PUBLIC_PEM, PQ_RAW_B64))

    def test_dropping_the_pq_key_is_logged(self):
        store_civil_key(PQ_RAW_B64)
        urlopen = self._serve({"public_key_pem": PUBLIC_PEM})
        with mock.patch("apps.civilsso.client.urllib.request.urlopen", urlopen), \
                self.assertLogs("civilsso", "WARNING") as logs:
            client.get_public_key(force_fetch=True)
        self.assertIn("no longer publishes a post-quantum key", "\n".join(logs.output))

    def test_rotation_replaces_both_halves(self):
        store_civil_key(PQ_RAW_B64)
        new_key = MLDSA65PrivateKey.generate()
        new_raw = base64.b64encode(new_key.public_key().public_bytes_raw()).decode()
        new_pem = Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()
        urlopen = self._serve({"public_key_pem": new_pem, "pq_public_key": new_raw})
        with mock.patch("apps.civilsso.client.urllib.request.urlopen", urlopen):
            client.get_public_key(force_fetch=True)
        self.assertEqual(CachedCivilKey.objects.count(), 1)
        row = CachedCivilKey.objects.get()
        self.assertEqual(row.pq_public_key_b64, new_raw)
        # The retired PQ key no longer verifies anything.
        token = forge(state="st4te")
        self.assertIsNone(client.verify_sso_token(token, "st4te", pq_sign(token)))

    def test_old_civil_without_pq_fields_clears_the_stored_pq_key(self):
        store_civil_key(PQ_RAW_B64)
        urlopen = self._serve({"public_key_pem": PUBLIC_PEM})
        with mock.patch("apps.civilsso.client.urllib.request.urlopen", urlopen):
            client.get_public_key(force_fetch=True)
        row = CachedCivilKey.objects.get()
        self.assertEqual(row.pq_public_key_b64, "")
        token = forge(state="st4te")
        self.assertIsNotNone(client.verify_sso_token(token, "st4te"))
