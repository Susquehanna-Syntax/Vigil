"""Adding a TOTP factor costs the factor you already have (sec-01).

``security_key_register_options`` has always required the existing second
factor before a new key could be added. TOTP enrollment is the same kind of
change to the account — it adds a way back in — so a session alone must not be
able to enrol an attacker's authenticator:

  1. a user with any second factor cannot *start* enrollment without presenting
     it (a current TOTP code or a ``wa_`` key token);
  2. *confirm* only succeeds after a gated start in the same session, so an
     unconfirmed secret left in another session cannot be confirmed here;
  3. a user with no factor at all enrolls exactly as before — the first factor
     stays free, or nobody could ever add one.

A real authenticator cannot run in a test, so the key token is minted straight
into the cache, the way ``test_security_keys.py`` does: what these tests check
is which gate the views consult, not the WebAuthn ceremony behind it.
"""
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase
from rest_framework.test import APIClient

from apps.accounts import webauthn_keys
from apps.accounts.models import SecurityKey, UserProfile
from apps.accounts.totp import generate_secret, generate_totp, require_totp_confirmation

ENROLL_URL = "/api/v1/accounts/totp/enroll/"
CONFIRM_URL = "/api/v1/accounts/totp/enroll/confirm/"
KEY_TOKEN = webauthn_keys.KEY_TOKEN_PREFIX + "t"


class _EnrollGateTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = get_user_model().objects.create_user("root", password="pw")
        UserProfile.objects.create(user=self.user)
        self.client.force_authenticate(self.user)
        # The TOTP attempt limiter lives in the cache.
        cache.clear()

    def add_key(self, name: str = "YubiKey") -> SecurityKey:
        return SecurityKey.objects.create(user=self.user, name=name,
                                          credential_id=b"cred-1", public_key=b"pk")

    def mint_key_token(self) -> str:
        cache.set(f"webauthn:token:{KEY_TOKEN}", self.user.id, 60)
        return KEY_TOKEN

    def set_unconfirmed_secret(self, secret: str) -> None:
        profile = self.user.profile
        profile.totp_secret = secret
        profile.totp_confirmed_at = None
        profile.save(update_fields=["totp_secret_encrypted", "totp_confirmed_at"])


class StartGateTests(_EnrollGateTests):
    def test_key_only_user_cannot_start_without_a_factor(self):
        self.add_key()
        resp = self.client.post(ENROLL_URL, {}, format="json")
        self.assertEqual(resp.status_code, 401, resp.content)
        self.user.profile.refresh_from_db()
        self.assertEqual(self.user.profile.totp_secret, "")

    def test_key_only_user_can_start_with_a_key_token(self):
        self.add_key()
        resp = self.client.post(ENROLL_URL, {"totp": self.mint_key_token()}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertTrue(resp.json()["secret"])

    def test_key_only_user_full_enrollment_with_key_token(self):
        self.add_key()
        start = self.client.post(ENROLL_URL, {"totp": self.mint_key_token()}, format="json")
        self.assertEqual(start.status_code, 200, start.content)
        secret = start.json()["secret"]
        confirm = self.client.post(CONFIRM_URL, {"code": generate_totp(secret)},
                                   content_type="application/json")
        self.assertEqual(confirm.status_code, 200, confirm.content)
        self.assertEqual(confirm.json(), {"enrolled": True})
        self.user.profile.refresh_from_db()
        self.assertIsNotNone(self.user.profile.totp_confirmed_at)


class NoFactorTests(_EnrollGateTests):
    def test_user_with_no_factor_can_enroll(self):
        start = self.client.post(ENROLL_URL, {}, format="json")
        self.assertEqual(start.status_code, 200, start.content)
        secret = start.json()["secret"]
        confirm = self.client.post(CONFIRM_URL, {"code": generate_totp(secret)},
                                   content_type="application/json")
        self.assertEqual(confirm.status_code, 200, confirm.content)
        self.assertEqual(confirm.json(), {"enrolled": True})


class ConfirmGateTests(_EnrollGateTests):
    def test_confirm_needs_a_start_in_this_session(self):
        secret = generate_secret()
        self.set_unconfirmed_secret(secret)
        resp = self.client.post(CONFIRM_URL, {"code": generate_totp(secret)},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.user.profile.refresh_from_db()
        self.assertIsNone(self.user.profile.totp_confirmed_at)


class AttackTests(_EnrollGateTests):
    def test_attacker_cannot_reach_the_gate(self):
        """A session and somebody's authenticator app still add nothing.

        The guess-and-confirm sequence a stolen session has: start without the
        factor, confirm whatever secret is on the profile anyway, then try to
        spend an existing TOTP code it cannot see. Each step is refused.
        """
        self.add_key()
        self.assertEqual(self.client.post(ENROLL_URL, {}, format="json").status_code, 401)
        attacker_secret = generate_secret()
        confirm = self.client.post(CONFIRM_URL, {"code": generate_totp(attacker_secret)},
                                   content_type="application/json")
        self.assertEqual(confirm.status_code, 400, confirm.content)
        self.user.profile.refresh_from_db()
        self.assertIsNone(self.user.profile.totp_confirmed_at)
        # A code for a secret that is not the user's never opens the gate.
        self.assertIsNotNone(require_totp_confirmation(self.user,
                                                       {"totp": generate_totp(attacker_secret)}))
