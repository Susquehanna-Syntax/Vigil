"""Redaction of likely secrets before anything is stored (Spec 4)."""
from django.test import SimpleTestCase

from apps.logs.redact import redact


class RedactTests(SimpleTestCase):
    def assertRedacted(self, text: str) -> None:
        out = redact(text)
        self.assertNotIn("sup3rs3cret", out)
        self.assertIn("***", out)

    def test_password_key_value(self):
        self.assertRedacted("mysql -u root password=sup3rs3cret")
        self.assertRedacted("login passwd=sup3rs3cret failed")
        self.assertRedacted("env PWD=sup3rs3cret")
        self.assertRedacted("config secret=sup3rs3cret")
        self.assertRedacted("auth token=sup3rs3cret expires")
        self.assertRedacted("http api_key=sup3rs3cret sent")

    def test_key_value_with_colon_separator(self):
        self.assertRedacted("Setting password: sup3rs3cret updated")

    def test_authorization_bearer(self):
        self.assertRedacted("GET /api Authorization: Bearer sup3rs3cret")

    def test_aws_access_key(self):
        out = redact("call signed with AKIAIOSFODNN7EXAMPLE by bucket")
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", out)
        self.assertIn("***", out)

    def test_pem_private_key_block(self):
        text = ("writing key:\n"
                "-----BEGIN RSA PRIVATE KEY-----\n"
                "MIIEowIBAAKCAQEA sup3rs3cret material\n"
                "-----END RSA PRIVATE KEY-----\n"
                "done")
        out = redact(text)
        self.assertNotIn("MIIEowIBAAKCAQEA", out)
        self.assertIn("PRIVATE KEY", out)

    def test_vigil_enrollment_token(self):
        self.assertRedacted("enroll with enroll_token=sup3rs3cret now")
        self.assertRedacted("rebuild answer enrollment_token=sup3rs3cret used")

    def test_bare_enrollment_token_shape(self):
        # A freshly minted enrollment token is a bare 43-character urlsafe
        # string (secrets.token_urlsafe(32)); installers and answer fetches
        # print it into paths and URLs, where no ``token=`` label guards it.
        token = "qQ7" * 14 + "z"
        self.assertEqual(len(token), 43)
        for text in (f"installer fetches /reprovision/answer/{token}/answers.json",
                     f"POST https://vigil.example/reprovision/install/{token}"):
            out = redact(text)
            self.assertNotIn(token, out)
            self.assertIn("***", out)
        # Machine identities of other lengths are not tokens: git ids and
        # digests stay readable.
        sha1 = "d" * 40
        sha256 = "e" * 64
        self.assertEqual(redact(f"commit {sha1} deployed"), f"commit {sha1} deployed")
        self.assertEqual(redact(f"image digest {sha256} pulled"),
                         f"image digest {sha256} pulled")

    def test_ordinary_text_untouched(self):
        for text in (
            "systemd[1]: Started nginx.service.",
            "kernel: ata1.00: exception Emask 0x0",
            "user alice logged in from 10.0.0.5 (password reset link mailed)",
            "cron[412]: (root) CMD (/usr/bin/thing --token-dir /var/lib/x)",
            "connection to token-service refused after 30s",
        ):
            self.assertEqual(redact(text), text)

    def test_empty_and_non_string(self):
        self.assertEqual(redact(""), "")
        self.assertEqual(redact(None), "")
        self.assertEqual(redact(42), "42")
