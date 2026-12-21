"""The PKG postinstall (issue #99 phase 3), run for real in bash against a
scratch filesystem, the way test_install_sec3.py runs the install.sh block.

The three absolute roots of the script are pointed into the scratch dir and
chown/launchctl are stubbed; everything else — the install.env parse, the
validation and the agent.yml it writes — is the shipped script."""
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

PLIST_NAME = "com.susquehannasyntax.vigil-agent.plist"
ENROLL_KEY = "t3st-enr0ll_K3y-0123456789"


class PkgPostinstallTests(SimpleTestCase):
    ROOT = Path(settings.BASE_DIR).parent
    SCRIPT = ROOT / "agent" / "packaging" / "pkg" / "postinstall"

    def setUp(self):
        if os.name == "nt" or not shutil.which("bash"):
            self.skipTest("the postinstall harness runs in bash")
        self.assertTrue(self.SCRIPT.is_file(), f"{self.SCRIPT} is missing")

    def _path_map(self, root):
        return (
            ("CONF_DIR=/etc/vigil", f'CONF_DIR="{root}/etc-vigil"'),
            ('SUPPORT_DIR="/Library/Application Support/Vigil"',
             f'SUPPORT_DIR="{root}/support"'),
            (f'PLIST="/Library/LaunchDaemons/{PLIST_NAME}"',
             f'PLIST="{root}/LaunchDaemons/{PLIST_NAME}"'),
        )

    def _run(self, env_text, config_text=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = self.root = Path(tmp.name)
        (root / "LaunchDaemons").mkdir()
        (root / "LaunchDaemons" / PLIST_NAME).write_text("<plist/>\n")
        body = self.SCRIPT.read_text(encoding="utf-8")
        for old, new in self._path_map(root):
            self.assertIn(old, body, "postinstall changed shape; retarget the harness")
            body = body.replace(old, new)
        support = root / "support"
        support.mkdir()
        if env_text is not None:
            (support / "install.env").write_text(env_text, encoding="utf-8")
        config = root / "etc-vigil" / "agent.yml"
        if config_text is not None:
            config.parent.mkdir(parents=True, exist_ok=True)
            config.write_text(config_text, encoding="utf-8")
        harness = "chown() { :; }\nlaunchctl() { :; }\n" + body
        result = subprocess.run(["bash", "-c", harness],
                                capture_output=True, text=True, timeout=30)
        log = support / "install.log"
        return (result,
                config.read_text(encoding="utf-8") if config.exists() else "",
                log.read_text(encoding="utf-8") if log.exists() else "")

    def test_a_fresh_install_writes_the_config_from_install_env(self):
        result, text, log = self._run(
            "VIGIL_SERVER=https://vigil.example.com\n"
            f"VIGIL_ENROLL_KEY={ENROLL_KEY}\n"
            "VIGIL_SITE=berlin\n"
            "VIGIL_SERVER_PUBLIC_KEY=q1Ivm7G1oQ0kq5mH0q2N4u3mXyZ9b8F6c5d4e3f2a1A=\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('server_url: "https://vigil.example.com"', text)
        self.assertRegex(text, r'(?m)^agent_token: "[0-9a-f]{64}"$')
        self.assertRegex(text, r"(?m)^mode: monitor$")
        self.assertIn(f'enroll_key: "{ENROLL_KEY}"', text)
        self.assertIn("  - 'site:berlin'", text)
        self.assertIn('server_public_key: "q1Ivm7G1oQ0kq5mH0q2N4u3mXyZ9b8F6c5d4e3f2a1A="', text)
        self.assertIn("allowlist:", text)
        self.assertNotIn(ENROLL_KEY, log)

    def test_the_server_url_must_be_a_plain_url(self):
        # The value goes into a double-quoted YAML line: quotes, spaces and
        # backslashes there would break the file. Same shape the MSI accepts.
        for bad in ('https://vigil.example.com" x', "https://vigil.example.com\\",
                    "https://vi gil.example.com"):
            with self.subTest(url=bad):
                result, text, _log = self._run(f"VIGIL_SERVER={bad}\n")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(text, "")

    def test_ordinary_urls_with_port_path_and_query_still_pass(self):
        result, text, _log = self._run(
            "VIGIL_SERVER=https://vigil.example.com:8443/base?x=1\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('server_url: "https://vigil.example.com:8443/base?x=1"', text)

    def test_quoted_and_crlf_values_are_tolerated(self):
        result, text, _log = self._run(
            'VIGIL_SERVER="https://vigil.example.com"\r\n'
            f"VIGIL_ENROLL_KEY='{ENROLL_KEY}'\r\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('server_url: "https://vigil.example.com"', text)
        self.assertIn(f'enroll_key: "{ENROLL_KEY}"', text)
        self.assertNotIn("\r", text)

    def test_an_existing_agent_yml_is_kept_on_upgrade(self):
        kept = ('server_url: "https://old.example"\n'
                'agent_token: "keepme-0123456789abcdef0123456789abcdef"\n'
                "mode: managed\n")
        result, text, log = self._run(
            "VIGIL_SERVER=https://new.example.com\n"
            f"VIGIL_ENROLL_KEY={ENROLL_KEY}\n", config_text=kept)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(text, kept)
        self.assertNotIn(ENROLL_KEY, log)

    def test_an_upgrade_needs_no_install_env_and_ignores_a_stale_one(self):
        kept = 'server_url: "https://old.example"\nagent_token: "t"\n'
        for env_text in (None, "VIGIL_SERVER=not a url\n"):
            with self.subTest(env=env_text):
                result, text, _log = self._run(env_text, config_text=kept)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(text, kept)

    def test_the_enrollment_key_is_not_left_on_disk(self):
        result, _text, _log = self._run(
            f"VIGIL_SERVER=https://vigil.example.com\nVIGIL_ENROLL_KEY={ENROLL_KEY}\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.root / "support" / "install.env").exists())

    def test_a_failed_install_leaves_no_daemon_to_crash_at_boot(self):
        for env_text in (None, "VIGIL_SERVER=not a url\n"):
            with self.subTest(env=env_text):
                result, _text, _log = self._run(env_text)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.root / "LaunchDaemons" / PLIST_NAME).exists())

    def test_install_without_install_env_fails_loudly(self):
        result, text, _log = self._run(None)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("install.env", result.stderr)
        self.assertEqual(text, "")
