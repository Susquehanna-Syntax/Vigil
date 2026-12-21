import hashlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils.html import escape

from apps.agent_dist.models import AgentBinary
from apps.agent_dist.views import all_binary_sha256, binary_sha256


@override_settings(VIGIL_AGENT_DIST_DIR="/nonexistent-vigil-test-dist")
class BinarySha256Tests(TestCase):
    def test_hashes_bundled_file(self):
        content = b"fake-bundled-agent-binary"
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "vigil-agent-linux-amd64"), "wb") as fh:
                fh.write(content)
            with override_settings(VIGIL_AGENT_DIST_DIR=d):
                self.assertEqual(
                    binary_sha256("linux-amd64"),
                    hashlib.sha256(content).hexdigest(),
                )

    def test_uses_stored_digest_when_no_bundle(self):
        AgentBinary.objects.create(platform="linux-amd64", version="1", sha256="b" * 64)
        self.assertEqual(binary_sha256("linux-amd64"), "b" * 64)

    def test_empty_when_no_binary(self):
        self.assertEqual(binary_sha256("windows-amd64"), "")

    def test_hashes_bundled_exe_file(self):
        # CI keeps PyInstaller's .exe suffix on the Windows artifact — the
        # resolver must find vigil-agent-windows-amd64.exe for that platform.
        content = b"fake-windows-agent-binary"
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "vigil-agent-windows-amd64.exe"), "wb") as fh:
                fh.write(content)
            with override_settings(VIGIL_AGENT_DIST_DIR=d):
                self.assertEqual(
                    binary_sha256("windows-amd64"),
                    hashlib.sha256(content).hexdigest(),
                )

    def test_all_binary_sha256_collects_only_available(self):
        AgentBinary.objects.create(platform="linux-amd64", version="1", sha256="c" * 64)
        AgentBinary.objects.create(platform="darwin-arm64", version="1", sha256="d" * 64)
        digests = all_binary_sha256()
        self.assertEqual(digests["linux-amd64"], "c" * 64)
        self.assertEqual(digests["darwin-arm64"], "d" * 64)
        self.assertNotIn("windows-amd64", digests)

    def test_all_binary_sha256_includes_a_bundled_freebsd_build(self):
        """A FreeBSD binary in the dist dir reaches update_agent's digest map.

        update_agent refuses to self-update unless the signed task carries a
        verified SHA-256 for its own platform, so a freebsd-amd64 build the
        server has but does not report leaves every FreeBSD host un-updatable.
        """
        content = b"fake-freebsd-agent-binary"
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "vigil-agent-freebsd-amd64"), "wb") as fh:
                fh.write(content)
            with override_settings(VIGIL_AGENT_DIST_DIR=d):
                digests = all_binary_sha256()
        self.assertEqual(
            digests.get("freebsd-amd64"), hashlib.sha256(content).hexdigest())

    def test_all_platform_choices_iterate_the_enum(self):
        """Every list of platforms must be built from the enum, not written out.

        A Platform member no view enumerates is a binary nothing serves or
        lists. These are the loops that make freebsd-amd64 reachable: the
        digest map, the upload's platform validation and the listing endpoint.
        The installer that asks for the name is covered by test_install_freebsd.
        """
        views = (Path(__file__).resolve().parent / "views.py").read_text()
        self.assertEqual(views.count("AgentBinary.Platform.choices"), 4)


@override_settings(VIGIL_AGENT_DIST_DIR="/nonexistent-vigil-test-dist")
class DownloadAgentTests(TestCase):
    def test_downloads_bundled_exe_for_windows(self):
        content = b"fake-windows-agent-binary"
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "vigil-agent-windows-amd64.exe"), "wb") as fh:
                fh.write(content)
            with override_settings(VIGIL_AGENT_DIST_DIR=d):
                resp = self.client.get("/agent/download/windows-amd64/")
                self.assertEqual(resp.status_code, 200)
                self.assertIn(
                    'filename="vigil-agent-windows-amd64.exe"',
                    resp["Content-Disposition"],
                )
                self.assertEqual(b"".join(resp.streaming_content), content)

    def test_downloads_bundled_linux_arm64(self):
        content = b"fake-arm64-agent-binary"
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "vigil-agent-linux-arm64"), "wb") as fh:
                fh.write(content)
            with override_settings(VIGIL_AGENT_DIST_DIR=d):
                resp = self.client.get("/agent/download/linux-arm64/")
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(b"".join(resp.streaming_content), content)

    def test_404_when_platform_missing(self):
        resp = self.client.get("/agent/download/linux-arm64/")
        self.assertEqual(resp.status_code, 404)

    def test_info_and_upload_match_the_api_schema(self):
        """The documented shape and the served one are the same document.

        These responses are built by hand, so nothing but this check notices a
        renamed key: the settings page would render blanks and the schema would
        still say it looked up platforms.
        """
        from io import BytesIO
        from unittest.mock import patch

        from django.contrib.auth import get_user_model
        from django.core.files.base import ContentFile

        from apps.accounts.models import Role, UserProfile
        from vigil.schema_check import assert_shape

        from .api_schema import (
            AgentBinarySerializer,
            AgentErrorSerializer,
            AgentUploadResultSerializer,
        )

        admin = get_user_model().objects.create_user("dist-admin", password="pw")
        UserProfile.objects.create(user=admin, role=Role.ADMIN)
        self.client.force_login(admin)

        with tempfile.TemporaryDirectory() as bundle:
            # A dist directory of our own: the bundled artifact is a file on
            # disk here, and every platform without one falls back to its row.
            with open(os.path.join(bundle, "vigil-agent-linux-amd64"), "wb") as fh:
                fh.write(b"#!/bin/sh\n")
            AgentBinary.objects.create(platform="linux-arm64", version="1.2",
                                       sha256="a" * 64,
                                       binary=ContentFile(b"arm agent", "vigil-arm"))
            with override_settings(VIGIL_AGENT_DIST_DIR=bundle):
                info = self.client.get("/agent/info/").json()
            # Both sources present: an empty list would check no item shape at
            # all, and one source alone leaves the other's keys unchecked.
            self.assertEqual({b["source"] for b in info}, {"bundled", "uploaded"})
            assert_shape(self, info, AgentBinarySerializer(many=True))

            with override_settings(VIGIL_AGENT_DIST_DIR=bundle), \
                    patch("apps.accounts.totp.require_totp_confirmation",
                          return_value=None):
                resp = self.client.post(
                    "/agent/upload/linux-amd64/",
                    {"binary": BytesIO(b"a rebuilt agent"), "version": "9.9"},
                    format="multipart")
            # The uploaded row replaces the bundle for that platform, which is
            # what makes the digest in this body the one a download sends.
            self.assertEqual(resp.status_code, 200, resp.content)
            assert_shape(self, resp.json(), AgentUploadResultSerializer)

        missing = self.client.get("/agent/download/windows-amd64/")
        self.assertEqual(missing.status_code, 404)
        assert_shape(self, missing.json(), AgentErrorSerializer)


class BundledDigestTests(TestCase):
    """The installer refuses a binary the server cannot vouch for, so the path
    every default install takes has to publish a digest.

    Only the manually-uploaded DB record ever did; the bundled build artifact —
    what a real deployment serves — did not, so the one install path in use was
    the one that shipped unverifiable.
    """

    # download_agent is AllowAny by design — agents fetch before they have a
    # token — so these need no login.

    def test_a_bundled_binary_is_served_with_its_sha256(self):
        import hashlib
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        payload = b"#!/bin/sh\necho vigil-agent\n"
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "vigil-agent-linux-amd64"
            binary.write_bytes(payload)
            with patch("apps.agent_dist.views._bundled_path", return_value=binary):
                resp = self.client.get("/agent/download/linux-amd64/")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp["X-Vigil-SHA256"], hashlib.sha256(payload).hexdigest())

    def test_the_digest_tracks_the_bytes(self):
        """A rebuilt image must not serve the previous build's digest."""
        import hashlib
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "vigil-agent-linux-amd64"
            binary.write_bytes(b"first build")
            with patch("apps.agent_dist.views._bundled_path", return_value=binary):
                first = self.client.get("/agent/download/linux-amd64/")["X-Vigil-SHA256"]
                binary.write_bytes(b"second build, different bytes")
                second = self.client.get("/agent/download/linux-amd64/")["X-Vigil-SHA256"]

        self.assertEqual(first, hashlib.sha256(b"first build").hexdigest())
        self.assertEqual(second, hashlib.sha256(b"second build, different bytes").hexdigest())

    def test_the_installer_digest_matches_the_self_updater_digest(self):
        """The installer and the self-updater must check the same number.

        They are different code paths in different languages; the only thing
        making them agree is that both read binary_sha256.
        """
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "vigil-agent-linux-amd64"
            binary.write_bytes(b"the one true build")
            with patch("apps.agent_dist.views._bundled_path", return_value=binary):
                served = self.client.get("/agent/download/linux-amd64/")["X-Vigil-SHA256"]
                stamped = all_binary_sha256().get("linux-amd64")

        self.assertEqual(served, stamped)


@override_settings(VIGIL_AGENT_DIST_DIR="/nonexistent-vigil-test-dist")
class WindowsMsiPlatformTests(TestCase):
    """The MSI (issue #99 phase 2) is a platform like any other.

    CI puts it in the server image next to the other builds; an admin can also
    upload one under Settings > Distribution.
    """

    def setUp(self):
        from django.contrib.auth import get_user_model

        from apps.accounts.models import Role, UserProfile

        admin = get_user_model().objects.create_user("msi-admin", password="pw")
        UserProfile.objects.create(user=admin, role=Role.ADMIN)
        self.client.force_login(admin)

    def _upload_msi(self, payload: bytes):
        from io import BytesIO
        from unittest.mock import patch

        with patch("apps.accounts.totp.require_totp_confirmation", return_value=None):
            return self.client.post(
                "/agent/upload/windows-msi/",
                {"binary": BytesIO(payload), "version": "2027.1.0"},
                format="multipart")

    def test_upload_accepts_the_windows_msi_platform(self):
        resp = self._upload_msi(b"MSI-fake-payload")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(resp.json()["platform"], "windows-msi")

    def test_download_404s_before_an_msi_is_uploaded(self):
        resp = self.client.get("/agent/download/windows-msi/")
        self.assertEqual(resp.status_code, 404)

    def test_download_serves_the_uploaded_msi(self):
        self._upload_msi(b"MSI-fake-payload")
        resp = self.client.get("/agent/download/windows-msi/")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(b"".join(resp.streaming_content), b"MSI-fake-payload")
        self.assertIn("vigil-agent-windows-msi.msi", resp["Content-Disposition"])

    def test_the_msi_in_the_image_is_served(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "vigil-agent-windows-msi.msi").write_bytes(b"bundled")
            with override_settings(VIGIL_AGENT_DIST_DIR=d):
                resp = self.client.get("/agent/download/windows-msi/")
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(b"".join(resp.streaming_content), b"bundled")
                self.assertTrue(resp["X-Vigil-SHA256"])

    def test_settings_gives_the_command_with_the_server_key(self):
        from vigil.signing import get_public_key_b64

        page = self.client.get("/")
        self.assertContains(page, 'id="install-cmd-msi" data-server-key="%s"' % escape(get_public_key_b64()))

    def test_settings_offers_it(self):
        page = Path(settings.BASE_DIR, "templates/pages/_settings.html").read_text(encoding="utf-8")
        self.assertIn('value="windows-msi"', page)
        self.assertIn("/agent/download/windows-msi/", page)


@override_settings(VIGIL_AGENT_DIST_DIR="/nonexistent-vigil-test-dist")
class DarwinPkgPlatformTests(TestCase):
    """The macOS PKG (issue #99 phase 3) is a platform like any other.

    CI puts it in the darwin job's artifacts next to the plain binary; an
    admin can also upload one under Settings > Distribution.
    """

    def setUp(self):
        from django.contrib.auth import get_user_model

        from apps.accounts.models import Role, UserProfile

        admin = get_user_model().objects.create_user("pkg-admin", password="pw")
        UserProfile.objects.create(user=admin, role=Role.ADMIN)
        self.client.force_login(admin)

    def _upload_pkg(self, payload: bytes):
        from io import BytesIO
        from unittest.mock import patch

        with patch("apps.accounts.totp.require_totp_confirmation", return_value=None):
            return self.client.post(
                "/agent/upload/darwin-pkg/",
                {"binary": BytesIO(payload), "version": "2027.1.0"},
                format="multipart")

    def test_upload_accepts_the_darwin_pkg_platform(self):
        resp = self._upload_pkg(b"PKG-fake-payload")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(resp.json()["platform"], "darwin-pkg")

    def test_download_404s_before_a_pkg_is_uploaded(self):
        resp = self.client.get("/agent/download/darwin-pkg/")
        self.assertEqual(resp.status_code, 404)

    def test_download_serves_the_uploaded_pkg(self):
        self._upload_pkg(b"PKG-fake-payload")
        resp = self.client.get("/agent/download/darwin-pkg/")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(b"".join(resp.streaming_content), b"PKG-fake-payload")
        self.assertIn("vigil-agent-darwin-pkg.pkg", resp["Content-Disposition"])

    def test_the_pkg_in_the_image_is_served(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "vigil-agent-darwin-pkg.pkg").write_bytes(b"bundled")
            with override_settings(VIGIL_AGENT_DIST_DIR=d):
                resp = self.client.get("/agent/download/darwin-pkg/")
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(b"".join(resp.streaming_content), b"bundled")
                self.assertTrue(resp["X-Vigil-SHA256"])

    def test_settings_offers_it(self):
        page = Path(settings.BASE_DIR, "templates/pages/_settings.html").read_text(encoding="utf-8")
        self.assertIn('value="darwin-pkg"', page)
        self.assertIn("/agent/download/darwin-pkg/", page)


class DarwinPkgBuildScriptTests(SimpleTestCase):
    """--dry-run shows exactly the commands the build would run and touches
    nothing, so the shape of the PKG build is checkable on any machine."""

    ROOT = Path(settings.BASE_DIR).parent

    def _dry_run(self, *args):
        script = self.ROOT / "scripts" / "build-pkg.sh"
        self.assertTrue(script.is_file(), f"{script} is missing")
        env = {k: v for k, v in os.environ.items() if k != "CI"}
        return subprocess.run(["bash", str(script), *args], capture_output=True,
                              text=True, cwd=self.ROOT, env=env, timeout=30)

    def test_dry_run_prints_the_commands_and_exits_zero(self):
        if os.name == "nt" or not shutil.which("bash"):
            self.skipTest("the build script runs in bash")
        result = self._dry_run("--dry-run")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("pkgbuild", result.stdout)
        self.assertIn("productbuild", result.stdout)
        self.assertFalse((self.ROOT / "agent" / "dist" / "vigil-agent-darwin-pkg-build").exists())
        self.assertFalse((self.ROOT / "agent" / "dist" / "vigil-agent-darwin-pkg.pkg").exists())

    def test_dry_run_with_the_ci_arguments_prints_the_same_commands(self):
        if os.name == "nt" or not shutil.which("bash"):
            self.skipTest("the build script runs in bash")
        result = self._dry_run("--version", "2027.1.0", "--dry-run")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--version 2027.1.0", result.stdout)


class WindowsMsiSourceTests(SimpleTestCase):
    """What a Windows machine would otherwise be the first to find out."""

    ROOT = Path(settings.BASE_DIR).parent

    def _read(self, rel):
        path = self.ROOT / rel
        if not path.exists():
            self.skipTest(f"{rel} is not in this checkout")
        return path.read_bytes()

    def test_the_scripts_are_plain_ascii(self):
        # Windows PowerShell reads a file without a BOM in the machine's code
        # page, where the bytes of a long dash include a closing quote.
        for rel in ("agent/packaging/wix/vigilinstall.ps1", "scripts/build-msi.ps1"):
            self.assertTrue(self._read(rel).isascii(), rel)

    def test_the_key_stays_out_of_the_log_and_away_from_repairs(self):
        wxs = self._read("agent/packaging/wix/Product.wxs").decode()
        self.assertIn('<Property Id="VIGIL_ENROLL_KEY" Secure="yes" Hidden="yes" />', wxs)
        self.assertIn('<Property Id="VigilInstall" Hidden="yes" />', wxs)
        self.assertNotIn("WixQuietExec", wxs)
        # Windows PowerShell logs its own command line where users can read it.
        install = wxs.split('SetProperty Id="VigilInstall"', 1)[1].split("/>", 1)[0]
        self.assertNotIn("VIGIL_", install.split("powershell.exe", 1)[1])
        for name in ("SERVER", "SERVER_KEY", "ENROLL_KEY", "SITE"):
            self.assertIn(f"VIGIL_{name} &gt;&lt; QuoteMark", wxs)
            # %CMDCMDLINE% expands to text with quotation marks in it.
            self.assertIn(f"VIGIL_{name} &gt;&lt; &quot;%&quot;", wxs)
        self.assertIn("-FromProperties", install)
        repair = wxs.split('Id="SetVigilRepair"', 1)[1].split("/>", 1)[0]
        self.assertNotIn("VIGIL_", repair)
        self.assertNotIn("-FromProperties", repair)
        script = self._read("agent/packaging/wix/vigilinstall.ps1").decode()
        self.assertEqual(script.count('"$env:VIGIL_'), 4)
        guarded = script.split("if ($FromProperties) {", 1)[1].split("}", 1)[0]
        self.assertEqual(guarded.count('"$env:VIGIL_'), 4)

    def test_both_installers_set_aside_a_config_someone_else_could_write(self):
        for rel in ("agent/packaging/wix/vigilinstall.ps1", "server/templates/agent_install.ps1"):
            src = self._read(rel).decode()
            self.assertIn("$decides = ($child.FullName -eq $ConfigPath)", src, rel)
            self.assertIn("($decides -and (Test-Untrusted $child.FullName $KeepFrom))", src, rel)
            # Judged before the walk takes ownership, which would hide it.
            self.assertRegex(src, r'Quarantine = .*\[guid\]::NewGuid\(\)')
            walk = src.split("function Lock-Tree", 1)[1]
            self.assertLess(walk.index("$decides -and"), walk.index("/setowner"), rel)

    def test_a_failed_upgrade_puts_the_old_agent_back(self):
        self.assertIn('MajorUpgrade Schedule="afterInstallInitialize"',
                      self._read("agent/packaging/wix/Product.wxs").decode())
