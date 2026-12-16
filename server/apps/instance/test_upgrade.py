"""The mig.1b surface around the upgrade engine: the command, the API, and the
``n/a`` contract for features that have not merged onto this base.

The check bodies themselves are reviewed in ``upgrade.py`` and exercised for the
fleet in ``test_upgrade_agents.py``; the ``keep_utc_times`` and volume fix-text
cases live there too and are deliberately not repeated here. What is tested
below is the engine's behaviour a check author relies on (a raising check is
contained, an absent feature answers ``n/a``), the TLS mapping, real read-only
volume detection, ``manage.py upgrade_check`` exit codes, and the admin API.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import stat
import tempfile
from unittest import mock

from django.conf import settings as django_settings
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import TestCase
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.instance import upgrade
from apps.instance.models import InstanceSetting

GET_URL = "/api/v1/instance/upgrade/"
POST_URL = "/api/v1/instance/upgrade/fix/"


def _admin(username="up-admin"):
    user = get_user_model().objects.create_user(username, password="pw")
    UserProfile.objects.create(user=user, role=Role.ADMIN)
    return user


def _viewer(username="up-viewer"):
    user = get_user_model().objects.create_user(username, password="pw")
    UserProfile.objects.create(user=user, role=Role.VIEWER)
    return user


def _check(check_id: str, area: str, status: str, title: str = "A check") -> upgrade.Check:
    return upgrade.Check(id=check_id, area=area, title=title, status=status,
                         detail="detail text")


def _cleared_tls_env(**overrides: str) -> dict[str, str]:
    """Every old HTTPS variable empty, then the caller's values on top.

    ``upgrade`` reads these straight out of ``os.environ``, so a test that says
    "nothing is set" has to clear them rather than rely on the ambient shell.
    """
    env = {name: "" for name in upgrade.TLS_OLD_VARS}
    env.update(overrides)
    return env


class CheckEngineTests(TestCase):
    """A check author's two guarantees: contained failures, honest n/a."""

    def test_a_raising_check_becomes_an_action_and_does_not_stop_the_others(self):
        def boom(check_id: str) -> upgrade.Check:
            raise RuntimeError("kaboom")

        entry = ("boom_check", "server", boom)
        upgrade._REGISTRY.append(entry)
        try:
            results = upgrade.run_checks()
        finally:
            upgrade._REGISTRY.remove(entry)

        by_id = {c.id: c for c in results}
        self.assertIn("boom_check", by_id)
        self.assertEqual(by_id["boom_check"].status, upgrade.ACTION)
        self.assertEqual(by_id["boom_check"].detail, "Check failed: RuntimeError")
        # The engine kept going: the real checks are all still in the report.
        for registered_id, _area in upgrade.registered():
            self.assertIn(registered_id, by_id)


class FeatureDetectionTests(TestCase):
    """Every check answers n/a when its milestone is not on this base."""

    def test_tls_mode_is_n_a_when_the_setting_does_not_exist(self):
        self.assertFalse(hasattr(django_settings, "VIGIL_TLS_MODE"))
        self.assertEqual(upgrade.tls_mode("tls_mode").status, upgrade.NA)

    def test_schedule_timezone_is_n_a_when_the_base_has_no_local_schedules(self):
        # A non-UTC zone alone must not raise an alarm on a build that still
        # evaluates every schedule in UTC (#118 not merged): detection target
        # patched to say the feature is missing.
        with self.settings(VIGIL_TIMEZONE="Etc/GMT+5"), \
                mock.patch.object(upgrade, "_has_local_schedules",
                                  return_value=False):
            self.assertEqual(upgrade.schedule_timezone("schedule_timezone").status,
                             upgrade.NA)


class TlsMappingTests(TestCase):
    """The six HTTPS settings collapse into one VIGIL_TLS_MODE (#70)."""

    def test_proxy_style_old_vars_map_to_proxy(self):
        env = _cleared_tls_env(VIGIL_SECURE_COOKIES="true", VIGIL_TRUST_PROXY="true")
        with self.settings(VIGIL_TLS_MODE=""), mock.patch.dict(os.environ, env):
            result = upgrade.tls_mode("tls_mode")
        self.assertEqual(result.status, upgrade.ACTION)
        self.assertIn("VIGIL_TLS_MODE=proxy", result.fix_text)

    def test_direct_mode_is_a_blocker_naming_its_replacement(self):
        with self.settings(VIGIL_TLS_MODE="direct"), \
                mock.patch.dict(os.environ, _cleared_tls_env()):
            result = upgrade.tls_mode("tls_mode")
        self.assertEqual(result.status, upgrade.BLOCKER)
        self.assertIn("host", result.detail)

    def test_nothing_set_is_ok(self):
        with self.settings(VIGIL_TLS_MODE=""), \
                mock.patch.dict(os.environ, _cleared_tls_env()):
            result = upgrade.tls_mode("tls_mode")
        self.assertEqual(result.status, upgrade.OK)


class VolumeReadonlyDetectionTests(TestCase):
    """Detection (not fix text, which lives in test_upgrade_agents.py): a real
    read-only directory under the writable paths must be reported."""

    def test_a_read_only_directory_is_reported_as_a_blocker(self):
        path = tempfile.mkdtemp(prefix="vigil-ro-")
        os.chmod(path, stat.S_IRUSR | stat.S_IXUSR)  # 0500: r-x, not writable
        try:
            with mock.patch.object(upgrade, "_writable_paths", return_value=[path]), \
                    mock.patch.object(upgrade.os, "getuid", return_value=1000):
                result = upgrade.volume_ownership("volume_ownership")
        finally:
            os.chmod(path, stat.S_IRWXU)
            shutil.rmtree(path, ignore_errors=True)

        self.assertEqual(result.status, upgrade.BLOCKER)
        self.assertGreaterEqual(result.count, 1)
        self.assertIn(path, [item["path"] for item in result.items])


class MigrationsSquashTests(TestCase):
    """The boot gate asks this on a new, a half-migrated and a current database;
    Django finishes the first two itself, so none of them may stop a boot."""

    def _status(self, applied):
        with mock.patch.object(upgrade, "_applied_migrations", return_value=applied):
            return upgrade.migrations_squash("migrations_squash")

    def test_the_squashes_on_disk_are_seen(self):
        labels = {label for label, _name, _replaces in upgrade._squash_nodes()}
        self.assertLessEqual({"alerts", "hosts", "tasks", "vulns"}, labels)

    def test_no_database_state_blocks_the_boot(self):
        current = upgrade._applied_migrations()
        half = {name for name in current if not name.startswith("hosts.002")}
        for label, applied in (("new", set()), ("half", half), ("current", current)):
            with self.subTest(label):
                self.assertEqual(self._status(applied).status, upgrade.OK)


class VolumeOwnershipPlatformTests(TestCase):
    def test_a_system_without_user_ids_is_n_a(self):
        """Windows has no os.getuid; the check is about the Linux image."""
        with mock.patch.object(upgrade.os, "getuid", create=True):
            del upgrade.os.getuid
            result = upgrade.volume_ownership("volume_ownership")
        self.assertEqual(result.status, upgrade.NA)


class UpgradeCheckCommandTests(TestCase):
    """manage.py upgrade_check's exit codes and output."""

    def _run(self, *args, run_checks):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(upgrade, "run_checks", run_checks):
            call_command("upgrade_check", *args, stdout=out, stderr=err)
        return out.getvalue()

    def test_exit_zero_by_default_even_with_a_blocker(self):
        checks = [_check("x", "server", upgrade.BLOCKER, "Broken thing")]
        out = self._run(run_checks=mock.Mock(return_value=checks))
        self.assertIn("server", out)
        self.assertIn("blocker", out)
        self.assertIn("Broken thing", out)

    def test_strict_exits_two_when_there_is_a_blocker(self):
        checks = [_check("x", "server", upgrade.BLOCKER, "Broken thing")]
        with mock.patch.object(upgrade, "run_checks", return_value=checks), \
                self.assertRaises(SystemExit) as raised:
            call_command("upgrade_check", "--strict", stdout=io.StringIO())
        self.assertEqual(raised.exception.code, 2)

    def test_the_boot_gate_leaves_out_the_agent_checks(self):
        """It runs before migrations, where they would fail on new columns."""
        ran = []
        registry = [(cid, area, lambda cid: ran.append(cid) or upgrade.not_applicable(cid, "x", ""))
                    for cid, area, _fn in upgrade._REGISTRY]
        agents = {cid for cid, area, _fn in registry if area == "agents"}
        with mock.patch.object(upgrade, "_REGISTRY", registry):
            call_command("upgrade_check", "--strict", stdout=io.StringIO())
            self.assertFalse(agents & set(ran))
            self.assertTrue(ran)
            call_command("upgrade_check", stdout=io.StringIO())
        self.assertTrue(agents and agents <= set(ran))

    def test_strict_exits_zero_when_the_worst_is_an_action(self):
        checks = [_check("x", "containers", upgrade.ACTION)]
        self._run("--strict", run_checks=mock.Mock(return_value=checks))

    def test_internal_error_exits_one(self):
        with mock.patch.object(upgrade, "run_checks",
                               side_effect=RuntimeError("engine exploded")), \
                self.assertRaises(SystemExit) as raised:
            call_command("upgrade_check", stdout=io.StringIO())
        self.assertEqual(raised.exception.code, 1)

    def test_json_is_machine_readable_with_the_wizard_counts(self):
        checks = [_check("a", "server", upgrade.BLOCKER),
                  _check("b", "containers", upgrade.ACTION),
                  _check("c", "agents", upgrade.OK)]
        out = self._run("--json", run_checks=mock.Mock(return_value=checks))
        report = json.loads(out)
        self.assertEqual(report["target"], upgrade.TARGET_VERSION)
        self.assertEqual(report["blockers"], 1)
        self.assertEqual(report["actions"], 1)
        self.assertEqual([c["id"] for c in report["checks"]], ["a", "b", "c"])

    def test_fix_delegates_to_apply_fix(self):
        with mock.patch.object(upgrade, "apply_fix", return_value="done") as apply_fix:
            self._run("--fix", "keep_utc_times", run_checks=mock.Mock(return_value=[]))
        apply_fix.assert_called_once_with("keep_utc_times", None)


class UpgradeApiTests(TestCase):
    """The wizard's admin API: reads typed, destructive POST gated by TOTP."""

    def setUp(self):
        self.client = APIClient()

    def test_the_report_is_admin_only(self):
        self.assertIn(self.client.get(GET_URL).status_code, (401, 403))
        self.client.force_authenticate(_viewer())
        self.assertEqual(self.client.get(GET_URL).status_code, 403)

    def test_admin_gets_the_typed_report(self):
        checks = [_check("a", "server", upgrade.BLOCKER),
                  _check("b", "containers", upgrade.ACTION),
                  _check("c", "agents", upgrade.OK)]
        self.client.force_authenticate(_admin("report-admin"))
        with mock.patch.object(upgrade, "run_checks", return_value=checks):
            response = self.client.get(GET_URL)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["target"], upgrade.TARGET_VERSION)
        self.assertEqual(response.json()["blockers"], 1)
        self.assertEqual(response.json()["actions"], 1)
        self.assertEqual(len(response.json()["checks"]), 3)

    def test_the_fix_is_admin_only_before_any_prompt(self):
        self.client.force_authenticate(_viewer("fix-viewer"))
        response = self.client.post(POST_URL, {"fix_id": "keep_utc_times"},
                                    format="json")
        self.assertEqual(response.status_code, 403)

    def test_a_missing_or_unknown_fix_id_is_a_400(self):
        self.client.force_authenticate(_admin("fix-admin"))
        with mock.patch("apps.accounts.totp.require_totp_confirmation",
                        return_value=None):
            self.assertEqual(self.client.post(POST_URL, {}, format="json").status_code,
                             400)
            unknown = self.client.post(POST_URL, {"fix_id": "does_not_exist"},
                                       format="json")
        self.assertEqual(unknown.status_code, 400)

    def test_an_unknown_fix_id_does_not_spend_a_code(self):
        self.client.force_authenticate(_admin("spend-admin"))
        with mock.patch("apps.accounts.totp.require_totp_confirmation") as confirm:
            response = self.client.post(POST_URL, {"fix_id": "does_not_exist"},
                                        format="json")
        self.assertEqual(response.status_code, 400)
        confirm.assert_not_called()

    def test_the_post_needs_confirmation_and_runs_nothing_without_it(self):
        self.client.force_authenticate(_admin("confirm-admin"))
        with mock.patch("apps.accounts.totp.require_totp_confirmation",
                        return_value="code did not match"), \
                mock.patch.object(upgrade, "apply_fix") as apply_fix:
            response = self.client.post(POST_URL, {"fix_id": "keep_utc_times"},
                                        format="json")
        self.assertEqual(response.status_code, 401)
        self.assertTrue(response.json()["needs_totp"])
        apply_fix.assert_not_called()

    def test_an_applied_fix_is_audited(self):
        fix_id = "test_only_fix"
        upgrade.FIXES[fix_id] = ("A test-only fix", lambda: "rewrote nothing")
        try:
            self.client.force_authenticate(_admin("audit-admin"))
            with mock.patch("apps.accounts.totp.require_totp_confirmation",
                            return_value=None), \
                    mock.patch.object(upgrade, "_audit") as audit:
                response = self.client.post(POST_URL, {"fix_id": fix_id},
                                            format="json")
            self.assertEqual(response.status_code, 200)
            body = response.json()
            self.assertTrue(body["ok"])
            self.assertEqual(body["detail"], "rewrote nothing")
            audit.assert_called_once()
            self.assertEqual(audit.call_args.args[1],
                             "instance.upgrade_fix_applied")
        finally:
            upgrade.FIXES.pop(fix_id, None)
            InstanceSetting.objects.filter(
                key=upgrade.FIXED_PREFIX + fix_id).delete()
