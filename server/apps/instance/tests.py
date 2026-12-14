"""Tests for UI-settable instance settings.

The interesting behaviour is not "a form saves a row" — it is the precedence
ladder, and the promise that a secret which goes into the database never comes
back out of the API.
"""

from __future__ import annotations

import os
from unittest import mock

from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase, override_settings
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.instance import config, registry
from apps.instance.models import InstanceSetting

from vigil.testsupport import requires_business

URL = "/api/v1/instance-settings/"


def _admin(username="admin1"):
    user = get_user_model().objects.create_user(username, password="pw")
    UserProfile.objects.create(user=user, role=Role.ADMIN)
    return user


def _viewer(username="viewer1"):
    user = get_user_model().objects.create_user(username, password="pw")
    UserProfile.objects.create(user=user, role=Role.VIEWER)
    return user


class PrecedenceTests(TestCase):
    def setUp(self):
        config.invalidate()

    def tearDown(self):
        config.invalidate()

    @override_settings(GREENBONE_URL="from-code")
    def test_code_default_when_nothing_set(self):
        self.assertEqual(config.setting("GREENBONE_URL"), "from-code")
        self.assertEqual(config.source("GREENBONE_URL"), "default")

    @override_settings(GREENBONE_URL="from-code")
    def test_db_row_beats_code_default(self):
        config.write("GREENBONE_URL", "gvm.lan:9390")
        self.assertEqual(config.setting("GREENBONE_URL"), "gvm.lan:9390")
        self.assertEqual(config.source("GREENBONE_URL"), "db")

    @override_settings(GREENBONE_URL="from-env")
    def test_env_beats_db_row(self):
        """A GitOps install whose compose file sets the variable must not be
        silently overridden by a row someone typed into the form."""
        config.write("GREENBONE_URL", "gvm.lan:9390")
        with mock.patch.dict(os.environ, {"GREENBONE_URL": "from-env"}):
            self.assertEqual(config.setting("GREENBONE_URL"), "from-env")
            self.assertEqual(config.source("GREENBONE_URL"), "env")
            self.assertTrue(config.env_locked("GREENBONE_URL"))

    @override_settings(GREENBONE_URL="from-code")
    def test_empty_env_variable_is_not_a_lock(self):
        """``GREENBONE_URL=`` left in a compose file is a placeholder, not a
        value; treating it as a lock would disable the UI forever."""
        config.write("GREENBONE_URL", "gvm.lan:9390")
        with mock.patch.dict(os.environ, {"GREENBONE_URL": ""}):
            self.assertFalse(config.env_locked("GREENBONE_URL"))
            self.assertEqual(config.setting("GREENBONE_URL"), "gvm.lan:9390")

    @override_settings(VIGIL_ALERT_RETENTION_DAYS=90, VIGIL_KEV_LIVE_REFRESH=False,
                       VIGIL_DB_SIZE_WARN_GB=20)
    def test_values_come_back_typed(self):
        config.write("VIGIL_ALERT_RETENTION_DAYS", "14")
        config.write("VIGIL_KEV_LIVE_REFRESH", True)
        config.write("VIGIL_DB_SIZE_WARN_GB", "2.5")
        self.assertEqual(config.setting("VIGIL_ALERT_RETENTION_DAYS"), 14)
        self.assertIs(config.setting("VIGIL_KEV_LIVE_REFRESH"), True)
        self.assertEqual(config.setting("VIGIL_DB_SIZE_WARN_GB"), 2.5)

    @override_settings(VIGIL_ALERT_RETENTION_DAYS=90)
    def test_corrupt_stored_value_falls_back(self):
        InstanceSetting.objects.create(key="VIGIL_ALERT_RETENTION_DAYS", value="soon")
        config.invalidate()
        self.assertEqual(config.setting("VIGIL_ALERT_RETENTION_DAYS"), 90)

    @override_settings(GREENBONE_URL="from-code")
    def test_clearing_reverts_to_the_default(self):
        config.write("GREENBONE_URL", "gvm.lan:9390")
        config.write("GREENBONE_URL", "")
        self.assertFalse(InstanceSetting.objects.filter(key="GREENBONE_URL").exists())
        self.assertEqual(config.setting("GREENBONE_URL"), "from-code")

    @override_settings(GREENBONE_URL="from-code")
    def test_a_write_is_visible_to_the_next_read(self):
        """The cache must not outlive a write made in the same process, or
        the settings page would show the old value straight after saving."""
        self.assertEqual(config.setting("GREENBONE_URL"), "from-code")
        config.write("GREENBONE_URL", "gvm.lan:9390")
        self.assertEqual(config.setting("GREENBONE_URL"), "gvm.lan:9390")


class SecretTests(TestCase):
    def setUp(self):
        config.invalidate()
        self.client = APIClient()
        self.client.force_authenticate(_admin())

    def tearDown(self):
        config.invalidate()

    def test_secret_is_encrypted_at_rest(self):
        config.write("GREENBONE_PASSWORD", "hunter2")
        row = InstanceSetting.objects.get(key="GREENBONE_PASSWORD")
        self.assertEqual(row.value, "")
        self.assertNotIn(b"hunter2", bytes(row.value_encrypted))
        self.assertEqual(config.setting("GREENBONE_PASSWORD"), "hunter2")

    def test_secret_never_comes_back_from_the_api(self):
        config.write("GREENBONE_PASSWORD", "hunter2")
        body = self.client.get(URL).json()
        blob = str(body)
        self.assertNotIn("hunter2", blob)
        field = self._field(body, "GREENBONE_PASSWORD")
        self.assertEqual(field["value"], "")
        self.assertTrue(field["is_set"])

    def test_relay_key_never_comes_back_from_the_api(self):
        """The RustDesk relay key is public material, but it is still
        configuration: a SECRET kind does not walk out of the API."""
        config.write("RUSTDESK_RELAY_KEY", "hF7k2Qz3XwR9tB4mN8cV6dL1sP0aY5gE")
        body = self.client.get(URL).json()
        self.assertNotIn("hF7k2Qz3XwR9tB4mN8cV6dL1sP0aY5gE", str(body))
        field = self._field(body, "RUSTDESK_RELAY_KEY")
        self.assertEqual(field["value"], "")
        self.assertTrue(field["is_set"])

    def test_blank_secret_leaves_the_stored_one_alone(self):
        """The form posts back an empty password box when it was not retyped;
        that must not wipe the credential."""
        config.write("GREENBONE_PASSWORD", "hunter2")
        resp = self.client.post(
            URL, {"values": {"GREENBONE_PASSWORD": ""}}, format="json")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(config.setting("GREENBONE_PASSWORD"), "hunter2")

    def test_clearing_a_secret_is_explicit(self):
        config.write("GREENBONE_PASSWORD", "hunter2")
        resp = self.client.post(
            URL, {"clear": ["GREENBONE_PASSWORD"]}, format="json")
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(config.is_set("GREENBONE_PASSWORD"))

    @staticmethod
    def _field(body, name):
        for group in body["groups"]:
            for field in group["fields"]:
                if field["name"] == name:
                    return field
        raise AssertionError(f"{name} not in response")


class RustDeskSettingsTests(TestCase):
    """The optional RustDesk relay (issue #97): the keys exist, typed, off."""

    def setUp(self):
        config.invalidate()

    def tearDown(self):
        config.invalidate()

    def test_the_three_keys_are_registered(self):
        expected = {"RUSTDESK_ENABLED": registry.BOOL,
                    "RUSTDESK_RELAY_HOST": registry.STR,
                    "RUSTDESK_RELAY_KEY": registry.SECRET}
        self.assertEqual(set(expected) - set(registry.BY_NAME), set())
        for name, kind in expected.items():
            with self.subTest(name=name):
                self.assertEqual(registry.BY_NAME[name].kind, kind)
                self.assertEqual(registry.BY_NAME[name].group, "remote")

    def test_the_relay_group_is_served_to_an_admin(self):
        client = APIClient()
        client.force_authenticate(_admin("rd-admin"))
        groups = {g["id"]: g for g in client.get(URL).json()["groups"]}
        self.assertIn("remote", groups)
        self.assertEqual(sorted(f["name"] for f in groups["remote"]["fields"]),
                         ["RUSTDESK_ENABLED", "RUSTDESK_RELAY_HOST", "RUSTDESK_RELAY_KEY"])

    def test_the_relay_is_off_until_an_operator_turns_it_on(self):
        self.assertIs(settings.RUSTDESK_ENABLED, False)
        self.assertIs(config.setting("RUSTDESK_ENABLED"), False)
        self.assertFalse(config.is_set("RUSTDESK_RELAY_HOST"))
        self.assertFalse(config.is_set("RUSTDESK_RELAY_KEY"))


class ApiTests(TestCase):
    def setUp(self):
        config.invalidate()
        self.client = APIClient()

    def tearDown(self):
        config.invalidate()

    def test_viewer_cannot_read_or_write(self):
        self.client.force_authenticate(_viewer())
        self.assertEqual(self.client.get(URL).status_code, 403)
        self.assertEqual(
            self.client.post(URL, {"values": {"EMAIL_HOST": "x"}},
                             format="json").status_code, 403)

    def test_anonymous_cannot_read(self):
        self.assertIn(self.client.get(URL).status_code, (401, 403))

    def test_unknown_key_is_rejected(self):
        self.client.force_authenticate(_admin())
        resp = self.client.post(
            URL, {"values": {"DJANGO_SECRET_KEY": "nope"}}, format="json")
        self.assertEqual(resp.status_code, 400)

    def test_bad_timezone_is_rejected(self):
        """A typo here does not look like a bug, it looks like maintenance
        windows that never open."""
        self.client.force_authenticate(_admin())
        resp = self.client.post(
            URL, {"values": {"VIGIL_TIMEZONE": "America/Nowhere"}}, format="json")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("VIGIL_TIMEZONE", resp.json()["errors"])
        self.assertFalse(InstanceSetting.objects.filter(key="VIGIL_TIMEZONE").exists())

    def test_bad_number_is_rejected(self):
        self.client.force_authenticate(_admin())
        resp = self.client.post(
            URL, {"values": {"VIGIL_ALERT_RETENTION_DAYS": "forever"}}, format="json")
        self.assertEqual(resp.status_code, 400)

    def test_one_bad_value_rejects_the_whole_post(self):
        self.client.force_authenticate(_admin())
        resp = self.client.post(URL, {"values": {
            "EMAIL_HOST": "smtp.example.com",
            "VIGIL_TIMEZONE": "Mars/Olympus",
        }}, format="json")
        self.assertEqual(resp.status_code, 400)
        self.assertFalse(InstanceSetting.objects.filter(key="EMAIL_HOST").exists())

    def test_env_locked_key_is_reported_not_written(self):
        self.client.force_authenticate(_admin())
        with mock.patch.dict(os.environ, {"EMAIL_HOST": "smtp.env"}):
            resp = self.client.post(
                URL, {"values": {"EMAIL_HOST": "smtp.ui"}}, format="json")
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json()["env_locked"], ["EMAIL_HOST"])
        self.assertFalse(InstanceSetting.objects.filter(key="EMAIL_HOST").exists())

    def test_get_marks_env_locked_fields(self):
        self.client.force_authenticate(_admin())
        with mock.patch.dict(os.environ, {"NESSUS_URL": "https://n"}):
            body = self.client.get(URL).json()
        field = SecretTests._field(body, "NESSUS_URL")
        self.assertTrue(field["env_locked"])
        self.assertEqual(field["source"], "env")

    def test_responses_match_the_api_schema(self):
        """Every documented key is one the served body has, at every level.

        The page's JSON is assembled by hand from the settings registry, so a
        renamed field would leave this schema quietly wrong and the Settings
        page rendering blanks. A secret is written first: it is the field whose
        documented value ("", plus ``is_set``) differs most from what an
        integrator might expect, and it only gets checked when one is stored.
        """
        from datetime import timedelta

        from django.utils import timezone

        from apps.instance.models import BackupRun
        from vigil.schema_check import assert_shape

        from .api_schema import (
            BackupRunSerializer,
            InstanceDetailErrorsSerializer,
            InstanceSettingsChangedSerializer,
            InstanceSettingsSerializer,
            IntegrationTestResultSerializer,
        )

        self.client.force_authenticate(_admin("schema-admin"))
        config.write("GREENBONE_PASSWORD", "hunter2")
        started = timezone.now()
        BackupRun.objects.create(
            started_at=started, finished_at=started + timedelta(seconds=45),
            state=BackupRun.State.FAILED, name="vigil-2026-11-12.tar.gz",
            size_bytes=4096, error="pg_dump exited 1")

        assert_shape(self, self.client.get(URL).json(), InstanceSettingsSerializer)
        assert_shape(self,
                     self.client.post(URL, {"values": {"EMAIL_HOST": "smtp.example.com"}},
                                      format="json").json(),
                     InstanceSettingsChangedSerializer)
        # A refusal names the setting it rejected: an integrator branches on
        # ``errors`` to put the message under the right field.
        bad = self.client.post(URL, {"values": {"VIGIL_TIMEZONE": "Mars/Olympus"}},
                               format="json")
        self.assertEqual(bad.status_code, 400)
        assert_shape(self, bad.json(), InstanceDetailErrorsSerializer)
        # A connection test answers with ok plus one sentence either way. Jackil
        # is the branch that cannot reach the network from a test: it checks its
        # own configuration before it calls out, so with nothing set the answer
        # is "set the URL and a key" rather than a five-second timeout. Greenbone
        # stops on the same missing-settings check; Nessus would have dialed.
        assert_shape(self,
                     self.client.post(URL + "test/", {"target": "jackil"},
                                      format="json").json(),
                     IntegrationTestResultSerializer)
        runs = self.client.get(URL + "backups/").json()
        self.assertEqual(len(runs), 1, "an empty list checks no item shape")
        assert_shape(self, runs, BackupRunSerializer(many=True))

    def test_test_endpoint_rejects_unknown_target(self):
        self.client.force_authenticate(_admin())
        resp = self.client.post(URL + "test/", {"target": "ldap"}, format="json")
        self.assertEqual(resp.status_code, 400)

    def test_email_test_needs_a_host(self):
        self.client.force_authenticate(_admin())
        resp = self.client.post(URL + "test/", {"target": "email"}, format="json")
        self.assertFalse(resp.json()["ok"])


@requires_business
class AuditTests(TestCase):
    def setUp(self):
        from apps_business.audits.apps import wire

        wire()  # other tests hooks.clear(); re-wiring is idempotent
        config.invalidate()
        self.client = APIClient()
        self.client.force_authenticate(_admin())

    def tearDown(self):
        config.invalidate()

    def test_change_is_audited_by_name_only(self):
        from apps_business.audits.models import AuditEvent

        self.client.post(URL, {"values": {
            "GREENBONE_PASSWORD": "hunter2",
            "GREENBONE_URL": "gvm.lan:9390",
        }}, format="json")
        event = AuditEvent.objects.filter(action="settings.changed").first()
        self.assertIsNotNone(event)
        self.assertIn("GREENBONE_PASSWORD", event.target)
        self.assertNotIn("hunter2", str(event.detail))

    def test_no_change_no_audit(self):
        from apps_business.audits.models import AuditEvent

        self.client.post(URL, {"values": {}}, format="json")
        self.assertFalse(AuditEvent.objects.filter(action="settings.changed").exists())


class ConsumerTests(TestCase):
    """The settings have to reach the code that uses them, not just the table."""

    def setUp(self):
        config.invalidate()

    def tearDown(self):
        config.invalidate()

    @override_settings(GREENBONE_URL="", GREENBONE_USERNAME="", GREENBONE_PASSWORD="")
    def test_greenbone_reads_stored_credentials(self):
        from apps.vulns.scanners.greenbone import GreenboneScanner

        scanner = GreenboneScanner()
        self.assertFalse(scanner.configured())
        config.write("GREENBONE_URL", "gvm.lan:9390")
        config.write("GREENBONE_USERNAME", "admin")
        config.write("GREENBONE_PASSWORD", "hunter2")
        self.assertTrue(scanner.configured())

    @override_settings(NESSUS_URL="", NESSUS_ACCESS_KEY="", NESSUS_SECRET_KEY="")
    def test_nessus_reads_stored_credentials(self):
        from apps.vulns.scanners.nessus import NessusScanner

        scanner = NessusScanner()
        self.assertIsNone(scanner._session())
        config.write("NESSUS_URL", "https://nessus.lan:8834/")
        config.write("NESSUS_ACCESS_KEY", "a")
        config.write("NESSUS_SECRET_KEY", "s")
        base_url, headers, _verify = scanner._session()
        self.assertEqual(base_url, "https://nessus.lan:8834")
        self.assertIn("accessKey=a", headers["X-ApiKeys"])

    def test_timezone_reaches_the_ui_context(self):
        config.write("VIGIL_TIMEZONE", "America/New_York")
        client = APIClient()
        client.force_authenticate(_admin("tzadmin"))
        body = client.get("/api/v1/about/").json()
        self.assertEqual(body["timezone"], "America/New_York")

    def test_stored_smtp_host_switches_off_the_console_backend(self):
        """Vigil prints mail by default. Once someone enters an SMTP host they
        have said what they want, and "I configured mail and nothing arrived"
        must not be the outcome."""
        with override_settings(
                EMAIL_BACKEND="django.core.mail.backends.console.EmailBackend"):
            self.assertIn("console", type(config.mail_connection()).__module__)
            config.write("EMAIL_HOST", "smtp.example.com")
            connection = config.mail_connection()
            self.assertIn("smtp", type(connection).__module__)
            self.assertEqual(connection.host, "smtp.example.com")

    def test_explicit_backend_in_the_environment_still_wins(self):
        config.write("EMAIL_HOST", "smtp.example.com")
        with mock.patch.dict(
                os.environ,
                {"EMAIL_BACKEND": "django.core.mail.backends.locmem.EmailBackend"}), \
                override_settings(
                    EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend"):
            self.assertIn("locmem", type(config.mail_connection()).__module__)


class MigrateOnceTests(TestCase):
    """Every container migrates on start; the lock keeps first boots apart."""

    def test_it_migrates_and_releases_its_lock(self):
        from io import StringIO

        from django.core.management import call_command
        from django.db import connection

        from apps.instance.management.commands.migrate_once import LOCK_ID

        call_command("migrate_once", verbosity=0, stdout=StringIO())
        if connection.vendor == "postgresql":
            with connection.cursor() as cur:
                cur.execute("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' "
                            "AND objid = %s AND pid = pg_backend_pid()", [LOCK_ID])
                self.assertEqual(cur.fetchone()[0], 0)

    def test_it_runs_without_a_public_url(self):
        from vigil import startup_checks

        self.assertIn("migrate_once", startup_checks.NON_SERVING_COMMANDS)


class EveryGroupIsDrawnTests(SimpleTestCase):
    """A registry group with no container on the settings page is a setting
    nobody can reach: the API serves it and the page never draws it."""

    def test_every_group_has_a_container_on_the_settings_page(self):
        from pathlib import Path

        from django.conf import settings as django_settings

        from apps.instance.registry import GROUPS

        page = (Path(django_settings.BASE_DIR) / "templates" / "pages" / "_settings.html").read_text()
        missing = [gid for gid, _title, _help in GROUPS if f'data-group="{gid}"' not in page]
        self.assertEqual(missing, [])
