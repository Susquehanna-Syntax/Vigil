"""Warranty lifecycle CSV export and expiry alerts (#107.3)."""

import csv
import io
from datetime import date, timedelta
from unittest import mock

from django.conf import settings as django_settings
from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase, override_settings
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.alerts.models import Alert
from apps.instance import config, registry
from vigil import scoping
from vigil.testsupport import requires_business

from .models import Host, HostInventory, HostLifecycle

CSV_URL = "/api/v1/hosts/lifecycle.csv"
HEADER = [
    "hostname", "serial", "manufacturer", "model", "warranty_end",
    "warranty_provider", "warranty_status", "state", "assigned_user",
    "days_remaining",
]


def _user(name, role=Role.ADMIN):
    user = get_user_model().objects.create_user(name, password="pw")
    UserProfile.objects.create(user=user, role=role)
    return user


def _host(name):
    return Host.objects.create(
        hostname=name, agent_token=f"tok-{name}" + "a" * 24,
        status=Host.Status.ONLINE, mode="managed")


def _client(user):
    client = APIClient()
    client.force_authenticate(user)
    return client


def _rows(response):
    return list(csv.reader(io.StringIO(response.content.decode("utf-8"))))


class LifecycleCsvTests(TestCase):
    def setUp(self):
        self.admin = _user("warranty-csv-admin")
        self.client = _client(self.admin)

    def _business(self):
        return mock.patch("vigil.licensing.has_feature", return_value=True)

    def test_exact_header_and_lifecycle_values(self):
        host = _host("warranty-export")
        HostInventory.objects.create(
            host=host, service_tag="SN-123", manufacturer="Dell Inc.",
            model_name="PowerEdge R750")
        end = date.today() + timedelta(days=10)
        HostLifecycle.objects.create(
            host=host, warranty_end=end, warranty_provider="dell",
            warranty_status="ok", state=HostLifecycle.State.RETIRING,
            assigned_user="dana@example.com")
        with self._business():
            response = self.client.get(CSV_URL)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response["Content-Type"], "text/csv")
        rows = _rows(response)
        self.assertEqual(rows[0], HEADER)
        self.assertEqual(rows[1], [
            "warranty-export", "SN-123", "Dell Inc.", "PowerEdge R750",
            end.isoformat(), "dell", "ok", "retiring", "dana@example.com", "10",
        ])

    def test_days_remaining_is_blank_without_a_warranty_end(self):
        host = _host("warranty-no-date")
        HostLifecycle.objects.create(host=host, warranty_status="not_found")
        with self._business():
            response = self.client.get(CSV_URL)
        self.assertEqual(response.status_code, 200, response.content)
        row = dict(zip(HEADER, _rows(response)[1]))
        self.assertEqual(row["hostname"], "warranty-no-date")
        self.assertEqual(row["days_remaining"], "")

    def test_an_ended_warranty_counts_down_past_zero(self):
        HostLifecycle.objects.create(host=_host("old"), warranty_end=date.today() - timedelta(days=4))
        with self._business():
            row = _rows(self.client.get(CSV_URL))[1]
        self.assertEqual(row[-1], "-4")

    def test_every_host_is_listed_even_without_lifecycle_or_inventory(self):
        _host("warranty-empty")
        with self._business():
            response = self.client.get(CSV_URL)
        self.assertEqual(response.status_code, 200, response.content)
        rows = _rows(response)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1][0], "warranty-empty")
        self.assertEqual(rows[1][7], "deployed")

    def test_formula_cells_are_neutralised(self):
        host = _host('=HYPERLINK("https://invalid","x")')
        HostInventory.objects.create(
            host=host, service_tag="+SN-1", manufacturer="@Dell",
            model_name="\tPowerEdge")
        HostLifecycle.objects.create(host=host, assigned_user="\rOwner")
        with self._business():
            response = self.client.get(CSV_URL)
        self.assertEqual(response.status_code, 200, response.content)
        for cell in _rows(response)[1]:
            self.assertFalse(cell.startswith(("=", "+", "-", "@", "\t", "\r")),
                             f"CSV cell would run as a formula: {cell!r}")

    def test_non_admin_gets_403(self):
        self.client = _client(_user("warranty-csv-viewer", Role.VIEWER))
        with self._business():
            response = self.client.get(CSV_URL)
        self.assertEqual(response.status_code, 403)

    def test_free_install_gets_the_upgrade_body(self):
        with mock.patch("vigil.licensing.has_feature", return_value=False):
            response = self.client.get(CSV_URL)
        self.assertEqual(response.status_code, 403, response.content)
        body = response.json()
        self.assertEqual(body["feature"], "warranty_lookup")
        self.assertIs(body["licensed"], False)
        self.assertIn("upgrade_url", body)

    @requires_business
    def test_site_admin_exports_only_hosts_in_their_sites(self):
        from apps_business.sites.models import HostSiteAssignment, Site, UserSiteRole

        west = Site.objects.create(name="West", slug="warranty-west")
        east = Site.objects.create(name="East", slug="warranty-east")
        mine = _host("warranty-west-host")
        theirs = _host("warranty-east-host")
        HostSiteAssignment.objects.create(host=mine, site=west)
        HostSiteAssignment.objects.create(host=theirs, site=east)
        user = _user("warranty-west-admin", Role.VIEWER)
        UserSiteRole.objects.create(user=user, site=west, role=Role.ADMIN)
        with self._business():
            response = _client(user).get(CSV_URL)
        self.assertEqual(response.status_code, 200, response.content)
        text = response.content.decode()
        self.assertIn("warranty-west-host", text)
        self.assertNotIn("warranty-east-host", text)


class WarrantyAlertTests(TestCase):
    def setUp(self):
        config.invalidate()
        self.host = _host("warranty-alert")
        self.outside = _host("warranty-alert-outside")

    def tearDown(self):
        config.invalidate()

    def _lifecycle(self, host, days):
        return HostLifecycle.objects.create(
            host=host, warranty_end=date.today() + timedelta(days=days))

    def _evaluate(self, days=60, licensed=True):
        from apps.alerts.tasks import evaluate_warranty_expiry

        with override_settings(VIGIL_WARRANTY_ALERT_DAYS=days), \
                mock.patch("vigil.licensing.has_feature", return_value=licensed), \
                mock.patch("apps.alerts.tasks.dispatch_alert_notification"):
            config.invalidate()
            return evaluate_warranty_expiry()

    def test_fires_once_inside_the_window_but_not_outside(self):
        inside = self._lifecycle(self.host, 30)
        self._lifecycle(self.outside, 90)
        self._evaluate()
        alert = Alert.objects.get(host=self.host, source_key=f"warranty:{self.host.id}")
        self.assertEqual(alert.severity, "info")
        self.assertIsNone(alert.rule)
        self.assertEqual(alert.state, Alert.State.FIRING)
        self.assertFalse(Alert.objects.filter(host=self.outside).exists())
        self._evaluate()
        self.assertEqual(Alert.objects.filter(
            host=self.host, source_key=f"warranty:{inside.host_id}").count(), 1)

    def test_zero_disables_the_alert(self):
        self._lifecycle(self.host, 30)
        self._evaluate(days=0)
        self.assertFalse(Alert.objects.filter(host=self.host).exists())

    def test_resolves_when_the_date_moves_out_of_the_window(self):
        row = self._lifecycle(self.host, 30)
        self._evaluate()
        alert = Alert.objects.get(host=self.host)
        row.warranty_end = date.today() + timedelta(days=90)
        row.save(update_fields=["warranty_end"])
        self._evaluate()
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.RESOLVED)
        self.assertIsNotNone(alert.resolved_at)

    def test_turning_it_off_closes_what_was_open(self):
        self._lifecycle(self.host, 30)
        for off in ({"days": 0}, {"licensed": False}):
            with self.subTest(off):
                self._evaluate()
                self.assertTrue(Alert.objects.filter(state=Alert.State.FIRING).exists())
                self._evaluate(**off)
                self.assertFalse(Alert.objects.filter(state=Alert.State.FIRING).exists())

    def test_the_last_day_passing_is_no_renewal(self):
        row = self._lifecycle(self.host, 0)
        self._evaluate()
        row.warranty_end -= timedelta(days=3)
        row.save()
        self._evaluate()
        alert = Alert.objects.get()
        self.assertEqual(alert.state, Alert.State.FIRING)
        self.assertIn(row.warranty_end.isoformat(), alert.message)

    def test_old_news_and_retired_hosts_raise_nothing(self):
        self._lifecycle(self.host, -1)
        self._lifecycle(self.outside, 5)
        HostLifecycle.objects.filter(host=self.outside).update(state="retired")
        self._evaluate()
        self.assertFalse(Alert.objects.exists())

    def test_free_install_raises_no_alert(self):
        self._lifecycle(self.host, 30)
        self._evaluate(licensed=False)
        self.assertFalse(Alert.objects.filter(host=self.host).exists())

    def test_a_task_naming_another_host_is_left_alone(self):
        key = f"warranty:{self.outside.id}"
        Alert.objects.create(host=self.host, severity="info", message="mine", source_key=key)
        self._evaluate()
        self.assertEqual(Alert.objects.get().state, Alert.State.FIRING)

    def test_a_task_cannot_open_or_close_vigils_own_alert(self):
        from types import SimpleNamespace

        from apps.alerts.task_actions import _raise, _resolve

        self._lifecycle(self.host, 30)
        task = SimpleNamespace(pk=1, host=self.host)
        key = f"warranty:{self.host.id}"
        step = {"params": {"key": key, "severity": "info", "message": "forged"}}
        _raise(task, step, {})
        self.assertFalse(Alert.objects.exists())
        self._evaluate()
        _resolve(task, step, {})
        self.assertEqual(Alert.objects.get(host=self.host).state, Alert.State.FIRING)


class WarrantyAlertSettingsTests(SimpleTestCase):
    def test_alert_days_is_an_integer_setting_with_a_sixty_day_default(self):
        key = registry.BY_NAME["VIGIL_WARRANTY_ALERT_DAYS"]
        self.assertEqual(key.kind, registry.INT)
        self.assertEqual(django_settings.VIGIL_WARRANTY_ALERT_DAYS, 60)

    def test_expiry_evaluation_is_on_the_beat_schedule(self):
        entries = [entry for entry in django_settings.CELERY_BEAT_SCHEDULE.values()
                   if entry["task"] == "alerts.evaluate_warranty_expiry"]
        self.assertEqual(len(entries), 1)
