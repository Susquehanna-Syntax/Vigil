"""Service requirements (#101): scoping, delivery, and the not-running evaluator.

Covers the server half — the agent half is ``agent/tests/test_service_watch.py``.
The service state that would normally arrive as a ``service/running`` point is
written directly; nothing here touches a real service manager.
"""
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host
from apps.metrics.models import MetricPoint

from .models import ServiceRequirement, ServiceWatchState
from .requirements import requirement_hosts, requirements_for_host


def _host(name="box", **kw):
    defaults = dict(ip_address=f"10.9.{len(name) % 200}.7",
                    agent_token=f"tok-{name}" + "0" * 24,
                    mode="managed", status=Host.Status.ONLINE,
                    agent_features=["service_watch"])
    defaults.update(kw)
    return Host.objects.create(hostname=name, **defaults)


def _user(name, role):
    user = get_user_model().objects.create_user(name, password="pw")
    UserProfile.objects.create(user=user, role=role)
    return user


def _down(host, name, value=0.0, at=None):
    return MetricPoint.objects.create(
        host=host, time=at or now(), category="service", metric="running",
        value=value, labels={"name": name})


def _checkin(host, features):
    return APIClient().post(
        "/api/v1/checkin",
        {"hostname": host.hostname, "metrics": {}, "features": features},
        content_type="application/json",
        HTTP_AUTHORIZATION=f"Bearer {host.raw_agent_token}")


class RequirementScopeTests(TestCase):
    def test_tag_and_site_scope_selects_the_right_requirements(self):
        web = _host("web-1", tags=["web"])
        db = _host("db-1", tags=["db"])
        ServiceRequirement.objects.create(name="nginx", target_tags=["web"])
        ServiceRequirement.objects.create(name="postgres", target_tags=["db"])

        self.assertEqual([r.name for r in requirements_for_host(web)], ["nginx"])
        self.assertEqual([r.name for r in requirements_for_host(db)], ["postgres"])

    def test_no_tags_covers_every_host_in_scope(self):
        web = _host("web-2", tags=["web"])
        other = _host("plain")
        ServiceRequirement.objects.create(name="sshd", target_tags=[])
        self.assertIn("sshd", [r.name for r in requirements_for_host(web)])
        self.assertIn("sshd", [r.name for r in requirements_for_host(other)])

    def test_a_disabled_requirement_matches_nothing(self):
        web = _host("web-3", tags=["web"])
        ServiceRequirement.objects.create(name="nginx", target_tags=["web"], enabled=False)
        self.assertEqual(requirements_for_host(web), [])

    def test_tag_matching_is_case_insensitive(self):
        host = _host("box", tags=["Web"])
        ServiceRequirement.objects.create(name="nginx", target_tags=["web"])
        self.assertIn("nginx", [r.name for r in requirements_for_host(host)])

    def test_a_requirement_pinned_to_a_site_the_install_cannot_see_matches_nothing(self):
        import uuid
        host = _host("box")
        ServiceRequirement.objects.create(name="nginx", target_tags=[], site_id=uuid.uuid4())
        self.assertEqual(requirements_for_host(host), [])
        self.assertEqual(list(requirement_hosts(
            ServiceRequirement.objects.get(name="nginx"))), [])

    def test_monitor_only_hosts_are_covered_and_pending_ones_are_not(self):
        # Watching a service changes nothing on the host, and monitor is the
        # mode an agent installs in.
        ServiceRequirement.objects.create(name="nginx", target_tags=["web"])
        _host("managed", tags=["web"])
        _host("monitor", tags=["web"], mode=Host.Mode.MONITOR)
        _host("pending", tags=["web"], status=Host.Status.PENDING)
        covered = list(requirement_hosts(ServiceRequirement.objects.get(name="nginx")))
        self.assertEqual([h.hostname for h in covered], ["managed", "monitor"])


class CheckinDeliveryTests(TestCase):
    def test_a_feature_advertising_host_gets_its_names(self):
        host = _host("web-1", tags=["web"], agent_features=[])
        ServiceRequirement.objects.create(name="nginx", target_tags=["web"])
        ServiceRequirement.objects.create(name="chrony", target_tags=[])
        body = _checkin(host, ["task_run", "service_watch"]).json()
        self.assertEqual(body["service_watch"], ["chrony", "nginx"])

    def test_names_are_sorted_and_unique(self):
        host = _host("web-2", tags=["web"], agent_features=[])
        ServiceRequirement.objects.create(name="zeta", target_tags=["web"])
        ServiceRequirement.objects.create(name="alpha", target_tags=[])
        ServiceRequirement.objects.create(name="alpha", target_tags=["web"])
        body = _checkin(host, ["service_watch"]).json()
        self.assertEqual(body["service_watch"], ["alpha", "zeta"])

    def test_a_host_without_the_feature_gets_no_names(self):
        host = _host("old-1", tags=["web"], agent_features=[])
        ServiceRequirement.objects.create(name="nginx", target_tags=["web"])
        body = _checkin(host, ["task_run"]).json()
        self.assertNotIn("service_watch", body)


    def test_the_list_never_passes_what_the_agent_accepts(self):
        # The agent ignores a list of more than 200 whole.
        host = _host("web-9", agent_features=[])
        for n in range(201):
            ServiceRequirement.objects.create(name=f"svc{n:03d}")
        self.assertEqual(
            len(_checkin(host, ["service_watch"]).json()["service_watch"]), 200)


class EvaluatorTests(TestCase):
    def setUp(self):
        from apps.alerts.tasks import evaluate_service_requirements
        self.evaluate = evaluate_service_requirements
        self.host = _host("web-1", tags=["web"])
        self.req = ServiceRequirement.objects.create(
            name="nginx", target_tags=["web"], grace_seconds=60, severity="critical")

    def _open_alert(self):
        from apps.alerts.models import Alert
        return Alert.objects.filter(host=self.host, rule__isnull=True).first()

    def test_the_dedup_key_fits_the_alert_column(self):
        # The key joins two UUIDs; past the column width PostgreSQL rejects the
        # insert, so the page never lands. The stored key must fit the column.
        from apps.alerts.models import Alert
        max_len = Alert._meta.get_field("source_key").max_length
        _down(self.host, "nginx", 0)
        ServiceWatchState.objects.create(
            requirement=self.req, host=self.host,
            down_since=now() - timedelta(seconds=61))
        with patch("apps.alerts.tasks.dispatch_alert_notification"):
            self.evaluate()
        alert = self._open_alert()
        self.assertIsNotNone(alert)
        self.assertLessEqual(len(alert.source_key), max_len)

    def test_a_sustained_zero_pages_after_grace_and_not_before(self):
        _down(self.host, "nginx", 0)
        with patch("apps.alerts.tasks.dispatch_alert_notification") as notify:
            self.evaluate()
        self.assertIsNone(self._open_alert())      # first seen down: not yet paged
        state = ServiceWatchState.objects.get(requirement=self.req, host=self.host)
        self.assertIsNotNone(state.down_since)
        self.assertEqual(notify.call_count, 0)

        # Same point, but the down clock now reads past the grace period.
        state.down_since = now() - timedelta(seconds=61)
        state.save(update_fields=["down_since"])
        with patch("apps.alerts.tasks.dispatch_alert_notification") as notify:
            self.evaluate()
        alert = self._open_alert()
        self.assertIsNotNone(alert)
        self.assertEqual(alert.severity, "critical")
        from apps.alerts.models import Alert
        from apps.alerts.tasks import _service_alert_source_key
        self.assertEqual(alert.source_key, _service_alert_source_key(self.req.id, self.host.id))
        self.assertLessEqual(
            len(alert.source_key),
            Alert._meta.get_field("source_key").max_length)
        self.assertEqual(alert.message, "Service nginx is not running on web-1")
        self.assertEqual(notify.call_count, 1)
        notify.assert_called_with(alert, event="firing")

    def test_an_open_episode_is_paged_once_not_every_pass(self):
        _down(self.host, "nginx", 0)
        ServiceWatchState.objects.create(
            requirement=self.req, host=self.host, down_since=now() - timedelta(seconds=61))
        with patch("apps.alerts.tasks.dispatch_alert_notification"):
            self.evaluate()
        self.assertIsNotNone(self._open_alert())
        with patch("apps.alerts.tasks.dispatch_alert_notification") as notify:
            self.evaluate()
        self.assertEqual(notify.call_count, 0)     # already paged for this episode

    def test_a_running_service_never_pages(self):
        _down(self.host, "nginx", 1)
        with patch("apps.alerts.tasks.dispatch_alert_notification") as notify:
            self.evaluate()
        self.assertIsNone(self._open_alert())
        self.assertEqual(notify.call_count, 0)
        self.assertIsNone(
            ServiceWatchState.objects.get(requirement=self.req, host=self.host).down_since)

    def test_recovery_resolves_an_open_alert(self):
        from apps.alerts.models import Alert
        _down(self.host, "nginx", 0)
        ServiceWatchState.objects.create(
            requirement=self.req, host=self.host, down_since=now() - timedelta(seconds=61))
        with patch("apps.alerts.tasks.dispatch_alert_notification"):
            self.evaluate()
        alert = self._open_alert()
        self.assertEqual(alert.state, Alert.State.FIRING)

        _down(self.host, "nginx", 1)
        with patch("apps.alerts.tasks.dispatch_alert_notification") as notify:
            self.evaluate()
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.RESOLVED)
        self.assertIsNotNone(alert.resolved_at)
        self.assertIsNone(
            ServiceWatchState.objects.get(requirement=self.req, host=self.host).down_since)
        notify.assert_called_with(alert, event="resolved")

    def _page(self):
        _down(self.host, "nginx", 0)
        ServiceWatchState.objects.create(
            requirement=self.req, host=self.host, down_since=now() - timedelta(seconds=61))
        with patch("apps.alerts.tasks.dispatch_alert_notification"):
            self.evaluate()
        alert = self._open_alert()
        self.assertEqual(alert.state, "firing")
        return alert

    def test_an_alert_closes_when_its_host_is_no_longer_watched(self):
        def turn_off():
            ServiceRequirement.objects.update(enabled=False)

        def delete():
            ServiceRequirement.objects.all().delete()

        def retag():
            ServiceRequirement.objects.update(target_tags=["db"])

        for change in (turn_off, retag, delete):
            with self.subTest(change=change.__name__):
                ServiceRequirement.objects.all().delete()
                self.req = ServiceRequirement.objects.create(
                    name="nginx", target_tags=["web"], grace_seconds=60)
                alert = self._page()
                change()
                with patch("apps.alerts.tasks.dispatch_alert_notification") as notify:
                    self.evaluate()
                alert.refresh_from_db()
                self.assertEqual(alert.state, "resolved")
                notify.assert_called_once_with(alert, event="resolved")
                alert.delete()

    def test_an_alert_a_task_raised_is_left_alone(self):
        # A task author picks their own key, and may well pick one like ours.
        from uuid import uuid4

        from apps.alerts.models import Alert

        theirs = [
            Alert.objects.create(host=self.host, severity="warning", source_key=key,
                                 message="theirs", metric_value=0)
            for key in ("service:nginx", "service:", f"service:{uuid4()}",
                        f"service:{uuid4()}:other")]
        ours = self._page_second_service()
        with patch("apps.alerts.tasks.dispatch_alert_notification"):
            self.evaluate()
        for alert in theirs:
            alert.refresh_from_db()
            self.assertEqual(alert.state, "firing", alert.source_key)
        self.assertTrue(Alert.objects.filter(
            host=self.host, message__contains=ours, state="firing").exists())

    def _page_second_service(self):
        req = ServiceRequirement.objects.create(name="caddy", grace_seconds=60)
        _down(self.host, "caddy", 0)
        ServiceWatchState.objects.create(
            requirement=req, host=self.host, down_since=now() - timedelta(seconds=61))
        return "caddy"

    def test_an_offline_hosts_alert_stays_open(self):
        alert = self._page()
        Host.objects.filter(pk=self.host.pk).update(status=Host.Status.OFFLINE)
        with patch("apps.alerts.tasks.dispatch_alert_notification"):
            self.evaluate()
        alert.refresh_from_db()
        self.assertEqual(alert.state, "firing")

    def test_the_grace_period_starts_over_after_the_host_was_away(self):
        # Down a moment before a reboot, and not up yet at the first check-in
        # after it: that is not one outage as long as the reboot took.
        _down(self.host, "nginx", 0)
        ServiceWatchState.objects.create(
            requirement=self.req, host=self.host, down_since=now() - timedelta(hours=3))
        Host.objects.filter(pk=self.host.pk).update(status=Host.Status.OFFLINE)
        with patch("apps.alerts.tasks.dispatch_alert_notification"):
            self.evaluate()
            Host.objects.filter(pk=self.host.pk).update(status=Host.Status.ONLINE)
            self.evaluate()
        self.assertIsNone(self._open_alert())

    def test_a_silent_agent_is_unknown_not_down(self):
        with patch("apps.alerts.tasks.dispatch_alert_notification") as notify:
            self.evaluate()
        self.assertIsNone(self._open_alert())
        self.assertEqual(ServiceWatchState.objects.count(), 0)   # nothing to even track
        self.assertEqual(notify.call_count, 0)

    def test_a_stale_point_beyond_the_lookback_is_ignored(self):
        _down(self.host, "nginx", 0, at=now() - timedelta(seconds=600))
        with patch("apps.alerts.tasks.dispatch_alert_notification") as notify:
            self.evaluate()
        self.assertIsNone(self._open_alert())
        self.assertEqual(notify.call_count, 0)

    def test_a_host_without_the_feature_is_never_paged(self):
        from apps.alerts.models import Alert
        no_feature = _host("old-1", tags=["web"], agent_features=["task_run"])
        _down(no_feature, "nginx", 0)
        ServiceWatchState.objects.create(
            requirement=self.req, host=no_feature, down_since=now() - timedelta(seconds=61))
        with patch("apps.alerts.tasks.dispatch_alert_notification") as notify:
            self.evaluate()
        self.assertFalse(Alert.objects.filter(host=no_feature).exists())
        self.assertEqual(notify.call_count, 0)


class AdminApiTests(TestCase):
    def setUp(self):
        self.admin = _user("root", Role.ADMIN)
        self.viewer = _user("watcher", Role.VIEWER)
        self.client = APIClient()

    def _post(self, user, **body):
        self.client.force_authenticate(user)
        return self.client.post("/api/v1/services/", body, content_type="application/json")

    def test_a_non_admin_cannot_list_or_write(self):
        self.client.force_authenticate(self.viewer)
        self.assertEqual(self.client.get("/api/v1/services/").status_code, 403)
        self.assertEqual(
            self._post(self.viewer, name="nginx", target_tags=["web"]).status_code, 403)

    def test_an_admin_creates_and_lists_a_requirement(self):
        resp = self._post(self.admin, name="nginx", target_tags=["web"], grace_seconds=90)
        self.assertEqual(resp.status_code, 201, resp.content)
        row = resp.json()
        self.assertEqual(row["name"], "nginx")
        self.assertEqual(row["grace_seconds"], 90)
        self.assertIn("hosts", row)

        listed = self.client.get("/api/v1/services/")
        self.assertEqual(listed.status_code, 200)
        self.assertEqual([r["name"] for r in listed.json()["results"]], ["nginx"])

    def test_a_listed_requirement_only_names_hosts_the_admin_can_see(self):
        # A requirement with no site covers every tenant; the covered-host list
        # must still be narrowed to the caller, or a one-site admin reads
        # hostnames belonging to another.
        from vigil.testsupport import require_business_module
        require_business_module()
        from apps_business.sites.models import HostSiteAssignment, Site, UserSiteRole

        west = Site.objects.create(name="West", slug="west-svc")
        lab = Site.objects.create(name="Lab", slug="lab-svc")
        dana = get_user_model().objects.create_user("dana", password="x")
        UserSiteRole.objects.create(user=dana, site=west, role=Role.ADMIN)
        west_host = _host("west-host", tags=["web"])
        lab_host = _host("lab-host", tags=["web"])
        HostSiteAssignment.objects.create(host=west_host, site=west)
        HostSiteAssignment.objects.create(host=lab_host, site=lab)

        req = ServiceRequirement.objects.create(name="nginx", target_tags=["web"])
        self.client.force_authenticate(dana)
        row = self.client.get(f"/api/v1/services/{req.pk}/").json()
        hosts = {h["hostname"] for h in row["hosts"]}
        self.assertIn("west-host", hosts)
        self.assertNotIn("lab-host", hosts)

    def test_the_list_reports_whether_each_host_supports_the_feature(self):
        _host("new-1", tags=["web"], agent_features=["service_watch"])
        _host("old-1", tags=["web"], agent_features=["task_run"])
        req = ServiceRequirement.objects.create(name="nginx", target_tags=["web"])
        self.client.force_authenticate(self.admin)
        row = self.client.get(f"/api/v1/services/{req.pk}/").json()
        flags = {h["hostname"]: h["supports_service_watch"] for h in row["hosts"]}
        self.assertEqual(flags, {"new-1": True, "old-1": False})

    def test_a_bad_name_is_rejected(self):
        for bad in ["bad;name", "bad/name", "ngin*", "", "-Hexample.org", "--user", "x" * 121]:
            self.assertEqual(
                self._post(self.admin, name=bad, target_tags=["web"]).status_code, 400,
                f"{bad!r} should not be accepted")

    def test_windows_service_names_are_accepted(self):
        for name in ["MSSQL$SQLEXPRESS", "Sophos MCS Agent",
                     "ScreenConnect Client (0123456789abcdef)"]:
            response = self._post(self.admin, name=name, target_tags=["web"])
            self.assertEqual(response.status_code, 201, name)
            self.assertEqual(response.json()["name"], name)

    def test_a_grace_below_the_floor_is_rejected(self):
        self.assertEqual(
            self._post(self.admin, name="nginx", target_tags=[], grace_seconds=10).status_code, 400)

    def test_a_new_name_starts_its_own_grace_period(self):
        req = ServiceRequirement.objects.create(name="nginx")
        state = ServiceWatchState.objects.create(
            requirement=req, host=_host("web-1"), down_since=now())
        self.client.force_authenticate(self.admin)
        self.client.put(f"/api/v1/services/{req.pk}/", {"severity": "warning"},
                        content_type="application/json")
        state.refresh_from_db()
        self.assertIsNotNone(state.down_since)
        self.client.put(f"/api/v1/services/{req.pk}/", {"name": "caddy"},
                        content_type="application/json")
        state.refresh_from_db()
        self.assertIsNone(state.down_since)

    def test_an_admin_updates_and_deletes(self):
        req = ServiceRequirement.objects.create(name="nginx", target_tags=["web"])
        self.client.force_authenticate(self.admin)
        resp = self.client.put(f"/api/v1/services/{req.pk}/",
                               {"severity": "warning", "grace_seconds": 300},
                               content_type="application/json")
        self.assertEqual(resp.status_code, 200, resp.content)
        req.refresh_from_db()
        self.assertEqual(req.severity, "warning")
        self.assertEqual(req.grace_seconds, 300)
        self.assertEqual(self.client.delete(f"/api/v1/services/{req.pk}/").status_code, 204)
        self.assertFalse(ServiceRequirement.objects.filter(pk=req.pk).exists())
