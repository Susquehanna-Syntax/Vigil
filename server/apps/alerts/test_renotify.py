"""Re-notify while unacknowledged (issue #95 phase 2).

An alert that stayed FIRING was announced once and then forgotten: nothing sent
it again until it resolved or someone acknowledged it. These tests pin the
periodic re-send for host alerts and device alerts alike — a channel that sets
``renotify_minutes`` hears again once that much time has passed since the last
notice, and stays quiet while the alert is acknowledged, resolved, or its host
is in maintenance.
"""
from datetime import datetime, timedelta
from unittest import mock

from django.conf import settings
from django.test import TestCase
from django.utils.timezone import now

from apps.hosts.models import Host

from .models import Alert, AlertRule, DeviceAlert, NotificationChannel
from .notifications import dispatch_alert_notification, dispatch_device_alert
from .tasks import renotify_unacknowledged

#: The re-notify interval these tests set on a channel, in minutes.
MIN = 30


def _ago(minutes):
    return now() - timedelta(minutes=minutes)


class _Renotify(TestCase):
    """A spy on deliver(): which channel names heard each notice."""

    def setUp(self):
        spy = mock.patch("apps.alerts.notifications.deliver")
        self.deliver = spy.start()
        self.addCleanup(spy.stop)
        self.web = Host.objects.create(hostname="web-1", agent_token="t" * 32)
        self.rule = AlertRule.objects.create(
            name="cpu", category="cpu", metric="cpu_percent", operator="gt",
            threshold=90, severity=AlertRule.Severity.WARNING)
        self.seq = 0

    def channel(self, **kw):
        self.seq += 1
        return NotificationChannel.objects.create(
            name=f"ch-{self.seq}", kind="webhook", config={}, **kw)

    def host_alert(self, minutes_ago=MIN, **kw):
        state = kw.pop("state", Alert.State.FIRING)
        alert = Alert.objects.create(
            host=self.web, rule=kw.pop("rule", self.rule), state=state,
            severity=kw.pop("severity", "warning"), message="cpu 97% > 90%", **kw)
        Alert.objects.filter(pk=alert.pk).update(notified_at=_ago(minutes_ago))
        return Alert.objects.get(pk=alert.pk)

    def device(self, name="core-switch"):
        from .test_device_alerts import make_device

        return make_device(name)

    def device_alert(self, minutes_ago=MIN, **kw):
        state = kw.pop("state", DeviceAlert.State.FIRING)
        alert = DeviceAlert.objects.create(
            device=self.device(), state=state,
            message="core-switch is down: Ping 10.0.0.1 failed twice", **kw)
        DeviceAlert.objects.filter(pk=alert.pk).update(notified_at=_ago(minutes_ago))
        return DeviceAlert.objects.get(pk=alert.pk)

    def shift(self, alert, minutes):
        """Move every recorded notice of *alert* *minutes* into the past."""
        alert.refresh_from_db()
        back = timedelta(minutes=minutes)
        alert.notified_at -= back
        fields = ["notified_at"]
        if hasattr(alert, "renotified"):
            alert.renotified = {
                k: (datetime.fromisoformat(v) - back).isoformat()
                for k, v in (alert.renotified or {}).items()}
            fields.append("renotified")
        alert.save(update_fields=fields)

    def run_task(self):
        self.deliver.reset_mock()
        renotify_unacknowledged()
        return sorted(c.args[0].name for c in self.deliver.call_args_list)

    def sent_events(self):
        return [c.args[1].event for c in self.deliver.call_args_list]


class HostRenotifyTests(_Renotify):
    def test_a_firing_unacknowledged_alert_is_re_sent_after_the_interval(self):
        ch = self.channel(renotify_minutes=MIN)
        self.host_alert(minutes_ago=MIN)
        self.assertEqual(self.run_task(), [ch.name])
        self.assertEqual(self.sent_events(), ["firing"])

    def test_it_is_not_re_sent_before_the_interval(self):
        self.channel(renotify_minutes=MIN)
        self.host_alert(minutes_ago=MIN - 1)
        self.assertEqual(self.run_task(), [])

    def test_each_channel_keeps_its_own_interval(self):
        self.channel(renotify_minutes=120)  # too soon for this one to hear again
        quick = self.channel(renotify_minutes=10)
        self.host_alert(minutes_ago=60)
        self.assertEqual(self.run_task(), [quick.name])

    def test_a_short_interval_does_not_starve_a_long_one(self):
        """A 10-minute channel re-sending must not keep restarting the clock
        of a 60-minute channel on the same alert."""
        self.channel(renotify_minutes=10)
        slow = self.channel(renotify_minutes=60)
        alert = self.host_alert(minutes_ago=30)
        self.run_task()                       # the quick channel hears it
        self.shift(alert, minutes=35)         # 65 min since the first notice
        self.assertIn(slow.name, self.run_task())

    def test_the_summary_counts_alerts_not_channels(self):
        self.channel(renotify_minutes=MIN)
        self.channel(renotify_minutes=MIN)
        self.host_alert(minutes_ago=MIN)
        self.assertEqual(renotify_unacknowledged(), "1 alerts re-notified")

    def test_the_re_send_restarts_that_channels_interval(self):
        ch = self.channel(renotify_minutes=MIN)
        alert = self.host_alert(minutes_ago=MIN)
        before = alert.notified_at
        self.assertEqual(self.run_task(), [ch.name])
        alert.refresh_from_db()
        self.assertEqual(alert.notified_at, before)  # the first notice stays put
        self.assertIn(str(ch.pk), alert.renotified)
        self.assertEqual(self.run_task(), [])        # not again right away

    def test_notified_at_is_left_alone_when_nothing_is_re_sent(self):
        self.channel(renotify_minutes=MIN)
        alert = self.host_alert(minutes_ago=5)
        before = alert.notified_at
        self.run_task()
        alert.refresh_from_db()
        self.assertEqual(alert.notified_at, before)

    def test_an_alert_the_channels_never_heard_is_left_to_the_paths_that_owe_it(self):
        """notified_at is null while a notice is held back (a parent's outage,
        a window); re-notifying it would page over a notice never sent."""
        self.channel(renotify_minutes=MIN)
        alert = Alert.objects.create(host=self.web, rule=self.rule,
                                     severity="warning", message="cpu 97% > 90%")
        self.assertIsNone(alert.notified_at)
        self.assertEqual(self.run_task(), [])
        alert.refresh_from_db()
        self.assertIsNone(alert.notified_at)


class AcknowledgedTests(_Renotify):
    def test_an_acknowledged_alert_is_not_re_sent(self):
        self.channel(renotify_minutes=MIN)
        self.host_alert(state=Alert.State.ACKNOWLEDGED)
        self.assertEqual(self.run_task(), [])

    def test_an_alert_with_an_unexpired_timed_ack_is_not_re_sent(self):
        """The lapsed case re-fires through expire_acknowledgements; an ack
        still running means somebody is on it."""
        self.channel(renotify_minutes=MIN)
        alert = self.host_alert()
        Alert.objects.filter(pk=alert.pk).update(
            acknowledged_until=now() + timedelta(minutes=30))
        self.assertEqual(self.run_task(), [])

    def test_an_alert_whose_timed_ack_lapsed_is_still_re_sent(self):
        self.channel(renotify_minutes=MIN)
        alert = self.host_alert()
        Alert.objects.filter(pk=alert.pk).update(acknowledged_until=_ago(10))
        self.assertEqual(len(self.run_task()), 1)


class ResolvedTests(_Renotify):
    def test_a_resolved_alert_is_not_touched(self):
        self.channel(renotify_minutes=MIN)
        alert = self.host_alert(state=Alert.State.RESOLVED, resolved_at=_ago(10))
        before = alert.notified_at
        self.assertEqual(self.run_task(), [])
        alert.refresh_from_db()
        self.assertEqual(alert.notified_at, before)


class MaintenanceTests(_Renotify):
    def test_a_host_in_a_maintenance_window_sends_nothing(self):
        from .models import MaintenanceWindow

        self.channel(renotify_minutes=MIN)
        alert = self.host_alert()
        window = MaintenanceWindow.objects.create(
            name="patching", kind=MaintenanceWindow.Kind.ONCE,
            starts_at=_ago(30), ends_at=now() + timedelta(hours=1))
        window.hosts.add(alert.host)
        self.assertEqual(self.run_task(), [])

    def test_a_host_with_maintenance_until_sends_nothing(self):
        self.channel(renotify_minutes=MIN)
        alert = self.host_alert()
        Host.objects.filter(pk=alert.host_id).update(
            maintenance_until=now() + timedelta(minutes=30))
        self.assertEqual(self.run_task(), [])

    def test_an_expired_maintenance_window_re_notifies(self):
        from .models import MaintenanceWindow

        self.channel(renotify_minutes=MIN)
        alert = self.host_alert()
        window = MaintenanceWindow.objects.create(
            name="patching", kind=MaintenanceWindow.Kind.ONCE,
            starts_at=_ago(120), ends_at=_ago(60))
        window.hosts.add(alert.host)
        self.assertEqual(len(self.run_task()), 1)


class DeviceAlertRenotifyTests(_Renotify):
    def test_a_firing_device_alert_is_re_sent_the_same_way(self):
        ch = self.channel(renotify_minutes=MIN)
        self.device_alert()
        self.assertEqual(self.run_task(), [ch.name])
        self.assertEqual(self.sent_events(), ["firing"])

    def test_a_device_alert_is_not_re_sent_before_the_interval(self):
        self.channel(renotify_minutes=MIN)
        self.device_alert(minutes_ago=MIN - 1)
        self.assertEqual(self.run_task(), [])

    def test_an_acknowledged_device_alert_is_not_re_sent(self):
        self.channel(renotify_minutes=MIN)
        self.device_alert(state=DeviceAlert.State.ACKNOWLEDGED)
        self.assertEqual(self.run_task(), [])

    def test_a_resolved_device_alert_is_not_touched(self):
        self.channel(renotify_minutes=MIN)
        alert = self.device_alert(state=DeviceAlert.State.RESOLVED, resolved_at=_ago(10))
        before = alert.notified_at
        self.assertEqual(self.run_task(), [])
        alert.refresh_from_db()
        self.assertEqual(alert.notified_at, before)

    def test_a_device_alerts_re_send_restarts_that_channels_interval(self):
        ch = self.channel(renotify_minutes=MIN)
        alert = self.device_alert()
        self.assertEqual(self.run_task(), [ch.name])
        alert.refresh_from_db()
        self.assertIn(str(ch.pk), alert.renotified)
        self.assertEqual(self.run_task(), [])


class ChannelSelectionTests(_Renotify):
    def test_a_channel_with_no_interval_never_gets_re_sends(self):
        self.channel()
        alert, device = self.host_alert(), self.device_alert()
        before, device_before = alert.notified_at, device.notified_at
        self.assertEqual(self.run_task(), [])
        alert.refresh_from_db()
        device.refresh_from_db()
        self.assertEqual(alert.notified_at, before)
        self.assertEqual(device.notified_at, device_before)

    def test_the_task_is_a_no_op_when_no_channel_sets_an_interval(self):
        self.channel()
        self.host_alert()
        self.assertEqual(renotify_unacknowledged(), "0 alerts re-notified")

    def test_a_disabled_channel_sends_nothing(self):
        self.channel(renotify_minutes=MIN, enabled=False)
        self.host_alert()
        self.assertEqual(self.run_task(), [])

    def test_a_channel_off_firing_events_sends_nothing(self):
        self.channel(renotify_minutes=MIN, on_firing=False)
        self.host_alert()
        self.assertEqual(self.run_task(), [])

    def test_the_routing_filters_still_apply(self):
        """A channel that never heard the alert does not start hearing it on a
        re-send: phase 1's ``_routes_to`` runs first."""
        self.channel(renotify_minutes=MIN, min_severity="critical")
        self.host_alert(severity="warning")
        self.assertEqual(self.run_task(), [])

    def test_a_channel_routed_to_another_rule_sends_nothing(self):
        other = AlertRule.objects.create(name="disk", category="disk",
                                         metric="disk_free_gb", operator="lt",
                                         threshold=5, severity="critical")
        self.channel(renotify_minutes=MIN, rule_ids=[str(other.pk)])
        self.host_alert()
        self.assertEqual(self.run_task(), [])


class NotifiedAtWriterTests(_Renotify):
    """A firing notice records notified_at, so the interval counts from the
    notice that went out (spec item 2)."""

    def test_a_host_firing_notice_records_notified_at(self):
        self.channel()
        alert = Alert.objects.create(host=self.web, rule=self.rule,
                                     severity="warning", message="cpu 97%")
        self.assertIsNone(alert.notified_at)
        dispatch_alert_notification(alert, event="firing")
        alert.refresh_from_db()
        self.assertIsNotNone(alert.notified_at)

    def test_a_device_firing_notice_records_notified_at(self):
        self.channel()
        alert = DeviceAlert.objects.create(device=self.device(),
                                           message="core-switch is down")
        dispatch_device_alert(alert, event="firing")
        alert.refresh_from_db()
        self.assertIsNotNone(alert.notified_at)

    def test_a_notice_for_a_host_in_maintenance_records_nothing(self):
        self.channel()
        Host.objects.filter(pk=self.web.pk).update(
            maintenance_until=now() + timedelta(minutes=30))
        self.web.refresh_from_db()
        alert = Alert.objects.create(host=self.web, rule=self.rule,
                                     severity="warning", message="cpu 97%")
        dispatch_alert_notification(alert, event="firing")
        alert.refresh_from_db()
        self.assertIsNone(alert.notified_at)

    def test_a_fresh_firing_notice_clears_the_re_send_clocks(self):
        from .notifications import dispatch_alert_notification

        ch = self.channel()
        alert = self.host_alert()
        alert.renotified = {str(ch.pk): now().isoformat()}
        alert.save(update_fields=["renotified"])
        dispatch_alert_notification(alert, "firing")
        alert.refresh_from_db()
        self.assertEqual(alert.renotified, {})

    def test_a_resolved_notice_leaves_notified_at_alone(self):
        self.channel()
        alert = self.host_alert(minutes_ago=MIN)
        before = alert.notified_at
        dispatch_alert_notification(alert, event="resolved")
        alert.refresh_from_db()
        self.assertEqual(alert.notified_at, before)


class ScheduleTests(TestCase):
    def test_the_beat_entry_runs_every_minute_with_no_feature_flag(self):
        entry = settings.CELERY_BEAT_SCHEDULE["renotify-unacknowledged"]
        self.assertEqual(entry["task"], "alerts.renotify_unacknowledged")
        self.assertEqual(entry["schedule"], 60.0)


class ChannelApiTests(_Renotify):
    def setUp(self):
        super().setUp()
        from rest_framework.test import APIClient

        from apps.accounts.models import Role

        from .test_routing import PUBLIC, _user

        resolve = mock.patch("apps.alerts.channels._resolve", return_value=[PUBLIC])
        resolve.start()
        self.addCleanup(resolve.stop)
        self.client = APIClient()
        self.client.force_authenticate(_user("admin", Role.ADMIN))

    def _create(self, **extra):
        self.seq += 1
        return self.client.post("/api/v1/alerts/channels/", {
            "name": f"ops-{self.seq}", "kind": "webhook",
            "config": {"url": "https://h.test/hook"}, **extra}, format="json")

    def test_the_interval_is_optional_and_comes_back_on_every_row(self):
        self.assertIsNone(self._create().json()["renotify_minutes"])
        row = self._create(renotify_minutes=45).json()
        self.assertEqual(row["renotify_minutes"], 45)
        again = self.client.get(f"/api/v1/alerts/channels/{row['id']}/").json()
        self.assertEqual(again["renotify_minutes"], 45)

    def test_the_interval_can_be_set_and_cleared_again(self):
        row = self._create(renotify_minutes=15).json()
        resp = self.client.patch(f"/api/v1/alerts/channels/{row['id']}/",
                                 {"renotify_minutes": None}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertIsNone(resp.json()["renotify_minutes"])

    def test_a_value_below_one_minute_is_refused(self):
        resp = self._create(renotify_minutes=0)
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertIn("renotify_minutes", resp.json())

    def test_a_non_number_is_refused(self):
        resp = self._create(renotify_minutes="often")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertIn("renotify_minutes", resp.json())

    def test_the_row_matches_the_api_schema(self):
        from vigil.schema_check import assert_shape

        from .channel_schema import AlertChannelSerializer

        assert_shape(self, self._create(renotify_minutes=30).json(),
                     AlertChannelSerializer)


class RulePickerTests(TestCase):
    """The channel editor picks rules instead of typing their UUIDs (phase 1
    review): the rules endpoint already carries the name and severity."""

    def test_the_rules_endpoint_gives_the_picker_its_rows(self):
        from rest_framework.test import APIClient

        from apps.accounts.models import Role

        from .test_routing import _user

        rule = AlertRule.objects.create(name="cpu", category="cpu", metric="cpu_percent",
                                        operator="gt", threshold=90, severity="warning")
        client = APIClient()
        client.force_authenticate(_user("admin", Role.ADMIN))
        rows = client.get("/api/v1/alerts/rules/").json()
        # The defaults ship with an install, so this pins our rule's row only.
        mine = [r for r in rows if r["id"] == str(rule.id)]
        self.assertEqual(len(mine), 1)
        self.assertEqual(mine[0]["name"], "cpu")
        self.assertEqual(mine[0]["severity"], "warning")

    def test_the_editor_picks_rules_and_offers_the_interval(self):
        from pathlib import Path

        source = (Path(__file__).resolve().parents[2] / "static" / "js" /
                  "vigil-channels.js").read_text(encoding="utf-8")
        self.assertIn("/api/v1/alerts/rules/", source)
        # No typed UUIDs any more: the editor picks rules from the endpoint.
        self.assertNotIn('<input type="text" class="form-control" id="chf-rule-ids"', source)
        self.assertIn("renotify_minutes", source)
        self.assertIn("(deleted rule)", source)
