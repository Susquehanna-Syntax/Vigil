from datetime import timedelta

from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host
from apps.metrics.models import MetricPoint

from .models import Alert, AlertRule
from .tasks import (FLAP_WINDOW_SECONDS, evaluate_alert_rules,
                    expire_acknowledgements, prune_old_alerts)


class AlertAckLifecycleTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = get_user_model().objects.create_user("op", password="pw")
        # Acknowledging needs alerts:ack, which an operator holds.
        UserProfile.objects.create(user=self.user, role=Role.OPERATOR)
        self.client.force_authenticate(self.user)
        self.host = Host.objects.create(
            hostname="h", agent_token="t" * 32,
            status=Host.Status.ONLINE, mode=Host.Mode.MONITOR,
        )

    def _alert(self, **kw):
        return Alert.objects.create(
            host=self.host,
            rule=None,
            state=kw.pop("state", Alert.State.FIRING),
            severity="warning",
            message=kw.pop("message", "Docker: Container 'web' is running an outdated image"),
            **kw,
        )

    def test_acknowledge_forever_by_default(self):
        alert = self._alert()
        resp = self.client.post(f"/api/v1/alerts/{alert.id}/acknowledge/", {}, format="json")
        self.assertEqual(resp.status_code, 200)
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.ACKNOWLEDGED)
        self.assertIsNone(alert.acknowledged_until)

    def test_acknowledge_with_duration_sets_expiry(self):
        alert = self._alert()
        resp = self.client.post(
            f"/api/v1/alerts/{alert.id}/acknowledge/",
            {"duration_seconds": 3600},
            format="json",
        )
        self.assertEqual(resp.status_code, 200)
        alert.refresh_from_db()
        self.assertIsNotNone(alert.acknowledged_until)
        remaining = (alert.acknowledged_until - now()).total_seconds()
        self.assertGreater(remaining, 3500)
        self.assertLessEqual(remaining, 3600)

    def test_acknowledge_rejects_bad_duration(self):
        alert = self._alert()
        for bad in ("soon", -5, 0):
            resp = self.client.post(
                f"/api/v1/alerts/{alert.id}/acknowledge/",
                {"duration_seconds": bad},
                format="json",
            )
            self.assertEqual(resp.status_code, 400, bad)
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.FIRING)

    def test_unacknowledge_refires(self):
        alert = self._alert(
            state=Alert.State.ACKNOWLEDGED,
            acknowledged_at=now(),
            acknowledged_until=now() + timedelta(hours=1),
        )
        resp = self.client.post(f"/api/v1/alerts/{alert.id}/unacknowledge/")
        self.assertEqual(resp.status_code, 200)
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.FIRING)
        self.assertIsNone(alert.acknowledged_at)
        self.assertIsNone(alert.acknowledged_until)

    def test_unacknowledge_requires_acknowledged_state(self):
        alert = self._alert()
        resp = self.client.post(f"/api/v1/alerts/{alert.id}/unacknowledge/")
        self.assertEqual(resp.status_code, 400)


class AlertBulkActionTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = get_user_model().objects.create_user("op", password="pw")
        # Acknowledging needs alerts:ack, which an operator holds.
        UserProfile.objects.create(user=self.user, role=Role.OPERATOR)
        self.client.force_authenticate(self.user)
        self.host = Host.objects.create(
            hostname="h", agent_token="t" * 32,
            status=Host.Status.ONLINE, mode=Host.Mode.MONITOR,
        )

    def _alert(self, state=Alert.State.FIRING, **kw):
        return Alert.objects.create(
            host=self.host, rule=None, state=state, severity="warning",
            message="Docker: Container 'web' is running an outdated image", **kw,
        )

    def _bulk(self, ids, action, **extra):
        return self.client.post(
            "/api/v1/alerts/bulk/",
            {"ids": ids, "action": action, **extra},
            format="json",
        )

    def test_bulk_acknowledge_with_duration(self):
        alerts = [self._alert() for _ in range(3)]
        resp = self._bulk([str(a.id) for a in alerts], "acknowledge", duration_seconds=3600)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.data["updated"], 3)
        self.assertEqual(resp.data["skipped"], 0)
        for a in alerts:
            a.refresh_from_db()
            self.assertEqual(a.state, Alert.State.ACKNOWLEDGED)
            self.assertIsNotNone(a.acknowledged_until)

    def test_bulk_skips_wrong_state_and_bad_ids(self):
        firing = self._alert()
        acked = self._alert(state=Alert.State.ACKNOWLEDGED, acknowledged_at=now())
        resp = self._bulk([str(firing.id), str(acked.id), "not-a-uuid"], "acknowledge")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.data["updated"], 1)
        self.assertEqual(resp.data["skipped"], 2)

    def test_bulk_unacknowledge(self):
        acked = [
            self._alert(state=Alert.State.ACKNOWLEDGED, acknowledged_at=now(),
                        acknowledged_until=now() + timedelta(hours=1))
            for _ in range(2)
        ]
        resp = self._bulk([str(a.id) for a in acked], "unacknowledge")
        self.assertEqual(resp.data["updated"], 2)
        for a in acked:
            a.refresh_from_db()
            self.assertEqual(a.state, Alert.State.FIRING)
            self.assertIsNone(a.acknowledged_until)

    def test_bulk_validates_input(self):
        self.assertEqual(self._bulk([], "acknowledge").status_code, 400)
        self.assertEqual(self._bulk([str(self._alert().id)], "resolve").status_code, 400)
        self.assertEqual(
            self._bulk([str(self._alert().id)], "acknowledge", duration_seconds=-5).status_code,
            400,
        )

    def test_responses_match_the_api_schema(self):
        from vigil.schema_check import assert_shape
        from .api_schema import (AlertBulkResultSerializer, AlertResponseSerializer,
                                 AlertRuleRowSerializer)

        rule = AlertRule.objects.create(name="disk", category="disk", metric="usage_percent",
                                        operator="gt", threshold=90, severity="critical")
        firing = self._alert()
        firing.rule = rule
        firing.save(update_fields=["rule"])
        acked = self._alert(state=Alert.State.ACKNOWLEDGED, acknowledged_at=now())

        assert_shape(self, self.client.get("/api/v1/alerts/?limit=5").json()[0],
                     AlertResponseSerializer)
        assert_shape(self, self.client.post(
            f"/api/v1/alerts/{firing.id}/acknowledge/", {"duration_seconds": 3600},
            format="json").json(), AlertResponseSerializer)
        assert_shape(self, self.client.post(f"/api/v1/alerts/{acked.id}/unacknowledge/").json(),
                     AlertResponseSerializer)
        assert_shape(self, self.client.post("/api/v1/alerts/bulk/",
                                            {"ids": [str(firing.id)], "action": "acknowledge"},
                                            format="json").json(), AlertBulkResultSerializer)
        # A silence answers with the acknowledged alert, at 200.
        assert_shape(self, self.client.post(
            f"/api/v1/alerts/{firing.id}/silence/", {"duration_seconds": 60},
            format="json").json(), AlertResponseSerializer)
        assert_shape(self, self.client.get("/api/v1/alerts/rules/").json()[0],
                     AlertRuleRowSerializer)


class ExpireAcknowledgementsTests(TestCase):
    def setUp(self):
        self.host = Host.objects.create(
            hostname="h", agent_token="t" * 32,
            status=Host.Status.ONLINE, mode=Host.Mode.MONITOR,
        )

    def _acked(self, until):
        return Alert.objects.create(
            host=self.host,
            rule=None,
            state=Alert.State.ACKNOWLEDGED,
            severity="warning",
            message="Docker: Container 'web' is running an outdated image",
            acknowledged_at=now() - timedelta(hours=2),
            acknowledged_until=until,
        )

    def test_expired_ack_refires(self):
        alert = self._acked(now() - timedelta(minutes=1))
        expire_acknowledgements()
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.FIRING)
        self.assertIsNone(alert.acknowledged_until)

    def test_future_ack_untouched(self):
        alert = self._acked(now() + timedelta(hours=1))
        expire_acknowledgements()
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.ACKNOWLEDGED)

    def test_permanent_ack_untouched(self):
        alert = self._acked(None)
        expire_acknowledgements()
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.ACKNOWLEDGED)


class FlapSuppressionTests(TestCase):
    """A metric oscillating across its threshold used to page on every cycle.

    The existing-alert check only ever stopped two simultaneous FIRING rows;
    the breach → resolve → breach cycle created a fresh row and a fresh
    notification each time, which is how one bad disk produced thousands of
    pages a day and taught an operator to ignore the channel.
    """

    def setUp(self):
        self.host = Host.objects.create(
            hostname="box", ip_address="10.0.0.11", agent_token="tok-flap",
            mode="managed", status=Host.Status.ONLINE)
        # Vigil ships 20 default rules in migrations, several of which watch
        # disk usage — leave them enabled and this test measures theirs too.
        AlertRule.objects.update(enabled=False)
        self.rule = AlertRule.objects.create(
            name="Flap probe", category="disk", metric="usage_percent",
            operator="gt", threshold=90.0, severity="warning", enabled=True,
            duration_seconds=0)

    def _point(self, value, seconds_ago=0):
        MetricPoint.objects.create(
            host=self.host, time=now() - timedelta(seconds=seconds_ago),
            category="disk", metric="usage_percent", value=value)

    def _evaluate(self):
        with patch("apps.alerts.tasks.dispatch_alert_notification") as notify:
            evaluate_alert_rules()
        return notify

    def test_a_flap_reopens_the_same_alert_without_paging_again(self):
        self._point(95.0)
        first = self._evaluate()
        self.assertEqual(first.call_count, 1)
        self.assertEqual(Alert.objects.count(), 1)

        # Recover.
        MetricPoint.objects.all().delete()
        self._point(50.0)
        self._evaluate()
        self.assertEqual(Alert.objects.get().state, Alert.State.RESOLVED)

        # Breach again, inside the window.
        MetricPoint.objects.all().delete()
        self._point(96.0)
        third = self._evaluate()

        self.assertEqual(Alert.objects.count(), 1,
                         "the flap created a second alert row")
        alert = Alert.objects.get()
        self.assertEqual(alert.state, Alert.State.FIRING)
        self.assertEqual(alert.flap_count, 1)
        self.assertEqual(third.call_count, 0,
                         "the flap paged the operator a second time")

    def test_a_suppressed_flap_still_emits_alert_refired(self):
        """Nothing is sent, so nothing else can see a flap. The event is the
        only way an automation can act on one, and it carries the flap count
        so a rule can wait for the third bounce rather than the first."""
        self._point(95.0)
        self._evaluate()
        MetricPoint.objects.all().delete()
        self._point(50.0)
        self._evaluate()
        MetricPoint.objects.all().delete()
        self._point(96.0)

        with patch("apps.alerts.tasks.dispatch_alert_notification"), \
                patch("apps.alerts.tasks.hooks.emit") as emit:
            evaluate_alert_rules()

        refired = [c for c in emit.call_args_list if c.args[0] == "alert_refired"]
        self.assertEqual(len(refired), 1)
        self.assertEqual(refired[0].kwargs["alert"].flap_count, 1)

    def test_a_breach_after_the_window_is_a_new_alert_and_does_page(self):
        """Suppression must not swallow a genuinely new problem later on."""
        self._point(95.0)
        self._evaluate()
        MetricPoint.objects.all().delete()
        self._point(50.0)
        self._evaluate()

        stale = Alert.objects.get()
        stale.resolved_at = now() - timedelta(seconds=FLAP_WINDOW_SECONDS + 60)
        stale.save(update_fields=["resolved_at"])

        MetricPoint.objects.all().delete()
        self._point(97.0)
        again = self._evaluate()

        self.assertEqual(Alert.objects.count(), 2)
        self.assertEqual(again.call_count, 1)


class PerSeriesRuleTests(TestCase):
    """One metric is many series, and the rule must read them one at a time.

    The agent sends `disk/usage_percent` once per mount and
    `cpu/usage_percent` once per core plus a total, all under the same
    category/metric pair. Reading them as one stream meant the "latest point"
    was whichever mount the agent wrote last and a duration averaged mounts
    together, so `/` at 97% next to `/boot` at 12% never alerted and the value
    it reported flapped.
    """

    def setUp(self):
        self.host = Host.objects.create(
            hostname="box", ip_address="10.0.0.30", agent_token="tok-series",
            mode="managed", status=Host.Status.ONLINE)
        AlertRule.objects.update(enabled=False)

    def _rule(self, category="disk", metric="usage_percent", name=None, **kw):
        kw.setdefault("operator", "gt")
        kw.setdefault("threshold", 90.0)
        kw.setdefault("severity", "warning")
        return AlertRule.objects.create(name=name or f"{category}/{metric} probe",
                                        category=category, metric=metric,
                                        enabled=True, **kw)

    def _point(self, value, labels=None, seconds_ago=0, category="disk",
               metric="usage_percent"):
        MetricPoint.objects.create(
            host=self.host, time=now() - timedelta(seconds=seconds_ago),
            category=category, metric=metric, value=value, labels=labels or {})

    def _mount_point(self, mount, value, seconds_ago=0):
        # What the agent actually sends for a mount: device and fstype ride along.
        self._point(value, {"mount": mount, "device": "/dev/sda1",
                            "fstype": "ext4"}, seconds_ago=seconds_ago)

    def _evaluate(self):
        with patch("apps.alerts.tasks.dispatch_alert_notification") as notify:
            evaluate_alert_rules()
        return notify

    def test_one_full_mount_alerts_even_if_another_was_written_last(self):
        self._rule(duration_seconds=0, name="Disk full")
        self._mount_point("/", 97.0, seconds_ago=5)
        self._mount_point("/boot", 12.0)

        notify = self._evaluate()

        self.assertEqual(notify.call_count, 1)
        alert = Alert.objects.get()
        self.assertEqual(alert.state, Alert.State.FIRING)
        self.assertEqual(alert.metric_value, 97.0)
        self.assertEqual(
            alert.message,
            "Disk full: disk/usage_percent is 97.00 on / (threshold: gt 90.0)")

    def test_sustained_rule_does_not_average_across_mounts(self):
        self._rule(duration_seconds=300)
        for seconds_ago in (0, 60, 120):
            self._mount_point("/", 95.0, seconds_ago=seconds_ago)
            self._mount_point("/boot", 10.0, seconds_ago=seconds_ago)

        notify = self._evaluate()

        self.assertEqual(notify.call_count, 1)
        alert = Alert.objects.get()
        self.assertEqual(alert.state, Alert.State.FIRING)
        self.assertEqual(alert.metric_value, 95.0)

    def test_cpu_rule_uses_total_not_one_core(self):
        self._rule(category="cpu", metric="usage_percent", duration_seconds=0)
        self._point(100.0, {"core": "0"}, category="cpu", metric="usage_percent")
        self._point(30.0, {"core": "total"}, category="cpu", metric="usage_percent")

        notify = self._evaluate()
        self.assertEqual(notify.call_count, 0)
        self.assertEqual(Alert.objects.count(), 0)

    def test_cpu_rule_alerts_when_the_total_breaches(self):
        self._rule(category="cpu", metric="usage_percent", duration_seconds=0)
        self._point(100.0, {"core": "0"}, category="cpu", metric="usage_percent")
        self._point(95.0, {"core": "total"}, category="cpu", metric="usage_percent")

        notify = self._evaluate()
        self.assertEqual(notify.call_count, 1)
        alert = Alert.objects.get()
        self.assertEqual(alert.metric_value, 95.0)
        self.assertNotIn(" on ", alert.message)
        # A series with no `mount` label is named as a parenthesised label set.
        self.assertIn("(core=total)", alert.message)

    def test_lt_rule_reports_the_lowest_series(self):
        self._rule(operator="lt", threshold=10.0, duration_seconds=0)
        self._mount_point("/", 50.0)
        self._mount_point("/var", 5.0)

        notify = self._evaluate()

        self.assertEqual(notify.call_count, 1)
        alert = Alert.objects.get()
        self.assertEqual(alert.metric_value, 5.0)
        self.assertIn("on /var", alert.message)

    def test_unlabelled_metric_unchanged(self):
        self._rule(category="memory", metric="usage_percent", duration_seconds=0)
        self._point(95.0, category="memory", metric="usage_percent")

        notify = self._evaluate()

        self.assertEqual(notify.call_count, 1)
        alert = Alert.objects.get()
        self.assertEqual(alert.metric_value, 95.0)
        self.assertNotIn(" on ", alert.message)
        self.assertNotIn("(", alert.message.split("(threshold")[0])


class AlertRetentionTests(TestCase):
    """alerts_alert was the one growing table nothing ever trimmed."""

    def setUp(self):
        self.host = Host.objects.create(
            hostname="box", ip_address="10.0.0.12", agent_token="tok-ret",
            mode="managed", status=Host.Status.ONLINE)

    def _alert(self, state, resolved_days_ago=None):
        return Alert.objects.create(
            host=self.host, state=state, severity="warning", message="m",
            resolved_at=(now() - timedelta(days=resolved_days_ago)
                         if resolved_days_ago is not None else None))

    def test_old_resolved_alerts_are_pruned(self):
        self._alert(Alert.State.RESOLVED, resolved_days_ago=200)
        self._alert(Alert.State.RESOLVED, resolved_days_ago=10)
        prune_old_alerts()
        self.assertEqual(Alert.objects.count(), 1)

    def test_live_alerts_are_never_pruned(self):
        """Firing and acknowledged alerts are state, not history."""
        self._alert(Alert.State.FIRING)
        self._alert(Alert.State.ACKNOWLEDGED)
        old = self._alert(Alert.State.RESOLVED, resolved_days_ago=999)
        prune_old_alerts()
        self.assertEqual(Alert.objects.count(), 2)
        self.assertFalse(Alert.objects.filter(pk=old.pk).exists())

    @override_settings(VIGIL_ALERT_RETENTION_DAYS=0)
    def test_retention_can_be_switched_off(self):
        self._alert(Alert.State.RESOLVED, resolved_days_ago=999)
        prune_old_alerts()
        self.assertEqual(Alert.objects.count(), 1)


class AcknowledgedAlertRecoveryTests(TestCase):
    """An ack is not a substitute for resolution.

    An ACKNOWLEDGED metric alert ignored the recovery: it stayed acknowledged,
    holding its rule and host against every later pass, and when a timed ack
    lapsed expire_acknowledgements re-fired it and paged "firing" for a
    condition that had cleared cycles earlier — contradicting the promise that
    an ack lasts only until the underlying condition resolves.

    Each test drives one rule on one host through evaluate_alert_rules, and
    reads its own alert as an object (see _fired_alert) rather than hunting for
    it by rule and host: Alert.fired_at is auto_now_add, so a row cannot be
    aged past the flap window from a test, and the site scoping this suite puts
    on every query (vigil/scoping) can drop rows other test classes created for
    these same shipped default rules.
    """

    def setUp(self):
        self.host = Host.objects.create(
            hostname="box", ip_address="10.0.0.21", agent_token="tok-ackrec",
            mode="managed", status=Host.Status.ONLINE)
        # Vigil ships 20 default rules in migrations, several of which watch
        # disk usage — leave them enabled and this test measures theirs too.
        # One enabled rule is also what makes _fired_alert unambiguous.
        AlertRule.objects.update(enabled=False)
        self.rule = AlertRule.objects.create(
            name="Ack recovery probe", category="disk", metric="usage_percent",
            operator="gt", threshold=90.0, severity="warning", enabled=True,
            duration_seconds=0)

    def _point(self, value, seconds_ago=0):
        MetricPoint.objects.create(
            host=self.host, time=now() - timedelta(seconds=seconds_ago),
            category="disk", metric="usage_percent", value=value)

    def _evaluate(self):
        with patch("apps.alerts.tasks.dispatch_alert_notification") as notify:
            evaluate_alert_rules()
        return notify

    def _fired_alert(self):
        """The alert the evaluator just opened — setUp left exactly one rule
        enabled, so there is exactly one to find."""
        return Alert.objects.latest("fired_at")

    def _acknowledge(self, alert, until=None):
        self.assertEqual(alert.state, Alert.State.FIRING)
        alert.state = Alert.State.ACKNOWLEDGED
        alert.acknowledged_at = now()
        alert.acknowledged_until = until
        alert.save(update_fields=["state", "acknowledged_at",
                                  "acknowledged_until"])

    def _recover(self):
        MetricPoint.objects.all().delete()
        self._point(50.0)

    def test_an_acknowledged_alert_resolves_on_recovery(self):
        """The recovery ends the alert, and it says so once."""
        with patch("apps.alerts.tasks.dispatch_alert_notification") as notify:
            self._point(95.0)
            evaluate_alert_rules()
            alert = self._fired_alert()
            self._acknowledge(alert)

            self._recover()
            evaluate_alert_rules()

        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.RESOLVED)
        self.assertIsNotNone(alert.resolved_at)
        events = [c.kwargs["event"] for c in notify.call_args_list]
        # Fired by the breach, resolved by the recovery. Left acknowledged, the
        # second event never happens and the row keeps its expiry.
        self.assertEqual(events, ["firing", "resolved"])

    def test_a_recovered_alert_carries_no_pending_ack_expiry(self):
        """The ack expiry belongs to the ack. Left behind it would outlive the
        condition and hand a resolved row to expire_acknowledgements."""
        with patch("apps.alerts.tasks.dispatch_alert_notification"):
            self._point(95.0)
            evaluate_alert_rules()
            alert = self._fired_alert()
            self._acknowledge(alert, until=now() + timedelta(hours=1))

            self._recover()
            evaluate_alert_rules()

        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.RESOLVED)
        self.assertIsNone(alert.acknowledged_until)
        # acknowledged_at stays: the record of who acked is history.
        self.assertIsNotNone(alert.acknowledged_at)

    def test_a_timed_ack_that_recovered_does_not_refire(self):
        """An ack whose timer outlives the condition it covered: expiry used to
        re-fire it and page "firing" for a disk that had come back down."""
        with patch("apps.alerts.tasks.dispatch_alert_notification") as notify:
            self._point(95.0)
            evaluate_alert_rules()
            alert = self._fired_alert()
            self._acknowledge(alert, until=now() + timedelta(hours=1))

            self._recover()
            evaluate_alert_rules()
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.RESOLVED)

        # The ack lapses — nothing to re-fire, the condition cleared. Left
        # acknowledged, this is the page that used to go out.
        alert.acknowledged_until = now() - timedelta(minutes=1)
        alert.save(update_fields=["acknowledged_until"])
        with patch("apps.alerts.tasks.dispatch_alert_notification") as notify:
            expire_acknowledgements()

        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.RESOLVED)
        events = [c.kwargs["event"] for c in notify.call_args_list]
        self.assertNotIn("firing", events)

    def test_a_resolved_ack_returns_to_firing_when_the_condition_returns(self):
        """A recovery releases the alert, so the next pass that finds the
        condition back takes over the same row instead of leaving an ack parked
        on a cleared condition with its expiry still ticking.

        The take-over is what the bug cost: the flap window reads RESOLVED rows
        only, so an alert left ACKNOWLEDGED is invisible to every later pass —
        it never resolves, its timer keeps running, and no pass can move it."""
        with patch("apps.alerts.tasks.dispatch_alert_notification") as notify:
            self._point(95.0)
            evaluate_alert_rules()
            alert = self._fired_alert()
            self._acknowledge(alert, until=now() + timedelta(hours=1))

            # The disk drops back below the threshold and comes straight back
            # — an operator still holding an ack on a condition that cleared.
            self._point(50.0)
            evaluate_alert_rules()
            alert.refresh_from_db()
            self.assertEqual(alert.state, Alert.State.RESOLVED)

            notify.reset_mock()
            self._point(96.0)
            evaluate_alert_rules()

        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.FIRING)
        self.assertIsNone(alert.resolved_at)
        self.assertIsNone(alert.acknowledged_until)
        events = [c.kwargs["event"] for c in notify.call_args_list]
        # A re-fire inside the flap window is deliberately quiet — the page
        # already went out for this episode — but the alert itself is back on
        # duty, and a condition that clears now ends it instead of ageing an
        # ack until its timer fires a page nobody needs.
        self.assertEqual(events, [])
