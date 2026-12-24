"""Escalation policies per alert rule (issue #95 phase 3).

An alert still FIRING after a delay moves to the next channel set. These tests
pin the ``alerts.run_escalations`` beat (each step sent once, in order, after
its delay; an acknowledgement stops the walk), the resolved-notice rule (only
channels that actually heard the alert, never a step channel that did not), and
the policy API's validation (1-10 steps, strictly increasing, known channels,
exactly one of rule or device kind).
"""
import uuid
from datetime import timedelta
from unittest import mock

from django.test import TestCase
from django.utils.timezone import now

from apps.hosts.models import Host
from vigil.testsupport import requires_business

from .models import (Alert, AlertRule, DeviceAlert, EscalationPolicy,
                     NotificationChannel)
from .notifications import dispatch_alert_notification, dispatch_device_alert
from .tasks import expire_acknowledgements, run_escalations


def _ago(minutes):
    return now() - timedelta(minutes=minutes)


class _Escalation(TestCase):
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

    def steps(self, *pairs):
        """``steps((10, c1), (30, c2))`` -> the policy JSON list. Channels may
        be given as model instances or ids; the policy stores UUID strings."""
        return [{"after_minutes": m,
                 "channel_ids": [str(getattr(c, "pk", c)) for c in chans]}
                for m, chans in pairs]

    def policy(self, **kw):
        kw.setdefault("name", f"esc-{self.seq}")
        self.seq += 1
        return EscalationPolicy.objects.create(**kw)

    def host_alert(self, minutes_ago=1, **kw):
        state = kw.pop("state", Alert.State.FIRING)
        alert = Alert.objects.create(
            host=self.web, rule=kw.pop("rule", self.rule), state=state,
            severity=kw.pop("severity", "warning"), message="cpu 97% > 90%", **kw)
        Alert.objects.filter(pk=alert.pk).update(fired_at=_ago(minutes_ago))
        return Alert.objects.get(pk=alert.pk)

    def device(self, kind="icmp"):
        from .test_device_alerts import make_check, make_device

        device = make_device(f"sw-{self.seq}")
        self.seq += 1
        check = make_check(device, kind=kind)
        return device, check

    def device_alert(self, minutes_ago=1, kind="icmp", **kw):
        state = kw.pop("state", DeviceAlert.State.FIRING)
        device, check = self.device(kind=kind)
        alert = DeviceAlert.objects.create(
            device=device, device_check=check, state=state,
            message=f"{device.name} is down: Ping 10.0.0.1 failed twice", **kw)
        DeviceAlert.objects.filter(pk=alert.pk).update(fired_at=_ago(minutes_ago))
        return DeviceAlert.objects.get(pk=alert.pk)

    def escalate(self):
        """Run the beat once; return the ordered channel names it sent to."""
        self.deliver.reset_mock()
        run_escalations()
        return [c.args[0].name for c in self.deliver.call_args_list]

    def delivered_names(self, event):
        return [c.args[0].name for c in self.deliver.call_args_list
                if c.args[1].event == event]


class StepTimingTests(_Escalation):
    def test_step_zero_is_not_sent_before_its_delay(self):
        c0 = self.channel()
        self.policy(rule=self.rule, steps=self.steps((30, [c0])))
        alert = self.host_alert(minutes_ago=29)
        self.assertEqual(self.escalate(), [])
        alert.refresh_from_db()
        self.assertEqual(alert.escalation_step, 0)

    def test_step_zero_is_sent_after_its_delay_and_the_step_advances(self):
        c0 = self.channel()
        self.policy(rule=self.rule, steps=self.steps((30, [c0])))
        alert = self.host_alert(minutes_ago=31)
        self.assertEqual(self.escalate(), [c0.name])
        alert.refresh_from_db()
        self.assertEqual(alert.escalation_step, 1)

    def test_each_step_is_sent_once_and_in_order(self):
        c0, c1, c2 = self.channel(), self.channel(), self.channel()
        self.policy(rule=self.rule,
                    steps=self.steps((10, [c0]), (30, [c1]), (60, [c2])))
        alert = self.host_alert(minutes_ago=120)
        order = []
        for _ in range(4):
            order.extend(self.escalate())
        alert.refresh_from_db()
        self.assertEqual(order, [c0.name, c1.name, c2.name])  # never c0 twice
        self.assertEqual(alert.escalation_step, 3)

    def test_two_channels_in_one_step_both_hear_it(self):
        c0, also = self.channel(), self.channel()
        self.policy(rule=self.rule, steps=self.steps((10, [c0, also])))
        self.host_alert(minutes_ago=20)
        self.assertEqual(sorted(self.escalate()), sorted([c0.name, also.name]))

    def test_a_disabled_policy_sends_nothing(self):
        c0 = self.channel()
        self.policy(rule=self.rule, enabled=False, steps=self.steps((1, [c0])))
        self.host_alert(minutes_ago=120)
        self.assertEqual(self.escalate(), [])

    def test_the_task_is_a_no_op_with_no_policies(self):
        self.channel()
        self.host_alert(minutes_ago=120)
        self.assertEqual(run_escalations(), "0 escalations sent")

    def test_a_step_written_as_text_still_sends(self):
        # A row whose after_minutes is the string "5" and whose channel id is
        # not in canonical form must not stop the beat or be skipped.
        c0 = self.channel()
        self.policy(rule=self.rule,
                    steps=[{"after_minutes": "5",
                            "channel_ids": [str(c0.pk).upper()]}])
        self.host_alert(minutes_ago=6)
        self.assertEqual(self.escalate(), [c0.name])

    def test_a_channel_routed_away_by_severity_is_escalated_around(self):
        """The step channel is named by the policy; the routing filter still
        applies (spec item 4: ``_routes_to`` runs first)."""
        c0 = self.channel(min_severity="critical")
        self.policy(rule=self.rule, steps=self.steps((10, [c0])))
        self.host_alert(minutes_ago=20, severity="warning")
        self.assertEqual(self.escalate(), [])


    def test_a_step_that_reaches_nobody_does_not_stop_the_next(self):
        off, boss = self.channel(enabled=False), self.channel()
        self.policy(rule=self.rule, steps=self.steps((10, [off]), (30, [boss]), (40, [uuid.uuid4()]), (50, [boss])))
        self.host_alert(minutes_ago=60)
        self.assertEqual([self.escalate() for _ in range(4)], [[], [boss.name], [], [boss.name]])

    def test_a_host_in_maintenance_is_not_escalated(self):
        self.policy(rule=self.rule, steps=self.steps((10, [self.channel()])))
        self.host_alert(minutes_ago=60)
        Host.objects.filter(pk=self.web.pk).update(maintenance_until=now() + timedelta(hours=1))
        self.assertEqual(self.escalate(), [])


class AcknowledgementTests(_Escalation):
    def test_a_lapsed_acknowledgement_gives_the_full_delay_again(self):
        c0 = self.channel(on_firing=False)
        self.channel()  # the one that hears it fire again
        self.policy(rule=self.rule, steps=self.steps((30, [c0])))
        alert = self.host_alert(state=Alert.State.ACKNOWLEDGED, minutes_ago=300,
                                acknowledged_until=_ago(1))
        expire_acknowledgements()
        self.assertEqual(self.escalate(), [])
        Alert.objects.filter(pk=alert.pk).update(notified_at=_ago(31))
        self.assertEqual(self.escalate(), [c0.name])

    def test_an_acknowledged_alert_is_not_escalated(self):
        c0 = self.channel()
        self.policy(rule=self.rule, steps=self.steps((1, [c0])))
        alert = self.host_alert(state=Alert.State.ACKNOWLEDGED, minutes_ago=120)
        self.assertEqual(self.escalate(), [])
        alert.refresh_from_db()
        self.assertEqual(alert.escalation_step, 0)

    def test_a_resolved_alert_is_not_escalated(self):
        c0 = self.channel()
        self.policy(rule=self.rule, steps=self.steps((1, [c0])))
        self.host_alert(state=Alert.State.RESOLVED, minutes_ago=120)
        self.assertEqual(self.escalate(), [])


class DeviceKindTests(_Escalation):
    def test_a_device_alert_escalates_through_its_kind_policy(self):
        c0 = self.channel()
        self.policy(device_kind="icmp", steps=self.steps((30, [c0])))
        alert = self.device_alert(kind="icmp", minutes_ago=31)
        self.assertEqual(self.escalate(), [c0.name])
        alert.refresh_from_db()
        self.assertEqual(alert.escalation_step, 1)

    def test_a_device_alert_of_another_kind_is_left_alone(self):
        c0 = self.channel()
        self.policy(device_kind="http", steps=self.steps((1, [c0])))
        alert = self.device_alert(kind="icmp", minutes_ago=120)
        self.assertEqual(self.escalate(), [])
        alert.refresh_from_db()
        self.assertEqual(alert.escalation_step, 0)


class ResolvedNoticeTests(_Escalation):
    """Item 6: a resolved notice goes only to channels that heard the alert,
    never to a later escalation step that was never reached."""

    def _two_step_policy(self, manager):
        primary = self.channel()  # hears firing (default)
        self.policy(rule=self.rule,
                    steps=self.steps((10, [primary]), (30, [manager])))
        return primary

    def test_a_reached_escalation_channel_hears_the_resolution(self):
        manager = self.channel(on_firing=False, on_resolved=True)
        self._two_step_policy(manager)
        alert = self.host_alert(minutes_ago=120)
        for _ in range(2):          # both steps go out
            self.escalate()
        alert.refresh_from_db()
        self.deliver.reset_mock()
        dispatch_alert_notification(alert, event="resolved")
        self.assertIn(manager.name, self.delivered_names("resolved"))

    def test_an_unreached_escalation_channel_hears_no_resolution(self):
        manager = self.channel(on_firing=False, on_resolved=True)
        self._two_step_policy(manager)
        alert = self.host_alert(minutes_ago=15)  # only step 0 has come due
        self.escalate()
        alert.refresh_from_db()
        self.assertEqual(alert.escalation_step, 1)
        self.deliver.reset_mock()
        dispatch_alert_notification(alert, event="resolved")
        heard = self.delivered_names("resolved")
        self.assertNotIn(manager.name, heard)

    def test_a_channel_that_heard_firing_still_hears_the_resolution(self):
        manager = self.channel(on_firing=False, on_resolved=True)
        primary = self._two_step_policy(manager)
        alert = self.host_alert(minutes_ago=15)
        self.escalate()
        self.deliver.reset_mock()
        dispatch_alert_notification(alert, event="resolved")
        self.assertIn(primary.name, self.delivered_names("resolved"))

    def test_without_a_policy_the_resolution_is_unchanged(self):
        """Compatibility: an alert with no policy resolves to every channel it
        resolved to before, including one that only listens for resolutions."""
        manager = self.channel(on_firing=False, on_resolved=True)
        alert = self.host_alert(minutes_ago=1)  # no policy for this rule
        self.deliver.reset_mock()
        dispatch_alert_notification(alert, event="resolved")
        self.assertIn(manager.name, self.delivered_names("resolved"))

    def test_a_reached_device_escalation_channel_hears_the_resolution(self):
        manager = self.channel(on_firing=False, on_resolved=True)
        self.policy(device_kind="icmp",
                    steps=self.steps((10, [manager]), (30, [manager])))
        alert = self.device_alert(kind="icmp", minutes_ago=120)
        for _ in range(2):
            self.escalate()
        alert.refresh_from_db()
        self.assertEqual(alert.escalation_step, 2)
        self.deliver.reset_mock()
        dispatch_device_alert(alert, event="resolved")
        self.assertIn(manager.name, self.delivered_names("resolved"))


class ScheduleTests(TestCase):
    def test_the_beat_entry_runs_every_minute_with_no_feature_flag(self):
        from django.conf import settings

        entry = settings.CELERY_BEAT_SCHEDULE["run-escalations"]
        self.assertEqual(entry["task"], "alerts.run_escalations")
        self.assertEqual(entry["schedule"], 60.0)


class PolicyApiTests(TestCase):
    def setUp(self):
        from rest_framework.test import APIClient

        from apps.accounts.models import Role

        from .test_routing import _user

        self.client = APIClient()
        self.admin = _user("admin", Role.ADMIN)
        self.client.force_authenticate(self.admin)
        self.web = Host.objects.create(hostname="web-1", agent_token="t" * 32)
        self.rule = AlertRule.objects.create(
            name="cpu", category="cpu", metric="cpu_percent", operator="gt",
            threshold=90, severity="warning")

    def channel(self):
        return NotificationChannel.objects.create(
            name=f"ch-{uuid.uuid4().hex[:6]}", kind="webhook", config={})

    def _create(self, **extra):
        body = {"name": "ops", "steps": [{"after_minutes": 15,
                                          "channel_ids": [str(self.channel().pk)]}]}
        body.update(extra)
        return self.client.post("/api/v1/alerts/escalations/", body, format="json")

    def test_a_valid_rule_policy_is_created_and_read_back(self):
        resp = self._create(rule=str(self.rule.pk))
        self.assertEqual(resp.status_code, 201, resp.content)
        row = resp.json()
        self.assertEqual(row["rule"], str(self.rule.pk))
        self.assertEqual(row["device_kind"], "")
        self.assertEqual(len(row["steps"]), 1)
        again = self.client.get(f"/api/v1/alerts/escalations/{row['id']}/").json()
        self.assertEqual(again["name"], "ops")

    def test_a_device_kind_policy_is_created(self):
        resp = self._create(device_kind="icmp")
        self.assertEqual(resp.status_code, 201, resp.content)
        self.assertEqual(resp.json()["device_kind"], "icmp")
        self.assertIsNone(resp.json()["rule"])

    def test_a_policy_needs_exactly_one_of_rule_or_device_kind(self):
        neither = self._create()
        self.assertEqual(neither.status_code, 400, neither.content)
        both = self._create(rule=str(self.rule.pk), device_kind="icmp")
        self.assertEqual(both.status_code, 400, both.content)

    def test_a_second_policy_for_the_same_alerts_is_refused(self):
        for target in ({"rule": str(self.rule.pk)}, {"device_kind": "icmp"}):
            with self.subTest(target=target):
                self.assertEqual(self._create(**target).status_code, 201)
                self.assertEqual(self._create(**target).status_code, 400)

    def test_bad_values_are_refused(self):
        for extra in ({"device_kind": "modbus"}, {"device_kind": "dns", "enabled": "false"},
                      {"device_kind": "dns", "steps": [{"after_minutes": float("inf"), "channel_ids": ["x"]}]}):
            with self.subTest(extra=list(extra)):
                if "steps" in extra:
                    raw = '{"name": "n", "device_kind": "dns", "steps": [{"after_minutes": 1e400, "channel_ids": ["x"]}]}'
                    answer = self.client.post("/api/v1/alerts/escalations/", raw, content_type="application/json")
                else:
                    answer = self._create(**extra)
                self.assertEqual(answer.status_code, 400, answer.content)

    def test_a_policy_whose_channel_is_gone_still_turns_off(self):
        row = self._create(rule=str(self.rule.pk)).json()
        NotificationChannel.objects.all().delete()
        url = f"/api/v1/alerts/escalations/{row['id']}/"
        self.assertEqual(self.client.patch(url, {"enabled": False}, format="json").status_code, 200)
        self.assertEqual(self.client.patch(url, {"enabled": True}, format="json").status_code, 400)

    @requires_business
    def test_a_site_admin_changes_only_their_own_sites_policies(self):
        from rest_framework.test import APIClient

        from apps.accounts.models import Role
        from apps_business.sites.models import Site, UserSiteRole

        from .test_routing import _user

        west = Site.objects.create(name="West", slug="west-esc")
        east = Site.objects.create(name="East", slug="east-esc")
        mine, theirs = (AlertRule.objects.create(
            name=s.name, category="cpu", metric="cpu_percent", operator="gt", threshold=90,
            severity="warning", target_site_id=s.pk) for s in (west, east))
        everyone = self._create(rule=str(self.rule.pk)).json()["id"]
        hidden = self._create(rule=str(theirs.pk)).json()["id"]
        dana = _user("dana-esc", Role.VIEWER)
        UserSiteRole.objects.create(user=dana, site=west, role="admin")
        self.client = APIClient()
        self.client.force_authenticate(dana)
        own = self.client.post("/api/v1/alerts/escalations/", {
            "name": "mine", "rule": str(mine.pk), "steps": EscalationPolicy.objects.get(pk=everyone).steps},
            format="json")
        self.assertEqual(own.status_code, 201, own.content)
        rows = {r["id"]: r["can_change"] for r in self.client.get("/api/v1/alerts/escalations/").json()}
        self.assertEqual(rows, {everyone: False, own.json()["id"]: True})
        for pid, code in ((everyone, 403), (hidden, 404)):
            url = f"/api/v1/alerts/escalations/{pid}/"
            self.assertEqual(self.client.patch(url, {"enabled": False}, format="json").status_code, code)
            self.assertEqual(self.client.delete(url).status_code, code)
        self.assertEqual(self._create(device_kind="icmp").status_code, 403)
        moved = self.client.patch(f"/api/v1/alerts/escalations/{own.json()['id']}/",
                                  {"rule": str(self.rule.pk)}, format="json")
        self.assertEqual(moved.status_code, 403)

    def test_steps_must_strictly_increase(self):
        resp = self._create(rule=str(self.rule.pk),
                            steps=self._steps((30, 30)))
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertIn("steps", resp.json())

    def test_at_most_ten_steps(self):
        resp = self._create(rule=str(self.rule.pk),
                            steps=[{"after_minutes": i + 1,
                                    "channel_ids": [str(self.channel().pk)]}
                                   for i in range(11)])
        self.assertEqual(resp.status_code, 400, resp.content)

    def test_an_unknown_channel_is_refused(self):
        resp = self._create(rule=str(self.rule.pk),
                            steps=[{"after_minutes": 15,
                                    "channel_ids": [str(uuid.uuid4())]}])
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertIn("steps", resp.json())

    def test_after_minutes_out_of_range_is_refused(self):
        for bad in (0, 10081):
            resp = self._create(rule=str(self.rule.pk),
                                steps=[{"after_minutes": bad,
                                        "channel_ids": [str(self.channel().pk)]}])
            self.assertEqual(resp.status_code, 400, resp.content)

    def test_steps_are_stored_in_canonical_form(self):
        ch = self.channel()
        resp = self._create(rule=str(self.rule.pk),
                            steps=[{"after_minutes": "15",
                                    "channel_ids": [str(ch.pk).upper()]}])
        self.assertEqual(resp.status_code, 201, resp.content)
        stored = EscalationPolicy.objects.get(pk=resp.json()["id"])
        self.assertEqual(stored.steps, [{"after_minutes": 15,
                                         "channel_ids": [str(ch.pk)]}])

    def _steps(self, *minutes):
        return [{"after_minutes": m, "channel_ids": [str(self.channel().pk)]}
                for m in minutes]

    def test_a_non_admin_may_not_manage_policies(self):
        from rest_framework.test import APIClient

        from apps.accounts.models import Role

        from .test_routing import _user

        client = APIClient()
        client.force_authenticate(_user("viewer", Role.VIEWER))
        resp = client.get("/api/v1/alerts/escalations/")
        self.assertEqual(resp.status_code, 403)

    def test_the_row_matches_the_api_schema(self):
        from vigil.schema_check import assert_shape

        from .api_schema import EscalationPolicySerializer

        row = self._create(rule=str(self.rule.pk)).json()
        assert_shape(self, row, EscalationPolicySerializer)

    def test_patch_updates_steps_and_delete_removes(self):
        row = self._create(rule=str(self.rule.pk)).json()
        new = {"steps": [{"after_minutes": 45, "channel_ids": [str(self.channel().pk)]},
                         {"after_minutes": 90, "channel_ids": [str(self.channel().pk)]}]}
        resp = self.client.patch(f"/api/v1/alerts/escalations/{row['id']}/",
                                 new, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(len(resp.json()["steps"]), 2)
        gone = self.client.delete(f"/api/v1/alerts/escalations/{row['id']}/")
        self.assertEqual(gone.status_code, 204)
        self.assertFalse(EscalationPolicy.objects.filter(pk=row["id"]).exists())
