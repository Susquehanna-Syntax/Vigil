"""Per-channel routing filters (issue #95 phase 1): min_severity, tags, rule_ids.

Every enabled channel used to hear every alert. These tests pin the new
``_routes_to`` filter: a channel with defaults hears everything it did before;
a channel with a filter set hears only matching alerts, and its resolved
notices follow the same filter as its firing ones.
"""
import uuid
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host

from .models import Alert, AlertRule, NotificationChannel
from .notifications import dispatch_alert_notification
from .test_device_alerts import add_result, make_check, make_device

PUBLIC = "93.184.216.34"
_DEFAULT = object()


def _user(name, role):
    user = get_user_model().objects.create_user(name, password="pw")
    UserProfile.objects.create(user=user, role=role)
    return user


class _Routing(TestCase):
    """A spy on deliver(): which channel names heard the notice."""

    def setUp(self):
        spy = mock.patch("apps.alerts.notifications.deliver")
        self.deliver = spy.start()
        self.addCleanup(spy.stop)
        self.web = Host.objects.create(hostname="web-1", agent_token="t" * 32)
        self.db = Host.objects.create(hostname="db-1", agent_token="u" * 32, tags=["db"])
        self.rule_warn = AlertRule.objects.create(
            name="cpu", category="cpu", metric="cpu_percent", operator="gt",
            threshold=90, severity=AlertRule.Severity.WARNING)
        self.rule_crit = AlertRule.objects.create(
            name="disk", category="disk", metric="disk_free_gb", operator="lt",
            threshold=5, severity=AlertRule.Severity.CRITICAL)
        self.seq = 0

    def channel(self, **kw):
        self.seq += 1
        return NotificationChannel.objects.create(
            name=f"ch-{self.seq}", kind="webhook", config={}, **kw)

    def alert(self, host=None, rule=_DEFAULT, severity="warning"):
        """``rule=None`` builds a rule-less alert (a task's raise_alert); the
        default carries the warning rule."""
        return Alert.objects.create(
            host=host or self.web,
            rule=self.rule_warn if rule is _DEFAULT else rule,
            severity=severity, message="hot")

    def heard(self, alert, event):
        self.deliver.reset_mock()
        dispatch_alert_notification(alert, event=event)
        return sorted(call.args[0].name for call in self.deliver.call_args_list)


class SeverityFilterTests(_Routing):
    def test_default_channels_hear_firing_and_resolved_as_before(self):
        ch = self.channel()
        alert = self.alert()
        self.assertEqual(self.heard(alert, "firing"), [ch.name])
        self.assertEqual(self.heard(alert, "resolved"), [ch.name])

    def test_min_severity_critical_skips_a_warning_firing(self):
        quiet, _loud = self.channel(), self.channel(min_severity="critical")
        self.assertEqual(self.heard(self.alert(severity="warning"), "firing"),
                         [quiet.name])

    def test_min_severity_critical_skips_the_warning_resolution_too(self):
        quiet, _loud = self.channel(), self.channel(min_severity="critical")
        self.assertEqual(self.heard(self.alert(severity="warning"), "resolved"),
                         [quiet.name])

    def test_min_severity_warning_hears_warning_and_critical(self):
        warn_only = self.channel(min_severity="warning")
        self.assertEqual(self.heard(self.alert(severity="warning"), "firing"),
                         [warn_only.name])
        self.assertEqual(self.heard(self.alert(severity="critical"), "firing"),
                         [warn_only.name])

    def test_min_severity_info_is_everything(self):
        ch = self.channel(min_severity="info")
        self.assertEqual(self.heard(self.alert(severity="info"), "firing"), [ch.name])


class TagFilterTests(_Routing):
    def test_tag_filter_skips_a_host_without_the_tag(self):
        ch = self.channel(tags=["db"])
        self.assertEqual(self.heard(self.alert(host=self.web), "firing"), [])
        self.assertEqual(self.heard(self.alert(host=self.db), "firing"), [ch.name])

    def test_tag_filter_matches_case_insensitively_like_every_other_tag_filter(self):
        ch = self.channel(tags=["DB"])
        self.assertEqual(self.heard(self.alert(host=self.db), "firing"), [ch.name])

    def test_resolved_follows_the_same_tag_filter_as_firing(self):
        ch = self.channel(tags=["db"])
        alert = self.alert(host=self.db)
        self.assertEqual(self.heard(alert, "firing"), [ch.name])
        self.assertEqual(self.heard(alert, "resolved"), [ch.name])
        other = self.alert(host=self.web)
        self.assertEqual(self.heard(other, "firing"), [])
        self.assertEqual(self.heard(other, "resolved"), [])


class RuleIdsFilterTests(_Routing):
    def test_rule_ids_skips_a_different_rule(self):
        ch = self.channel(rule_ids=[str(self.rule_crit.pk)])
        self.assertEqual(self.heard(self.alert(rule=self.rule_warn), "firing"), [])
        self.assertEqual(self.heard(self.alert(rule=self.rule_crit, severity="critical"),
                                    "firing"), [ch.name])

    def test_rule_ids_never_hides_a_rule_less_alert(self):
        ch = self.channel(rule_ids=[str(self.rule_crit.pk)])
        self.assertEqual(self.heard(self.alert(rule=None), "firing"), [ch.name])
        self.assertEqual(self.heard(self.alert(rule=None), "resolved"), [ch.name])

    def test_resolved_follows_the_same_rule_filter_as_firing(self):
        ch = self.channel(rule_ids=[str(self.rule_warn.pk)])
        alert = self.alert(rule=self.rule_warn)
        self.assertEqual(self.heard(alert, "firing"), [ch.name])
        self.assertEqual(self.heard(alert, "resolved"), [ch.name])
        self.assertEqual(self.heard(self.alert(rule=self.rule_crit, severity="critical"),
                                    "firing"), [])


class FiltersCombineTests(_Routing):
    def test_every_filter_must_pass(self):
        ch = self.channel(min_severity="critical", tags=["db"],
                          rule_ids=[str(self.rule_crit.pk)])
        self.assertEqual(self.heard(self.alert(host=self.db, rule=self.rule_crit,
                                               severity="critical"), "firing"),
                         [ch.name])
        self.assertEqual(self.heard(self.alert(host=self.web, rule=self.rule_crit,
                                               severity="critical"), "firing"), [])
        self.assertEqual(self.heard(self.alert(host=self.db, rule=self.rule_warn,
                                               severity="warning"), "firing"), [])


class DeviceAlertUnaffectedTests(_Routing):
    """The device path keeps its old behaviour when the filters are defaults
    (issue #95): dispatch_device_alert is untouched by this phase."""

    def test_a_default_channel_still_hears_a_device_alert(self):
        resolve = mock.patch("apps.alerts.channels._resolve", return_value=[PUBLIC])
        resolve.start()
        self.addCleanup(resolve.stop)
        device = make_device("core-switch")
        check = make_check(device)
        add_result(check, False, seconds_ago=20)
        add_result(check, False, seconds_ago=10)
        ch = self.channel()
        from apps.alerts.device_alerts import evaluate

        evaluate({check.id})
        self.assertEqual(self.heard_calls_for(ch), 1)

    def heard_calls_for(self, ch):
        return sum(1 for call in self.deliver.call_args_list if call.args[0].pk == ch.pk)


class RoutingApiTests(TestCase):
    def setUp(self):
        resolve = mock.patch("apps.alerts.channels._resolve", return_value=[PUBLIC])
        resolve.start()
        self.addCleanup(resolve.stop)
        self.client = APIClient()
        self.client.force_authenticate(_user("admin", Role.ADMIN))
        self.seq = 0

    def _create(self, **extra):
        self.seq += 1
        body = {"name": f"ops-{self.seq}", "kind": "webhook",
                "config": {"url": "https://h.test/hook"}, **extra}
        return self.client.post("/api/v1/alerts/channels/", body, format="json")

    def test_the_new_keys_are_optional_on_input_and_always_present_on_output(self):
        row = self._create().json()
        self.assertEqual(row["min_severity"], "")
        self.assertEqual(row["tags"], [])
        self.assertEqual(row["rule_ids"], [])
        row = self._create(min_severity="critical", tags=["db", "prod"],
                           rule_ids=[str(uuid.uuid4())]).json()
        self.assertEqual(row["min_severity"], "critical")
        self.assertEqual(row["tags"], ["db", "prod"])
        self.assertEqual(len(row["rule_ids"]), 1)
        again = self.client.get(f"/api/v1/alerts/channels/{row['id']}/").json()
        self.assertEqual(again["min_severity"], "critical")

    def test_an_unknown_severity_is_refused(self):
        resp = self._create(min_severity="fatal")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertIn("min_severity", resp.json())
        self.assertEqual(self._create(min_severity="warning").status_code, 201)

    def test_blank_severity_clears_the_filter_again(self):
        row = self._create(min_severity="critical").json()
        resp = self.client.patch(f"/api/v1/alerts/channels/{row['id']}/",
                                 {"min_severity": ""}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(resp.json()["min_severity"], "")

    def test_tags_and_rule_ids_must_be_lists_of_strings(self):
        self.assertEqual(self._create(tags="db").status_code, 400)
        self.assertEqual(self._create(tags=[1, 2]).status_code, 400)
        self.assertEqual(self._create(rule_ids=["not-a-uuid"]).status_code, 400)

    def test_responses_match_the_api_schema(self):
        from vigil.schema_check import assert_shape

        from .channel_schema import AlertChannelSerializer

        assert_shape(self, self._create(min_severity="critical", tags=["db"]).json(),
                     AlertChannelSerializer)
