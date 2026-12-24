"""Ship rules reach the agent through the check-in response (Spec 2)."""
from django.test import TestCase
from rest_framework.test import APIClient

from apps.hosts.models import Host
from apps.logs.models import LogShipRule


def _host(name="dlv-1", features=None, **kw):
    host = Host.objects.create(hostname=name, agent_token=f"tok-{name}",
                               status=Host.Status.ONLINE, **kw)
    if features is not None:
        host.agent_features = list(features)
        host.save()
    return host


class CheckinDeliveryTests(TestCase):
    def setUp(self):
        self.client = APIClient()

    def checkin(self, host):
        resp = self.client.post("/api/v1/checkin", {"hostname": host.hostname},
                                format="json",
                                HTTP_AUTHORIZATION=f"Bearer {host.raw_agent_token}")
        self.assertEqual(resp.status_code, 200, resp.content)
        return resp.json()

    def test_featureless_agent_gets_no_log_ship_key(self):
        body = self.checkin(_host())
        self.assertNotIn("log_ship", body)

    def test_advertising_agent_gets_every_matching_rule(self):
        host = _host("dlv-a", features=["log_ship"])
        LogShipRule.objects.create(
            name="r1", scope=LogShipRule.Scope.ALL, enabled=True,
            sources=["journald"], streams=["nginx*"], min_severity=3,
            exclude_patterns=["healthcheck"], max_lines_per_minute=500)
        LogShipRule.objects.create(
            name="r2", scope=LogShipRule.Scope.ALL, enabled=True,
            sources=["syslog"], streams=["ssh*"], min_severity=5,
            exclude_patterns=["noisy"], max_lines_per_minute=200)
        payload = self.checkin(host)["log_ship"]
        self.assertEqual(payload["rules"], [
            {"sources": ["journald"], "streams": ["nginx*"], "min_severity": 3,
             "exclude_patterns": ["healthcheck"]},
            {"sources": ["syslog"], "streams": ["ssh*"], "min_severity": 5,
             "exclude_patterns": ["noisy"]}])  # one entry per rule, never mixed
        self.assertEqual(payload["max_lines_per_minute"], 200)  # strictest cap

    def test_a_wildcard_rule_stays_beside_the_narrow_one(self):
        host = _host("dlv-b", features=["log_ship"])
        LogShipRule.objects.create(name="narrow", scope=LogShipRule.Scope.ALL,
                                   enabled=True, sources=["journald"], streams=["x"])
        LogShipRule.objects.create(name="wide", scope=LogShipRule.Scope.ALL,
                                   enabled=True, sources=[], streams=[])
        payload = self.checkin(host)["log_ship"]
        self.assertEqual([r["sources"] for r in payload["rules"]], [["journald"], []])

    def test_disabled_and_nonmatching_rules_are_omitted(self):
        host = _host("dlv-c", features=["log_ship"])
        other = _host("dlv-other")
        LogShipRule.objects.create(name="off", scope=LogShipRule.Scope.ALL,
                                   enabled=False, sources=["journald"], streams=[])
        LogShipRule.objects.create(name="notmine", scope=LogShipRule.Scope.HOST,
                                   enabled=True, target_host=other,
                                   sources=["syslog"], streams=[])
        payload = self.checkin(host)["log_ship"]
        self.assertEqual(payload["rules"], [])

    def test_no_rules_advertises_empty_ship_nothing(self):
        host = _host("dlv-d", features=["log_ship"])
        payload = self.checkin(host)["log_ship"]
        self.assertEqual(payload["rules"], [])
        self.assertIsInstance(payload["max_lines_per_minute"], int)


class RuleModelApiTests(TestCase):
    def test_matches_min_severity_field_exists(self):
        rule = LogShipRule(name="r", sources=[], streams=[])
        self.assertTrue(hasattr(rule, "min_severity"))
