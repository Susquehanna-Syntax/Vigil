"""Phase 2 journal/syslog log-watch rules and their feature gates."""
from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host

from .logwatch import rules_for_host
from .models import LogWatchRule
from .serializers import LogWatchRuleSerializer

INDEX = "/api/v1/alerts/log-watch/"
WATCHERS = "/api/v1/alerts/log-watch/watchers/"


def _host(name, features):
    return Host.objects.create(
        hostname=name, ip_address=f"10.20.{len(name) % 200}.7",
        agent_token=f"tok-{name}" + "0" * 24, mode="managed",
        status=Host.Status.ONLINE, agent_features=features)


def _logwatch_params(**extra):
    params = {"unit": None, "pattern": "error", "window_minutes": 10}
    params.update(extra)
    return params


class LogWatchPhase2Tests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.log_host = _host("journal-box", ["log_watch"])
        self.event_host = _host("windows-box", ["event_watch"])
        self.plain = _host("plain-box", [])

    def _checkin(self, host):
        return self.client.post(
            "/api/v1/checkin", {"hostname": host.hostname},
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {host.raw_agent_token}")

    def test_bad_regex_is_a_params_error_not_a_kind_error(self):
        serializer = LogWatchRuleSerializer(data={
            "name": "bad-pattern", "kind": "logwatch",
            "params": {"pattern": "[", "window_minutes": 10},
        })
        self.assertFalse(serializer.is_valid())
        self.assertIn("params", serializer.errors)
        self.assertNotIn("kind", serializer.errors)

    def test_logwatch_params_are_normalized_and_validated(self):
        serializer = LogWatchRuleSerializer(data={
            "name": "journal-errors", "kind": "logwatch",
            "params": {"pattern": "error"},
        })
        self.assertTrue(serializer.is_valid(), serializer.errors)
        self.assertEqual(serializer.validated_data["params"], _logwatch_params())
        missing = LogWatchRuleSerializer(data={"name": "missing", "kind": "logwatch"})
        self.assertFalse(missing.is_valid())
        self.assertIn("params", missing.errors)
        for params in ({"pattern": "x" * 201}, {"pattern": "error", "unit": "bad unit"},
                       {"pattern": "error", "window_minutes": 0},
                       {"pattern": "error", "window_minutes": 1441}):
            with self.subTest(params=params):
                serializer = LogWatchRuleSerializer(data={
                    "name": "bad-params", "kind": "logwatch", "params": params,
                })
                self.assertFalse(serializer.is_valid())

    def test_each_kind_is_delivered_only_to_its_own_feature(self):
        LogWatchRule.objects.create(
            name="journal-errors", kind="logwatch", params=_logwatch_params())
        LogWatchRule.objects.create(
            name="windows-errors", kind="eventlog",
            params={"log": "System", "levels": [1, 2], "event_ids": None,
                    "provider": None, "window_minutes": 60})
        journal = self._checkin(self.log_host).json()
        windows = self._checkin(self.event_host).json()
        self.assertEqual([r["name"] for r in journal["log_watch_rules"]],
                         ["journal-errors"])
        self.assertEqual([r["name"] for r in windows["log_watch_rules"]],
                         ["windows-errors"])
        self.assertNotIn("log_watch_rules", self._checkin(self.plain).json())
        self.assertEqual([r["name"] for r in rules_for_host(self.log_host)],
                         ["journal-errors"])

    def test_logwatch_requires_params(self):
        serializer = LogWatchRuleSerializer(data={
            "name": "missing-params", "kind": "logwatch",
        })
        self.assertFalse(serializer.is_valid())
        self.assertIn("params", serializer.errors)

    def test_an_admin_can_create_a_logwatch_rule(self):
        user = get_user_model().objects.create_user("phase2-create", password="pw")
        UserProfile.objects.create(user=user, role=Role.ADMIN)
        self.client.force_authenticate(user)
        response = self.client.post(INDEX, {
            "name": "created-journal", "kind": "logwatch",
            "params": {"pattern": "error"},
        }, format="json")
        self.assertEqual(response.status_code, 201, response.content)
        self.assertEqual(response.json()["params"], _logwatch_params())

    def test_watchers_endpoint_filters_by_kind(self):
        user = get_user_model().objects.create_user("phase2-admin", password="pw")
        UserProfile.objects.create(user=user, role=Role.ADMIN)
        self.client.force_authenticate(user)
        response = self.client.get(WATCHERS + "?kind=logwatch")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["hosts"], ["journal-box"])
        self.assertEqual(response.json()["count"], 1)

    def test_names_are_shared_across_kinds(self):
        LogWatchRule.objects.create(
            name="shared-name", kind="eventlog",
            params={"log": "System", "levels": [1, 2]})
        user = get_user_model().objects.create_user("phase2-names", password="pw")
        UserProfile.objects.create(user=user, role=Role.ADMIN)
        self.client.force_authenticate(user)
        response = self.client.post(INDEX, {
            "name": "Shared-Name", "kind": "logwatch",
            "params": {"pattern": "error"},
        }, format="json")
        self.assertEqual(response.status_code, 400)
        self.assertIn("name", response.json()["error"].lower())
