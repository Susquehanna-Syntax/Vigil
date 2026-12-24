"""What real agents, real logs and real operators do to the store."""
import json
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.db import connection
from django.test import SimpleTestCase, TestCase
from django.test.utils import CaptureQueriesContext
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host
from apps.logs.models import LogEntry, LogRetention, LogShipRule
from apps.logs.redact import redact
from apps.logs.rules import ship_payload
from vigil.testsupport import requires_business

URL = "/api/v1/agent/logs/"
TOKEN = "hardening-token-0123456789"


class IngestHardeningTests(TestCase):
    def setUp(self):
        self.host = Host.objects.create(hostname="hard-1", agent_token=TOKEN,
                                        status=Host.Status.ONLINE)
        self.rule = LogShipRule.objects.create(name="all", max_lines_per_minute=5000)

    def _post(self, *entries, **extra):
        return self.client.post(URL, json.dumps({"entries": list(entries), **extra}),
                                content_type="application/json",
                                HTTP_AUTHORIZATION=f"Bearer {TOKEN}")

    def test_characters_the_database_refuses_do_not_lose_the_batch(self):
        response = self._post(
            {"source": "container", "stream": "web\x00", "message": "a\x00b\ud800c",
             "fields": {"k\x00": "v\x00", "n": {"deep": ["x\x00\udfff"]}}},
            cursors={"container\x00": "c\x001\ud800"})
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response.json(), {"accepted": 1, "dropped": 0})
        entry = LogEntry.objects.get()
        stored = json.dumps([entry.stream, entry.message, entry.fields], ensure_ascii=False)
        self.assertNotIn("\\u0000", stored)
        self.assertNotIn("\\ud800", stored)
        stored.encode("utf-8")
        self.host.refresh_from_db()
        self.assertEqual(list(self.host.log_cursors), ["container"])

    def test_an_impossible_time_is_replaced_not_fatal(self):
        response = self._post({"source": "journald", "message": "x", "ts": "2026-02-30T25:61:00"})
        self.assertEqual(response.status_code, 200)
        self.assertLess(abs(LogEntry.objects.get().ts - now()), timedelta(minutes=1))

    def test_a_time_in_the_future_is_taken_as_now(self):
        # Otherwise a host with a wrong clock tops every search and is never pruned.
        self._post({"source": "journald", "message": "x", "ts": "2099-01-01T00:00:00Z"})
        self.assertLess(LogEntry.objects.get().ts, now() + timedelta(minutes=1))

    def test_a_batch_is_not_stored_line_by_line(self):
        with CaptureQueriesContext(connection) as seen:
            self._post(*[{"source": "journald", "message": f"m{n}"} for n in range(200)])
        self.assertEqual(LogEntry.objects.count(), 200)
        self.assertLess(len(seen), 20)

    def test_many_fields_are_cut_without_grinding(self):
        self._post({"source": "journald", "message": "x",
                    "fields": {f"k{n}": "v" * 20 for n in range(60_000)}})
        size = len(json.dumps(LogEntry.objects.get().fields))
        self.assertLessEqual(size, 4096)
        self.assertGreater(size, 3000)


class RedactionGapTests(SimpleTestCase):
    def test_shapes_seen_in_real_logs(self):
        for text in ('{"user": "a", "password": "hunter2"}', "DB_PASSWORD=hunter2 started",
                     'password="hunter2 hunter2"', "password='hunter2 x'",
                     "postgres://app:hunter2@db:5432/x", "client_secret: hunter2",
                     '{"headers": {"Authorization": "Bearer hunter2hunter2"}}',
                     "Authorization: Basic aHVudGVyMmh1bnRlcjI=hunter2",
                     r'{\"password\": \"hunter2\"}',
                     "-----BEGIN RSA PRIVATE KEY-----\nhunter2 cut off here"):
            with self.subTest(text):
                self.assertNotIn("hunter2", redact(text))

    def test_the_rest_of_the_line_survives(self):
        self.assertEqual(redact('{"password": "x1", "user": "ana"}'), '{"password": "***", "user": "ana"}')
        self.assertEqual(redact("postgres://app:pw@db/x"), "postgres://app:***@db/x")

    def test_a_long_plain_name_is_not_a_token(self):
        name = "nightly-report-generator-production-east-01"
        self.assertEqual(len(name), 43)
        self.assertEqual(redact(name), name)


class FieldRedactionTests(TestCase):
    def test_fields_are_masked_by_name_and_at_any_depth(self):
        entry = LogEntry(source="journald", ts=now(), fields={
            "password": "hunter2", "req": {"api_key": "hunter2", "line": ["token=hunter2"]},
            "status": 200})
        entry.normalize_fields()
        self.assertNotIn("hunter2", json.dumps(entry.fields))
        self.assertEqual(entry.fields["status"], 200)


class RuleHardeningTests(TestCase):
    def setUp(self):
        self.admin = get_user_model().objects.create_superuser("rules-admin", password="x")
        self.client = APIClient()
        self.client.force_authenticate(self.admin)

    def _create(self, **body):
        return self.client.post("/api/v1/logs/rules/", {"name": "r", **body}, format="json")

    def test_rules_that_could_not_work_are_refused(self):
        for body in ({"target": "site"}, {"target": "hosts"}, {"target": "tags"},
                     {"sources": ["nope"]}, {"streams": ["x"] * 51}, {"streams": ["x" * 201]},
                     {"exclude_patterns": ["(a+)+$"]}, {"exclude_patterns": ["(a|a)*b"]},
                     {"exclude_patterns": [".*.*.*x"]}, {"exclude_patterns": ["a{99999999999999999999}"]},
                     {"exclude_patterns": ["(?i)(ab|AB)+$"]},
                     {"max_lines_per_minute": 1_000_000_000}):
            with self.subTest(body):
                self.assertEqual(self._create(**body).status_code, 400)

    def test_ordinary_excludes_are_accepted(self):
        response = self._create(exclude_patterns=[r"GET /health.* 200", r"(debug|trace): \d+", r"(?i)heartbeat",
                                                  r"GET /health.* 200 .*curl", r"^\S+ \S+ ok$"])
        self.assertEqual(response.status_code, 201, response.content)

    def test_a_site_rule_with_no_site_reaches_nobody(self):
        host = Host.objects.create(hostname="h", agent_token="t" * 20, status=Host.Status.ONLINE)
        self.assertFalse(LogShipRule(name="s", target="site").matches(host))

    def test_one_rule_does_not_widen_or_silence_another(self):
        host = Host.objects.create(hostname="h", agent_token="t" * 20, status=Host.Status.ONLINE)
        LogShipRule.objects.create(name="a", sources=["journald"], streams=["nginx*"],
                                   exclude_patterns=["health"])
        LogShipRule.objects.create(name="b", sources=["container"], min_severity=3)
        self.assertEqual(ship_payload(host)["rules"], [
            {"sources": ["journald"], "streams": ["nginx*"], "min_severity": 7,
             "exclude_patterns": ["health"]},
            {"sources": ["container"], "streams": [], "min_severity": 3, "exclude_patterns": []}])


class SearchHardeningTests(TestCase):
    def setUp(self):
        self.admin = get_user_model().objects.create_superuser("search-admin", password="x")
        self.client = APIClient()
        self.client.force_authenticate(self.admin)

    def test_paging_never_skips_lines_that_share_a_microsecond(self):
        base = now().replace(microsecond=0)
        for micro in (123457, 1, 999999, 333333, 700001):
            for _ in range(4):
                LogEntry.objects.create(source="vigil", ts=base.replace(microsecond=micro))
        seen, cursor = [], None
        while True:
            page = self.client.get("/api/v1/logs/", {"limit": 1, **({"cursor": cursor} if cursor else {})}).json()
            seen += [row["id"] for row in page["entries"]]
            cursor = page["next"]
            if not cursor:
                break
        self.assertEqual((len(seen), len(set(seen))), (20, 20))

    def test_text_no_log_can_hold_is_a_400(self):
        for name in ("q", "stream", "tag"):
            self.assertEqual(self.client.get("/api/v1/logs/", {name: "a\x00"}).status_code, 400, name)

    def test_vigils_own_lines_are_for_administrators(self):
        LogEntry.objects.create(source="vigil", ts=now(), message="host db-1 approved by ana")
        for role, expected in ((Role.VIEWER, 0), (Role.OPERATOR, 0), (Role.ADMIN, 1)):
            user = get_user_model().objects.create_user(f"u-{role}", password="x")
            UserProfile.objects.update_or_create(user=user, defaults={"role": role})
            client = APIClient()
            client.force_authenticate(get_user_model().objects.get(pk=user.pk))
            with self.subTest(role):
                self.assertEqual(len(client.get("/api/v1/logs/").json()["entries"]), expected)


@requires_business
class SiteAdminReachTests(TestCase):
    def setUp(self):
        from apps_business.sites.models import Site, UserSiteRole
        self.site = Site.objects.create(name="West", slug="west-hard")
        user = get_user_model().objects.create_user("west-admin", password="x")
        UserProfile.objects.update_or_create(user=user, defaults={"role": Role.OPERATOR})
        UserSiteRole.objects.create(user=user, site=self.site, role=Role.ADMIN)
        self.client = APIClient()
        self.client.force_authenticate(get_user_model().objects.get(pk=user.pk))

    def test_one_sites_admin_cannot_shorten_everyones_retention(self):
        LogRetention.load()
        self.assertEqual(self.client.put("/api/v1/logs/retention/", {"days": 1}, format="json").status_code, 403)
        self.assertEqual(LogRetention.load().days, 14)

    def test_lines_of_a_host_outside_the_site_stay_unseen(self):
        host = Host.objects.create(hostname="unplaced", agent_token="t" * 20, status=Host.Status.ONLINE)
        LogEntry.objects.create(source="journald", host=host, ts=now(), message="elsewhere")
        LogEntry.objects.create(source="vigil", ts=now(), message="audit")
        self.assertEqual(self.client.get("/api/v1/logs/").json()["entries"], [])
