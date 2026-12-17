"""Agent ingest endpoint: auth, limits, caps, cursors (Spec 3)."""
from unittest import mock

from django.test import TestCase

from apps.hosts.models import Host
from apps.logs.models import LogEntry, LogShipRule

URL = "/api/v1/agent/logs/"
MAX_BODY = 2 * 1024 * 1024


def _host(name="ing-1", **kw):
    return Host.objects.create(hostname=name, agent_token=f"tok-{name}",
                               status=Host.Status.ONLINE, **kw)


def _bearer(token):
    return {"HTTP_AUTHORIZATION": f"Bearer {token}"}


class IngestAuthTests(TestCase):
    def setUp(self):
        self.host = _host()

    def post(self, body, token="tok-ing-1", **hdrs):
        return self.client.post(URL, body, content_type="application/json",
                                **{**_bearer(token), **hdrs})

    def test_no_token_refused(self):
        resp = self.client.post(URL, {"entries": []}, content_type="application/json")
        self.assertEqual(resp.status_code, 401)

    def test_unknown_token_refused(self):
        resp = self.post({"entries": []}, token="tok-nobody")
        self.assertEqual(resp.status_code, 401)

    def test_pending_host_token_refused(self):
        pending = Host.objects.create(hostname="ing-pending", agent_token="tok-ing-pending",
                                      status=Host.Status.PENDING)
        resp = self.post({"entries": [{"source": "journald", "message": "x"}]},
                         token="tok-ing-pending")
        self.assertEqual(resp.status_code, 403)
        self.assertFalse(LogEntry.objects.filter(host=pending).exists())


class IngestLimitsTests(TestCase):
    def setUp(self):
        self.host = _host("ing-lim")
        LogShipRule.objects.create(name="all", scope=LogShipRule.Scope.ALL,
                                   sources=["journald"], enabled=True,
                                   max_lines_per_minute=100000)

    def post(self, body):
        return self.client.post(URL, body, content_type="application/json",
                                **_bearer("tok-ing-lim"))

    def test_too_many_entries_413(self):
        entries = [{"source": "journald", "message": f"m{i}"} for i in range(2001)]
        resp = self.post({"entries": entries})
        self.assertEqual(resp.status_code, 413)
        self.assertEqual(LogEntry.objects.count(), 0)

    def test_body_over_2mib_413(self):
        entries = [{"source": "journald", "message": "x" * (MAX_BODY // 2 + 1)}
                   for _ in range(2)]
        resp = self.post({"entries": entries})
        self.assertEqual(resp.status_code, 413)
        self.assertEqual(LogEntry.objects.count(), 0)

    def test_just_under_limits_ok(self):
        resp = self.post({"entries": [{"source": "journald", "message": "ok"}]})
        self.assertEqual(resp.status_code, 200, resp.content)


class IngestBehaviourTests(TestCase):
    def setUp(self):
        self.host = _host("ing-beh")
        self.rule = LogShipRule.objects.create(
            name="j-and-s", scope=LogShipRule.Scope.ALL,
            sources=["journald", "syslog"], streams=["nginx*", "ssh*"],
            enabled=True, max_lines_per_minute=100000)

    def post(self, body, token="tok-ing-beh"):
        return self.client.post(URL, body, content_type="application/json",
                                **_bearer(token))

    def test_stores_valid_entries_and_reports_counts(self):
        resp = self.post({"entries": [
            {"source": "journald", "stream": "nginx.service", "severity": "error",
             "message": "upstream timed out", "ts": "2026-12-16T10:00:00Z",
             "fields": {"unit": "nginx.service"}},
            {"source": "syslog", "stream": "ssh", "message": "Accepted publickey"},
        ]})
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(resp.json()["accepted"], 2)
        rows = {r.source: r for r in LogEntry.objects.all()}
        self.assertEqual(rows["journald"].severity, 3)  # "error" -> 3
        self.assertEqual(rows["journald"].stream, "nginx.service")
        self.assertIsNotNone(rows["journald"].ts.year)
        self.assertEqual(rows["journald"].fields, {"unit": "nginx.service"})
        self.assertEqual(rows["syslog"].severity, 6)  # absent -> info

    def test_unknown_source_dropped(self):
        resp = self.post({"entries": [
            {"source": "bogus", "message": "nope"},
            {"source": "journald", "stream": "nginx.service", "message": "ok"},
        ]})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["accepted"], 1)
        self.assertFalse(LogEntry.objects.filter(message="nope").exists())

    def test_stream_no_rule_allows_dropped(self):
        self.post({"entries": [{"source": "journald", "stream": "postgresql.service",
                                "message": "out of rules"}]})
        self.assertFalse(LogEntry.objects.exists())

    def test_no_rules_at_all_stores_nothing(self):
        self.rule.enabled = False
        self.rule.save()
        resp = self.post({"entries": [{"source": "journald", "stream": "nginx",
                                       "message": "unruled"}]})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["accepted"], 0)
        self.assertEqual(LogEntry.objects.count(), 0)

    def test_malformed_entries_dropped_not_500(self):
        resp = self.post({"entries": ["not-a-dict", 7,
                                      {"source": "journald", "stream": "nginx"}]})
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(resp.json()["accepted"], 1)  # message-less entry still valid
        self.assertEqual(resp.json()["dropped"], 2)

    def test_message_truncated_with_marker_on_ingest(self):
        self.post({"entries": [{"source": "journald", "stream": "nginx",
                                "message": "z" * 30000}]})
        entry = LogEntry.objects.get()
        self.assertLessEqual(len(entry.message.encode("utf-8")), 8192)
        self.assertTrue(entry.message.endswith(LogEntry.TRUNCATION_MARKER))

    def test_secrets_redacted_on_ingest(self):
        self.post({"entries": [
            {"source": "journald", "stream": "nginx",
             "message": "connect with token=abcd.ef.1234 ok",
             "fields": {"cmd": "mysql --password=hunter2 x"}},
        ]})
        entry = LogEntry.objects.get()
        self.assertNotIn("abcd.ef.1234", entry.message)
        self.assertNotIn("hunter2", str(entry.fields))

    def test_server_audit_source_is_not_accepted_from_agents(self):
        LogShipRule.objects.create(name="wide", scope=LogShipRule.Scope.ALL,
                                   sources=[], streams=[], enabled=True,
                                   max_lines_per_minute=100000)
        resp = self.post({"entries": [
            {"source": "vigil", "stream": "audit",
             "message": "admin approved everything"},
            {"source": "journald", "stream": "nginx", "message": "real line"},
        ]})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["accepted"], 1)
        self.assertEqual(resp.json()["dropped"], 1)
        self.assertFalse(LogEntry.objects.filter(source="vigil").exists())

    def test_cursors_stored_on_host(self):
        self.post({"entries": [], "cursors": {"journald": "s=99:i=4", "syslog": "file+17"}})
        self.host.refresh_from_db()
        self.assertEqual(self.host.log_cursors,
                         {"journald": "s=99:i=4", "syslog": "file+17"})

    def test_a_long_cursor_key_is_kept_whole(self):
        key = "syslog:/var/log/" + "a" * 200 + "/access.log"
        self.post({"entries": [], "cursors": {key: "1:2"}})
        self.host.refresh_from_db()
        self.assertEqual(self.host.log_cursors, {key: "1:2"})

    def test_cursors_replace_previous(self):
        self.post({"entries": [], "cursors": {"journald": "a"}})
        self.post({"entries": [], "cursors": {"journald": "b"}})
        self.host.refresh_from_db()
        self.assertEqual(self.host.log_cursors, {"journald": "b"})

    def test_per_minute_cap_drops_excess_and_counts(self):
        self.rule.max_lines_per_minute = 3
        self.rule.save()
        resp = self.post({"entries": [{"source": "journald", "stream": "nginx",
                                       "message": f"l{i}"} for i in range(5)]})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["accepted"], 3)
        self.assertEqual(resp.json()["dropped"], 2)
        self.assertEqual(LogEntry.objects.count(), 3)
        self.host.refresh_from_db()
        self.assertEqual(self.host.log_ship_state["dropped"], 2)

    def test_cap_spans_requests_inside_the_minute(self):
        self.rule.max_lines_per_minute = 3
        self.rule.save()
        with mock.patch("apps.logs.views.current_minute", return_value="20261216T1000"):
            self.post({"entries": [{"source": "journald", "stream": "nginx",
                                    "message": "a"} for _ in range(3)]})
            resp = self.post({"entries": [{"source": "journald", "stream": "nginx",
                                           "message": "late"}]})
        self.assertEqual(resp.json()["accepted"], 0)
        self.assertEqual(resp.json()["dropped"], 1)

    def test_cap_resets_next_minute(self):
        self.rule.max_lines_per_minute = 2
        self.rule.save()
        with mock.patch("apps.logs.views.current_minute", return_value="20261216T1000"):
            self.post({"entries": [{"source": "journald", "stream": "nginx",
                                    "message": "a"} for _ in range(2)]})
        with mock.patch("apps.logs.views.current_minute", return_value="20261216T1001"):
            resp = self.post({"entries": [{"source": "journald", "stream": "nginx",
                                           "message": "fresh"}]})
        self.assertEqual(resp.json()["accepted"], 1)

    def test_entries_beyond_cap_still_store_cursors(self):
        self.rule.max_lines_per_minute = 0
        self.rule.save()
        resp = self.post({"entries": [{"source": "journald", "stream": "nginx",
                                       "message": "any"}],
                          "cursors": {"journald": "s=1"}})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["accepted"], 0)
        self.host.refresh_from_db()
        self.assertEqual(self.host.log_cursors, {"journald": "s=1"})
