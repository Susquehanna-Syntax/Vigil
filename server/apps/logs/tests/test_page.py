"""The Logs page's server side: context lines, NDJSON export, and the page render.

Context and export go through the same visibility as search, so the cases that
matter are the ones a viewer could use to reach a line search would hide: a
Vigil line, or a line from a host outside their site.
"""
import json
from datetime import timedelta
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host
from apps.logs import views
from apps.logs.models import LogEntry

EXPORT = "/api/v1/logs/export/"


def _user(username, role=Role.ADMIN):
    user = get_user_model().objects.create_user(username, password="pw")
    UserProfile.objects.create(user=user, role=role)
    return user


def _client(user):
    client = APIClient()
    client.force_authenticate(user)
    return client


def _host(name, **kw):
    return Host.objects.create(hostname=name, agent_token=f"tok-{name}",
                               status=Host.Status.ONLINE, **kw)


def _entry(host=None, **kw):
    base = dict(host=host, source="journald", stream="svc", severity=6,
                message="line", ts=now())
    base.update(kw)
    return LogEntry.objects.create(**base)


class ContextTests(TestCase):
    def setUp(self):
        self.admin = _user("ctx-admin")
        self.host = _host("ctx-1")
        self.other = _host("ctx-2")
        self.base = now() - timedelta(hours=2)
        # 111 lines on the same stream: the anchor at 60 has 50 on each side.
        self.lines = [
            _entry(self.host, message=f"m{i}", ts=self.base + timedelta(seconds=i))
            for i in range(111)]
        self.anchor = self.lines[60]
        _entry(self.host, stream="other", message="other stream",
               ts=self.base + timedelta(seconds=60))
        _entry(self.other, message="other host", ts=self.base + timedelta(seconds=60))
        _entry(self.host, source="container", message="other source",
               ts=self.base + timedelta(seconds=60))

    def url(self, entry):
        return f"/api/v1/logs/{entry.id}/context/"

    def test_anonymous_refused(self):
        self.assertEqual(APIClient().get(self.url(self.anchor)).status_code, 401)

    def test_fifty_lines_either_side_of_the_anchor_on_the_same_stream(self):
        body = _client(self.admin).get(self.url(self.anchor)).json()
        messages = [row["message"] for row in body["entries"]]
        self.assertEqual(len(messages), 101)
        self.assertEqual(messages[50], "m60")
        # Newest first, like search: the first row is the newest line of the window.
        self.assertEqual(messages[0], "m110")
        self.assertEqual(messages[-1], "m10")
        self.assertNotIn("other stream", messages)
        self.assertNotIn("other host", messages)
        self.assertNotIn("other source", messages)

    def test_window_is_clipped_at_the_edges_of_the_stream(self):
        body = _client(self.admin).get(self.url(self.lines[3])).json()
        messages = [row["message"] for row in body["entries"]]
        self.assertEqual(len(messages), 3 + 1 + 50)
        self.assertEqual(messages[-1], "m0")

    def test_vigil_line_is_not_reachable_by_a_viewer(self):
        audit = _entry(None, source="vigil", stream="audit", message="admin approved")
        viewer = _user("ctx-viewer", Role.VIEWER)
        self.assertEqual(_client(viewer).get(self.url(audit)).status_code, 404)
        body = _client(self.admin).get(self.url(audit)).json()
        self.assertEqual(body["entries"][0]["message"], "admin approved")

    def test_unknown_line_is_404(self):
        response = _client(self.admin).get("/api/v1/logs/00000000-0000-0000-0000-000000000000/context/")
        self.assertEqual(response.status_code, 404)


class ExportTests(TestCase):
    def setUp(self):
        self.admin = _user("exp-admin")
        self.host = _host("exp-1")
        _entry(self.host, source="syslog", message="kept", ts=now())
        _entry(self.host, source="journald", message="dropped", ts=now())
        _entry(None, source="vigil", stream="audit", message="vigil line", ts=now())

    def test_anonymous_refused(self):
        self.assertEqual(APIClient().get(EXPORT).status_code, 401)

    def test_ndjson_one_object_per_line(self):
        response = _client(self.admin).get(EXPORT)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "application/x-ndjson")
        self.assertIn("attachment", response["Content-Disposition"])
        lines = response.content.decode().splitlines()
        self.assertEqual(len(lines), 3)
        rows = [json.loads(line) for line in lines]
        self.assertEqual({row["message"] for row in rows}, {"kept", "dropped", "vigil line"})

    def test_same_filters_as_search(self):
        response = _client(self.admin).get(EXPORT, {"source": "syslog"})
        rows = [json.loads(line) for line in response.content.decode().splitlines()]
        self.assertEqual([row["message"] for row in rows], ["kept"])

    def test_bad_filter_is_400(self):
        response = _client(self.admin).get(EXPORT, {"source": "nope"})
        self.assertEqual(response.status_code, 400)

    def test_vigil_lines_are_not_exported_to_a_viewer(self):
        viewer = _user("exp-viewer", Role.VIEWER)
        response = _client(viewer).get(EXPORT)
        rows = [json.loads(line) for line in response.content.decode().splitlines()]
        self.assertNotIn("vigil line", [row["message"] for row in rows])

    def test_export_stops_at_the_line_cap_and_says_so(self):
        with mock.patch.object(views, "EXPORT_MAX_LINES", 2):
            response = _client(self.admin).get(EXPORT)
            lines = response.content.decode().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(response["X-Logs-Truncated"], "1")

    def test_export_under_the_cap_is_not_marked_truncated(self):
        response = _client(self.admin).get(EXPORT)
        self.assertNotIn("X-Logs-Truncated", response)

    def test_exactly_the_cap_is_not_truncated(self):
        with mock.patch.object(views, "EXPORT_MAX_LINES", 3):
            response = _client(self.admin).get(EXPORT)
        self.assertEqual(len(response.content.splitlines()), 3)
        self.assertNotIn("X-Logs-Truncated", response)

    def test_export_stops_at_the_size_cap_on_a_whole_line(self):
        one = len(_client(self.admin).get(EXPORT).content.splitlines(keepends=True)[0])
        with mock.patch.object(views, "EXPORT_MAX_BYTES", one + 10):
            response = _client(self.admin).get(EXPORT)
        self.assertEqual(len([json.loads(line) for line in response.content.splitlines()]), 1)
        self.assertEqual(response["X-Logs-Truncated"], "1")

    def test_the_caps(self):
        self.assertEqual(views.EXPORT_MAX_LINES, 50_000)
        self.assertEqual(views.EXPORT_MAX_BYTES, 32 * 1024 * 1024)


class LogsPageRenderTests(TestCase):
    def _page(self, user):
        client = APIClient()
        client.force_login(user)
        return client.get("/").content.decode()

    def test_page_renders_for_a_logs_viewer(self):
        html = self._page(_user("page-admin"))
        self.assertIn('id="page-logs"', html)
        self.assertIn('data-tab="logs-search"', html)
        self.assertIn('data-tab="logs-live"', html)
        self.assertIn("js/vigil-logs.js", html)

    def test_rules_tab_shown_to_logs_manage(self):
        html = self._page(_user("page-manager"))
        self.assertIn('data-tab="logs-rules"', html)

    def test_rules_tab_hidden_without_logs_manage(self):
        html = self._page(_user("page-watcher", Role.VIEWER))
        self.assertIn('id="page-logs"', html)
        self.assertNotIn('data-tab="logs-rules"', html)
        self.assertNotIn('data-sb-key="logs-rules"', html)

    def test_retention_is_editable_only_for_an_install_administrator(self):
        admin = _user("page-owner")
        self.assertIn('id="logs-retention-save"', self._page(admin))
        with mock.patch("vigil.scoping.is_instance_admin", return_value=False):
            html = self._page(admin)
        self.assertIn('id="logs-retention-days"', html)
        self.assertNotIn('id="logs-retention-save"', html)
