"""Search API: filters, ordering, cursor paging, scoping (Spec 5)."""
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host
from apps.logs.models import LogEntry
from vigil.testsupport import requires_business

URL = "/api/v1/logs/"


def _admin(username="srch"):
    user = get_user_model().objects.create_user(username, password="pw")
    UserProfile.objects.create(user=user, role=Role.ADMIN)
    return user


def _host(name, **kw):
    return Host.objects.create(hostname=name, agent_token=f"tok-{name}",
                               status=Host.Status.ONLINE, **kw)


def _entry(host=None, **kw):
    base = dict(host=host, source="journald", stream="svc", severity=6,
                message="line", ts=now())
    base.update(kw)
    return LogEntry.objects.create(**base)


class SearchBasicsTests(TestCase):
    def setUp(self):
        self.user = _admin()
        self.client = APIClient()
        self.client.force_authenticate(self.user)
        self.host = _host("srch-1", tags=["prod"])
        self.other = _host("srch-2")

    def test_anonymous_refused(self):
        self.assertEqual(APIClient().get(URL).status_code, 401)

    def test_empty_result_shape(self):
        body = self.client.get(URL).json()
        self.assertEqual(body["entries"], [])
        self.assertIsNone(body["next"])

    def test_returns_newest_first_with_expected_keys(self):
        _entry(self.host, message="old", ts=now() - timedelta(hours=5))
        new = _entry(self.host, message="new", ts=now(), source="syslog",
                     stream="ssh", severity=3, fields={"k": 1})
        msgs = [e["message"] for e in self.client.get(URL).json()["entries"]]
        self.assertEqual(msgs, ["new", "old"])
        row = self.client.get(URL).json()["entries"][0]
        self.assertEqual(row["id"], str(new.id))
        self.assertEqual(row["host"], str(new.host_id))
        self.assertEqual(row["hostname"], "srch-1")
        self.assertEqual(row["source"], "syslog")
        self.assertEqual(row["stream"], "ssh")
        self.assertEqual(row["severity"], 3)
        self.assertEqual(row["message"], "new")
        self.assertEqual(row["fields"], {"k": 1})
        self.assertIn("received_at", row)

    def test_vigil_entries_have_null_host(self):
        _entry(host=None, source="vigil", stream="audit", message="admin approved h")
        row = self.client.get(URL).json()["entries"][0]
        self.assertIsNone(row["host"])
        self.assertIsNone(row["hostname"])

    def test_host_filter_accepts_repeats(self):
        _entry(self.host, message="a")
        _entry(self.other, message="b")
        msgs = [e["message"] for e in
                self.client.get(URL, {"host": [str(self.host.id), str(self.other.id)]})
                .json()["entries"]]
        self.assertEqual(sorted(msgs), ["a", "b"])
        only = self.client.get(URL, {"host": str(self.host.id)}).json()["entries"]
        self.assertEqual([e["message"] for e in only], ["a"])

    def test_source_stream_severity_q_tag_site_filters(self):
        t = now()
        _entry(self.host, message="alpha", source="journald", stream="nginx",
               severity=3, ts=t - timedelta(hours=1))
        _entry(self.other, message="beta", source="syslog", stream="sshd",
               severity=6, ts=t)

        def msgs(**params):
            return [e["message"] for e in self.client.get(URL, params).json()["entries"]]

        self.assertEqual(msgs(source="journald"), ["alpha"])
        self.assertEqual(msgs(stream="sshd"), ["beta"])
        self.assertEqual(msgs(severity=3), ["alpha"])       # severity <= 3
        self.assertEqual(msgs(severity=6), ["beta", "alpha"])
        self.assertEqual(msgs(q="lph"), ["alpha"])
        self.assertEqual(msgs(tag="prod"), ["alpha"])
        self.assertEqual(msgs(tag="missing"), [])

    def test_since_until_window(self):
        t = now()
        _entry(self.host, message="early", ts=t - timedelta(days=2))
        _entry(self.host, message="mid", ts=t - timedelta(hours=6))
        _entry(self.host, message="late", ts=t)
        body = self.client.get(URL, {
            "since": (t - timedelta(hours=12)).isoformat(),
            "until": (t - timedelta(hours=1)).isoformat()}).json()
        self.assertEqual([e["message"] for e in body["entries"]], ["mid"])


class SearchPagingTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.client.force_authenticate(_admin("srch-p"))
        self.host = _host("srch-p1")
        base = now()
        for i in range(25):
            _entry(self.host, message=f"m{i:02d}", ts=base - timedelta(minutes=i))

    def test_limit_caps_at_500(self):
        body = self.client.get(URL, {"limit": 9999}).json()
        self.assertLessEqual(len(body["entries"]), 500)

    def test_small_limit_pages_through_everything_without_overlap(self):
        seen, cursor = [], None
        for _ in range(30):
            params = {"limit": 10}
            if cursor:
                params["cursor"] = cursor
            body = self.client.get(URL, params).json()
            seen += [e["message"] for e in body["entries"]]
            cursor = body["next"]
            if not cursor:
                break
        self.assertIsNone(cursor)
        self.assertEqual(seen, [f"m{i:02d}" for i in range(25)])

    def test_bad_cursor_is_400(self):
        self.assertEqual(self.client.get(URL, {"cursor": "@@@"}).status_code, 400)

    def test_cursor_time_far_out_of_range_is_400(self):
        import base64
        import uuid as uuid_mod
        crafted = base64.urlsafe_b64encode(
            f"{'9' * 30}:{uuid_mod.uuid4()}".encode()).decode()
        self.assertEqual(self.client.get(URL, {"cursor": crafted}).status_code, 400)

    def test_page_joins_hosts_instead_of_requerying_per_row(self):
        from django.db import connection
        from django.test.utils import CaptureQueriesContext
        second = _host("srch-p2")
        for i in range(6):
            _entry(second, message=f"x{i}")
        with CaptureQueriesContext(connection) as ctx:
            resp = self.client.get(URL)
        self.assertEqual(resp.status_code, 200)
        host_reads = [q for q in ctx.captured_queries
                      if '"hosts_host"' in q["sql"] and "SELECT" in q["sql"]]
        self.assertLessEqual(len(host_reads), 1)


@requires_business
class SearchScopeTests(TestCase):
    def setUp(self):
        from apps_business.sites.models import HostSiteAssignment, Site
        self.west = Site.objects.create(name="West", slug="west-sc")
        self.east = Site.objects.create(name="East", slug="east-sc")
        self.west_host = _host("sc-west")
        self.east_host = _host("sc-east")
        HostSiteAssignment.objects.create(host=self.west_host, site=self.west)
        HostSiteAssignment.objects.create(host=self.east_host, site=self.east)
        _entry(self.west_host, message="w")
        _entry(self.east_host, message="e")
        _entry(None, source="vigil", stream="audit", message="global")

    def client_for(self, username, site, role):
        from apps_business.sites.models import UserSiteRole
        user = get_user_model().objects.create_user(username, password="pw")
        UserProfile.objects.create(user=user, role=role)
        if site is not None:
            UserSiteRole.objects.create(user=user, site=site, role=role)
        client = APIClient()
        client.force_authenticate(user)
        return client

    def test_site_viewer_sees_only_their_own_site(self):
        westy = self.client_for("westy", self.west, Role.VIEWER)
        msgs = [e["message"] for e in westy.get(URL).json()["entries"]]
        self.assertIn("w", msgs)
        self.assertNotIn("e", msgs)
        self.assertNotIn("global", msgs)

    def test_site_param_by_admin(self):
        admin = self.client_for("sc-admin", None, Role.ADMIN)
        msgs = [e["message"] for e in admin.get(URL, {"site": str(self.east.id)}).json()["entries"]]
        self.assertEqual(msgs, ["e"])

    def test_site_param_cannot_reach_a_foreign_site(self):
        westy = self.client_for("westy2", self.west, Role.VIEWER)
        resp = westy.get(URL, {"site": str(self.east.id)})
        self.assertEqual(resp.status_code, 200)
        msgs = [e["message"] for e in resp.json()["entries"]]
        self.assertNotIn("e", msgs)
