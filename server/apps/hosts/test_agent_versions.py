"""GET /api/v1/hosts/agent-versions/: the version-drift report (sprint M8)."""
from datetime import timedelta
from unittest import skipUnless

from django.apps import apps
from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host
from apps.hosts.versions import agent_supported

URL = "/api/v1/hosts/agent-versions/"
SHIPPED = "2026.17.0"


def recent(days=1, **fields):
    return {"at": (now() - timedelta(days=days)).isoformat(), **fields}


class AgentSupportedTests(TestCase):
    """The supported-window helper (issue #67): numeric, and unknown is out."""

    def test_the_minimum_itself_is_supported(self):
        # The window boundary is inclusive.
        self.assertTrue(agent_supported("2026.9.0", "2026.9.0"))

    def test_compare_is_numeric_not_lexical(self):
        # The case a string compare gets backwards.
        self.assertTrue(agent_supported("2026.10.0", "2026.9.0"))

    def test_below_the_window_is_not_supported(self):
        self.assertFalse(agent_supported("2026.8.0", "2026.9.0"))

    def test_newer_than_the_window_is_supported(self):
        # A server rollback must not brand a fleet ahead of itself unsupported.
        self.assertTrue(agent_supported("2027.1.0", "2026.9.0"))

    def test_a_release_candidate_is_read_like_the_release_it_leads_to(self):
        # On 2027.1.0-rc1 every upgraded agent was called too old.
        self.assertTrue(agent_supported("2027.1.0-rc1", "2026.16.0"))
        self.assertTrue(agent_supported("2026.17.0-ex2", "2026.16.0"))
        self.assertFalse(agent_supported("2026.15.0-rc3", "2026.16.0"))
        self.assertFalse(agent_supported("2026.16.0-rc3", "2026.16.0"))
        self.assertFalse(agent_supported("2027.1.0-beta", "2026.16.0"))

    def test_no_version_reported_is_not_supported(self):
        self.assertFalse(agent_supported("", "2026.9.0"))

    def test_unparseable_version_is_not_supported(self):
        self.assertFalse(agent_supported("garbage", "2026.9.0"))
        self.assertFalse(agent_supported("2026.x", "2026.9.0"))


class CheckinAgentSupportTests(TestCase):
    """The `agent_support` check-in field (issue #67): one declared window,
    reported to every agent on every check-in.

    Lives in this file because VIGIL_AGENT_MIN_SUPPORTED is declared next to
    VIGIL_AGENT_VERSION in settings.py, whose tests live here."""

    def setUp(self):
        self.client = APIClient()
        self.host = Host.objects.create(
            hostname="web-01", agent_token="a" * 40,
            status=Host.Status.ONLINE, mode=Host.Mode.MANAGED)

    def _checkin(self, version=None):
        body = {"hostname": self.host.hostname, "metrics": {}}
        if version is not None:
            body["vigil_version"] = version
        resp = self.client.post("/api/v1/checkin", body, format="json",
                                HTTP_AUTHORIZATION=f"Bearer {self.host.raw_agent_token}")
        self.assertEqual(resp.status_code, 200, resp.content)
        return resp.json()["agent_support"]

    def test_the_response_carries_the_window(self):
        with override_settings(VIGIL_AGENT_MIN_SUPPORTED="2026.15.0",
                               VIGIL_AGENT_VERSION="2026.17.0"):
            support = self._checkin("2026.16.0")
        self.assertEqual(support, {"minimum": "2026.15.0", "current": "2026.17.0",
                                   "supported": True})

    def test_at_or_above_the_minimum_is_supported(self):
        # The boundary is inclusive; newer than `current` stays supported —
        # a server rollback must not brand a fleet ahead of itself unsupported.
        with override_settings(VIGIL_AGENT_MIN_SUPPORTED="2026.15.0",
                               VIGIL_AGENT_VERSION="2026.17.0"):
            self.assertTrue(self._checkin("2026.15.0")["supported"])
            self.assertTrue(self._checkin("2027.1.0")["supported"])

    def test_below_the_window_is_not_supported_but_keeps_working(self):
        # The check-in succeeds either way: the window flags, it never refuses.
        with override_settings(VIGIL_AGENT_MIN_SUPPORTED="2026.15.0",
                               VIGIL_AGENT_VERSION="2026.17.0"):
            support = self._checkin("2026.9.0")
        self.assertIs(support["supported"], False)
        self.assertEqual(support["minimum"], "2026.15.0")

    def test_an_agent_that_never_reported_a_version_is_not_supported(self):
        # First check-in without vigil_version: nothing to place in the window.
        with override_settings(VIGIL_AGENT_MIN_SUPPORTED="2026.15.0"):
            support = self._checkin()
        self.assertIn("minimum", support)
        self.assertIn("current", support)
        self.assertIs(support["supported"], False)

    def test_the_response_matches_its_documented_shape(self):
        """@extend_schema names HostsCheckinSerializer; the new key is in it."""
        from apps.hosts.api_schema import HostsCheckinSerializer
        from vigil.schema_check import shape_errors

        # The serializer documents `tasks` as a list, which no real check-in
        # body carries (it is an object keyed by run id), so compare every
        # path except inside the task list rather than assert_shape whole.
        with override_settings(VIGIL_AGENT_MIN_SUPPORTED="2026.15.0",
                               VIGIL_AGENT_VERSION="2026.17.0"):
            self.host.agent_version = "2026.17.0"
            self.host.save(update_fields=["agent_version"])
            resp = self.client.post("/api/v1/checkin",
                                    {"hostname": self.host.hostname, "metrics": {}},
                                    format="json",
                                    HTTP_AUTHORIZATION=f"Bearer {self.host.raw_agent_token}")
        errors = [e for e in shape_errors(resp.json(), HostsCheckinSerializer)
                  if ".tasks[" not in e]
        self.assertEqual(errors, [], resp.content)


class AgentVersionsTests(TestCase):
    def setUp(self):
        admin = get_user_model().objects.create_user("admin", password="x")
        UserProfile.objects.create(user=admin, role=Role.ADMIN)
        self.client = APIClient()
        self.client.force_authenticate(admin)
        self.count = 0

    def host(self, version, status=Host.Status.ONLINE, agent_update=None, hostname=None):
        self.count += 1
        return Host.objects.create(
            hostname=hostname or f"h-{self.count}", agent_token=f"tok-{self.count}",
            status=status, agent_version=version, agent_update=agent_update)

    def get(self):
        resp = self.client.get(URL)
        self.assertEqual(resp.status_code, 200, resp.content)
        return resp.json()

    @override_settings(VIGIL_AGENT_VERSION=SHIPPED)
    def test_counts_order_and_flags(self):
        self.host(SHIPPED)
        self.host(SHIPPED, status=Host.Status.OFFLINE)
        self.host("2026.16.0")
        self.host("2026.9.0")
        self.host("")

        data = self.get()

        self.assertEqual(data["expected"], SHIPPED)
        self.assertEqual(data["total"], 5)
        self.assertEqual(data["versions"], [
            {"version": SHIPPED, "hosts": 2, "current": True, "outdated": False},
            {"version": "2026.16.0", "hosts": 1, "current": False, "outdated": True},
            {"version": "2026.9.0", "hosts": 1, "current": False, "outdated": True},
            {"version": "", "hosts": 1, "current": False, "outdated": False},
        ])
        self.assertEqual(data["outdated_hosts"], 2)

    @override_settings(VIGIL_AGENT_VERSION=SHIPPED)
    def test_unparseable_version_sorts_last_and_is_never_outdated(self):
        self.host("2026.16.0")
        self.host("nightly")

        versions = self.get()["versions"]

        self.assertEqual(versions[0]["version"], "2026.16.0")
        self.assertEqual(versions[1], {"version": "nightly", "hosts": 1,
                                       "current": False, "outdated": False})

    @override_settings(VIGIL_AGENT_VERSION=SHIPPED)
    def test_pending_and_rejected_hosts_are_not_counted(self):
        self.host(SHIPPED)
        self.host("2026.9.0", status=Host.Status.PENDING)
        self.host("2025.1.0", status=Host.Status.REJECTED)

        data = self.get()

        self.assertEqual(data["total"], 1)
        self.assertEqual([v["version"] for v in data["versions"]], [SHIPPED])
        self.assertEqual(data["outdated_hosts"], 0)

    @override_settings(VIGIL_AGENT_VERSION=SHIPPED)
    def test_updates_count_recent_reports_and_list_rolled_back_newest_first(self):
        self.host(SHIPPED, agent_update=recent(state="confirmed", from_version="2026.16.0",
                                               to_version=SHIPPED, running=SHIPPED))
        self.host("2026.16.0", agent_update=recent(
            days=2, state="rolled_back", from_version="2026.16.0", to_version=SHIPPED,
            running="2026.16.0", reason="3 check-ins failed"),
            hostname="old-web")
        self.host("2026.16.0", agent_update=recent(
            days=5, state="rolled_back", from_version="2026.16.0", to_version=SHIPPED,
            running="2026.16.0", reason="older one"), hostname="web-02")
        self.host("2026.16.0", agent_update=recent(state="not_applied", from_version="2026.16.0",
                                                   to_version=SHIPPED, running="2026.16.0",
                                                   reason="disk full"))
        # Forty days old: outside the 30-day window, so neither counted nor listed.
        self.host("2026.16.0", agent_update=recent(
            days=40, state="rolled_back", from_version="2026.16.0", to_version=SHIPPED,
            running="2026.16.0", reason="ancient"), hostname="ancient-host")
        self.host("2026.16.0", agent_update=recent(days=40, state="confirmed"))
        # No readable time: ignored.
        self.host("2026.16.0", agent_update={"state": "confirmed", "at": "not a date"})

        data = self.get()

        self.assertEqual(data["updates"], {"confirmed": 1, "rolled_back": 2, "not_applied": 1})
        rows = data["rolled_back"]
        self.assertEqual([r["hostname"] for r in rows], ["old-web", "web-02"])
        self.assertEqual(rows[0]["reason"], "3 check-ins failed")
        self.assertEqual(rows[0]["from_version"], "2026.16.0")
        self.assertEqual(rows[0]["to_version"], SHIPPED)
        self.assertTrue(rows[0]["host_id"])

    @override_settings(VIGIL_AGENT_VERSION="")
    def test_without_a_shipped_version_nothing_is_outdated(self):
        self.host("2026.9.0")
        self.host("2026.16.0")

        data = self.get()

        self.assertEqual(data["expected"], "")
        self.assertEqual(data["outdated_hosts"], 0)
        self.assertTrue(all(not v["current"] and not v["outdated"] for v in data["versions"]))

    def test_anonymous_is_refused(self):
        resp = APIClient().get(URL)
        self.assertIn(resp.status_code, (401, 403))

    @skipUnless(apps.is_installed("apps_business.sites"), "needs the Business sites app")
    @override_settings(VIGIL_AGENT_VERSION=SHIPPED)
    def test_a_site_scoped_user_counts_only_their_own_sites(self):
        from apps_business.sites.models import HostSiteAssignment, Site, UserSiteRole

        west = Site.objects.create(name="West", slug="west")
        lab = Site.objects.create(name="Lab", slug="lab")
        dana = get_user_model().objects.create_user("dana", password="x")
        UserSiteRole.objects.create(user=dana, site=west, role=Role.ADMIN)
        west_host = self.host("2026.16.0", hostname="west-1")
        lab_host = self.host("2026.9.0", hostname="lab-1")
        HostSiteAssignment.objects.create(host=west_host, site=west)
        HostSiteAssignment.objects.create(host=lab_host, site=lab)

        client = APIClient()
        client.force_authenticate(dana)
        data = client.get(URL).json()

        self.assertEqual(data["total"], 1)
        self.assertEqual([v["version"] for v in data["versions"]], ["2026.16.0"])
