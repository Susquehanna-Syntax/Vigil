"""The printable summary's per-site grouping, against real sites (cis.2d item 4).

Split from ``test_ui.py`` because the sites tables belong to the Business
edition: this is the half that can only be asked when they exist, and there a
West-only admin's sheet must speak about West alone — an export that leaked
another site's hosts would be the worst kind of leak, since it looks like a
report someone meant to share.
"""
import json
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now

from apps.accounts.models import Role, UserProfile
from apps.compliance.ingest import ingest_report
from apps.compliance.models import ComplianceException
from apps.hosts.models import Host
from vigil.testsupport import require_business_module

require_business_module()

from apps_business.sites.models import HostSiteAssignment, Site, UserSiteRole

USER = get_user_model()


def _rules(*pairs):
    """The task output as ingest sees it: a JSON string."""
    return json.dumps({
        "kind": "cis_scan", "profile": "xccdf_cis_l1_server",
        "benchmark_id": "RHEL-9", "counts": {}, "truncated": False,
        "assessed": 2, "omitted": 0,
        "rules": [
            {"rule_id": "x_high", "title": "Root login is disabled",
             "severity": "high", "result": "fail"},
            {"rule_id": "x_pass", "title": "Crypto policy",
             "severity": "medium", "result": "pass"},
        ],
    })

class SiteGroupedReportTests(TestCase):
    def setUp(self):
        self.glob = Site.objects.get(is_global=True)
        self.west = Site.objects.create(name="West", slug="west")
        self.lab = Site.objects.create(name="Lab", slug="lab")
        self.hosts = {}
        for name, site in (("west-1", self.west), ("west-2", self.west),
                           ("lab-1", self.lab)):
            host = Host.objects.create(hostname=name, os="Linux 6.9",
                                       agent_token=f"t-{name}",
                                       status=Host.Status.ONLINE, mode="managed")
            HostSiteAssignment.objects.create(host=host, site=site)
            ingest_report(host, _rules())
            self.hosts[name] = host

        self.dana = USER.objects.create_user("dana", password="x")
        UserSiteRole.objects.create(user=self.dana, site=self.west, role=Role.ADMIN)
        ComplianceException.objects.create(
            rule_id="x_high", host=self.hosts["west-1"], reason="West accepts it",
            expires_at=now() + timedelta(days=20))

    def _json(self, user=None):
        self.client.force_login(user or self.dana)
        return self.client.get("/api/v1/compliance/export.json").json()

    def _html(self, user=None):
        self.client.force_login(user or self.dana)
        resp = self.client.get("/api/v1/compliance/benchmarks.html")
        self.assertEqual(resp.status_code, 200)
        return resp.content.decode()

    def test_the_sheet_has_one_group_per_visible_site(self):
        html = self._html(USER.objects.get(username="dana"))
        self.assertIn("West", html)
        self.assertNotIn(">Lab<", html)
        self.assertIn("west-1", html)
        self.assertNotIn("lab-1", html)

    def test_a_site_admin_sees_only_their_own_sites_exceptions(self):
        data = self._json()
        self.assertEqual([e["rule_id"] for e in data["exceptions"]], ["x_high"])
        self.assertEqual(data["host_count"], 2)
        self.assertEqual({h["site"] for h in data["hosts"]}, {"West"})

    def test_an_instance_admin_gets_every_site_as_its_own_group(self):
        root = USER.objects.create_user("root", password="x")
        UserProfile.objects.create(user=root, role=Role.ADMIN)
        data = self._json(root)
        self.assertEqual({h["site"] for h in data["hosts"]}, {"West", "Lab"})
        self.assertEqual(data["host_count"], 3)
        html = self._html(root)
        self.assertIn(">West<", html)
        self.assertIn(">Lab<", html)

    def test_a_tag_scoped_exception_is_listed_without_claiming_a_site(self):
        ComplianceException.objects.update(host=None, tags=["prod"])
        # Listed only once a host this reader can see carries the tag.
        self.assertEqual(self._json()["exceptions"], [])
        Host.objects.filter(hostname="west-1").update(tags=["prod"])
        exc = self._json()["exceptions"][0]
        self.assertEqual(exc["site"], "")
        self.assertEqual(exc["hostname"], "")
        self.assertEqual(exc["tags"], ["prod"])
