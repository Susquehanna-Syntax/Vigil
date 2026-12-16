"""Who may decide an enrollment when the install has sites (#99).

Deciding takes the role in the host's own site, and approving a machine the
install already knows also takes it in the site that machine's record is in.
"""

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.accounts.totp import generate_secret, generate_totp
from apps.hosts.models import Host, hash_agent_token
from vigil.testsupport import require_business_module


class ApproveSiteTests(TestCase):
    def setUp(self):
        require_business_module()
        from apps_business.sites.models import Site, UserSiteRole

        self.west = Site.objects.create(name="West", slug="west-ap")
        self.lab = Site.objects.create(name="Lab", slug="lab-ap")
        self.secret = generate_secret()
        self.dana = get_user_model().objects.create_user("dana", password="pw")
        UserProfile.objects.create(
            user=self.dana, role=Role.VIEWER, totp_secret=self.secret,
            totp_confirmed_at=now())
        UserSiteRole.objects.create(user=self.dana, site=self.west, role=Role.ADMIN)
        self.lab_role = UserSiteRole.objects.create(
            user=self.dana, site=self.lab, role=Role.VIEWER)
        self.client = APIClient()
        self.client.force_authenticate(self.dana)

    def _host(self, name, site, machine="", status=Host.Status.PENDING):
        from apps_business.sites.models import HostSiteAssignment

        host = Host.objects.create(hostname=name, agent_token=name.ljust(24, "x"),
                                   machine_id=machine, status=status)
        HostSiteAssignment.objects.create(host=host, site=site)
        return host

    def _approve(self, host):
        return self.client.post(f"/api/v1/hosts/{host.id}/approve/",
                                {"totp": generate_totp(self.secret)}, format="json")

    def _bulk(self, *hosts):
        return self.client.post("/api/v1/hosts/bulk-approve/", {
            "host_ids": [str(h.id) for h in hosts],
            "totp_code": generate_totp(self.secret)}, format="json")

    def _status(self, host):
        return Host.objects.unscoped(reason="test").get(pk=host.pk).status

    def test_a_viewer_in_the_hosts_site_may_not_decide_it(self):
        lab = self._host("lab-1", self.lab)
        self.assertEqual(self._approve(lab).status_code, 403)
        self.assertEqual(
            self.client.post(f"/api/v1/hosts/{lab.id}/reject/").status_code, 403)
        self.assertEqual(self._status(lab), Host.Status.PENDING)

    def test_bulk_skips_what_the_user_may_not_decide(self):
        west, lab = self._host("west-1", self.west), self._host("lab-1", self.lab)
        body = self._bulk(west, lab).json()
        self.assertEqual([h["id"] for h in body["approved"]], [str(west.id)])
        self.assertEqual([s["id"] for s in body["skipped"]], [str(lab.id)])
        self.assertEqual(self._status(lab), Host.Status.PENDING)

    def _assert_record_stays_put(self):
        """Approving West's claim must not move the Lab machine's record."""
        known = self._host("db", self.lab, "m-1", Host.Status.ONLINE)
        for n, act in enumerate((self._approve, self._bulk)):
            claim = self._host(f"claim-{n}", self.west, "m-1")
            with self.subTest(act=act.__name__):
                act(claim)
                self.assertEqual(self._status(claim), Host.Status.PENDING)
                row = Host.objects.unscoped(reason="test").get(pk=known.pk)
                self.assertEqual(row.agent_token, hash_agent_token("db".ljust(24, "x")))

    def test_a_record_in_a_site_you_cannot_see_is_not_replaced(self):
        self.lab_role.delete()
        self._assert_record_stays_put()

    def test_a_record_in_a_site_you_only_view_is_not_replaced(self):
        self._assert_record_stays_put()

    def test_a_record_in_your_own_site_is_still_replaced(self):
        known = self._host("db", self.west, "m-1", Host.Status.ONLINE)
        claim = self._host("db-new", self.west, "m-1")
        resp = self._approve(claim)
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(resp.json()["id"], str(known.id))

    def test_the_duplicate_sweep_stays_inside_your_sites(self):
        lab = self._host("lab-dup", self.lab, "m-2")
        own = self._host("west-dup", self.west, "m-2")
        resp = self._approve(self._host("west-1", self.west, "m-2"))
        self.assertEqual(resp.status_code, 200, resp.content)
        left = Host.objects.unscoped(reason="test").filter(machine_id="m-2")
        self.assertIn(lab.pk, left.values_list("pk", flat=True))
        self.assertNotIn(own.pk, left.values_list("pk", flat=True))

    def test_a_keys_duplicate_sweep_stays_inside_its_site(self):
        import hashlib
        from unittest import mock

        from apps.agentprofiles.models import EnrollmentKey

        raw = "9" * 43
        EnrollmentKey.objects.create(
            name="west", token_hash=hashlib.sha256(raw.encode()).hexdigest(),
            site_id=self.west.id, auto_approve=True)
        lab = self._host("lab-dup", self.lab, "m-3")
        with mock.patch("vigil.licensing.has_feature", return_value=True):
            resp = APIClient().post("/api/v1/register", {
                "agent_token": "t" * 24, "hostname": "west-9",
                "machine_id": "m-3", "enroll_key": raw}, format="json")
        self.assertEqual(resp.json()["status"], Host.Status.ONLINE)
        self.assertEqual(self._status(lab), Host.Status.PENDING)

    def test_the_record_checked_is_the_record_replaced(self):
        # A waiting agent can register again and change its machine_id while
        # the approval is under way; what is replaced is checked at that point.
        from unittest import mock

        known = self._host("db", self.lab, "m-1", Host.Status.ONLINE)
        claim = self._host("claim", self.west, "m-other")

        def change_id(user, payload):
            Host.objects.unscoped(reason="test").filter(pk=claim.pk).update(
                machine_id="m-1")

        with mock.patch("apps.accounts.totp.require_totp_confirmation",
                        side_effect=change_id):
            resp = self._approve(claim)
        self.assertEqual(resp.status_code, 403, resp.content)
        self.assertEqual(self._status(claim), Host.Status.PENDING)
        row = Host.objects.unscoped(reason="test").get(pk=known.pk)
        self.assertEqual(row.agent_token, hash_agent_token("db".ljust(24, "x")))

    def test_a_host_decided_meanwhile_is_not_approved_again(self):
        from unittest import mock

        claim = self._host("claim", self.west)

        def rejected(user, payload):
            Host.objects.unscoped(reason="test").filter(pk=claim.pk).update(
                status=Host.Status.REJECTED)

        with mock.patch("apps.accounts.totp.require_totp_confirmation",
                        side_effect=rejected):
            resp = self._approve(claim)
        self.assertEqual(resp.status_code, 404, resp.content)
        self.assertEqual(self._status(claim), Host.Status.REJECTED)
