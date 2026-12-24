"""Bulk approve of the enrollment queue with one TOTP check (issue #99).

A fleet install with auto_approve off puts hundreds of hosts in the queue;
approving them one click and one TOTP code at a time is the whole cost of
onboarding. One code now covers a batch of up to 500 — the same gate as the
single-host approve, applied once.
"""

from unittest import skipUnless
from uuid import uuid4

from django.apps import apps
from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.accounts.totp import generate_secret, generate_totp
from apps.hosts.models import Host


class BulkApproveTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = get_user_model().objects.create_user("op", password="pw")
        profile = UserProfile.objects.create(user=self.user, role=Role.ADMIN)
        self.secret = generate_secret()
        profile.totp_secret = self.secret
        profile.totp_confirmed_at = now()
        profile.save()
        self.client.force_authenticate(self.user)
        self.n = 0

    def _host(self, status=Host.Status.PENDING, machine=True):
        self.n += 1
        tag = f"{self.n:03d}"
        return Host.objects.create(
            hostname=f"bulk-{tag}",
            agent_token=tag * 11,
            machine_id=f"mid-{tag}" if machine else "",
            status=status,
            mode=Host.Mode.MONITOR,
        )

    def _bulk(self, host_ids, totp=None):
        body = {"host_ids": [str(h) for h in host_ids]}
        if totp is not None:
            body["totp_code"] = totp
        return self.client.post("/api/v1/hosts/bulk-approve/", body, format="json")

    def test_without_a_totp_code_it_is_401(self):
        host = self._host()
        resp = self._bulk([host.id])
        self.assertEqual(resp.status_code, 401)
        host.refresh_from_db()
        self.assertEqual(host.status, Host.Status.PENDING)

    def test_a_wrong_totp_code_is_401(self):
        host = self._host()
        resp = self._bulk([host.id], totp="000000")
        self.assertEqual(resp.status_code, 401)
        host.refresh_from_db()
        self.assertEqual(host.status, Host.Status.PENDING)

    def test_three_pending_hosts_come_in_with_one_code(self):
        hosts = [self._host(), self._host(), self._host()]
        resp = self._bulk([h.id for h in hosts], totp=generate_totp(self.secret))
        self.assertEqual(resp.status_code, 200, resp.content)
        body = resp.json()
        self.assertEqual(len(body["approved"]), 3)
        self.assertEqual(body["skipped"], [])
        for host in hosts:
            host.refresh_from_db()
            self.assertEqual(host.status, Host.Status.ONLINE)

    def test_an_already_online_host_is_skipped_not_approved(self):
        pending = self._host()
        online = self._host(status=Host.Status.ONLINE)
        resp = self._bulk([pending.id, online.id], totp=generate_totp(self.secret))
        self.assertEqual(resp.status_code, 200, resp.content)
        body = resp.json()
        self.assertEqual([h["id"] for h in body["approved"]], [str(pending.id)])
        self.assertEqual([s["id"] for s in body["skipped"]], [str(online.id)])
        self.assertTrue(body["skipped"][0]["reason"])

    @skipUnless(apps.is_installed("apps_business.sites"), "needs the Business sites app")
    def test_a_host_in_another_site_is_skipped_not_approved(self):
        # A site admin answers IsAdmin from their strongest site role, so the
        # batch gate is passed; the per-host lookup is what keeps them inside
        # their own site. An id from a site they cannot see must be skipped and
        # left pending — bulk must not approve across a tenant boundary by id.
        from apps_business.sites.models import HostSiteAssignment, Site, UserSiteRole

        west = Site.objects.create(name="West", slug="west")
        lab = Site.objects.create(name="Lab", slug="lab")

        dana = get_user_model().objects.create_user("dana", password="pw")
        profile = UserProfile.objects.create(user=dana, role=Role.VIEWER)
        secret = generate_secret()
        profile.totp_secret = secret
        profile.totp_confirmed_at = now()
        profile.save()
        UserSiteRole.objects.create(user=dana, site=west, role=Role.ADMIN)

        west_host = self._host()
        lab_host = self._host()
        HostSiteAssignment.objects.create(host=west_host, site=west)
        HostSiteAssignment.objects.create(host=lab_host, site=lab)

        self.client.force_authenticate(dana)
        resp = self._bulk([west_host.id, lab_host.id], totp=generate_totp(secret))
        self.assertEqual(resp.status_code, 200, resp.content)
        body = resp.json()
        self.assertEqual([h["id"] for h in body["approved"]], [str(west_host.id)])
        self.assertEqual([s["id"] for s in body["skipped"]], [str(lab_host.id)])
        west_host.refresh_from_db()
        lab_host.refresh_from_db()
        self.assertEqual(west_host.status, Host.Status.ONLINE)
        self.assertEqual(lab_host.status, Host.Status.PENDING)

    def test_more_than_500_ids_is_400(self):
        resp = self._bulk([self._host().id] + [uuid4()
                                               for _ in range(500)],
                          totp=generate_totp(self.secret))
        self.assertEqual(resp.status_code, 400)

    def test_an_empty_or_missing_batch_is_400(self):
        code = generate_totp(self.secret)
        self.assertEqual(self._bulk([], totp=code).status_code, 400)
        self.assertEqual(self.client.post("/api/v1/hosts/bulk-approve/",
                                          {"totp_code": code},
                                          format="json").status_code, 400)

    def test_a_viewer_cannot_bulk_approve(self):
        viewer = get_user_model().objects.create_user("watcher", password="pw")
        UserProfile.objects.create(user=viewer, role=Role.VIEWER)
        anon = APIClient()
        anon.force_authenticate(viewer)
        host = self._host()
        resp = anon.post("/api/v1/hosts/bulk-approve/",
                         {"host_ids": [str(host.id)], "totp_code": "x"},
                         format="json")
        self.assertEqual(resp.status_code, 403)
        host.refresh_from_db()
        self.assertEqual(host.status, Host.Status.PENDING)
