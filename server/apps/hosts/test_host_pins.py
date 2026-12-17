"""Per-user host pins (GitHub #81): PUT/DELETE /api/v1/hosts/<id>/pin/ and the
read-only ``pinned`` flag on host payloads. A pin is personal — it says what
*this* operator watches, nothing about the host — so visibility is the host's
own scoping and both calls are idempotent."""

from unittest import skipUnless

from django.apps import apps
from django.contrib.auth import get_user_model
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from rest_framework.test import APIClient

from apps.hosts.models import Host, HostPin


def _host(hostname, **kwargs):
    return Host.objects.create(
        hostname=hostname, agent_token=f"tok-{hostname}" + "a" * 28,
        os="linux", status=Host.Status.ONLINE, mode=Host.Mode.MONITOR,
        **kwargs)


def _client(user):
    client = APIClient()
    client.force_login(user)
    return client


class PinEndpointTests(TestCase):
    def setUp(self):
        User = get_user_model()
        self.user = User.objects.create_user("pinner", password="x")
        self.other = User.objects.create_user("other", password="x")
        self.client = _client(self.user)
        self.host = _host("pin-1")

    def _url(self, host=None):
        return f"/api/v1/hosts/{(host or self.host).id}/pin/"

    def _pinned_ids(self, client=None):
        rows = (client or self.client).get("/api/v1/hosts/").json()
        return {h["id"] for h in rows if h["pinned"]}

    def test_put_then_delete(self):
        self.assertEqual(self.client.put(self._url()).status_code, 204)
        self.assertEqual(HostPin.objects.filter(user=self.user, host=self.host).count(), 1)
        self.assertEqual(self._pinned_ids(), {str(self.host.id)})

        self.assertEqual(self.client.delete(self._url()).status_code, 204)
        self.assertEqual(HostPin.objects.count(), 0)
        self.assertEqual(self._pinned_ids(), set())

    def test_put_is_idempotent(self):
        self.assertEqual(self.client.put(self._url()).status_code, 204)
        self.assertEqual(self.client.put(self._url()).status_code, 204)
        self.assertEqual(HostPin.objects.count(), 1)

    def test_delete_is_idempotent(self):
        # Unpinning what is not pinned is the same success: the end state is
        # "not pinned" either way, which is what a retried toggle needs.
        self.assertEqual(self.client.delete(self._url()).status_code, 204)
        self.assertEqual(HostPin.objects.count(), 0)

    def test_pinning_is_per_user(self):
        self.client.put(self._url())
        other = _client(self.other)
        self.assertEqual(self._pinned_ids(other), set())
        # The other user unpinning cannot undo this user's pin.
        self.assertEqual(other.delete(self._url()).status_code, 204)
        self.assertEqual(HostPin.objects.filter(user=self.user).count(), 1)

    def test_the_detail_view_reports_the_flag_too(self):
        self.client.put(self._url())
        self.assertTrue(self.client.get(f"/api/v1/hosts/{self.host.id}/").json()["pinned"])
        other = _client(self.other)
        self.assertFalse(other.get(f"/api/v1/hosts/{self.host.id}/").json()["pinned"])

    def test_anonymous_cannot_pin(self):
        self.assertIn(APIClient().put(self._url()).status_code, (401, 403))

    def test_an_unknown_host_404s(self):
        gone = "5f7c9c2e-6b1e-4a1a-8b52-c9d3d0a1b2c4"
        self.assertEqual(self.client.put(f"/api/v1/hosts/{gone}/pin/").status_code, 404)
        self.assertEqual(self.client.delete(f"/api/v1/hosts/{gone}/pin/").status_code, 404)

    @skipUnless(apps.is_installed("apps_business.sites"), "needs the Business sites app")
    def test_a_user_cannot_pin_a_host_they_cannot_see(self):
        # Same visibility as the host detail view: out of scope reads as
        # absent, so pinning another site's host 404s without confirming it.
        from apps_business.sites.models import HostSiteAssignment, Site, UserSiteRole

        from apps.accounts.models import Role

        west = Site.objects.create(name="West", slug="west-scope")
        lab = Site.objects.create(name="Lab", slug="lab-scope")
        mine = _host("pin-mine")
        HostSiteAssignment.objects.create(host=mine, site=lab)
        hidden = _host("pin-hidden")
        HostSiteAssignment.objects.create(host=hidden, site=west)
        dana = get_user_model().objects.create_user("dana", password="x")
        UserSiteRole.objects.create(user=dana, site=lab, role=Role.ADMIN)
        dana_client = _client(dana)

        self.assertEqual(dana_client.put(self._url(hidden)).status_code, 404)
        self.assertFalse(HostPin.objects.filter(host=hidden).exists())
        self.assertEqual(dana_client.delete(self._url(hidden)).status_code, 404)
        self.assertEqual(dana_client.put(self._url(mine)).status_code, 204)
        self.assertEqual(self._pinned_ids(dana_client), {str(mine.id)})


class PinnedFlagCostTests(TestCase):
    """The flag must be computed once per list, not once per host."""

    def setUp(self):
        User = get_user_model()
        self.user = User.objects.create_user("pin-count", password="x")
        self.client = _client(self.user)

    def _list_query_count(self, extra=()):
        for host in extra:
            HostPin.objects.create(user=self.user, host=host)
        with CaptureQueriesContext(connection) as ctx:
            self.client.get("/api/v1/hosts/")
        return len(ctx.captured_queries)

    def test_the_list_query_count_does_not_grow_with_hosts(self):
        one = _host("pin-cost-1")
        # Settings are cached for a while; fill the cache so only the list counts.
        self._list_query_count()
        before = self._list_query_count(extra=[one])
        more = [_host(f"pin-cost-{i}") for i in range(2, 6)]
        after = self._list_query_count(extra=more)
        # A cache that fills or expires in between may save a query, never add one per host.
        self.assertLess(after, before + len(more))
