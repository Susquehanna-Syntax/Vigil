"""HostLifecycle: purchase, warranty, owner and state on an agent host (#107).

Manual entry is Community, so the rules that matter here are: every host reads
a lifecycle (the first save makes the row), writing needs the same permission a
tag write needs, and a date or a state that is not one of ours is refused. The
serial is not stored on this record — it is the inventory's, read out at display
time.
"""
from datetime import date, timedelta
from pathlib import Path

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host, HostInventory, HostLifecycle
from vigil import scoping
from vigil.testsupport import requires_business

ROOT = Path(__file__).resolve().parents[2]


def _host(name, **kwargs):
    return Host.objects.create(hostname=name, agent_token=f"tok-{name}" + "a" * 24,
                               os="linux", status=Host.Status.ONLINE, **kwargs)


def _client(user):
    c = APIClient()
    c.force_authenticate(user)
    return c


class LifecycleEndpointTests(TestCase):
    def setUp(self):
        users = get_user_model().objects
        self.admin = users.create_user("lc-admin", password="x")
        UserProfile.objects.create(user=self.admin, role=Role.ADMIN)
        self.viewer = users.create_user("lc-viewer", password="x")
        UserProfile.objects.create(user=self.viewer, role=Role.VIEWER)
        self.host = _host("lc-web")

    def _rows(self, host_id=None):
        """The stored lifecycle rows for a host.

        The endpoint answers inside the request's site scope; a test reading
        the same table from outside one has to name a scope to see them. By id
        rather than by instance, so it still works once the host is deleted.
        """
        with scoping.system(reason="test"):
            return list(HostLifecycle.objects.filter(host_id=host_id or self.host_id()))

    def host_id(self):
        return self.host.pk

    def _url(self, host=None):
        return f"/api/v1/hosts/{(host or self.host).id}/lifecycle/"

    def _get(self, user=None, host=None):
        return _client(user or self.admin).get(self._url(host))

    def _put(self, body, user=None, host=None):
        return _client(user or self.admin).put(self._url(host), body, format="json")

    def test_a_host_nobody_recorded_anything_for_reads_as_deployed(self):
        self.assertEqual(self._rows(), [])
        resp = self._get()
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(resp.json()["state"], "deployed")
        self.assertEqual(resp.json()["host"], str(self.host.id))
        # Looking is not editing: no row, and nothing to call "updated".
        self.assertEqual(self._rows(), [])
        self.assertIsNone(resp.json()["updated_at"])
        for field in ("purchase_date", "warranty_end"):
            self.assertIsNone(resp.json()[field], f"{field} starts empty")
        for field in ("warranty_provider", "assigned_user", "notes"):
            self.assertEqual(resp.json()[field], "", f"{field} starts empty")

    def test_saving_twice_does_not_make_a_second_record(self):
        self._put({"notes": "one"})
        first = self._rows()[0].pk
        self._put({"notes": "two"})
        self.assertEqual([r.pk for r in self._rows()], [first])

    def test_a_typed_warranty_date_says_it_was_typed(self):
        # The vendor lookup must be able to tell its own dates from a person's.
        body = self._put({"warranty_end": "2028-01-31", "warranty_provider": ""}).json()
        self.assertEqual(body["warranty_provider"], "manual")
        body = self._put({"warranty_end": "2028-02-28", "warranty_provider": "dell"}).json()
        self.assertEqual(body["warranty_provider"], "dell")

    def test_a_host_with_no_inventory_reads_without_error_and_without_a_serial(self):
        resp = self._get()
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(resp.json()["serial"], "")

    def test_the_serial_is_the_inventory_service_tag(self):
        HostInventory.objects.create(host=self.host, service_tag="SN-7K2M1")
        self.assertEqual(self._get().json()["serial"], "SN-7K2M1")

    def test_put_stores_the_manual_fields(self):
        resp = self._put({
            "purchase_date": "2025-11-04",
            "warranty_end": (date.today() + timedelta(days=400)).isoformat(),
            "warranty_provider": "dell",
            "assigned_user": "dana@example.com",
            "state": "retiring",
            "notes": "lease ends with the floor",
        })
        self.assertEqual(resp.status_code, 200, resp.content)
        self.host.refresh_from_db()
        row = self.host.lifecycle
        self.assertEqual(row.purchase_date, date(2025, 11, 4))
        self.assertEqual(row.warranty_provider, "dell")
        self.assertEqual(row.assigned_user, "dana@example.com")
        self.assertEqual(row.state, "retiring")
        self.assertEqual(row.notes, "lease ends with the floor")
        self.assertEqual(resp.json()["state_label"], "Retiring")

    def test_put_can_clear_the_dates(self):
        self._put({"purchase_date": "2025-11-04", "warranty_end": "2028-01-31"})
        resp = self._put({"purchase_date": None, "warranty_end": None})
        self.assertEqual(resp.status_code, 200, resp.content)
        self.host.lifecycle.refresh_from_db()
        self.assertIsNone(self.host.lifecycle.purchase_date)
        self.assertIsNone(self.host.lifecycle.warranty_end)

    def test_a_date_that_is_not_a_date_is_refused(self):
        self._put({"state": "retired"})
        for bad in ("not-a-date", "2027-13-01", "01/05/2027"):
            resp = self._put({"warranty_end": bad})
            self.assertEqual(resp.status_code, 400, f"{bad!r}: {resp.content}")
            self.assertIn("warranty_end", resp.json())
        self.host.lifecycle.refresh_from_db()
        self.assertEqual(self.host.lifecycle.state, "retired")

    def test_an_unknown_state_is_refused(self):
        resp = self._put({"state": "recycled"})
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertIn("state", resp.json())
        self.host.lifecycle.refresh_from_db()
        self.assertEqual(self.host.lifecycle.state, "deployed")

    def test_an_unknown_warranty_provider_is_refused(self):
        resp = self._put({"warranty_provider": "toshiba"})
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertIn("warranty_provider", resp.json())

    def test_the_phase_two_warranty_fields_are_not_writable(self):
        resp = self._put({"warranty_status": "expired", "warranty_checked_at": "2026-12-01T00:00:00Z",
                          "serial": "typed-by-hand", "host": str(_host("lc-other").id)})
        self.assertEqual(resp.status_code, 200, resp.content)
        row = self.host.lifecycle
        self.assertEqual(row.warranty_status, "")
        self.assertIsNone(row.warranty_checked_at)
        self.assertEqual(row.host_id, self.host.id)

    def test_a_viewer_reads_and_a_viewer_does_not_write(self):
        resp = self._get(self.viewer)
        self.assertEqual(resp.status_code, 200, resp.content)
        resp = self._put({"state": "retired"}, self.viewer)
        self.assertEqual(resp.status_code, 403, resp.content)
        self.assertEqual(self._rows(), [])

    def test_no_such_host_is_not_found(self):
        resp = _client(self.admin).get(
            "/api/v1/hosts/5f7c9c2e-6b1e-4a1a-8b52-c9d3d0a1b2c4/lifecycle/")
        self.assertEqual(resp.status_code, 404, resp.content)
        self.assertEqual(self._rows(), [])

    def test_the_provider_can_be_cleared_back_to_unrecorded(self):
        self._put({"warranty_provider": "dell"})
        self.assertEqual(self.host.lifecycle.warranty_provider, "dell")
        resp = self._put({"warranty_provider": ""})
        self.assertEqual(resp.status_code, 200, resp.content)
        self.host.lifecycle.refresh_from_db()
        self.assertEqual(self.host.lifecycle.warranty_provider, "")

    def test_a_state_that_is_not_recorded_is_refused(self):
        resp = self._put({"state": ""})
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertIn("state", resp.json())

    def test_an_owner_longer_than_the_field_is_refused(self):
        resp = self._put({"assigned_user": "r" * 201})
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertIn("assigned_user", resp.json())

    def test_the_record_goes_with_the_host(self):
        self._put({"state": "retiring"})
        self.assertEqual(len(self._rows()), 1)
        host_id = self.host.pk
        self.host.delete()
        self.assertEqual(self._rows(host_id), [])


@requires_business
class LifecycleCrossSiteTests(TestCase):
    """A host's asset record is as private as the host: an admin of one site
    neither reads nor writes another site's, and reads it as absent."""

    def setUp(self):
        from apps_business.sites.models import HostSiteAssignment, Site, UserSiteRole
        west = Site.objects.create(name="West", slug="west")
        lab = Site.objects.create(name="Lab", slug="lab")
        self.west_admin = get_user_model().objects.create_user("west-admin", password="x")
        UserSiteRole.objects.create(user=self.west_admin, site=west, role=Role.ADMIN)
        self.west_host = _host("lc-west")
        self.lab_host = _host("lc-lab")
        HostSiteAssignment.objects.create(host=self.west_host, site=west)
        HostSiteAssignment.objects.create(host=self.lab_host, site=lab)

    def _url(self, host):
        return f"/api/v1/hosts/{host.id}/lifecycle/"

    def test_a_site_admin_reads_and_writes_their_own_host(self):
        resp = _client(self.west_admin).get(self._url(self.west_host))
        self.assertEqual(resp.status_code, 200, resp.content)
        resp = _client(self.west_admin).put(self._url(self.west_host),
                                            {"state": "retiring"}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)

    def test_another_sites_host_reads_and_writes_as_absent(self):
        resp = _client(self.west_admin).get(self._url(self.lab_host))
        self.assertEqual(resp.status_code, 404, resp.content)
        resp = _client(self.west_admin).put(self._url(self.lab_host),
                                            {"state": "retired"}, format="json")
        self.assertEqual(resp.status_code, 404, resp.content)
        with scoping.system(reason="test"):
            self.assertFalse(HostLifecycle.objects.filter(host=self.lab_host).exists())


class LifecycleCardTests(SimpleTestCase):
    """The drawer card exists and is wired the way every other drawer section is."""
    def test_the_drawer_has_a_lifecycle_section(self):
        base = (ROOT / "templates/base.html").read_text(encoding="utf-8")
        self.assertIn('{% translate "Lifecycle" %}', base)
        self.assertIn('id="detail-lifecycle"', base)

    def test_the_script_reads_and_writes_the_endpoint(self):
        js = (ROOT / "static/js/vigil-host-cards.js").read_text(encoding="utf-8")
        for needle in ("/lifecycle/", "_loadDetailLifecycle", "saveDetailLifecycle",
                       "Serial (from inventory)", "no serial in inventory"):
            self.assertIn(needle, js)
        # Bound the way the rest of the drawer binds: the handler lives in the
        # script, never in the markup.
        self.assertIn("addEventListener('click', () => saveDetailLifecycle())", js)
        base = (ROOT / "templates/base.html").read_text(encoding="utf-8")
        card = base.split('id="detail-lifecycle">')[1].split('{% translate "Quick Actions" %}')[0]
        for handler in ("onclick=", "onchange="):
            self.assertNotIn(handler, card)
