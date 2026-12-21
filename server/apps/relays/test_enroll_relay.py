"""New hosts are pointed at the relay, not at the page the admin has open.

The Add Host wizard filtered relays on a kind the API never sends, so its
"Checks in with" list only ever held the dashboard, and the Settings one-liners
never asked about relays at all.
"""
from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile

from .models import Relay, enroll_relay

DASHBOARD = "https://vigil.example.com"


def remote(name="edge", **over):
    fields = {"url": f"https://{name}.example.com", "kind": Relay.Kind.REMOTE,
              "enabled": True, "connected": True, "last_seen_at": now()}
    return Relay.objects.create(name=name, **{**fields, **over})


def direct(enabled):
    Relay.objects.filter(kind=Relay.Kind.BUILTIN).update(enabled=enabled)


@override_settings(VIGIL_PUBLIC_URL=DASHBOARD)
class EnrollRelayTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("admin", is_staff=True)
        UserProfile.objects.create(user=self.user, role=Role.ADMIN)
        self.api = APIClient()
        self.api.force_authenticate(self.user)
        self.client.force_login(self.user)

    def _allow(self, count):
        from unittest import mock

        patcher = mock.patch("vigil.licensing.relays_allowed", return_value=count)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _mint(self, **overrides):
        resp = self.api.post("/api/v1/agent-profiles/enroll-config/",
                             {"overrides": overrides}, format="json")
        self.assertEqual(resp.status_code, 201, resp.content)
        return resp.json()

    def test_no_relay_means_the_dashboard(self):
        self.assertIsNone(enroll_relay())
        self.assertContains(self.client.get("/"), f'"{DASHBOARD}"')

    def test_a_linked_relay_is_the_default_beside_the_dashboard(self):
        self._allow(3)
        relay = remote()
        self.assertEqual(enroll_relay(), relay)
        self.assertEqual(self.api.get("/api/v1/relays/").json()["enroll_relay"],
                         str(relay.id))

    def test_a_relay_that_never_linked_is_not_offered(self):
        self._allow(3)
        remote(connected=False, last_seen_at=None)
        self.assertIsNone(enroll_relay())
        self.assertIsNone(self.api.get("/api/v1/relays/").json()["enroll_relay"])

    def test_a_linked_relay_wins_over_an_earlier_one_that_is_down(self):
        self._allow(4)
        remote("down", priority=1, connected=False)
        up = remote("up", priority=50)
        self.assertEqual(enroll_relay(), up)

    def test_a_relay_past_the_limit_is_not_offered(self):
        self._allow(1)  # the built-in relay holds the one place
        remote()
        self.assertIsNone(enroll_relay())

    def test_the_settings_page_names_the_relay(self):
        direct(False)
        remote()
        html = self.client.get("/").content.decode()
        self.assertIn('type="application/json">"https://edge.example.com"</script>', html)
        self.assertIn('href="https://edge.example.com/agent/download/windows-amd64/"', html)

    def test_with_direct_connections_off_a_config_never_names_the_dashboard(self):
        """The dashboard would refuse the agent, whatever the caller left out."""
        direct(False)
        remote()
        self.assertEqual(self._mint(mode="monitor")["server_url"],
                         "https://edge.example.com")

    def test_the_dashboard_can_still_be_picked(self):
        self._allow(3)
        remote()
        self.assertEqual(self._mint(primary_relay="")["server_url"], DASHBOARD)
