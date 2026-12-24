"""A check-in writes what the agent reported and nothing else: what an operator
changes while it is being handled stays changed."""
import base64
from unittest.mock import patch

from django.test import TestCase
from rest_framework.test import APIClient

from apps.hosts import agent_keys
from apps.hosts.agent_harness import HarnessAgent
from apps.hosts.models import Host, hash_agent_token
from apps.hosts.views import agent as agent_views

TOKEN = "lost-update-token-0123456789"


class CheckinKeepsConcurrentChangesTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {TOKEN}")
        self.host = Host.objects.create(hostname="web-1", agent_token=TOKEN,
                                        status=Host.Status.PENDING)

    def _checkin(self, during, **body):
        """A check-in, with *during* run after the request has read the host."""
        real = agent_views.is_valid_hostname

        def read_then(*args, **kwargs):
            during()
            return real(*args, **kwargs)

        with patch.object(agent_views, "is_valid_hostname", side_effect=read_then):
            return self.client.post(
                "/api/v1/checkin", {"hostname": "web-1", "mode": "managed", **body}, format="json")

    def _set(self, **fields):
        return lambda: Host.objects.filter(pk=self.host.pk).update(**fields)

    def test_an_approval_made_during_a_checkin_stands(self):
        response = self._checkin(self._set(status=Host.Status.ONLINE))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "ok")
        self.host.refresh_from_db()
        self.assertEqual(self.host.status, Host.Status.ONLINE)
        self.assertEqual(self.host.mode, "managed")
        self.assertIsNotNone(self.host.last_checkin)

    def test_a_rejection_made_during_a_checkin_stands(self):
        response = self._checkin(self._set(status=Host.Status.REJECTED))
        self.assertEqual(response.status_code, 403)
        self.host.refresh_from_db()
        self.assertEqual(self.host.status, Host.Status.REJECTED)

    def test_a_tag_added_during_a_checkin_stays(self):
        self._checkin(self._set(status=Host.Status.ONLINE, tags=["prod"]), tags=["rack-4"],
                      inventory={"os_family": "debian"})
        self.host.refresh_from_db()
        for tag in ("prod", "agent:rack-4", "os_family:debian"):
            self.assertIn(tag, self.host.tags)

    def test_a_field_the_agent_does_not_report_is_left_alone(self):
        self._checkin(self._set(machine_id="set-meanwhile"))
        self.host.refresh_from_db()
        self.assertEqual(self.host.machine_id, "set-meanwhile")

    def test_a_host_deleted_during_a_checkin_does_not_come_back(self):
        response = self._checkin(lambda: Host.objects.filter(pk=self.host.pk).delete())
        self.assertEqual(response.status_code, 200)
        self.assertFalse(Host.objects.filter(hostname="web-1").exists())

    def test_a_token_replaced_during_a_checkin_ends_it(self):
        response = self._checkin(self._set(agent_token=hash_agent_token("a-new-token-0123456789"),
                                           status=Host.Status.ONLINE))
        self.assertEqual(response.status_code, 401)
        self.host.refresh_from_db()
        self.assertIsNone(self.host.last_checkin)

    def test_a_key_enrolled_during_a_checkin_is_not_swapped(self):
        first, second = (base64.b64encode(bytes([n]) * 32).decode() for n in (1, 2))
        self._checkin(self._set(agent_pubkey=first, agent_key_enrol_open=False), public_key=second)
        self.host.refresh_from_db()
        self.assertEqual(self.host.agent_pubkey, first)
        self.assertFalse(self.host.agent_key_enrol_open)

    def test_a_key_revoked_during_a_checkin_stays_revoked(self):
        agent = HarnessAgent(self, token="tok-" + "k" * 32, machine_id="")
        agent.register()
        host = Host.objects.by_token(agent.token).get()
        Host.objects.filter(pk=host.pk).update(status=Host.Status.ONLINE)
        real = agent_views.is_valid_hostname

        def read_then(*args, **kwargs):
            agent_keys.revoke(host.pk)
            return real(*args, **kwargs)

        with patch.object(agent_views, "is_valid_hostname", side_effect=read_then):
            answer = agent.checkin().json()
        host.refresh_from_db()
        self.assertEqual((answer["status"], host.status), ("pending", Host.Status.PENDING))
        self.assertEqual((host.agent_pubkey, host.agent_key_enrol_open), ("", False))
