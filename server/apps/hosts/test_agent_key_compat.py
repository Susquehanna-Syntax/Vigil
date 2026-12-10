"""New agent key fields must not break an old agent (issue #66, phase 66.1).

The agent's payload and the server's schema move together, so a mismatch is
either a 400 for whichever side upgraded first or a field nobody reads. The
views read ``request.data`` directly and ignore unknown keys; these pins keep it
that way in both directions: an old agent with no key still registers and checks
in, and the register and check-in body parsers accept the new optional keys
without requiring them.
"""
import base64
import hashlib

from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.api_schema import (
    HostsCheckinBodySerializer,
    HostsRegisterSerializer,
)
from apps.hosts.models import Host, agent_key_id

TOKEN = "tok-" + "b" * 32


def _pubkey() -> str:
    return base64.b64encode(hashlib.sha256(b"agent-key").digest()).decode()


class OldAgentTests(TestCase):
    def test_an_agent_sending_no_key_still_registers_and_checks_in(self):
        raw = "tok-" + "b" * 32
        resp = self.client.post("/api/v1/register",
                                {"agent_token": raw, "hostname": "old-01"},
                                format="json")
        self.assertEqual(resp.status_code, 201, resp.content)
        host = Host.objects.by_token(raw).get()
        checkin = self.client.post("/api/v1/checkin", {"hostname": "old-01", "metrics": []},
                                   format="json",
                                   HTTP_AUTHORIZATION=f"Bearer {raw}")
        self.assertEqual(checkin.status_code, 200, checkin.content)
        host.refresh_from_db()
        self.assertEqual(host.agent_pubkey, "")
        self.assertEqual(host.agent_key_id, "")

    def test_the_host_read_shape_still_matches_its_serializer(self):
        """The dashboard reads hosts through HostsHostSerializer; a field added
        to the response without its documentation is a broken schema page."""
        from apps.hosts.api_schema import HostsHostSerializer
        from vigil.schema_check import shape_errors

        admin = get_user_model().objects.create_user("compat-admin", password="x")
        UserProfile.objects.create(user=admin, role=Role.ADMIN)
        host = Host.objects.create(hostname="c-01", agent_token=TOKEN,
                                   status=Host.Status.ONLINE)
        api = APIClient()
        api.force_authenticate(admin)
        listed = api.get("/api/v1/hosts/").json()
        self.assertEqual(shape_errors(listed, HostsHostSerializer(many=True)), [])
        detail = api.get(f"/api/v1/hosts/{host.id}/").json()
        self.assertEqual(shape_errors(detail, HostsHostSerializer), [])


class NewAgentAgainstAnyServerTests(TestCase):
    def test_the_register_body_parser_accepts_the_new_optional_keys(self):
        for body in ({"agent_token": TOKEN, "hostname": "new-01"},
                     {"agent_token": TOKEN, "hostname": "new-01",
                      "public_key": _pubkey(), "key_id": "0123456789abcdef"}):
            parsed = HostsRegisterSerializer(data=body)
            self.assertTrue(parsed.is_valid(), parsed.errors)

    def test_the_checkin_body_parser_accepts_the_new_optional_keys(self):
        body = {"hostname": "new-01", "metrics": [],
                "public_key": _pubkey(), "key_id": "0123456789abcdef"}
        parsed = HostsCheckinBodySerializer(data=body)
        self.assertTrue(parsed.is_valid(), parsed.errors)

    def test_a_key_is_never_required_by_either_parser(self):
        for serializer in (HostsRegisterSerializer, HostsCheckinBodySerializer):
            fields = serializer().fields
            for name in ("public_key", "key_id"):
                self.assertIn(name, fields, f"{serializer.__name__} has no {name}")
                self.assertFalse(fields[name].required)

    def test_a_check_in_from_a_new_agent_is_not_refused_for_its_extra_keys(self):
        host = Host.objects.create(hostname="new-01", agent_token=TOKEN,
                                   status=Host.Status.ONLINE)
        resp = self.client.post(
            "/api/v1/checkin",
            {"hostname": "new-01", "metrics": [], "public_key": _pubkey(),
             "key_id": "0123456789abcdef"},
            format="json", HTTP_AUTHORIZATION=f"Bearer {host.raw_agent_token}")
        self.assertEqual(resp.status_code, 200, resp.content)

    def test_a_check_in_sending_only_a_key_id_is_not_refused(self):
        """An agent with no key of its own has nothing to send. A lone `key_id`
        is not a credential and must not fail the check-in or store anything."""
        host = Host.objects.create(hostname="kid-only", agent_token=TOKEN,
                                   status=Host.Status.ONLINE)
        resp = self.client.post(
            "/api/v1/checkin", {"hostname": "kid-only", "key_id": "0" * 16},
            format="json", HTTP_AUTHORIZATION=f"Bearer {host.raw_agent_token}")
        self.assertEqual(resp.status_code, 200, resp.content)
        host.refresh_from_db()
        self.assertEqual(host.agent_key_id, "")
        self.assertEqual(host.agent_pubkey, "")

    def test_a_register_from_a_new_agent_is_not_refused_for_its_extra_keys(self):
        raw = "tok-" + "c" * 32
        resp = self.client.post(
            "/api/v1/register",
            {"agent_token": raw, "hostname": "new-02", "public_key": _pubkey(),
             "key_id": agent_key_id(_pubkey())},
            format="json")
        self.assertEqual(resp.status_code, 201, resp.content)

    def test_the_servers_id_wins_over_the_one_the_agent_claimed(self):
        """A register naming some other key's id must not get that id stored: it
        is always derived from the public key in the same body."""
        raw = "tok-" + "d" * 32
        resp = self.client.post(
            "/api/v1/register",
            {"agent_token": raw, "hostname": "liar-01", "public_key": _pubkey(),
             "key_id": "deadbeefdeadbeef"},
            format="json")
        self.assertEqual(resp.status_code, 201, resp.content)
        host = Host.objects.by_token(raw).get()
        self.assertEqual(host.agent_key_id, agent_key_id(_pubkey()))
