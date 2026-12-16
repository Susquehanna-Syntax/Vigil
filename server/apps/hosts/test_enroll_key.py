"""Registration against a reusable enrollment key (issue #99).

The key is the credential a fleet installs with: many hosts, one key, one
approval decision (or none at all when auto_approve). Without a key, or
against a server that ignores the field, registration behaves exactly as
before: a PENDING host in the queue.
"""

import hashlib
from unittest import mock

from django.test import TestCase
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.agentprofiles.models import EnrollmentKey


def _hash(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def make_key(token: str, **over):
    defaults = {"name": "lab", "auto_approve": False, "max_uses": None,
                "expires_at": None, "revoked_at": None, "site_id": None}
    defaults.update(over)
    return EnrollmentKey.objects.create(token_hash=_hash(token), **defaults)


class RegisterWithEnrollKeyTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.n = 0

    def _token(self):
        self.n += 1
        return f"tok-{self.n:04d}-" + "x" * 24

    def _register(self, token=None, enroll_key=""):
        return self.client.post("/api/v1/register", {
            "agent_token": token or self._token(),
            "hostname": "host-1",
            "enroll_key": enroll_key,
        }, format="json")

    def test_a_valid_key_lands_the_host_in_the_queue(self):
        from apps.hosts.models import Host

        token = "k" * 43
        key = make_key(token)
        resp = self._register(enroll_key=token)
        self.assertEqual(resp.status_code, 201, resp.content)
        host = Host.objects.get()
        self.assertEqual(host.status, Host.Status.PENDING)
        self.assertEqual(resp.json()["status"], Host.Status.PENDING)
        key.refresh_from_db()
        self.assertEqual(key.uses, 1)

    def test_auto_approve_skips_the_queue(self):
        from apps.hosts.models import Host

        token = "a" * 43
        make_key(token, auto_approve=True)
        resp = self._register(enroll_key=token)
        self.assertEqual(resp.status_code, 201, resp.content)
        self.assertEqual(Host.objects.get().status, Host.Status.ONLINE)

    def test_the_key_never_becomes_the_agent_token(self):
        from apps.hosts.models import Host, hash_agent_token

        key_token = "b" * 43
        make_key(key_token)
        agent_token = self._token()
        resp = self._register(token=agent_token, enroll_key=key_token)
        self.assertEqual(resp.status_code, 201, resp.content)
        host = Host.objects.get()
        self.assertEqual(host.agent_token, hash_agent_token(agent_token))
        self.assertNotEqual(host.agent_token, hash_agent_token(key_token))

    def test_an_invalid_key_is_403_and_creates_no_host(self):
        from apps.hosts.models import Host

        make_key("c" * 43)
        resp = self._register(enroll_key="wrong" + "c" * 38)
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["error"], "enrollment key is not valid")
        self.assertEqual(Host.objects.count(), 0)

    def test_a_revoked_key_is_403(self):
        from apps.hosts.models import Host

        token = "d" * 43
        make_key(token, revoked_at=now())
        resp = self._register(enroll_key=token)
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(Host.objects.count(), 0)

    def test_max_uses_is_enforced(self):
        from apps.hosts.models import Host

        token = "e" * 43
        make_key(token, max_uses=2)
        first = self._register(enroll_key=token)
        second = self._register(enroll_key=token)
        third = self._register(enroll_key=token)
        self.assertEqual(first.status_code, 201)
        self.assertEqual(second.status_code, 201)
        self.assertEqual(third.status_code, 403)
        self.assertEqual(Host.objects.count(), 2)

    def test_an_expired_key_is_403(self):
        from apps.hosts.models import Host

        token = "f" * 43
        make_key(token, expires_at=now())
        resp = self._register(enroll_key=token)
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(Host.objects.count(), 0)

    def test_registration_without_a_key_is_unchanged(self):
        from apps.hosts.models import Host

        resp = self._register()
        self.assertEqual(resp.status_code, 201, resp.content)
        host = Host.objects.get()
        self.assertEqual(host.status, Host.Status.PENDING)
        self.assertEqual(EnrollmentKey.objects.count(), 0)

    def test_site_id_never_moves_the_host_without_the_sites_feature(self):
        import uuid

        from apps.hosts.models import Host

        token = "1" * 43
        make_key(token, site_id=uuid.uuid4())
        with mock.patch("vigil.licensing.has_feature", return_value=False):
            resp = self._register(enroll_key=token)
        self.assertEqual(resp.status_code, 201, resp.content)
        from vigil import scoping
        self.assertIsNone(scoping.row_site_id(Host.objects.get()))

    def test_an_enrolled_host_registers_again_after_the_key_is_revoked(self):
        # The agent registers on every start with whatever agent.yml holds.
        # Ending a key stops new hosts; it must not turn away its old ones.
        token, agent_token = "2" * 43, self._token()
        key = make_key(token)
        first = self._register(token=agent_token, enroll_key=token)
        self.assertEqual(first.status_code, 201, first.content)
        EnrollmentKey.objects.filter(pk=key.pk).update(revoked_at=now())
        again = self._register(token=agent_token, enroll_key=token)
        self.assertEqual(again.status_code, 200, again.content)
        self.assertEqual(again.json()["id"], first.json()["id"])

    def test_a_key_never_hands_over_an_approved_hosts_record(self):
        # machine_id is whatever the caller says it is. Moving an approved
        # host's record onto new credentials stays a person's decision.
        from apps.hosts.models import Host, hash_agent_token

        token, old = "3" * 43, self._token()
        make_key(token, auto_approve=True)
        approved = Host.objects.create(
            hostname="db-1", agent_token=old, machine_id="m-1",
            status=Host.Status.ONLINE)
        resp = self.client.post("/api/v1/register", {
            "agent_token": self._token(), "hostname": "db-1",
            "machine_id": "m-1", "enroll_key": token}, format="json")
        self.assertEqual(resp.status_code, 201, resp.content)
        self.assertEqual(resp.json()["status"], Host.Status.PENDING)
        approved.refresh_from_db()
        self.assertEqual(approved.agent_token, hash_agent_token(old))
        self.assertEqual(Host.objects.count(), 2)
