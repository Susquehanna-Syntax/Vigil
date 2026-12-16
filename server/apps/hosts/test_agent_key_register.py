"""Per-agent Ed25519 key storage: register and check-in (issue #66, phase 66.1).

Nothing enforces a signature yet — this pins what the server *stores*, and the
one-shot rule that lets an agent enrolled before keys existed get its first one
over an ordinary check-in. Once a key is on file, only 66.6's signed rotation
may change it: an unauthenticated register or check-in must never swap it.

The id is checked against the agent's own derivation because the two sides
compute it independently over the same bytes (``agentkey.key_id`` and
``models.agent_key_id``); a disagreement would make every future signature
unverifiable.
"""
import base64
import hashlib

from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from apps.hosts.models import Host, agent_key_id


def _pubkey() -> tuple[str, str]:
    """A well-formed public key and its id, without pulling nacl into the
    server's test suite: the shape is all the storage rule cares about."""
    raw = hashlib.sha256(b"agent-key").digest()
    return base64.b64encode(raw).decode(), hashlib.sha256(raw).hexdigest()[:16]


TOKEN = "tok-" + "a" * 32


class RegisterStoresAKeyTests(TestCase):
    def setUp(self):
        self.client = APIClient()

    def _register(self, token=TOKEN, **extra):
        return self.client.post("/api/v1/register",
                                {"agent_token": token, "hostname": "web-01", **extra},
                                format="json")

    def test_a_new_host_stores_the_key_and_its_id(self):
        pubkey, key_id = _pubkey()
        resp = self._register(public_key=pubkey, key_id=key_id)
        self.assertEqual(resp.status_code, 201, resp.content)
        host = Host.objects.by_token(TOKEN).get()
        self.assertEqual(host.agent_pubkey, pubkey)
        self.assertEqual(host.agent_key_id, key_id)
        self.assertIsNotNone(host.agent_key_registered_at)
        # A key enrolled at registration closes the check-in window behind it.
        self.assertFalse(host.agent_key_enrol_open)

    def test_the_stored_id_is_the_ones_the_agent_derives(self):
        pubkey, _ = _pubkey()
        self._register(public_key=pubkey)
        host = Host.objects.by_token(TOKEN).get()
        self.assertEqual(host.agent_key_id, agent_key_id(pubkey))
        self.assertEqual(len(host.agent_key_id), 16)

    def test_a_new_host_with_no_key_stores_none_and_leaves_enrolment_open(self):
        self.assertEqual(self._register().status_code, 201)
        host = Host.objects.by_token(TOKEN).get()
        self.assertEqual(host.agent_pubkey, "")
        self.assertEqual(host.agent_key_id, "")
        self.assertIsNone(host.agent_key_registered_at)
        self.assertTrue(host.agent_key_enrol_open)

    def test_a_malformed_public_key_stores_nothing(self):
        resp = self._register(public_key="not-base64!!")
        self.assertEqual(resp.status_code, 201, resp.content)
        host = Host.objects.by_token(TOKEN).get()
        self.assertEqual(host.agent_pubkey, "")
        self.assertTrue(host.agent_key_enrol_open)

    def test_an_existing_host_without_a_key_stores_nothing_on_register(self):
        """Spec item 4: register never enrolls a first key. That is check-in's
        job, so an admin sees exactly one way in for a machine that predates
        its own key."""
        self._register()
        pubkey, key_id = _pubkey()
        resp = self._register(public_key=pubkey, key_id=key_id)
        self.assertEqual(resp.status_code, 200, resp.content)
        host = Host.objects.by_token(TOKEN).get()
        self.assertEqual(host.agent_pubkey, "")
        self.assertEqual(host.agent_key_id, "")

    def test_an_existing_host_with_the_same_key_is_unchanged(self):
        pubkey, key_id = _pubkey()
        self._register(public_key=pubkey)
        resp = self._register(public_key=pubkey, key_id=key_id)
        self.assertEqual(resp.status_code, 200, resp.content)
        host = Host.objects.by_token(TOKEN).get()
        self.assertEqual(host.agent_pubkey, pubkey)

    def test_an_existing_host_with_a_different_key_gets_409(self):
        stored, _ = _pubkey()
        self._register(public_key=stored)
        other = base64.b64encode(hashlib.sha256(b"someone-elses-key").digest()).decode()
        resp = self._register(public_key=other)
        self.assertEqual(resp.status_code, 409, resp.content)
        self.assertEqual(
            resp.json()["error"],
            "agent key already registered; rotate with a signed request")
        host = Host.objects.by_token(TOKEN).get()
        self.assertEqual(host.agent_pubkey, stored)
        self.assertEqual(host.agent_key_id, agent_key_id(stored))

    def test_the_refused_register_leaves_the_machine_id_alone_too(self):
        """The 409 answers before any field is written: a request that cannot
        be honoured changes nothing, not even the metadata beside its key."""
        stored, _ = _pubkey()
        self._register(public_key=stored, machine_id="mid-1")
        other = base64.b64encode(hashlib.sha256(b"rotated").digest()).decode()
        self._register(public_key=other, machine_id="mid-2")
        host = Host.objects.by_token(TOKEN).get()
        self.assertEqual(host.machine_id, "mid-1")
        self.assertEqual(host.agent_pubkey, stored)


class CheckinEnrolsAKeyOnceTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.host = Host.objects.create(hostname="web-01", agent_token=TOKEN,
                                        status=Host.Status.ONLINE)
        self.raw = self.host.raw_agent_token

    def _checkin(self, **body):
        return self.client.post("/api/v1/checkin", {"hostname": "web-01", **body},
                                format="json",
                                HTTP_AUTHORIZATION=f"Bearer {self.raw}")

    def test_a_host_with_an_open_window_enrols_its_first_key(self):
        pubkey, key_id = _pubkey()
        self.assertTrue(self.host.agent_key_enrol_open)
        resp = self._checkin(public_key=pubkey, key_id=key_id)
        self.assertEqual(resp.status_code, 200, resp.content)
        self.host.refresh_from_db()
        self.assertEqual(self.host.agent_pubkey, pubkey)
        self.assertEqual(self.host.agent_key_id, key_id)
        self.assertIsNotNone(self.host.agent_key_registered_at)
        self.assertFalse(self.host.agent_key_enrol_open)

    def test_a_second_check_in_with_another_key_is_ignored(self):
        first, _ = _pubkey()
        self._checkin(public_key=first)
        self.host.refresh_from_db()
        other = base64.b64encode(hashlib.sha256(b"second").digest()).decode()
        resp = self._checkin(public_key=other)
        self.assertEqual(resp.status_code, 200, resp.content)
        self.host.refresh_from_db()
        self.assertEqual(self.host.agent_pubkey, first)
        self.assertEqual(self.host.agent_key_id, agent_key_id(first))
        self.assertFalse(self.host.agent_key_enrol_open)

    def test_a_closed_window_stores_nothing_even_with_no_key_on_file(self):
        """An admin who closed enrolment (66.6's revoke) must not be reopened by
        the next check-in from an agent that happens to carry a key."""
        self.host.agent_key_enrol_open = False
        self.host.save(update_fields=["agent_key_enrol_open"])
        pubkey, _ = _pubkey()
        self._checkin(public_key=pubkey)
        self.host.refresh_from_db()
        self.assertEqual(self.host.agent_pubkey, "")
        self.assertEqual(self.host.agent_key_id, "")

    def test_the_check_in_still_works_without_a_key_at_all(self):
        """An agent too old to have one: nothing is stored and nothing breaks."""
        resp = self._checkin()
        self.assertEqual(resp.status_code, 200, resp.content)
        self.host.refresh_from_db()
        self.assertEqual(self.host.agent_pubkey, "")
        self.assertTrue(self.host.agent_key_enrol_open)

    def test_a_malformed_key_on_check_in_is_ignored(self):
        resp = self._checkin(public_key="https://example.com", key_id="zz")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.host.refresh_from_db()
        self.assertEqual(self.host.agent_pubkey, "")

    def test_a_matching_key_id_changes_nothing_when_a_key_is_on_file(self):
        pubkey, key_id = _pubkey()
        self.host.agent_pubkey = pubkey
        self.host.agent_key_id = key_id
        self.host.agent_key_enrol_open = False
        self.host.save()
        registered_at = self.host.agent_key_registered_at
        resp = self._checkin(public_key=pubkey, key_id=key_id)
        self.assertEqual(resp.status_code, 200, resp.content)
        self.host.refresh_from_db()
        self.assertEqual(self.host.agent_key_id, key_id)
        self.assertEqual(self.host.agent_key_registered_at, registered_at)

    def test_a_mismatched_key_id_records_nothing_in_this_phase(self):
        pubkey, _ = _pubkey()
        self.host.agent_pubkey = pubkey
        self.host.agent_key_id = agent_key_id(pubkey)
        self.host.agent_key_enrol_open = False
        self.host.save()
        resp = self._checkin(public_key=pubkey, key_id="0123456789abcdef")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.host.refresh_from_db()
        self.assertEqual(self.host.agent_key_id, agent_key_id(pubkey))


class KeyFieldsAreNotExposedTests(TestCase):
    def test_the_public_key_is_never_in_an_api_response(self):
        """The raw key buys an admin nothing: the id says whether a signature
        came from the key they enrolled, and 66.7's drawer needs no bytes."""
        pubkey, key_id = _pubkey()
        host = Host.objects.create(hostname="web-01", agent_token=TOKEN,
                                   status=Host.Status.ONLINE, agent_pubkey=pubkey,
                                   agent_key_id=key_id,
                                   agent_key_registered_at=timezone.now())
        for body in (self._admin_get(f"/api/v1/hosts/{host.id}/"),
                     self._admin_get("/api/v1/hosts/")[0],
                     self._agent_checkin(host)):
            self.assertNotIn("agent_pubkey", body)

    def test_the_id_and_arrival_time_are_readable_by_an_admin(self):
        pubkey, key_id = _pubkey()
        host = Host.objects.create(hostname="web-01", agent_token=TOKEN,
                                   status=Host.Status.ONLINE, agent_pubkey=pubkey,
                                   agent_key_id=key_id,
                                   agent_key_registered_at=timezone.now())
        body = self._admin_get(f"/api/v1/hosts/{host.id}/")
        self.assertEqual(body["agent_key_id"], key_id)
        self.assertIsNotNone(body["agent_key_registered_at"])

    def _admin_get(self, path: str) -> dict:
        from django.contrib.auth import get_user_model

        from apps.accounts.models import Role, UserProfile

        if not hasattr(self, "_api"):
            admin = get_user_model().objects.create_user("keyadmin", password="x")
            UserProfile.objects.create(user=admin, role=Role.ADMIN)
            self._api = APIClient()
            self._api.force_authenticate(admin)
        return self._api.get(path).json()

    def _agent_checkin(self, host) -> dict:
        resp = self.client.post("/api/v1/checkin", {"hostname": host.hostname},
                                format="json",
                                HTTP_AUTHORIZATION=f"Bearer {host.raw_agent_token}")
        self.assertEqual(resp.status_code, 200, resp.content)
        return resp.json()
