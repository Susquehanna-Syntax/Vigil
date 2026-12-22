"""dx.2a: the groundwork for live Docker sessions.

The docker socket itself comes later (dx.2b); what is fixed here is the kind,
the per-operation signature the agent checks, and the endpoint that tells the
Containers page whether to try the socket at all.
"""

import base64
import json
import time
from types import SimpleNamespace

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from nacl.signing import VerifyKey
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host
from vigil.signing import agent_fingerprint, get_public_key_b64

from ..models import RemoteSession
from ..tickets import KINDS, OP_TTL_SECONDS, sign_docker_op, verify_docker_op

TOKEN = "d" * 64
SID = "11111111-2222-3333-4444-555555555555"


def _session():
    return SimpleNamespace(id=SID, host=SimpleNamespace(token_fingerprint=agent_fingerprint(TOKEN)))


class DockerKindTests(TestCase):
    def test_docker_is_a_session_kind_and_a_ticket_kind(self):
        self.assertIn("docker", RemoteSession.Kind.values)
        self.assertIn("docker", KINDS)


class SignDockerOpTests(TestCase):
    """The bytes are fixed by agent/vigil_agent/docker_live.py:auth_payload and
    docs/wire-protocol.md "Live docker sessions"; written out literally here so
    a change on either side fails a test instead of every live action."""

    def test_the_signature_covers_exactly_the_documented_bytes(self):
        args = {"container_name": "web"}
        auth = sign_docker_op(_session(), "restart", args)
        self.assertEqual(set(auth), {"ts", "nonce", "sig"})
        self.assertIsInstance(auth["ts"], int)
        self.assertRegex(auth["nonce"], r"^[0-9a-f]{32}\Z")
        expected = json.dumps({"sid": SID, "agent": agent_fingerprint(TOKEN), "op": "restart",
                               "args": args, "ts": auth["ts"], "nonce": auth["nonce"], "v": 1},
                              sort_keys=True).encode()
        VerifyKey(base64.b64decode(get_public_key_b64())).verify(
            expected, base64.b64decode(auth["sig"]))

    def test_each_signature_has_a_fresh_nonce(self):
        a = sign_docker_op(_session(), "stop", {"container_name": "web"})
        b = sign_docker_op(_session(), "stop", {"container_name": "web"})
        self.assertNotEqual(a["nonce"], b["nonce"])

    def test_the_reference_verifier_accepts_it_for_the_right_agent_only(self):
        args = {"kind": "container", "ref": "web"}
        auth = sign_docker_op(_session(), "reveal_env", args)
        verify_docker_op(auth, SID, TOKEN, "reveal_env", args)
        with self.assertRaises(ValueError):
            verify_docker_op(auth, SID, "e" * 64, "reveal_env", args)
        with self.assertRaises(ValueError):
            verify_docker_op(auth, SID, TOKEN, "reveal_env", {"kind": "container", "ref": "db"})
        with self.assertRaises(ValueError):
            verify_docker_op(auth, SID, TOKEN, "remove", args)
        with self.assertRaises(ValueError):
            verify_docker_op(auth, "99999999-2222-3333-4444-555555555555", TOKEN, "reveal_env", args)

    def test_a_stale_signature_is_refused(self):
        args = {"container_name": "web"}
        auth = sign_docker_op(_session(), "kill", args)
        with self.assertRaises(ValueError):
            verify_docker_op(auth, SID, TOKEN, "kill", args, now=time.time() + OP_TTL_SECONDS + 5)

    def test_a_non_integer_timestamp_is_refused(self):
        args = {"container_name": "web"}
        auth = {**sign_docker_op(_session(), "kill", args), "ts": True}
        with self.assertRaises(TypeError):
            verify_docker_op(auth, SID, TOKEN, "kill", args)


def _user(name, role):
    user = get_user_model().objects.create_user(username=name, password="pw")
    UserProfile.objects.create(user=user, role=role)
    return user


@override_settings(VIGIL_SESSION_BUS="memory")
class SessionCreateRefusesDockerTests(TestCase):
    def test_the_create_endpoint_never_opens_a_docker_session(self):
        host = Host.objects.create(hostname="d1", agent_token=TOKEN, status=Host.Status.ONLINE,
                                   mode=Host.Mode.MANAGED, agent_allow_remote_shell=True,
                                   agent_features=["docker_live"])
        client = APIClient()
        client.force_authenticate(_user("root", Role.ADMIN))
        resp = client.post("/api/v1/sessions/", {"host": str(host.id), "kind": "docker"},
                           format="json")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertFalse(RemoteSession.objects.exists())


class DockerLiveEndpointTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.client.force_authenticate(_user("root", Role.ADMIN))

    def _host(self, **kw):
        base = {"hostname": "d1", "agent_token": TOKEN, "status": Host.Status.ONLINE,
                "agent_features": ["docker_live"]}
        base.update(kw)
        return Host.objects.create(**base)

    def get(self, host):
        return self.client.get(f"/api/v1/hosts/{host.id}/docker/live/")

    def test_an_online_host_with_the_feature_is_live(self):
        resp = self.get(self._host())
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json(), {"live": True, "reason": "", "can_change": True})

    def test_an_offline_host_is_not(self):
        self.assertEqual(self.get(self._host(status=Host.Status.OFFLINE)).json(),
                         {"live": False, "reason": "offline", "can_change": True})

    def test_an_agent_without_the_feature_is_not(self):
        self.assertEqual(self.get(self._host(agent_features=["signed_v2"])).json(),
                         {"live": False, "reason": "agent_unsupported", "can_change": True})
        self.assertEqual(self.get(self._host(hostname="d2", agent_token="f" * 64, agent_features=[])).json(),
                         {"live": False, "reason": "agent_unsupported", "can_change": True})

    def test_a_viewer_is_told_they_may_not_change_anything(self):
        self.client.force_authenticate(_user("val", Role.VIEWER))
        self.assertIs(self.get(self._host()).json()["can_change"], False)

    def test_anonymous_callers_are_refused(self):
        host = self._host()
        self.assertIn(APIClient().get(f"/api/v1/hosts/{host.id}/docker/live/").status_code,
                      (401, 403))
