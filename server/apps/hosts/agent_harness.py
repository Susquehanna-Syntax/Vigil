"""Tests only: an agent that signs like the real one, over Django's test client.

It runs the agent's own key code (``agent/vigil_agent/agentkey.py``), so a test
that passes here has both halves agreeing, not one half agreeing with a copy.
"""

import json
import sys
import tempfile
from pathlib import Path

from django.test import Client
from nacl.signing import VerifyKey

from vigil.signing import get_signing_key

_AGENT = str(Path(__file__).resolve().parents[3] / "agent")
if _AGENT not in sys.path:
    sys.path.append(_AGENT)

from vigil_agent import agentkey  # noqa: E402

FEATURES = ["signed_v2", "agent_key"]


class HarnessAgent:
    def __init__(self, test, token="tok-" + "h" * 32, hostname="web-01", machine_id="mid-1",
                 features=FEATURES):
        tmp = tempfile.TemporaryDirectory()
        test.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.token, self.hostname = token, hostname
        self.machine_id, self.features = machine_id, features
        self.http = Client()
        self.restart()

    def restart(self):
        """What a new process knows: only what is on disk."""
        self.keys = agentkey.Identity(self.dir)

    @property
    def fingerprint(self):
        import hashlib
        return hashlib.sha256(self.token.encode()).hexdigest()

    @property
    def kid(self):
        return agentkey.key_id(bytes(self.keys.signing_key().verify_key))

    @property
    def sends_token(self):
        return not self.keys.is_confirmed(self.keys.signing_key())

    def headers(self, method, path, body=b"", *, sign=True, token=None):
        """The headers the agent's client would send; the flags break them."""
        token = self.sends_token if token is None else token
        out = ({"HTTP_AUTHORIZATION": f"Bearer {self.token}"} if token
               else {"HTTP_VIGIL_AGENT_ID": self.fingerprint})
        if sign:
            out["HTTP_VIGIL_AGENT_SIGNATURE"] = agentkey.sign_request(
                self.keys.signing_key(), method, path, body)
        return out

    def post(self, path, payload, **flags):
        body = json.dumps(payload).encode()
        return self.http.post(path, data=body, content_type="application/json",
                              **self.headers("POST", path, body, **flags))

    def body(self, **extra):
        key = self.keys.signing_key()
        offer = self.keys.next_key_offer(self.token)
        return {"hostname": self.hostname, "mode": "managed", "machine_id": self.machine_id,
                "features": self.features, "public_key": agentkey.public_b64(key),
                **({"next_key": offer} if offer else {}), **extra}

    def register(self, **flags):
        return self.post("/api/v1/register",
                         {**self.body(), "agent_token": self.token}, **flags)

    def checkin(self, *, answer_lost=False, sign=True, token=None, **extra):
        """One check-in, acted on the way the agent's main loop does."""
        resp = self.post("/api/v1/checkin", self.body(**extra), sign=sign, token=token)
        if answer_lost:
            return resp
        if resp.status_code == 401:
            self.keys.refused()
        elif resp.status_code == 200:
            self.learn(resp.json())
        return resp

    def learn(self, answer):
        self.keys.learn(answer, self.token,
                        VerifyKey(bytes(get_signing_key().verify_key)))
