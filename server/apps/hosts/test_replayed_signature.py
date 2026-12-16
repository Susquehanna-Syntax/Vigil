"""A signed check-in a relay held for longer than the signature window (#86).

The agent signed it when it sent it, so on replay the time is old by design. The
age alone must not lose the host's readings; everything else the signature proves
still applies, and only a replayed check-in gets the exception.
"""

import json
import secrets
import time

from apps.hosts import agent_signature as sig
from apps.hosts.test_agent_signature import TOKEN, _Signed
from apps.metrics.models import MetricPoint
from apps.relays.models import Relay
from apps.relays.trust import link_token

CHECKIN = "/api/v1/checkin"
READING = json.dumps({"hostname": "sig-01", "metrics": [
    {"category": "cpu", "metric": "usage", "value": 7.5}]}).encode()
HOUR = 3600


class ReplayedSignatureTests(_Signed):
    def setUp(self):
        super().setUp()
        Relay.objects.filter(kind=Relay.Kind.BUILTIN).update(enabled=False)
        self.relay = Relay.objects.create(name="edge", url="https://edge.example.com",
                                          kind=Relay.Kind.REMOTE, enabled=True)

    def _relayed(self, age, *, path=CHECKIN, sent=READING, signed=READING, nonce=None,
                 **extra):
        header = self.header(path=path, body=signed, ts=str(int(time.time()) - age),
                             nonce=nonce)
        return self.client.post(
            path, data=sent, content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {TOKEN}", HTTP_VIGIL_AGENT_SIGNATURE=header,
            HTTP_X_VIGIL_LINK=link_token(), HTTP_X_VIGIL_RELAY=str(self.relay.id),
            HTTP_X_VIGIL_AGENT_IP="198.51.100.9", **extra)

    def test_an_old_replayed_checkin_keeps_its_readings(self):
        resp = self._relayed(HOUR, HTTP_X_VIGIL_REPLAYED="1")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(MetricPoint.objects.filter(host=self.host).count(), 1)

    def test_an_old_checkin_that_is_not_a_replay_is_refused(self):
        self.assertRefused(self._relayed(HOUR), sig.REASON_WINDOW)

    def test_a_replay_still_needs_a_good_signature_and_a_fresh_nonce(self):
        self.assertRefused(
            self._relayed(HOUR, signed=b"{}", HTTP_X_VIGIL_REPLAYED="1"), sig.REASON_BAD_SIG)
        nonce = secrets.token_hex(16)
        self._relayed(HOUR, nonce=nonce, HTTP_X_VIGIL_REPLAYED="1")
        self.assertRefused(
            self._relayed(HOUR, nonce=nonce, HTTP_X_VIGIL_REPLAYED="1"), sig.REASON_REPLAY)

    def test_a_replay_from_the_future_is_refused(self):
        self.assertRefused(self._relayed(-HOUR, HTTP_X_VIGIL_REPLAYED="1"), sig.REASON_WINDOW)

    def test_no_other_endpoint_takes_an_old_signature(self):
        body = b'{"task_id": "5b8f1c93-6d2e-4a77-9c1b-0e2f4a6d8b21", "state": "completed"}'
        self.assertRefused(
            self._relayed(HOUR, path="/api/v1/tasks/result/", sent=body, signed=body,
                          HTTP_X_VIGIL_REPLAYED="1"), sig.REASON_WINDOW)
