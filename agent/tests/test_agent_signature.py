"""The agent's half of the issue #66 conformance vector (phase 66.3).

``tests/fixtures/agent_sig_v1.json`` is byte-identical to the server's copy
(``server/apps/hosts/test_fixtures/``). Ed25519 is deterministic, so the agent
must reproduce the fixture's canonical string and its signature exactly — a
byte that differs is a second protocol, one the server would refuse as
`bad signature` on every request.
"""

import base64
import hashlib
import json
import re
import sys
import time
import unittest
from pathlib import Path

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# isort: split
from nacl.signing import SigningKey, VerifyKey
from vigil_agent import agentkey

FIXTURE = json.loads(
    (Path(__file__).resolve().parent / "fixtures" / "agent_sig_v1.json")
    .read_text(encoding="utf-8"))

#: The shape the server's ``apps/hosts/agent_signature.py:parse_header``
#: accepts: ``v1``, then four quoted fields, single spaces, lower-case values.
HEADER_RE = re.compile(
    r'^v1 kid="([0-9a-f]{16})" ts="(\d{1,12})" nonce="([0-9a-f]{32})"'
    r' sig="([A-Za-z0-9+/]{86}==)"$')


def _body() -> bytes:
    return base64.b64decode(FIXTURE["body_b64"])


class CanonicalStringTests(unittest.TestCase):
    def test_matches_the_fixture_to_the_byte(self):
        canonical = agentkey.canonical_bytes(
            FIXTURE["method"], FIXTURE["path"], _body(),
            FIXTURE["ts"], FIXTURE["nonce"])
        self.assertEqual(canonical.decode("utf-8"), FIXTURE["canonical"])

    def test_an_empty_body_hashes_the_empty_bytes(self):
        canonical = agentkey.canonical_bytes("GET", "/x", b"", "1", "n")
        self.assertIn(hashlib.sha256(b"").hexdigest().encode(), canonical)


class SignatureTests(unittest.TestCase):
    def test_reproduces_the_fixture_header_byte_for_byte(self):
        key = SigningKey(base64.b64decode(FIXTURE["seed_b64"]))
        value = agentkey.sign_request(
            key, FIXTURE["method"], FIXTURE["path"], _body(),
            ts=FIXTURE["ts"], nonce=FIXTURE["nonce"])
        self.assertEqual(
            value,
            agentkey.header_value(FIXTURE["kid"], FIXTURE["ts"],
                                  FIXTURE["nonce"], FIXTURE["sig_b64"]))

    def test_the_signature_verifies_against_the_fixture_public_key(self):
        key = SigningKey(base64.b64decode(FIXTURE["seed_b64"]))
        value = agentkey.sign_request(
            key, FIXTURE["method"], FIXTURE["path"], _body(),
            ts=FIXTURE["ts"], nonce=FIXTURE["nonce"])
        sig = HEADER_RE.fullmatch(value).group(4)
        VerifyKey(base64.b64decode(FIXTURE["pubkey_b64"])).verify(
            FIXTURE["canonical"].encode("utf-8"), base64.b64decode(sig))


class HeaderShapeTests(unittest.TestCase):
    """What a fresh signature guarantees on its own, not only for the vector."""

    def setUp(self):
        self.key = SigningKey.generate()

    def _fields(self, value):
        match = HEADER_RE.fullmatch(value)
        self.assertIsNotNone(match, f"header does not parse: {value!r}")
        return match.groups()

    def test_a_fresh_signature_names_this_key_and_is_fresh(self):
        before = int(time.time())
        kid, ts, _nonce, sig = self._fields(
            agentkey.sign_request(self.key, "POST", "/api/v1/checkin", b"{}"))
        self.assertEqual(kid, agentkey.key_id(bytes(self.key.verify_key)))
        self.assertGreaterEqual(int(ts), before)
        self.assertLessEqual(int(ts), int(time.time()))
        self.assertEqual(len(base64.b64decode(sig)), 64)

    def test_two_requests_do_not_reuse_a_nonce(self):
        first = self._fields(agentkey.sign_request(self.key, "GET", "/a", b""))[2]
        second = self._fields(agentkey.sign_request(self.key, "GET", "/a", b""))[2]
        self.assertNotEqual(first, second, "the server caches nonces per key: "
                                           "a reused one refuses the replay, "
                                           "and here it would be the real request")


if __name__ == "__main__":
    unittest.main()
