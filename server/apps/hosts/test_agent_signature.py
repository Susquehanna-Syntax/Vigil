"""Signed agent requests are checked against the host's registered key (#66, part 2).

One that carries a signature must verify. What a request without a usable one may
still do is VIGIL_AGENT_LEGACY_BEARER's to say (test_agent_key_lifecycle).
"""

import base64
import json
import secrets
import time
from pathlib import Path
from unittest import mock

from django.core.cache import cache
from django.test import TestCase, override_settings
from nacl.signing import SigningKey

from apps.hosts import agent_signature as sig
from apps.hosts.models import Host, agent_key_id

FIXTURE = Path(__file__).resolve().parent / "test_fixtures" / "agent_sig_v1.json"
AGENT_COPY = Path(__file__).resolve().parents[3] / "agent" / "tests" / "fixtures" / "agent_sig_v1.json"

TOKEN = "tok-" + "s" * 32
PATH = "/api/v1/tasks/result/"
BODY = json.dumps({"task_id": "5b8f1c93-6d2e-4a77-9c1b-0e2f4a6d8b21",
                   "state": "completed"}).encode()
TASK_NOT_FOUND = "Task not found"   # what the view answers once auth passed


class _Signed(TestCase):
    def setUp(self):
        cache.clear()
        self.key = SigningKey.generate()
        pub = base64.b64encode(bytes(self.key.verify_key)).decode()
        self.kid = agent_key_id(pub)
        self.host = Host.objects.create(hostname="sig-01", agent_token=TOKEN,
                                        status=Host.Status.ONLINE,
                                        agent_pubkey=pub, agent_key_id=self.kid)

    def header(self, method="POST", path=PATH, body=BODY, ts=None, nonce=None,
               key=None, kid=None):
        ts = str(int(time.time())) if ts is None else ts
        nonce = nonce or secrets.token_hex(16)
        s = sig.sign(key or self.key, method, path, body, ts, nonce)
        return sig.header_value(kid or self.kid, ts, nonce, s)

    def post(self, header=None, path=PATH, body=BODY):
        extra = {"HTTP_AUTHORIZATION": f"Bearer {TOKEN}"}
        if header is not None:
            extra["HTTP_VIGIL_AGENT_SIGNATURE"] = header
        return self.client.post(path, data=body, content_type="application/json", **extra)

    def assertPassedAuth(self, resp):
        self.assertEqual(resp.status_code, 404, resp.content)
        self.assertEqual(resp.json()["error"], TASK_NOT_FOUND)

    def assertRefused(self, resp, reason):
        self.assertEqual(resp.status_code, 401, resp.content)
        self.assertEqual(resp.json()["error"], reason)


class SignedRequestTests(_Signed):
    def test_a_valid_signature_is_accepted(self):
        self.assertPassedAuth(self.post(self.header()))

    def test_an_unsigned_request_still_passes_in_this_phase(self):
        self.assertPassedAuth(self.post())

    def test_a_query_string_is_part_of_what_is_signed(self):
        path = PATH + "?a=1&b=x%20y"
        self.assertPassedAuth(self.post(self.header(path=path), path=path))
        self.assertRefused(self.post(self.header(path=PATH + "?a=2&b=x%20y"), path=path),
                           sig.REASON_BAD_SIG)

    def test_a_signature_for_another_path_is_refused(self):
        self.assertRefused(self.post(self.header(path="/api/v1/checkin")), sig.REASON_BAD_SIG)

    def test_a_signature_for_another_method_is_refused(self):
        self.assertRefused(self.post(self.header(method="PUT")), sig.REASON_BAD_SIG)

    def test_a_changed_body_is_refused(self):
        self.assertRefused(self.post(self.header(), body=BODY.replace(b"completed", b"failed")),
                           sig.REASON_BAD_SIG)

    def test_a_timestamp_outside_the_window_is_refused(self):
        now = int(time.time())
        for skew in (301, -301):
            with self.subTest(skew=skew):
                self.assertRefused(self.post(self.header(ts=str(now + skew))), sig.REASON_WINDOW)
        self.assertPassedAuth(self.post(self.header(ts=str(now - 290))))

    def test_a_replayed_nonce_is_refused(self):
        header = self.header()
        self.assertPassedAuth(self.post(header))
        self.assertRefused(self.post(header), sig.REASON_REPLAY)

    def test_a_forged_request_does_not_use_up_a_genuine_nonce(self):
        nonce = secrets.token_hex(16)
        forged = self.header(nonce=nonce, key=SigningKey.generate())
        self.assertRefused(self.post(forged), sig.REASON_BAD_SIG)
        self.assertPassedAuth(self.post(self.header(nonce=nonce)))

    @override_settings(VIGIL_AGENT_LEGACY_BEARER="unkeyed")
    def test_an_unknown_key_id_is_refused(self):
        self.assertRefused(self.post(self.header(kid="0" * 16)), sig.REASON_UNKNOWN_KID)

    @override_settings(VIGIL_AGENT_LEGACY_BEARER="unkeyed")
    def test_another_hosts_key_is_refused(self):
        other = SigningKey.generate()
        other_kid = agent_key_id(base64.b64encode(bytes(other.verify_key)).decode())
        self.assertRefused(self.post(self.header(key=other, kid=other_kid)),
                           sig.REASON_UNKNOWN_KID)

    def test_a_signature_nothing_can_check_counts_as_none(self):
        """The host has no key on file, so only the token is left to go by."""
        Host.objects.filter(pk=self.host.pk).update(agent_pubkey="", agent_key_id="")
        self.assertPassedAuth(self.post(self.header()))
        with self.settings(VIGIL_AGENT_LEGACY_BEARER="checkin"):
            self.assertRefused(self.post(self.header()), "Signed agent request required")

    def test_a_malformed_header_is_refused(self):
        self.assertRefused(self.post("v1 garbage"), sig.REASON_MALFORMED)

    def test_the_bearer_token_is_still_required(self):
        resp = self.client.post(PATH, data=BODY, content_type="application/json",
                                HTTP_VIGIL_AGENT_SIGNATURE=self.header())
        self.assertEqual(resp.status_code, 401)

    def test_a_body_already_read_by_a_parser_is_refused_not_guessed(self):
        from django.http.request import RawPostDataException

        req = mock.Mock(META={sig.HEADER_META: self.header()}, method="POST")
        type(req).body = mock.PropertyMock(side_effect=RawPostDataException)
        req.get_full_path.return_value = PATH
        self.assertEqual(sig.verify_request(req, self.host), (False, sig.REASON_MALFORMED))


class UpgradeTests(_Signed):
    """A host from before agents had keys: its upgraded agent signs its very
    first request, with a key only the body of that check-in can introduce."""

    CHECKIN = "/api/v1/checkin"

    def setUp(self):
        super().setUp()
        self.pub, self.was = self.host.agent_pubkey, self.kid
        self.keyless()

    def keyless(self, **over):
        Host.objects.filter(pk=self.host.pk).update(**{
            "agent_pubkey": "", "agent_key_id": "", "agent_key_enrol_open": True, **over})

    def checkin(self, key=None, **body):
        raw = json.dumps({"hostname": "h", "mode": "managed", **body}).encode()
        ts, nonce = str(int(time.time())), secrets.token_hex(16)
        s = sig.sign(key or self.key, "POST", self.CHECKIN, raw, ts, nonce)
        return self.client.post(
            self.CHECKIN, data=raw, content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {TOKEN}",
            HTTP_VIGIL_AGENT_SIGNATURE=f'v1 kid="{self.was}" ts="{ts}" nonce="{nonce}" sig="{s}"')

    def stored(self):
        self.host.refresh_from_db()
        return self.host.agent_pubkey

    def test_the_first_signed_check_in_registers_the_key(self):
        resp = self.checkin(public_key=self.pub, key_id=self.was)
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(self.stored(), self.pub)
        self.assertEqual(self.checkin().status_code, 200)

    def test_a_key_the_sender_does_not_hold_is_not_registered(self):
        resp = self.checkin(key=SigningKey.generate(), public_key=self.pub)
        self.assertEqual((resp.status_code, resp.json()["error"]), (401, "bad signature"))
        self.assertEqual(self.stored(), "")

    def test_no_usable_key_in_the_body_stores_none(self):
        for body in ({}, {"public_key": "junk"}, {"public_key": 7}):
            with self.subTest(body=body):
                self.assertEqual(self.checkin(**body).status_code, 200)
                self.assertEqual(self.stored(), "")

    def test_a_closed_window_stays_closed(self):
        self.keyless(agent_key_enrol_open=False)
        self.assertEqual(self.checkin(public_key=self.pub).status_code, 200)
        self.assertEqual(self.stored(), "")


class ParseHeaderTests(TestCase):
    SIG = base64.b64encode(bytes(range(64))).decode()
    GOOD = f'v1 kid="{"a" * 16}" ts="1700000000" nonce="{"b" * 32}" sig="{SIG}"'

    def test_a_good_header_parses_in_any_order_and_case(self):
        self.assertEqual(sig.parse_header(self.GOOD)["kid"], "a" * 16)
        reordered = f'v1  SIG="{self.SIG}"\tnonce="{"b" * 32}" Kid="{"a" * 16}" ts="1700000000" '
        self.assertEqual(sig.parse_header(reordered)["sig"], self.SIG)

    def test_malformed_headers_are_refused(self):
        bad = [
            None, "", "v1", "v2" + self.GOOD[2:], "v1beta" + self.GOOD[2:],
            self.GOOD + ' kid="' + "a" * 16 + '"',            # repeated field
            self.GOOD + ' extra="1"',                          # unknown field
            self.GOOD + " junk",                               # stray text
            self.GOOD.replace('" ts=', '"ts='),                # no separator
            self.GOOD.replace('" ts=', '", ts='),              # wrong separator
            self.GOOD.replace(f' sig="{self.SIG}"', ""),       # missing field
            self.GOOD.replace("a" * 16, "A" * 16),             # kid not lower hex
            self.GOOD.replace("1700000000", "-170000000"),     # signed ts
            self.GOOD.replace("b" * 32, "b" * 31),             # short nonce
            self.GOOD.replace(self.SIG, self.SIG[:-2]),        # unpadded sig
            self.GOOD.replace(self.SIG, self.SIG.replace("+", "-")),  # base64url
            self.GOOD.replace('kid="', "kid=").replace('a" ts', "a ts", 1),  # bare value
        ]
        for value in bad:
            with self.subTest(value=value):
                self.assertIsNone(sig.parse_header(value))


class ConformanceVectorTests(TestCase):
    def test_both_copies_are_byte_identical(self):
        self.assertEqual(FIXTURE.read_bytes(), AGENT_COPY.read_bytes())

    def test_the_vector_verifies(self):
        v = json.loads(FIXTURE.read_text())
        body = base64.b64decode(v["body_b64"])
        canonical = sig.canonical_string(v["method"], v["path"], body, v["ts"], v["nonce"])
        self.assertEqual(canonical, v["canonical"])
        self.assertEqual(agent_key_id(v["pubkey_b64"]), v["kid"])
        key = SigningKey(base64.b64decode(v["seed_b64"]))
        self.assertEqual(sig.sign(key, v["method"], v["path"], body, v["ts"], v["nonce"]),
                         v["sig_b64"])

        cache.clear()
        host = Host.objects.create(hostname="vec-01", agent_token=TOKEN,
                                   status=Host.Status.ONLINE,
                                   agent_pubkey=v["pubkey_b64"], agent_key_id=v["kid"])
        with mock.patch.object(sig.time, "time", return_value=int(v["ts"])):
            resp = self.client.post(v["path"], data=body, content_type="application/json",
                                    HTTP_AUTHORIZATION=f"Bearer {TOKEN}",
                                    HTTP_VIGIL_AGENT_SIGNATURE=sig.header_value(
                                        v["kid"], v["ts"], v["nonce"], v["sig_b64"]))
        # Authentication passed; the view then answers for the vector's own body.
        self.assertNotEqual(resp.status_code, 401, resp.content)
        self.assertIn("state must be one of", resp.json()["error"])
        self.assertEqual(host.agent_key_id, v["kid"])
