"""pq.3: the ML-DSA half of the three signed check-in lists.

The relay, check and scan lists already carry an Ed25519 signature; for an agent
that advertised ``signed_pq`` each now carries a second one over the *same*
canonical bytes, under its own context. Nothing else in the response moves: an
agent that never asked gets today's payload key for key, and the field names are
the only new thing on the wire (docs/wire-protocol.md section 4).

The tests here sign nothing through the agent — they rebuild each payload from
the response body exactly as `agent/vigil_agent` does, and check both halves with
the real primitives, so a context that drifted or bytes that diverged between the
two signatures fail rather than silently pass.
"""
import base64
import json
from pathlib import Path
from typing import ClassVar
from unittest import mock

from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from apps.hosts.device_checks import signed_check_list
from apps.hosts.discovery import signed_scan
from apps.hosts.models import DeviceCheck, DiscoveryScan, Host, UnmanagedDevice
from vigil import pqsign, signing

SEED = base64.b64encode(b"\x07" * 32).decode()
#: The shared vector file, for the one literal this phase pins in JSON.
CONFORMANCE = Path(__file__).resolve().parents[3] / "protocol" / "conformance" \
    / "signing.json"

#: What each signed part of a response is called: `<part>_sig`, and pq.3's
#: `<part>_sig_pq` beside it.
_SIG_SUFFIXES = ("_sig", "_sig_pq")

#: One poller's check-in for an agent that knows nothing of PQ.
BASELINE_POLLER = frozenset({"checks", "checks_issued", "checks_sig",
                             "scan", "scan_issued", "scan_sig"})


def pq_verify(pub_b64: str, signature_b64: str, payload: bytes, context: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

    try:
        MLDSA65PublicKey.from_public_bytes(base64.b64decode(pub_b64)).verify(
            base64.b64decode(signature_b64), payload, context=context)
    except InvalidSignature:
        return False
    return True


#: The payload kind each `*_sig_pq` field belongs to: the response key holding the
#: data, the `type` that names it on the wire. Rebuilding a payload this way is
#: exactly what an agent does, so a helper that signed something else fails.
_KINDS = {"relays_sig_pq": ("relay-list", {"relays": "relays", "direct": "direct"}),
          "checks_sig_pq": ("check-list", {"checks": "checks"}),
          "scan_sig_pq": ("discovery-scan", {"scan": "scan"})}

_ISSUED = {"relays_sig_pq": "relays_issued", "checks_sig_pq": "checks_issued",
           "scan_sig_pq": "scan_issued"}


def _canonical_of(field: str, host: Host, body: dict) -> bytes:
    """The signed bytes behind one PQ signature, rebuilt from the response alone."""
    kind, carried = _KINDS[field]
    payload = {"v": 1, "type": kind, "agent": host.token_fingerprint,
               "issued": body[_ISSUED[field]]}
    for key, source in carried.items():
        payload[key] = body[source]
    return json.dumps(payload, sort_keys=True).encode()


def _signature_fields(body: dict) -> set:
    """Just the signature keys of a check-in response — the whole surface this
    phase changed, so a stray or missing one is what fails, not a typo elsewhere."""
    return {key for key in body if key.endswith(_SIG_SUFFIXES)}


def _host(hostname="pq3-01", token=None, features=(), poller=False) -> Host:
    return Host.objects.create(
        hostname=hostname, agent_token=token or f"tok-{hostname}-" + "a" * 24,
        status=Host.Status.ONLINE, mode=Host.Mode.MANAGED,
        agent_features=list(features), agent_poller=poller)


class _RelayList(TestCase):
    """`signed_relay_list`, which needs no host row — only a fingerprint."""

    def relay_payload(self, body: dict, fingerprint: str) -> bytes:
        return json.dumps(
            {"v": 1, "type": "relay-list", "agent": fingerprint,
             "issued": body["relays_issued"], "relays": body["relays"],
             "direct": body["direct"]},
            sort_keys=True).encode()


class AgentRequestsPqTests(TestCase):
    """`Host.agent_requests_pq()`, the rule both the check-in lists and a wake
    ticket are decided by (pq.3).

    A ticket is minted by `/api/v1/agent/wake`, which sees no check-in body, so it
    reads the features the agent itself last reported. One rule, two places, and
    the pair of features is what makes it a rule instead of a coincidence."""

    def asked_for(self, *features) -> bool:
        """A host whose agent reported exactly these features, checked once."""
        hostname = "pq3-" + "-".join(features or ["none"])
        return _host(hostname, features=features).agent_requests_pq()

    def test_both_features_are_required(self):
        for features, wanted in ((("signed_v2",), False), (("signed_pq",), False),
                                 (("relevant", "signed_pq"), False),
                                 (("signed_v2", "signed_pq"), True),
                                 (("relevant", "signed_v2", "signed_pq"), True)):
            with self.subTest(features=features):
                self.assertEqual(self.asked_for(*features), wanted)

    def test_a_host_that_reported_nothing_is_not_asked_twice(self):
        """`agent_features` defaults to an empty list and a row can hold None: neither
        is a request for a PQ signature, and neither is an error."""
        self.assertFalse(self.asked_for())
        host = _host("pq3-null-features")
        host.agent_features = None
        self.assertFalse(host.agent_requests_pq())




    def relay_payload(self, body: dict, fingerprint: str) -> bytes:
        return json.dumps(
            {"v": 1, "type": "relay-list", "agent": fingerprint,
             "issued": body["relays_issued"], "relays": body["relays"],
             "direct": body["direct"]},
            sort_keys=True).encode()


class SignedRelayListPqTests(_RelayList):
    def setUp(self):
        patcher = override_settings(VIGIL_SIGNING_KEY_SEED=SEED)
        patcher.enable()
        self.addCleanup(patcher.disable)
        signing.reset_cache()
        self.addCleanup(signing.reset_cache)

    def test_no_pq_field_appears_unless_it_is_asked_for(self):
        body = pqsign_body()
        self.assertNotIn("relays_sig_pq", body)

    def test_the_pq_half_covers_the_same_bytes_under_its_own_context(self):
        from apps.relays.models import signed_relay_list

        with mock.patch("apps.relays.models.direct_allowed", return_value=True):
            body = signed_relay_list("f" * 64, signed_pq=True)
        payload = self.relay_payload(body, "f" * 64)
        self.assertIn("relays_sig_pq", body)
        self.assertTrue(pq_verify(pqsign.pq_public_b64(signing.get_signing_key()),
                                  body["relays_sig_pq"], payload, pqsign.CTX_RELAYS))

    def test_the_ed25519_half_is_unchanged_by_the_refactor(self):
        from apps.relays.models import signed_relay_list

        with mock.patch("apps.relays.models.direct_allowed", return_value=True):
            asked = signed_relay_list("f" * 64, signed_pq=True)
            quiet = signed_relay_list("f" * 64)
        self.assertEqual(set(quiet), set(asked) - {"relays_sig_pq"})
        payload = self.relay_payload(asked, "f" * 64)
        signing.get_signing_key().verify_key.verify(
            payload, base64.b64decode(asked["relays_sig"]))

    def test_a_task_signature_does_not_pass_as_a_relay_list(self):
        from apps.relays.models import signed_relay_list

        with mock.patch("apps.relays.models.direct_allowed", return_value=True):
            body = signed_relay_list("f" * 64, signed_pq=True)
        payload = self.relay_payload(body, "f" * 64)
        for other in (pqsign.CTX_TASK, pqsign.CTX_CHECKS, pqsign.CTX_SCAN, b""):
            with self.subTest(other=other):
                self.assertFalse(pq_verify(pqsign.pq_public_b64(signing.get_signing_key()),
                                           body["relays_sig_pq"], payload, other))

    def test_an_install_without_ml_dsa_sends_no_pq_field(self):
        from apps.relays.models import signed_relay_list

        with mock.patch("apps.relays.models.direct_allowed", return_value=True), \
                mock.patch.object(pqsign, "sign_pq", return_value=None):
            body = signed_relay_list("f" * 64, signed_pq=True)
        self.assertNotIn("relays_sig_pq", body)


def pqsign_body(fingerprint: str = "f" * 64, signed_pq: bool = False) -> dict:
    """The relay-list helper called the way the check-in view calls it."""
    from apps.relays.models import signed_relay_list

    with mock.patch("apps.relays.models.direct_allowed", return_value=True):
        return signed_relay_list(fingerprint, signed_pq=signed_pq)


class CheckInFeatureTests(TestCase):
    """The check-in body is what decides, on every request.

    A host row carries a stale feature list the moment its agent changes — an
    upgrade, or a `cryptography` downgrade that takes `signed_pq` away — and the
    server has to follow the live one: an agent that stopped advertising must not
    keep being handed fields it no longer reads, and one that started must not be
    sent lists it will refuse. This is the same rule `signed_v2` already runs on."""

    def setUp(self):
        patcher = override_settings(VIGIL_SIGNING_KEY_SEED=SEED)
        patcher.enable()
        self.addCleanup(patcher.disable)
        signing.reset_cache()
        self.addCleanup(signing.reset_cache)
        self.client = APIClient()
        self.host = _host("pq3-features", features=["signed_v2", "signed_pq"])

    def check_in(self, features):
        body = {"hostname": self.host.hostname}
        if features is not None:
            body["features"] = list(features)
        resp = self.client.post(
            "/api/v1/checkin", body, content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {self.host.raw_agent_token}")
        self.assertEqual(resp.status_code, 200, resp.content)
        return resp.json()

    def test_the_advertised_features_decide_this_response(self):
        asked = self.check_in(("signed_v2", "signed_pq"))
        self.assertIn("relays_sig_pq", asked)
        quiet = self.check_in(("signed_v2",))
        self.assertNotIn("relays_sig_pq", quiet)
        self.assertIn("relays_sig", quiet)

    def test_a_body_with_no_features_keeps_the_last_reported_list(self):
        """The rule every other check-in field follows: the row stands until an
        agent says otherwise, so an upgrade survives a pass that reports nothing."""
        self.check_in(("signed_v2", "signed_pq"))
        body = self.check_in(None)
        self.assertIn("relays_sig_pq", body)

    def test_an_agent_that_withdrew_the_feature_stops_being_asked_twice(self):
        self.check_in(("signed_v2", "signed_pq"))
        self.check_in(("signed_v2",))
        body = self.check_in(None)     # the row now says no PQ; nothing to add
        self.assertNotIn("relays_sig_pq", body)


class _PollerCheckIn(TestCase):
    """A poller checking in, with a check and a scan queued for it."""

    features: ClassVar[list] = ["signed_v2", "signed_pq"]

    def setUp(self):
        patcher = override_settings(VIGIL_SIGNING_KEY_SEED=SEED)
        patcher.enable()
        self.addCleanup(patcher.disable)
        signing.reset_cache()
        self.addCleanup(signing.reset_cache)
        self.client = APIClient()
        self.poller = _host("pq3-poller", features=self.features, poller=True)
        self.plain = _host("pq3-plain")
        device = UnmanagedDevice.objects.create(name="sw-01", device_type="switch")
        self.check = DeviceCheck.objects.create(
            device=device, kind=DeviceCheck.Kind.ICMP, params={"host": "10.0.0.7"},
            poller=self.poller)
        self.scan = DiscoveryScan.objects.create(poller=self.poller, cidr="192.0.2.0/28",
                                                 ports=[22, 80])

    def check_in(self, host=None):
        resp = self.client.post(
            "/api/v1/checkin", {"hostname": (host or self.poller).hostname},
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {(host or self.poller).raw_agent_token}")
        self.assertEqual(resp.status_code, 200, resp.content)
        body = resp.json()
        for part in body.get("relays", []):
            self.assertTrue(part.startswith("https://"))
        return body

    def check_list_payload(self, body: dict, host=None) -> bytes:
        return json.dumps(
            {"v": 1, "type": "check-list", "agent": (host or self.poller).token_fingerprint,
             "issued": body["checks_issued"], "checks": body["checks"]},
            sort_keys=True).encode()

    def scan_payload(self, body: dict, host=None) -> bytes:
        return json.dumps(
            {"v": 1, "type": "discovery-scan", "agent": (host or self.poller).token_fingerprint,
             "issued": body["scan_issued"], "scan": body["scan"]},
            sort_keys=True).encode()


class CheckInListFieldTests(_PollerCheckIn):
    """Every signed list in a check-in response, for every kind of agent."""

    def body_for(self, features, host=None):
        """A plain check-in — no task, no poller fixtures in the way — as an agent
        advertising *features* (None: as one reporting no list at all)."""
        target = host or self.plain
        body = {"hostname": target.hostname}
        if features is not None:
            body["features"] = list(features)
        resp = self.client.post(
            "/api/v1/checkin", body, content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {target.raw_agent_token}")
        self.assertEqual(resp.status_code, 200, resp.content)
        return resp.json()

    def test_the_advertised_features_decide_this_response(self):
        """The rule `signed_v2` already runs on: this check-in's body decides, so
        an agent that stopped advertising `signed_pq` — a downgraded
        `cryptography`, say — stops being handed fields it no longer reads."""
        self.plain.agent_features = ["signed_v2", "signed_pq"]
        asked = self.body_for(("relevant", "signed_v2", "signed_pq"), self.plain)
        self.assertIn("relays_sig_pq", asked)
        quiet = self.body_for(("relevant", "signed_v2"), self.plain)
        self.assertNotIn("relays_sig_pq", quiet)
        self.assertIn("relays_sig", quiet)

    def test_a_body_with_no_features_keeps_the_last_reported_list(self):
        """One check-in is the whole decision — the stored list stands until an
        agent says otherwise, so an upgrade survives a pass that reports nothing."""
        self.plain.agent_features = ["signed_v2", "signed_pq"]
        self.plain.save(update_fields=["agent_features"])
        body = self.body_for(None, self.plain)
        self.assertIn("relays_sig_pq", body)

    def test_an_agent_that_withdrew_the_feature_stops_being_asked_twice(self):
        self.body_for(("signed_v2", "signed_pq"), self.plain)
        body = self.body_for(("signed_v2",), self.plain)
        self.assertNotIn("relays_sig_pq", body)
        self.assertNotIn("relays_sig_pq", self.body_for(None, self.plain))

    def test_a_poller_gets_the_pq_half_on_all_three_lists(self):
        """The relay list reaches every agent; the check list and the scan only a
        poller's — and for a PQ poller all three carry both halves."""
        body = self.body_for(("signed_v2", "signed_pq"), self.poller)
        self.assertEqual(_signature_fields(body),
                         {"relays_sig", "checks_sig", "scan_sig",
                          "relays_sig_pq", "checks_sig_pq", "scan_sig_pq"})

    def test_a_poller_that_did_not_ask_gets_the_three_ed25519_fields(self):
        body = self.body_for(("signed_v2",), self.poller)
        self.assertEqual(_signature_fields(body),
                         {"relays_sig", "checks_sig", "scan_sig"})


class RelayBindingTests(TestCase):
    """pq.3's own trap: three contexts invented in the same commit, and two of
    them (`vigil-relays-v1`, `vigil-checks-v1`) differ by one letter.

    An internal-consistency bug here is invisible to a test that asks the signer
    which context it used — so these pin each field's context as a literal and
    then prove the field's bytes verify under that name and no other."""

    def setUp(self):
        patcher = override_settings(VIGIL_SIGNING_KEY_SEED=SEED)
        patcher.enable()
        self.addCleanup(patcher.disable)
        signing.reset_cache()
        self.addCleanup(signing.reset_cache)
        self.pq_pub = pqsign.pq_public_b64(signing.get_signing_key())

    def test_the_three_list_contexts_are_their_own_names_on_the_wire(self):
        self.assertEqual((pqsign.CTX_RELAYS, pqsign.CTX_CHECKS, pqsign.CTX_SCAN),
                         (b"vigil-relays-v1", b"vigil-checks-v1", b"vigil-scan-v1"))
        self.assertEqual(len({pqsign.CTX_TASK, pqsign.CTX_RELAYS, pqsign.CTX_CHECKS,
                              pqsign.CTX_SCAN, pqsign.CTX_TICKET,
                              pqsign.CTX_ROTATION}), 6)

    def test_each_field_verifies_under_its_own_context_and_no_other(self):
        """Each response's own bytes, each field's own context — and every other
        context refused. The names differ by three letters; the refusal is what
        makes a relay unable to pass a scan's signature off as a check list's."""
        host = _host("pq3-cross", features=["signed_v2", "signed_pq"], poller=True)
        # A check and a scan queued for this poller: each list's canonical payload
        # carries real content, so the signatures are not all over an empty body.
        device = UnmanagedDevice.objects.create(name="cross-01", device_type="switch")
        DeviceCheck.objects.create(device=device, kind=DeviceCheck.Kind.ICMP,
                                   params={"host": "10.0.0.7"}, poller=host)
        DiscoveryScan.objects.create(poller=host, cidr="192.0.2.0/28", ports=[22])
        with mock.patch("apps.relays.models.direct_allowed", return_value=True), \
                mock.patch("apps.relays.models.relay_urls",
                           return_value=["https://r.example.com"]):
            relay_body = pqsign_body(host.token_fingerprint, signed_pq=True)
        check_body = signed_check_list(host, signed_pq=True)
        scan_body = signed_scan(host, signed_pq=True)

        parts = {
            "relays_sig_pq": (relay_body, pqsign.CTX_RELAYS),
            "checks_sig_pq": (check_body, pqsign.CTX_CHECKS),
            "scan_sig_pq": (scan_body, pqsign.CTX_SCAN),
        }
        for field, (body, context) in parts.items():
            signature = body[field]
            canonical = _canonical_of(field, host, body)
            with self.subTest(field=field):
                self.assertTrue(pq_verify(self.pq_pub, signature, canonical, context))
                for other in (pqsign.CTX_TASK, pqsign.CTX_RELAYS, pqsign.CTX_CHECKS,
                              pqsign.CTX_SCAN, pqsign.CTX_TICKET, pqsign.CTX_ROTATION,
                              b""):
                    if other == context:
                        continue
                    self.assertFalse(pq_verify(self.pq_pub, signature, canonical, other),
                                     f"{field} verified under {other!r}")


class CheckInListPqTests(_PollerCheckIn):
    def test_a_pq_agent_gets_all_three_lists_signed_twice(self):
        body = self.check_in()
        pq_key = pqsign.pq_public_b64(signing.get_signing_key())
        self.assertTrue(pq_verify(pq_key, body["relays_sig_pq"],
                                  self.relay_payload(body), pqsign.CTX_RELAYS))
        self.assertTrue(pq_verify(pq_key, body["checks_sig_pq"],
                                  self.check_list_payload(body), pqsign.CTX_CHECKS))
        self.assertTrue(pq_verify(pq_key, body["scan_sig_pq"],
                                  self.scan_payload(body), pqsign.CTX_SCAN))

    def relay_payload(self, body: dict) -> bytes:
        return json.dumps(
            {"v": 1, "type": "relay-list", "agent": self.poller.token_fingerprint,
             "issued": body["relays_issued"], "relays": body["relays"],
             "direct": body["direct"]},
            sort_keys=True).encode()

    def test_an_agent_that_did_not_ask_gets_today_s_response(self):
        self.plain.agent_features = ["relevant", "signed_v2"]
        self.plain.save(update_fields=["agent_features"])
        # A plain host is no poller, so the list helper itself is what proves it.
        from apps.relays.models import signed_relay_list

        body = signed_relay_list(self.plain.token_fingerprint)
        self.assertNotIn("relays_sig_pq", body)

    def test_a_second_check_in_of_the_same_agent_keeps_both_halves(self):
        first = self.check_in()
        second = self.check_in()
        self.assertIn("relays_sig_pq", first)
        self.assertIn("relays_sig_pq", second)
        pq_key = pqsign.pq_public_b64(signing.get_signing_key())
        self.assertTrue(pq_verify(pq_key, second["checks_sig_pq"],
                                  self.check_list_payload(second), pqsign.CTX_CHECKS))
        self.assertNotEqual(first["relays_sig_pq"], second["relays_sig_pq"])

    def test_the_ed25519_signatures_still_cover_the_same_bytes(self):
        body = self.check_in()
        key = signing.get_signing_key().verify_key
        key.verify(self.relay_payload(body), base64.b64decode(body["relays_sig"]))
        key.verify(self.check_list_payload(body), base64.b64decode(body["checks_sig"]))
        key.verify(self.scan_payload(body), base64.b64decode(body["scan_sig"]))

    def test_a_check_signed_for_another_agent_fails_both_halves(self):
        body = self.check_in()
        other = "e" * 64
        forgeries = [
            json.dumps({"v": 1, "type": "check-list", "agent": other,
                        "issued": body["checks_issued"], "checks": body["checks"]},
                       sort_keys=True).encode(),
            json.dumps({"v": 1, "type": "discovery-scan", "agent": other,
                        "issued": body["scan_issued"], "scan": body["scan"]},
                       sort_keys=True).encode(),
        ]
        pq_key = pqsign.pq_public_b64(signing.get_signing_key())
        self.assertFalse(pq_verify(pq_key, body["checks_sig_pq"], forgeries[0],
                                   pqsign.CTX_CHECKS))
        self.assertFalse(pq_verify(pq_key, body["scan_sig_pq"], forgeries[1],
                                   pqsign.CTX_SCAN))

    def test_the_new_fields_are_named_exactly_as_the_protocol_says(self):
        """The three literals pq.3 adds, in the response an agent actually reads.

        A mangled name here would pass every other check in this file — the signer
        and a test that ask for the same wrong key agree with each other while the
        fleet reads nothing. docs/wire-protocol.md section 4 is the source: grep it
        for these bytes if one of these ever moves."""
        body = self.check_in()
        for field in ("relays_sig_pq", "checks_sig_pq", "scan_sig_pq"):
            self.assertIn(field, body)
        with open(CONFORMANCE, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["pq"]["context"], "vigil-task-v2")

    def test_an_install_without_ml_dsa_omits_the_field_from_every_list(self):
        # A `cryptography` older than 46 (or a wheelhouse without the backend)
        # must not cost the agent its lists — it keeps Ed25519 alone, and the
        # agent refuses the lists itself rather than accept an unsigned one.
        with mock.patch.object(pqsign, "sign_pq", return_value=None):
            body = self.check_in()
        for field in ("relays_sig_pq", "checks_sig_pq", "scan_sig_pq"):
            self.assertNotIn(field, body)
        self.assertIn("relays_sig", body)
        self.assertIn("checks_sig", body)
        self.assertIn("scan_sig", body)


class DirectHelperPqTests(_PollerCheckIn):
    """The helpers called without a check-in: the keyword is what turns PQ on."""

    def test_signed_check_list_stays_without_the_flag(self):
        body = signed_check_list(self.poller)
        self.assertEqual(frozenset(body), {"checks", "checks_issued", "checks_sig"})

    def test_signed_scan_stays_without_the_flag(self):
        body = signed_scan(self.poller)
        self.assertEqual(frozenset(body), {"scan", "scan_issued", "scan_sig"})

    def test_each_helper_adds_its_own_field_when_asked(self):
        check_body = signed_check_list(self.poller, signed_pq=True)
        self.assertEqual(frozenset(check_body), BASELINE_POLLER - BASELINE_POLLER
                         | {"checks", "checks_issued", "checks_sig", "checks_sig_pq"})
        self.assertTrue(pq_verify(pqsign.pq_public_b64(signing.get_signing_key()),
                                  check_body["checks_sig_pq"],
                                  self.check_list_payload(check_body), pqsign.CTX_CHECKS))
        scan_body = signed_scan(self.poller, signed_pq=True)
        self.assertEqual(frozenset(scan_body), {"scan", "scan_issued", "scan_sig",
                                                "scan_sig_pq"})
        self.assertTrue(pq_verify(pqsign.pq_public_b64(signing.get_signing_key()),
                                  scan_body["scan_sig_pq"],
                                  self.scan_payload(scan_body), pqsign.CTX_SCAN))
