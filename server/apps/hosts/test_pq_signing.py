"""Hybrid post-quantum task signatures (pq.1): Ed25519 stays, ML-DSA-65 is added.

The PQ key is derived from the Ed25519 seed, so a rotation carries it along and
no new secret exists to manage. The server's PQ public key travels bound to the
Ed25519 one that pinned it, which is what lets an agent that knows nothing of
ML-DSA today refuse a swapped PQ key tomorrow.

Every check here runs against the real primitives — cryptography's ML-DSA-65 and
PyNaCl's Ed25519 — so the bytes are the ones the agent verifies in pq.2.
"""
import base64
import secrets
import sys
import types
from datetime import timedelta
from pathlib import Path
from typing import ClassVar
from unittest import mock

from django.test import TestCase, override_settings
from django.utils import timezone
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey
from rest_framework.test import APIClient

from apps.hosts.models import Host
from apps.tasks.models import Task
from vigil import pqsign, signing

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "agent"))
from vigil_agent import verify as agent_verify

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
except ImportError:  # pragma: no cover - the pinned `cryptography` has ML-DSA
    MLDSA65PublicKey = None

SEED = base64.b64encode(b"\x07" * 32).decode()
NEXT = base64.b64encode(b"\x08" * 32).decode()

#: What a check-in answers with today, before any agent asks for PQ.
BASELINE_BODY = frozenset({"status", "public_key", "tasks", "relays", "direct",
                           "relays_issued", "relays_sig", "software_digest",
                           "agent_support"})

#: One task envelope as an agent that knows nothing of PQ receives it.
BASELINE_TASK = frozenset({"id", "host_id", "action", "params", "nonce", "signature",
                           "ttl_seconds", "dispatched_at", "created_at"})


def _key(seed_b64: str) -> SigningKey:
    return SigningKey(base64.b64decode(seed_b64))


def pub_b64(key: SigningKey) -> str:
    return base64.b64encode(bytes(key.verify_key)).decode()


class _NoMldsa:
    """What `pqsign._mldsa` raises on a venv or wheelhouse without ML-DSA."""

    def __call__(self):
        raise pqsign.PqUnavailable("no mldsa module")


def _task_fixture():
    return types.SimpleNamespace(id="t-1", host_id="h-1", action="check_service",
                                 params={}, nonce="n-1", ttl_seconds=300)


def pq_verify(pub_b64: str, signature_b64: str, payload: bytes, context: bytes) -> bool:
    pub = MLDSA65PublicKey.from_public_bytes(base64.b64decode(pub_b64))
    try:
        pub.verify(base64.b64decode(signature_b64), payload, context=context)
    except InvalidSignature:
        return False
    return True


@override_settings(VIGIL_SIGNING_KEY_SEED=SEED, VIGIL_SIGNING_KEY_NEXT_SEED="")
class DerivationTests(TestCase):
    def setUp(self):
        # The derived keys are cached by Ed25519 public key; a test that fakes
        # the library away must not leave its verdict parked for the others.
        pqsign.reset_cache()
        self.addCleanup(pqsign.reset_cache)

    def test_the_same_seed_always_derives_the_same_pq_key(self):
        first = pqsign.pq_key_for(_key(SEED)).private_bytes_raw()
        second = pqsign.pq_key_for(_key(SEED)).private_bytes_raw()
        self.assertEqual(first, second)

    def test_a_different_ed25519_seed_gives_a_different_pq_key(self):
        self.assertNotEqual(pqsign.pq_public_b64(_key(SEED)),
                            pqsign.pq_public_b64(_key(NEXT)))


    def test_the_pq_public_key_is_1952_bytes_of_mldsa65(self):
        self.assertEqual(len(base64.b64decode(pqsign.pq_public_b64(_key(SEED)))), 1952)

    def test_the_cache_hands_back_one_key_per_ed25519_public_key(self):
        key = _key(SEED)
        self.assertIs(pqsign.pq_key_for(key), pqsign.pq_key_for(SigningKey(bytes(key))))

    def test_an_old_cryptography_signs_ed25519_only_and_says_so(self):
        # The degrade path for a venv or mirrored wheelhouse without ML-DSA (the
        # server image pins 50.x): no exception, no second signature anywhere,
        # and nothing an agent cannot read.
        with mock.patch.object(pqsign, "_mldsa", _NoMldsa()):
            self.assertFalse(pqsign.pq_supported())
            self.assertIsNone(pqsign.pq_key_statement())
            self.assertIsNone(pqsign.sign_pq(b"payload", pqsign.CTX_TASK))
            self.assertIsNone(
                signing.sign_task_pq(_task_fixture(), "2026-12-09T00:00:00+00:00", "f" * 64))
            with mock.patch.object(pqsign, "_warned", False), \
                    self.assertLogs("vigil.pqsign", level="WARNING") as logged:
                self.assertFalse(pqsign.check_pq_or_warn())   # and a line saying why
            self.assertIn("Ed25519-only", "".join(logged.output))


@override_settings(VIGIL_SIGNING_KEY_SEED=SEED, VIGIL_SIGNING_KEY_NEXT_SEED="")
class BindingStatementTests(TestCase):
    def test_the_statement_binds_the_pq_key_to_the_active_ed25519_key(self):
        active = signing.get_signing_key()
        statement = pqsign.pq_key_statement()
        self.assertEqual(set(statement), {"pq", "sig"})
        self.assertEqual(statement["pq"], pqsign.pq_public_b64(active))
        VerifyKey(bytes(active.verify_key)).verify(
            pqsign.binding_payload(pub_b64(active), statement["pq"]),
            base64.b64decode(statement["sig"]))

    def test_the_statement_is_refused_under_another_ed25519_key(self):
        statement = pqsign.pq_key_statement()
        with self.assertRaises(BadSignatureError):
            VerifyKey(bytes(_key(NEXT).verify_key)).verify(
                pqsign.binding_payload(pub_b64(_key(NEXT)), statement["pq"]),
                base64.b64decode(statement["sig"]))

    def test_the_binding_payload_names_itself_and_nothing_else(self):
        payload = pqsign.binding_payload("ed==", "pq==")
        self.assertIn(b'"type": "pq-key"', payload)
        self.assertIn(b'"ed": "ed=="', payload)
        self.assertIn(b'"pq": "pq=="', payload)


class ActiveKeyTests(TestCase):
    """What the statements say when the active key is not simply the seed: after
    a rotation has switched, and on an install that has no key at all."""

    seeds: ClassVar[dict] = {"VIGIL_SIGNING_KEY_SEED": SEED,
                             "VIGIL_SIGNING_KEY_NEXT_SEED": NEXT}

    def setUp(self):
        patcher = override_settings(**self.seeds)
        patcher.enable()
        self.addCleanup(patcher.disable)
        signing.reset_cache()
        self.addCleanup(signing.reset_cache)

    def test_the_statement_follows_the_key_that_actually_signs(self):
        signing.switch_to_next(delay_seconds=0)
        self.addCleanup(signing.reset_cache)
        with override_settings(VIGIL_SIGNING_KEY_SEED=NEXT,
                               VIGIL_SIGNING_KEY_NEXT_SEED=""), \
                mock.patch("django.utils.timezone.now",
                           return_value=timezone.now() + timedelta(seconds=1)):
            statement = pqsign.pq_key_statement()
            signed = signing.sign_task_pq(
                types.SimpleNamespace(id="t", host_id="h", action="a", params={}, nonce="n",
                                      ttl_seconds=60),
                "2026-12-09T00:00:00+00:00", "f" * 64)
        self.assertEqual(statement["pq"], pqsign.pq_public_b64(_key(NEXT)))
        VerifyKey(bytes(_key(NEXT).verify_key)).verify(
            pqsign.binding_payload(pub_b64(_key(NEXT)), statement["pq"]),
            base64.b64decode(statement["sig"]))
        # A task signed while the new key was active verifies under its PQ half,
        # and not under the old key's.
        self.assertFalse(pq_verify(pqsign.pq_public_b64(_key(SEED)), signed,
                                   b"payload", pqsign.CTX_TASK))

    def test_a_server_with_no_key_of_its_own_offers_no_pq_key(self):
        # A seed can be missing at runtime (an operator's .env edit), and this
        # must not turn into an unhandled error or a PQ key bound to nothing.
        with mock.patch.object(signing, "get_signing_key", return_value=None):
            self.assertIsNone(pqsign.pq_key_statement())
            self.assertIsNone(pqsign.sign_pq(b"payload", pqsign.CTX_TASK))


@override_settings(VIGIL_SIGNING_KEY_SEED=SEED, VIGIL_SIGNING_KEY_NEXT_SEED="")
class TaskSignatureTests(TestCase):
    def setUp(self):
        self.task = types.SimpleNamespace(id="t-1", host_id="h-1", action="check_service",
                                          params={"service_name": "cron"}, nonce="n-1",
                                          ttl_seconds=300)
        self.dispatched = "2026-12-09T00:00:00+00:00"
        self.fingerprint = "f" * 64

    def test_the_v2_bytes_are_unchanged_by_the_refactor(self):
        import json

        expected = json.dumps(
            {"id": "t-1", "host_id": "h-1", "action": "check_service",
             "params": {"service_name": "cron"}, "nonce": "n-1", "ttl_seconds": 300,
             "dispatched_at": self.dispatched, "agent": self.fingerprint, "v": 2},
            sort_keys=True).encode()
        self.assertEqual(signing.task_v2_payload(self.task, self.dispatched, self.fingerprint),
                         expected)

    def test_the_pq_signature_covers_exactly_the_v2_bytes(self):
        sig_pq = signing.sign_task_pq(self.task, self.dispatched, self.fingerprint)
        payload = signing.task_v2_payload(self.task, self.dispatched, self.fingerprint)
        self.assertTrue(pq_verify(pqsign.pq_public_b64(signing.get_signing_key()), sig_pq,
                                  payload, pqsign.CTX_TASK))

    def test_the_signature_is_refused_under_another_context(self):
        sig_pq = signing.sign_task_pq(self.task, self.dispatched, self.fingerprint)
        payload = signing.task_v2_payload(self.task, self.dispatched, self.fingerprint)
        for other in (pqsign.CTX_RELAYS, pqsign.CTX_CHECKS, pqsign.CTX_SCAN,
                      pqsign.CTX_ROTATION, b""):
            with self.subTest(other=other):
                self.assertFalse(pq_verify(pqsign.pq_public_b64(signing.get_signing_key()),
                                           sig_pq, payload, other))

    def test_a_tampered_payload_fails(self):
        sig_pq = signing.sign_task_pq(self.task, self.dispatched, self.fingerprint)
        self.assertFalse(pq_verify(
            pqsign.pq_public_b64(signing.get_signing_key()), sig_pq,
            signing.task_v2_payload(self.task, "2099-01-01T00:00:00+00:00", self.fingerprint),
            pqsign.CTX_TASK))


class RotationStatementTests(TestCase):
    """A rotation in progress. The seeds are overridden inside each test rather
    than on the class: the module imports `signing` fresh in every --parallel
    worker, and a class decorator there runs `rotation_statement()` before any
    test database exists — which parks an empty key history for 30 seconds."""

    def setUp(self):
        patcher = override_settings(VIGIL_SIGNING_KEY_SEED=SEED, VIGIL_SIGNING_KEY_NEXT_SEED=NEXT)
        patcher.enable()
        self.addCleanup(patcher.disable)
        signing.reset_cache()
        self.addCleanup(signing.reset_cache)

    def test_the_next_pq_key_is_introduced_by_the_current_pq_key(self):
        statement = signing.rotation_statement(include_pq=True)
        self.assertEqual(set(statement), {"next", "sig", "next_pq", "next_pq_sig"})
        self.assertEqual(statement["next"], pub_b64(_key(NEXT)))
        self.assertEqual(statement["next_pq"], pqsign.pq_public_b64(_key(NEXT)))
        self.assertTrue(pq_verify(pqsign.pq_public_b64(signing.get_signing_key()),
                                  statement["next_pq_sig"],
                                  signing.rotation_pq_payload(statement["next"],
                                                               statement["next_pq"]),
                                  pqsign.CTX_ROTATION))

    def test_the_next_pq_statement_is_refused_by_another_pq_key(self):
        statement = signing.rotation_statement(include_pq=True)
        payload = signing.rotation_pq_payload(statement["next"], statement["next_pq"])
        with self.assertRaises(InvalidSignature):
            MLDSA65PublicKey.from_public_bytes(
                base64.b64decode(statement["next_pq"])).verify(
                base64.b64decode(statement["next_pq_sig"]), payload, context=pqsign.CTX_ROTATION)

    def test_the_ed25519_half_is_untouched(self):
        statement = signing.rotation_statement(include_pq=True)
        VerifyKey(bytes(signing.get_signing_key().verify_key)).verify(
            signing.rotation_payload(pub_b64(_key(NEXT))), base64.b64decode(statement["sig"]))

    def test_after_a_switch_the_pq_key_follows_the_active_ed25519_key(self):
        # switch_to_next moves the active key without anyone editing .env, so
        # VIGIL_SIGNING_KEY_SEED still names the old seed here.
        signing.switch_to_next(delay_seconds=0)
        signing.reset_cache()
        active = signing.get_signing_key()
        self.assertEqual(pub_b64(active), pub_b64(_key(NEXT)))
        statement = pqsign.pq_key_statement()
        self.assertEqual(statement["pq"], pqsign.pq_public_b64(_key(NEXT)))
        VerifyKey(bytes(active.verify_key)).verify(
            pqsign.binding_payload(pub_b64(active), statement["pq"]),
            base64.b64decode(statement["sig"]))
        self.assertTrue(pq_verify(statement["pq"], pqsign.sign_pq(b"x", pqsign.CTX_TASK),
                                  b"x", pqsign.CTX_TASK))

    def test_the_pq_statement_names_itself_and_cannot_be_a_key_binding(self):
        payload = signing.rotation_pq_payload("next-ed==", "next-pq==")
        self.assertIn(b'"type": "key-rotation"', payload)
        self.assertIn(b'"next_pq": "next-pq=="', payload)

    def test_without_a_next_seed_nothing_is_offered(self):
        with override_settings(VIGIL_SIGNING_KEY_NEXT_SEED=""):
            signing.reset_cache()
            self.addCleanup(signing.reset_cache)
            self.assertIsNone(signing.rotation_statement())

    def test_a_retired_key_is_never_offered_again(self):
        # SigningKeyEpoch decides what is on offer even when .env still names the
        # old seed as NEXT, so a finished rotation stops offering the PQ half too.
        signing.switch_to_next(delay_seconds=0)
        with override_settings(VIGIL_SIGNING_KEY_SEED=NEXT, VIGIL_SIGNING_KEY_NEXT_SEED=SEED):
            signing.reset_cache()
            self.addCleanup(signing.reset_cache)
            self.assertIsNone(signing.next_signing_key())
            self.assertIsNone(signing.rotation_statement())


class _CheckIn(TestCase):
    """A host checking in, with one task waiting for it."""

    def setUp(self):
        patcher = override_settings(VIGIL_SIGNING_KEY_SEED=SEED)
        patcher.enable()
        self.addCleanup(patcher.disable)
        signing.reset_cache()
        self.addCleanup(signing.reset_cache)
        self.client = APIClient()
        self.token = "tok-" + "p" * 32
        self.host = Host.objects.create(hostname="pq-01", agent_token=self.token,
                                        status=Host.Status.ONLINE, mode=Host.Mode.MANAGED)

    def post_checkin(self, host, body):
        resp = self.client.post("/api/v1/checkin", body, format="json",
                                HTTP_AUTHORIZATION=f"Bearer {host.raw_agent_token}")
        self.assertEqual(resp.status_code, 200, resp.content)
        return resp.json()

    def check_in_as(self, host, hostname, features=None):
        """One check-in for *host*, advertising *features* (no list at all
        means an agent too old to report one)."""
        body = {"hostname": hostname}
        if features is not None:
            body["features"] = features
        resp = self.post_checkin(host, body)
        return resp

    def check_in_with(self, features=None):
        """A fresh check-in for this host's agent, with a task waiting."""
        Task.objects.filter(host=self.host).delete()
        Task.objects.create(host=self.host, action="check_service",
                            nonce=secrets.token_hex(8), params={"service_name": "cron"},
                            state=Task.State.PENDING)
        return self.check_in_as(self.host, "pq-01", features)

    def pq_signed_task(self, statement: dict, task: dict, token: str) -> bool:
        """Does a task's PQ signature verify over the v2 bytes rebuilt from it?"""
        payload = signing.task_v2_payload(
            types.SimpleNamespace(id=task["id"], host_id=task["host_id"],
                                  action=task["action"], params=task["params"],
                                  nonce=task["nonce"], ttl_seconds=task["ttl_seconds"]),
            task["dispatched_at"], signing.agent_fingerprint(token))
        return pq_verify(statement["pq"], task["sig_pq"], payload, pqsign.CTX_TASK)


class CheckInHybridTests(_CheckIn):
    def test_a_pq_agent_gets_both_signatures_over_the_same_bytes(self):
        body = self.check_in_with(["signed_v2", "signed_pq"])
        task = body["tasks"][0]

        # Ed25519 half: what a signed_v2 agent already checks, unchanged.
        self.assertTrue(agent_verify.verify_task_signature(task,
                                                           signing.get_signing_key().verify_key,
                                                           self.token))
        self.assertTrue(self.pq_signed_task(body["public_key_pq"], task, self.token))

    def test_the_binding_statement_is_signed_by_the_key_the_agent_pinned(self):
        body = self.check_in_with(["signed_v2", "signed_pq"])
        statement = body["public_key_pq"]
        self.assertEqual(set(statement), {"pq", "sig"})
        VerifyKey(base64.b64decode(body["public_key"])).verify(
            pqsign.binding_payload(body["public_key"], statement["pq"]),
            base64.b64decode(statement["sig"]))

    def test_a_signed_v2_agent_sees_exactly_todays_response(self):
        plain = self.check_in_with(["signed_v2"])
        self.assertEqual(frozenset(plain), BASELINE_BODY)
        self.assertNotIn("public_key_pq", plain)
        self.assertEqual(frozenset(plain["tasks"][0]), BASELINE_TASK | {"sig_v"})

    def test_an_agent_with_neither_feature_is_untouched(self):
        old = self.check_in_with(["relevant"])
        self.assertEqual(frozenset(old), BASELINE_BODY)
        self.assertEqual(frozenset(old["tasks"][0]), BASELINE_TASK)

    def test_pq_requires_signed_v2(self):
        body = self.check_in_with(["signed_pq"])
        self.assertEqual(frozenset(body), BASELINE_BODY)
        self.assertEqual(frozenset(body["tasks"][0]), BASELINE_TASK)

    def test_a_check_in_that_reports_nothing_keeps_the_stored_features(self):
        # An agent too old to send a list is not punished for it: the features
        # its last check-in reported still decide, as they do for signed_v2.
        self.check_in_with(["relevant", "signed_v2", "signed_pq"])
        self.host.refresh_from_db()
        body = self.check_in_with()
        self.assertIn("public_key_pq", body)
        self.assertTrue(self.pq_signed_task(body["public_key_pq"], body["tasks"][0],
                                             self.host.raw_agent_token))

    def test_a_body_that_withdraws_a_feature_takes_it_back_at_once(self):
        # One check-in is the whole decision: an agent that stops advertising
        # signed_pq is not handed a field it no longer reads.
        self.check_in_with(["relevant", "signed_v2", "signed_pq"])
        body = self.check_in_with(["relevant", "signed_v2"])
        self.assertNotIn("public_key_pq", body)
        self.assertEqual(frozenset(body["tasks"][0]), BASELINE_TASK | {"sig_v"})

    def test_every_host_that_asks_gets_its_tasks_signed_for_pq(self):
        # Two agents, both advertising signed_pq: each gets its own task with
        # both signatures, and the same binding statement.
        other = Host.objects.create(hostname="pq-02", agent_token="tok-" + "s" * 32,
                                    status=Host.Status.ONLINE, mode=Host.Mode.MANAGED,
                                    agent_features=["signed_v2", "signed_pq"])
        Task.objects.create(host=other, action="check_service",
                            nonce=secrets.token_hex(8), params={"service_name": "ssh"},
                            state=Task.State.PENDING)
        first = self.check_in_with(["signed_v2", "signed_pq"])
        second = self.check_in_as(other, "pq-02")   # no body: the stored list decides
        self.assertEqual(len(first["tasks"]), 1)
        self.assertEqual(len(second["tasks"]), 1)
        self.assertEqual(first["public_key_pq"], second["public_key_pq"])
        self.assertTrue(self.pq_signed_task(second["public_key_pq"], second["tasks"][0],
                                            other.raw_agent_token))

    def test_the_binding_statement_is_stable_across_check_ins(self):
        body = self.check_in_with(["signed_v2", "signed_pq"])
        Task.objects.filter(host=self.host).delete()
        second = self.post_checkin(self.host, {"hostname": "pq-01"})
        self.assertEqual(second["tasks"], [])
        self.assertEqual(second["public_key_pq"], body["public_key_pq"])

    def test_a_server_that_cannot_sign_offers_nothing_new(self):
        # An install whose seed is missing (or whose `cryptography` predates
        # ML-DSA) answers exactly as it did before this phase — a PQ key bound to
        # no Ed25519 identity would only get agents to refuse their tasks.
        # Patched where the view reached for it, not on pqsign: the view imports
        # the function by name.
        with mock.patch("apps.hosts.views.agent.pq_key_statement", return_value=None):
            body = self.check_in_with(["signed_v2", "signed_pq"])
        self.assertEqual(frozenset(body), BASELINE_BODY)
        self.assertEqual(frozenset(body["tasks"][0]), BASELINE_TASK | {"sig_v"})

    def test_a_response_without_tasks_still_carries_the_binding(self):
        body = self.check_in_with(["signed_v2", "signed_pq"])
        Task.objects.filter(host=self.host).delete()
        second = self.post_checkin(self.host, {"hostname": "pq-01"})
        self.assertEqual(second["tasks"], [])
        self.assertEqual(second["public_key_pq"], body["public_key_pq"])


class CheckInRotationTests(_CheckIn):
    """Mid-rotation check-ins; see RotationStatementTests on why the seeds are
    enabled in setUp rather than by a class decorator."""

    def setUp(self):
        super().setUp()
        patcher = override_settings(VIGIL_SIGNING_KEY_NEXT_SEED=NEXT)
        patcher.enable()
        self.addCleanup(patcher.disable)
        signing.reset_cache()
        self.addCleanup(signing.reset_cache)

    def test_a_rotating_server_offers_both_next_keys_bound_together(self):
        body = self.check_in_with(["signed_v2", "signed_pq"])
        statement = body["key_rotation"]
        self.assertEqual(statement["next_pq"], pqsign.pq_public_b64(_key(NEXT)))
        self.assertTrue(pq_verify(body["public_key_pq"]["pq"], statement["next_pq_sig"],
                                  signing.rotation_pq_payload(statement["next"],
                                                              statement["next_pq"]),
                                  pqsign.CTX_ROTATION))

    def test_a_v2_only_agent_gets_only_the_ed25519_statement(self):
        # The PQ half is ~7 KB a check-in; an agent that cannot read it is not sent it.
        body = self.check_in_with(["signed_v2"])
        self.assertEqual(frozenset(body["key_rotation"]), frozenset({"next", "sig"}))

    def test_without_include_pq_the_statement_is_todays(self):
        self.assertEqual(set(signing.rotation_statement()), {"next", "sig"})
