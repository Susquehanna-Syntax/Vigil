"""pq.2: the agent's half of hybrid post-quantum task signatures.

Ed25519 stays and is still checked; ML-DSA-65 is a *second* signature over the
same bytes, and once this agent holds the server's PQ key — pinned on first use,
bound to the Ed25519 key it already trusts — a task without a valid ``sig_pq`` is
refused. A rotation moves both keys together or not at all.

Everything here runs against the real primitives (cryptography's ML-DSA-65 and
PyNaCl's Ed25519). The server's key *derivation* and payload builders are
re-implemented in this file rather than imported from ``server/vigil/pqsign.py``:
an agent test must not need Django, and the copies are what prove the two ends
agree byte for byte.
"""
import base64
import json
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from nacl.signing import SigningKey
from vigil_agent import __main__ as agent_main
from vigil_agent import client as agent_client
from vigil_agent import features as agent_features
from vigil_agent import nonce_store as ns
from vigil_agent import verify
from vigil_agent.config import AgentConfig

# isort: split
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

#: Part of the wire contract (server/vigil/pqsign.py:PQ_INFO).
PQ_INFO = b"vigil-task-mldsa65-v1"
CTX_TASK = b"vigil-task-v2"
CTX_ROTATION = b"vigil-key-rotation-v1"

OLD_SEED = base64.b64encode(b"\x07" * 32)
NEW_SEED = base64.b64encode(b"\x08" * 32)
OLD = SigningKey(base64.b64decode(OLD_SEED))
NEW = SigningKey(base64.b64decode(NEW_SEED))
STRANGER = SigningKey.generate()
TOKEN = "this-agents-token"


def ed_b64(key: SigningKey) -> str:
    return base64.b64encode(bytes(key.verify_key)).decode()


# ── The server's derivation, copied so a mismatch fails here ────────────────

def derive_pq(seed32: bytes):
    seed = HKDF(algorithm=SHA256(), length=32, salt=None, info=PQ_INFO).derive(seed32)
    return MLDSA65PrivateKey.from_seed_bytes(seed)


def pq_b64(key: SigningKey) -> str:
    return base64.b64encode(derive_pq(bytes(key)).public_key().public_bytes_raw()).decode()


def binding_payload(ed_pub_b64: str, pq_pub_b64: str) -> bytes:
    return json.dumps({"type": "pq-key", "v": 1, "ed": ed_pub_b64, "pq": pq_pub_b64},
                      sort_keys=True).encode()


def rotation_pq_payload(next_pub: str, next_pq_pub: str) -> bytes:
    return json.dumps({"type": "key-rotation", "v": 1, "next": next_pub,
                       "next_pq": next_pq_pub}, sort_keys=True).encode()


def binding_statement(ed_key: SigningKey, pq_pub_b64: str | None = None) -> dict:
    """What a check-in answers in ``public_key_pq``: the server's *active*
    Ed25519 key introducing its PQ partner."""
    pq = pq_b64(ed_key) if pq_pub_b64 is None else pq_pub_b64
    sig = ed_key.sign(binding_payload(ed_b64(ed_key), pq)).signature
    return {"pq": pq, "sig": base64.b64encode(sig).decode()}


def rotation_statement(cur: SigningKey, nxt: SigningKey) -> dict:
    """What a check-in answers in ``key_rotation``, both halves (pq.1's shape)."""
    sig = cur.sign(verify.rotation_payload(ed_b64(nxt))).signature
    stmt = {"next": ed_b64(nxt), "sig": base64.b64encode(sig).decode(),
            "next_pq": pq_b64(nxt)}
    stmt["next_pq_sig"] = base64.b64encode(
        derive_pq(bytes(cur)).sign(rotation_pq_payload(ed_b64(nxt), stmt["next_pq"]),
                                   context=CTX_ROTATION)).decode()
    return stmt


def task_fields(nonce="n1", token=TOKEN):
    return {"id": "t-" + nonce, "host_id": "h1", "action": "check_service",
            "params": {"service_name": "cron"}, "nonce": nonce, "ttl_seconds": 300,
            "dispatched_at": (datetime.now(UTC) + timedelta(seconds=5)).isoformat()}


def server_task_v2_bytes(fields: dict) -> bytes:
    """server/vigil/signing.py:task_v2_payload, written out here rather than
    rebuilt with the agent's own code: both signatures cover these bytes."""
    return json.dumps(
        {**{k: fields[k] for k in ("id", "host_id", "action", "params",
                                   "nonce", "ttl_seconds")},
         "dispatched_at": fields["dispatched_at"],
         "agent": verify.agent_fingerprint(TOKEN), "v": 2},
        sort_keys=True).encode()


def v2_task(fields: dict, ed_key: SigningKey, pq_key=None, context: bytes = CTX_TASK):
    """One task envelope as a ``signed_pq`` agent receives it."""
    canonical = server_task_v2_bytes(fields)
    task = {**fields, "sig_v": 2,
            "signature": base64.b64encode(ed_key.sign(canonical).signature).decode()}
    if pq_key is not None:
        task["sig_pq"] = base64.b64encode(
            pq_key.sign(canonical, context=context)).decode()
    return task


def pq_verify(pq_pub_b64: str, signature_b64: str, payload: bytes,
              context: bytes = CTX_TASK) -> bool:
    try:
        MLDSA65PublicKey.from_public_bytes(base64.b64decode(pq_pub_b64)).verify(
            base64.b64decode(signature_b64), payload, context=context)
        return True
    except InvalidSignature:
        return False


def pub(key_obj) -> str:
    return base64.b64encode(key_obj.public_bytes_raw()).decode()


class _Data(unittest.TestCase):
    configured = ""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = Path(tmp.name)
        if self.configured == "old":
            self.configured = ed_b64(OLD)
        verify.pin_public_key(self.data, ed_b64(OLD), self.configured)

    def pq_in_force(self):
        key = verify.get_pq_key(self.data, self.configured)
        if key is None or key is verify.PQ_UNUSABLE:
            return key
        return pub(key)

    def learn(self, stmt):
        return verify.learn_pq_key(self.data, stmt, self.configured)

    def rotate_to_new(self, stmt=None):
        stmt = rotation_statement(OLD, NEW) if stmt is None else stmt
        held = verify.learn_rotation(self.data, stmt, self.configured)
        if held:
            verify.pin_public_key(self.data, ed_b64(NEW), self.configured)
        return held


class PinningTests(_Data):
    def test_a_valid_statement_pins_the_pq_key_on_first_use(self):
        self.assertIsNone(verify.get_pq_key(self.data, self.configured))
        self.assertTrue(self.learn(binding_statement(OLD)))
        self.assertEqual(self.pq_in_force(), pq_b64(OLD))
        pin = self.data / verify.PQ_PIN_FILENAME
        self.assertEqual(json.loads(pin.read_text()), {"ed": ed_b64(OLD), "pq": pq_b64(OLD)})
        self.assertEqual(pin.stat().st_mode & 0o777, 0o600)

    def test_a_statement_not_signed_by_the_trusted_key_is_not_pinned(self):
        stmt = binding_statement(STRANGER, pq_b64(OLD))
        with self.assertLogs("vigil.verify", level="WARNING"):
            self.assertFalse(self.learn(stmt))
        self.assertIsNone(verify.get_pq_key(self.data, self.configured))

    def test_a_tampered_pq_key_is_not_pinned(self):
        stmt = binding_statement(OLD)
        stmt["pq"] = pq_b64(NEW)
        with self.assertLogs("vigil.verify", level="WARNING"):
            self.assertFalse(self.learn(stmt))
        self.assertIsNone(verify.get_pq_key(self.data, self.configured))

    def test_garbage_statements_are_refused(self):
        for stmt in (None, "x", {}, {"pq": "!!", "sig": "x"}, {"pq": pq_b64(OLD)},
                     {"pq": pq_b64(OLD), "sig": 5}):
            with self.subTest(stmt=str(stmt)[:30]):
                self.assertFalse(self.learn(stmt))
        self.assertIsNone(verify.get_pq_key(self.data, self.configured))

    def test_the_same_key_again_changes_nothing(self):
        self.learn(binding_statement(OLD))
        self.assertTrue(self.learn(binding_statement(OLD)))
        self.assertEqual(self.pq_in_force(), pq_b64(OLD))

    def test_a_different_pq_key_without_a_rotation_keeps_the_old_pin(self):
        self.learn(binding_statement(OLD))
        # Signed by the trusted Ed25519 key, so only the PQ rule stops it.
        with self.assertLogs("vigil.verify", level="CRITICAL") as logs:
            self.assertFalse(self.learn(binding_statement(OLD, pq_b64(NEW))))
        self.assertIn(verify.PQ_PIN_FILENAME, " ".join(logs.output))
        self.assertEqual(self.pq_in_force(), pq_b64(OLD))


class PinTamperTests(_Data):
    def test_a_corrupt_pin_file_still_requires_pq(self):
        (self.data / verify.PQ_PIN_FILENAME).write_text("{not json")
        self.assertIs(verify.get_pq_key(self.data, self.configured), verify.PQ_UNUSABLE)

    def test_a_pin_for_an_identity_outside_the_chain_requires_pq_but_gives_no_key(self):
        (self.data / verify.PQ_PIN_FILENAME).write_text(
            json.dumps({"ed": ed_b64(STRANGER), "pq": pq_b64(OLD)}))
        self.assertIs(verify.get_pq_key(self.data, self.configured), verify.PQ_UNUSABLE)


class TaskVerificationTests(unittest.TestCase):
    def setUp(self):
        self.ring = verify.KeyRing(ed_b64(OLD))
        self.pq = verify._pq_key(pq_b64(OLD))
        self.fields = task_fields()

    def check(self, task, pq=True):
        return verify.verify_task_signature(task, self.ring, TOKEN, self.pq if pq else None)

    def test_a_task_signed_by_both_keys_verifies(self):
        self.assertTrue(self.check(v2_task(self.fields, OLD, derive_pq(bytes(OLD)))))

    def test_a_task_without_sig_pq_fails_once_a_pq_key_is_held(self):
        with self.assertLogs("vigil.verify", level="WARNING"):
            self.assertFalse(self.check(v2_task(self.fields, OLD)))

    def test_without_a_pq_key_nothing_is_required(self):
        self.assertTrue(self.check(v2_task(self.fields, OLD), pq=False))

    def test_a_wrong_context_sig_pq_fails(self):
        task = v2_task(self.fields, OLD, derive_pq(bytes(OLD)), context=CTX_ROTATION)
        with self.assertLogs("vigil.verify", level="WARNING"):
            self.assertFalse(self.check(task))

    def test_a_sig_pq_from_another_pq_key_fails(self):
        with self.assertLogs("vigil.verify", level="WARNING"):
            self.assertFalse(self.check(v2_task(self.fields, OLD, derive_pq(bytes(NEW)))))

    def test_a_garbage_sig_pq_fails(self):
        task = v2_task(self.fields, OLD)
        for junk in ("!!", "AAAA", 7):
            with self.subTest(junk=junk), self.assertLogs("vigil.verify", level="WARNING"):
                self.assertFalse(self.check({**task, "sig_pq": junk}))

    def test_a_bad_ed25519_signature_fails_even_with_a_good_sig_pq(self):
        task = v2_task(self.fields, STRANGER)
        task["sig_pq"] = v2_task(self.fields, OLD, derive_pq(bytes(OLD)))["sig_pq"]
        with self.assertLogs("vigil.verify", level="WARNING"):
            self.assertFalse(self.check(task))

    def test_the_unusable_key_fails_every_task(self):
        task = v2_task(self.fields, OLD, derive_pq(bytes(OLD)))
        with self.assertLogs("vigil.verify", level="WARNING"):
            self.assertFalse(verify.verify_task_signature(task, self.ring, TOKEN,
                                                          verify.PQ_UNUSABLE))

    def test_the_canonical_bytes_are_the_ones_the_server_signs(self):
        self.assertEqual(verify.task_canonical_payload(self.fields | {"sig_v": 2}, TOKEN),
                         server_task_v2_bytes(self.fields))


class RotationTests(_Data):
    def setUp(self):
        super().setUp()
        self.learn(binding_statement(OLD))

    def test_a_rotation_with_a_valid_pq_half_moves_the_pq_key_with_the_switch(self):
        self.assertEqual(verify.learn_rotation(self.data, rotation_statement(OLD, NEW),
                                               self.configured), ed_b64(NEW))
        # Held, not yet switched: tasks are still checked with the old PQ key.
        self.assertEqual(self.pq_in_force(), pq_b64(OLD))
        verify.pin_public_key(self.data, ed_b64(NEW), self.configured)
        self.assertEqual(self.pq_in_force(), pq_b64(NEW))

    def test_after_the_switch_the_new_key_vouching_for_its_pq_partner_is_accepted(self):
        self.rotate_to_new()
        self.assertTrue(self.learn(binding_statement(NEW)))
        self.assertEqual(json.loads((self.data / verify.PQ_PIN_FILENAME).read_text()),
                         {"ed": ed_b64(NEW), "pq": pq_b64(NEW)})
        self.assertEqual(self.pq_in_force(), pq_b64(NEW))

    def test_after_the_switch_a_pq_key_the_rotation_did_not_carry_is_refused(self):
        self.rotate_to_new()
        with self.assertLogs("vigil.verify", level="CRITICAL"):
            self.assertFalse(self.learn(binding_statement(NEW, pq_b64(STRANGER))))
        self.assertEqual(self.pq_in_force(), pq_b64(NEW))

    def test_a_rotation_without_the_pq_half_is_refused_once_pinned(self):
        stmt = rotation_statement(OLD, NEW)
        bare = {"next": stmt["next"], "sig": stmt["sig"]}
        for broken in (bare, {**stmt, "next_pq_sig": None}):
            with self.subTest(keys=sorted(broken)), \
                    self.assertLogs("vigil.verify", level="WARNING"):
                self.assertIsNone(verify.learn_rotation(self.data, broken, self.configured))
        self.assertIsNone(verify.pending_next_key(self.data, self.configured))

    def test_a_rotation_whose_pq_half_another_key_signed_is_refused(self):
        stmt = rotation_statement(OLD, NEW)
        stmt["next_pq_sig"] = rotation_statement(STRANGER, NEW)["next_pq_sig"]
        with self.assertLogs("vigil.verify", level="WARNING"):
            self.assertIsNone(verify.learn_rotation(self.data, stmt, self.configured))
        self.assertIsNone(verify.pending_next_key(self.data, self.configured))

    def test_a_refused_rotation_leaves_the_old_keys_working(self):
        stmt = rotation_statement(OLD, NEW)
        with self.assertLogs("vigil.verify", level="WARNING"):
            verify.learn_rotation(self.data, {"next": stmt["next"], "sig": stmt["sig"]},
                                  self.configured)
        self.assertEqual(verify.get_pinned_key(self.data, self.configured).trusted_b64,
                         ed_b64(OLD))
        self.assertEqual(self.pq_in_force(), pq_b64(OLD))

    def test_a_chain_link_without_the_pq_half_breaks_the_pq_key(self):
        """A link planted or written before this rule must not drop the requirement."""
        stmt = rotation_statement(OLD, NEW)
        (self.data / "server_public_key.chain").write_text(
            json.dumps([{"next": stmt["next"], "sig": stmt["sig"]}]))
        self.assertEqual(verify.get_pinned_key(self.data, self.configured).trusted_b64,
                         ed_b64(NEW))
        self.assertIs(verify.get_pq_key(self.data, self.configured), verify.PQ_UNUSABLE)
        with self.assertLogs("vigil.verify", level="CRITICAL"):
            self.assertFalse(self.learn(binding_statement(NEW)))


class NoPinRotationTests(_Data):
    def test_without_a_pq_pin_a_bare_rotation_is_accepted_and_stored_bare(self):
        stmt = rotation_statement(OLD, NEW)
        bare = {"next": stmt["next"], "sig": stmt["sig"]}
        self.assertEqual(verify.learn_rotation(self.data, stmt, self.configured), ed_b64(NEW))
        held = json.loads((self.data / "server_public_key.next").read_text())
        self.assertEqual(held, bare)
        verify.pin_public_key(self.data, ed_b64(NEW), self.configured)
        self.assertIsNone(verify.get_pq_key(self.data, self.configured))
        # The new key may then introduce its PQ partner on first use.
        self.assertTrue(self.learn(binding_statement(NEW)))
        self.assertEqual(self.pq_in_force(), pq_b64(NEW))


class ConfiguredRootRotationTests(RotationTests):
    configured = "old"


class ConfiguredRootPinningTests(PinningTests):
    configured = "old"


class FeaturesTests(unittest.TestCase):
    def setUp(self):
        self.base = tuple(agent_features.FEATURES)
        patch = mock.patch.object(agent_features, "_systemd_running", return_value=True)
        patch.start()
        self.addCleanup(patch.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.config = AgentConfig(server_url="http://x", agent_token="t", mode="managed",
                                  data_dir=Path(tmp.name))
        self.sent = {}

        def post(url, json=None, **kw):
            self.sent.update(json)
            return mock.MagicMock(json=dict, status_code=200)

        patch = mock.patch.object(agent_client.requests, "post", side_effect=post)
        patch.start()
        self.addCleanup(patch.stop)
        patch = mock.patch.object(agent_client, "_system_info", return_value={})
        patch.start()
        self.addCleanup(patch.stop)

    def test_signed_pq_is_advertised_when_mldsa_is_here(self):
        with mock.patch.object(verify, "pq_available", return_value=True):
            self.assertEqual(agent_features.advertised(), self.base + ("signed_pq",))

    def test_signed_pq_is_absent_when_the_library_cannot(self):
        with mock.patch.object(verify, "pq_available", return_value=False):
            self.assertEqual(agent_features.advertised(), self.base)

    def test_FEATURES_itself_is_untouched(self):
        self.assertEqual(list(agent_features.FEATURES), list(self.base))

    def _checkin_features(self):
        agent_client.checkin(self.config, [])
        return self.sent["features"] + self.sent.get("features_more", [])

    def test_the_checkin_sends_signed_pq_when_mldsa_is_here(self):
        self.assertEqual(self._checkin_features()[-1], "signed_pq")

    def test_the_checkin_stops_sending_it_when_the_library_goes(self):
        with mock.patch.object(verify, "pq_available", return_value=False):
            self.assertNotIn("signed_pq", self._checkin_features())


class PqAvailableTests(unittest.TestCase):
    def test_a_real_round_trip_is_what_counts(self):
        self.assertTrue(verify.pq_available())

    def test_an_unusable_library_reports_unavailable(self):
        for exc in (ImportError("no module named cryptography"),
                    AttributeError("no attribute 'mldsa'"),
                    UnsupportedAlgorithm("no backend")):
            with self.subTest(exc=type(exc).__name__), \
                    mock.patch.object(verify, "_mldsa_public_key_class", side_effect=exc):
                self.assertFalse(verify.pq_available())


class _Cfg:
    mode = "full_control"
    agent_token = TOKEN


class ProcessTasksTests(unittest.TestCase):
    """The downgrade rule where it bites: a task the agent runs or refuses."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = ns.NonceStore(Path(tmp.name))
        self.rejected, self.ran = [], []

        def reject(_config, task, reason):
            self.rejected.append((task["id"], reason))

        def run(action, _params, _config):
            self.ran.append(action)
            return "ok"

        for name, fn in (("_report_rejected", reject),
                         ("execute_action", run),
                         ("_report_completed", lambda *a, **k: None),
                         ("_report_failed", lambda *a, **k: None),
                         ("_privilege_mismatch", lambda c: False)):
            patch = mock.patch.object(agent_main, name, fn)
            patch.start()
            self.addCleanup(patch.stop)
        self.fields = task_fields(nonce="pq-nonce")
        self.task = v2_task(self.fields, OLD, derive_pq(bytes(OLD)))

    def _process(self, task, pq_key):
        agent_main._process_tasks([task], _Cfg(), self.store,
                                  verify.KeyRing(ed_b64(OLD)), pq_key)

    def test_a_task_signed_by_both_keys_runs(self):
        self._process(self.task, verify._pq_key(pq_b64(OLD)))
        self.assertEqual(self.ran, ["check_service"])
        self.assertEqual(self.rejected, [])

    def test_an_ed25519_only_task_is_rejected_once_a_pq_key_is_held(self):
        stripped = {k: v for k, v in self.task.items() if k != "sig_pq"}
        with self.assertLogs("vigil.verify", level="WARNING"):
            self._process(stripped, verify._pq_key(pq_b64(OLD)))
        self.assertEqual(self.ran, [])
        self.assertEqual(self.rejected[0][1], "Invalid signature")


class CheckinLoopTests(unittest.TestCase):
    """The wiring in the check-in loop: learn the key before processing tasks,
    and refuse everything if the library went away under a pinned key."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = Path(tmp.name)
        verify.pin_public_key(self.data, ed_b64(OLD), "")
        # run_agent() registers before its first check-in. Nothing here dials out.
        patch = mock.patch.object(agent_client, "register", return_value={})
        patch.start()
        self.addCleanup(patch.stop)

    def _run_once(self, response, *, pinned_pq=False, mldsa=True, pin=None):
        if pinned_pq:
            (self.data / "server_pq_key.pin").write_text(
                pin or json.dumps({"ed": ed_b64(OLD), "pq": pq_b64(OLD)}))
        config = AgentConfig(server_url="http://x", agent_token=TOKEN, mode="full_control",
                             data_dir=self.data)
        processed = []

        def finish_sleep(_seconds):
            agent_main._shutdown = True

        with mock.patch.object(agent_main, "load_config", return_value=config), \
                mock.patch.object(agent_main.collector, "collect_all", return_value=[]), \
                mock.patch.object(agent_main.collector, "collect_docker_updates", return_value=[]), \
                mock.patch.object(agent_main.collector, "consume_docker_recheck", return_value=False), \
                mock.patch.object(agent_main.collector, "reboot_required", return_value=None), \
                mock.patch.object(agent_main, "_container_engines", return_value=None), \
                mock.patch.object(agent_main, "failover") as failover, \
                mock.patch.object(verify, "pq_available", return_value=mldsa), \
                mock.patch.object(agent_main, "_process_tasks",
                                  side_effect=lambda *a: processed.append(a)), \
                mock.patch.object(agent_main, "Poller"), \
                mock.patch.object(agent_main.discovery, "Scanner"), \
                mock.patch.object(agent_main.sessions, "start"), \
                mock.patch.object(agent_main.update_guard, "Probation"), \
                mock.patch.object(agent_main, "_warn_on_privilege_mismatch"), \
                mock.patch.object(agent_main, "_sleep_interruptible", side_effect=finish_sleep):
            failover.Endpoints.return_value = mock.MagicMock()
            failover.checkin.side_effect = lambda *a, **k: response
            agent_main.run_agent()
        self.assertEqual(failover.checkin.call_count, 1,
                         "exactly one check-in per run of the loop under test")
        return processed[-1] if processed else None

    def test_the_loop_advertises_signed_pq_with_the_other_features(self):
        """pq.2's wire change, end to end through the real client."""
        sent = {}

        def post(url, json=None, **kw):
            sent.update(json)
            return mock.MagicMock(json=dict, status_code=200)

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        config = AgentConfig(server_url="http://x", agent_token=TOKEN, mode="managed",
                             data_dir=Path(tmp.name))
        with mock.patch.object(agent_client.requests, "post", side_effect=post), \
                mock.patch.object(agent_client, "_system_info", return_value={}):
            agent_client.checkin(config, [])
        self.assertEqual((sent["features"] + sent.get("features_more", []))[-1], "signed_pq")

    def test_the_statement_is_learned_before_tasks_are_processed(self):
        fields = task_fields(nonce="loop-1")
        response = {"status": "online", "public_key": ed_b64(OLD),
                    "public_key_pq": binding_statement(OLD),
                    "tasks": [v2_task(fields, OLD, derive_pq(bytes(OLD)))]}
        args = self._run_once(response)
        self.assertEqual(args[0], response["tasks"])
        pinned = base64.b64encode(verify.get_pq_key(self.data, "").public_bytes_raw()).decode()
        self.assertEqual(pinned, pq_b64(OLD))
        # ...and the key it verifies with is the one it just pinned.
        self.assertEqual(base64.b64encode(args[4].public_bytes_raw()).decode(), pq_b64(OLD))

    def test_no_statement_from_an_old_server_changes_nothing(self):
        response = {"status": "online", "public_key": ed_b64(OLD), "tasks": []}
        self._run_once(response)
        self.assertIsNone(verify.get_pq_key(self.data, ""))

    def test_a_lost_library_with_a_pinned_pq_key_rejects_every_task(self):
        """The downgrade rule must not be escapable by losing the library."""
        fields = task_fields(nonce="loop-2")
        response = {"status": "online", "public_key": ed_b64(OLD),
                    "tasks": [v2_task(fields, OLD, derive_pq(bytes(OLD)))]}
        with mock.patch.object(verify, "_mldsa_public_key_class", side_effect=ImportError), \
                self.assertLogs(agent_main.logger.name, level="CRITICAL") as logs:
            args = self._run_once(response, pinned_pq=True, mldsa=False)
        self.assertIn("server_pq_key.pin", " ".join(logs.output))
        self.assertIs(args[4], verify.PQ_UNUSABLE)
        # ...and with that key the task, though validly signed both ways, fails.
        self.assertFalse(verify.verify_task_signature(args[0][0], verify.KeyRing(ed_b64(OLD)),
                                                      TOKEN, args[4]))

    def tearDown(self):
        agent_main._shutdown = False


if __name__ == "__main__":
    unittest.main()
