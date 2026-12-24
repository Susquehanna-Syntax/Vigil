"""pq.3: the ML-DSA half of an agent's own check-in lists, and of a wake ticket.

`test_pq_verify.py` covers tasks. This file covers what the same pinned key has to
cover after pq.3: the relay list, the device-check list, the discovery scan, and
the session ticket — each a payload of its own, signed a second time under a
context of its own, refused whole when that second signature is missing or wrong.

The server's key derivation is re-implemented here rather than imported from
`server/vigil/pqsign.py`, exactly as in the pq.2 tests: an agent test must not
need Django, and the copy is what proves both ends agree byte for byte. The one
vector that has to survive on disk — the shared conformance section — is checked
by `tests/test_conformance.py`.
"""
import base64
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from nacl.signing import SigningKey
from vigil_agent import __main__ as agent_main
from vigil_agent import readings
from vigil_agent import discovery as agent_discovery
from vigil_agent import failover as agent_failover
from vigil_agent import poller as agent_poller
from vigil_agent import sessions, verify
from vigil_agent.config import AgentConfig
from vigil_agent.verify import agent_fingerprint, get_pq_key

# isort: split
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

#: Part of the wire contract (server/vigil/pqsign.py:PQ_INFO).
PQ_INFO = b"vigil-task-mldsa65-v1"
# The four payload kinds, spelled out here rather than read off `verify`: what a
# test borrows from the code it tests proves nothing, and these bytes are the wire
# contract (docs/wire-protocol.md section 4). `PqContextsTests` is where they are
# checked against the agent's own constants.
CTX_RELAYS = b"vigil-relays-v1"
CTX_CHECKS = b"vigil-checks-v1"
CTX_SCAN = b"vigil-scan-v1"
CTX_TICKET = b"vigil-ticket-v1"

TOKEN = "this-agents-token"
SERVER = SigningKey.generate()
STRANGER = SigningKey.generate()
#: A fixed "now" for the ticket tests, whose expiry is only ever checked relative
#: to the moment they ask about. No test reads the wall clock.
NOW = 1_900_000_000
DATA = Path(tempfile.mkdtemp(prefix="pq3-absent-"))


def derive_pq(seed32: bytes) -> MLDSA65PrivateKey:
    seed = HKDF(algorithm=SHA256(), length=32, salt=None, info=PQ_INFO).derive(seed32)
    return MLDSA65PrivateKey.from_seed_bytes(seed)


PQ_SERVER = derive_pq(bytes(SERVER))


def pq_b64(key: SigningKey) -> str:
    return base64.b64encode(derive_pq(bytes(key)).public_key().public_bytes_raw()).decode()


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True).encode()


def sign_both(payload: dict, context: bytes, ed: SigningKey = SERVER,
              pq: MLDSA65PrivateKey | None = PQ_SERVER) -> tuple[str, str | None]:
    """The Ed25519 signature and the ML-DSA one over the very same bytes."""
    canonical = _canonical(payload)
    ed_sig = base64.b64encode(ed.sign(canonical).signature).decode()
    pq_sig = (None if pq is None else
              base64.b64encode(pq.sign(canonical, context=context)).decode())
    return ed_sig, pq_sig


def relay_list(issued: int = 1_800_000_000, relays=("https://relay.example.com",),
               with_pq=True, context: bytes = CTX_RELAYS, ed: SigningKey = SERVER,
               pq: MLDSA65PrivateKey | None = PQ_SERVER) -> dict:
    payload = {"v": 1, "type": "relay-list", "agent": agent_fingerprint(TOKEN),
               "issued": issued, "relays": list(relays), "direct": True}
    ed_sig, pq_sig = sign_both(payload, context, ed, pq)
    body = {"relays": payload["relays"], "direct": True, "relays_issued": issued,
            "relays_sig": ed_sig}
    if with_pq and pq_sig is not None:
        body["relays_sig_pq"] = pq_sig
    return body


def check_list(issued: int = 1_800_000_000, with_pq=True, context: bytes = CTX_CHECKS,
               ed: SigningKey = SERVER, pq: MLDSA65PrivateKey | None = PQ_SERVER) -> dict:
    checks = [{"id": "c-1", "kind": "icmp", "params": {"host": "10.0.0.7"},
               "interval": 60}]
    payload = {"v": 1, "type": "check-list", "agent": agent_fingerprint(TOKEN),
               "issued": issued, "checks": checks}
    ed_sig, pq_sig = sign_both(payload, context, ed, pq)
    body = {"checks": checks, "checks_issued": issued, "checks_sig": ed_sig}
    if with_pq and pq_sig is not None:
        body["checks_sig_pq"] = pq_sig
    return body


def scan_response(scan_id="scan-1", issued: int = 1_800_000_000, with_pq=True,
                  context: bytes = CTX_SCAN, ed: SigningKey = SERVER,
                  pq: MLDSA65PrivateKey | None = PQ_SERVER) -> dict:
    entry = {"id": scan_id, "cidr": "10.0.0.0/29", "ports": [22]}
    payload = {"v": 1, "type": "discovery-scan", "agent": agent_fingerprint(TOKEN),
               "issued": issued, "scan": entry}
    ed_sig, pq_sig = sign_both(payload, context, ed, pq)
    body = {"scan": entry, "scan_issued": issued, "scan_sig": ed_sig}
    if with_pq and pq_sig is not None:
        body["scan_sig_pq"] = pq_sig
    return body


def ticket(signing_key: SigningKey = SERVER, nonce: str = "n-1",
           pq: MLDSA65PrivateKey | None = PQ_SERVER, with_pq: bool = True,
           moment: int = NOW) -> dict:
    """A wake ticket as the server mints one (apps/remote/tickets.py).

    ``exp`` is 60 s out from ``moment``, the way a real one is; the tests that run
    the check at all pass that same ``moment`` in, so nothing here depends on the
    wall clock."""
    body = {"sid": "s-1", "host_id": "h-1", "agent": agent_fingerprint(TOKEN),
            "kind": "shell", "container": None,
            "exp": moment + 60, "nonce": nonce, "v": 1}
    ed_sig = base64.b64encode(signing_key.sign(_canonical(body)).signature).decode()
    out = {**body, "sig": ed_sig}
    if with_pq and pq is not None:
        out["sig_pq"] = base64.b64encode(
            pq.sign(_canonical(body), context=CTX_TICKET)).decode()
    return out


class _Base(unittest.TestCase):
    """A data_dir with the server's PQ key pinned, as after one check-in."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        (self.dir / "server_public_key.pin").write_text(
            base64.b64encode(bytes(SERVER.verify_key)).decode())
        (self.dir / "server_pq_key.pin").write_text(
            json.dumps({"ed": base64.b64encode(bytes(SERVER.verify_key)).decode(),
                        "pq": pq_b64(SERVER)}))

    def config(self, **kw):
        return AgentConfig(server_url="https://primary.example.com", agent_token=TOKEN,
                           primary_url="https://primary.example.com", data_dir=self.dir,
                           mode="managed", checkin_interval=10, poller=True, **kw)

    def assertPqRequired(self):
        """The pin is live: `get_pq_key` hands back a key, not None."""
        self.assertIsNotNone(get_pq_key(self.dir, ""))


class PqContextsTests(unittest.TestCase):
    """The payload kinds this file signs under are the ones `verify` checks with.

    A context is a name, and a name that drifts between the two halves of one
    signature fails every list on the wire while both sides' tests still pass — so
    the pairing is pinned here in both directions."""

    def test_the_agent_holds_each_of_the_four_contexts(self):
        for name in ("PQ_CTX_RELAYS", "PQ_CTX_CHECKS", "PQ_CTX_SCAN", "PQ_CTX_TICKET"):
            with self.subTest(name=name):
                self.assertTrue(hasattr(verify, name), f"verify.{name} is gone")

    def test_the_context_names_are_the_ones_on_the_wire(self):
        self.assertEqual(verify.PQ_CTX_RELAYS, CTX_RELAYS)
        self.assertEqual(verify.PQ_CTX_CHECKS, CTX_CHECKS)
        self.assertEqual(verify.PQ_CTX_SCAN, CTX_SCAN)
        self.assertEqual(verify.PQ_CTX_TICKET, CTX_TICKET)

    def test_no_two_payloads_share_a_context(self):
        """One context per payload kind: a relay list's signature must never pass
        as a check list's, a scan's, or a session ticket's."""
        self.assertEqual(len({CTX_RELAYS, CTX_CHECKS, CTX_SCAN, CTX_TICKET}), 4)

    def test_the_shared_vectors_name_these_same_contexts(self):
        """`protocol/conformance/signing.json` is the copy of this list both
        implementations read. If it and the agent's constants drifted, each side
        would still agree with itself and only the fleet would notice."""
        from tests.test_conformance import _load

        pinned = _load("signing.json")["pq"]["contexts"]
        self.assertEqual(pinned["relays"], CTX_RELAYS.decode())
        self.assertEqual(pinned["checks"], CTX_CHECKS.decode())
        self.assertEqual(pinned["scan"], CTX_SCAN.decode())
        self.assertEqual(pinned["ticket"], CTX_TICKET.decode())


class RelayListPqTests(_Base):
    def endpoints(self):
        return agent_failover.Endpoints(self.config())

    def test_a_list_signed_by_both_keys_is_learned(self):
        self.assertPqRequired()
        key = _ring(SERVER)
        endpoints = self.endpoints()
        pq_key = get_pq_key(self.dir, "")
        endpoints.learn(relay_list(), key, pq_key)
        self.assertEqual(endpoints.learned, ["https://relay.example.com"])

    def test_a_list_without_the_pq_half_is_ignored(self):
        key = _ring(SERVER)
        endpoints = self.endpoints()
        with self.assertLogs("vigil.failover", level="WARNING"):
            endpoints.learn(relay_list(with_pq=False), key, get_pq_key(self.dir, ""))
        self.assertEqual(endpoints.learned, [])

    def test_a_list_signed_under_another_context_is_ignored(self):
        key = _ring(SERVER)
        endpoints = self.endpoints()
        body = relay_list(context=CTX_CHECKS)
        with self.assertLogs("vigil.failover", level="WARNING"):
            endpoints.learn(body, key, get_pq_key(self.dir, ""))
        self.assertEqual(endpoints.learned, [])

    def test_a_pq_half_swapped_for_another_list_is_ignored(self):
        """A genuine `checks_sig_pq` pasted in as `relays_sig_pq`: the context is
        what stops one list's PQ signature becoming another's."""
        key = _ring(SERVER)
        endpoints = self.endpoints()
        body = relay_list()
        body["relays_sig_pq"] = check_list()["checks_sig_pq"]
        with self.assertLogs("vigil.failover", level="WARNING"):
            endpoints.learn(body, key, get_pq_key(self.dir, ""))
        self.assertEqual(endpoints.learned, [])

    def test_a_pq_half_swapped_from_another_list_is_ignored(self):
        """A genuine `scan_sig_pq` pasted in as `relays_sig_pq`. Both are real ML-DSA
        signatures by the right key, and only the context tells a scan from a relay."""
        key = _ring(SERVER)
        endpoints = self.endpoints()
        body = relay_list()
        body["relays_sig_pq"] = scan_response()["scan_sig_pq"]
        with self.assertLogs("vigil.failover", level="WARNING"):
            endpoints.learn(body, key, get_pq_key(self.dir, ""))
        self.assertEqual(endpoints.learned, [])

    def test_a_garbage_pq_half_is_ignored(self):
        """Not-base64, empty and truncated: each fails the same way a forged one does,
        with no exception reaching the check-in loop."""
        key = _ring(SERVER)
        for junk in ("", "not-base64!!", base64.b64encode(b"short").decode()):
            with self.subTest(junk=junk[:12]):
                endpoints = self.endpoints()
                body = relay_list()
                body["relays_sig_pq"] = junk
                with self.assertLogs("vigil.failover", level="WARNING"):
                    endpoints.learn(body, key, get_pq_key(self.dir, ""))
                self.assertEqual(endpoints.learned, [])

    def test_without_a_pinned_key_nothing_changes(self):
        """An agent that never learned a PQ key keeps taking today's lists."""
        (self.dir / "server_pq_key.pin").unlink()
        key = _ring(SERVER)
        endpoints = self.endpoints()
        endpoints.learn(relay_list(with_pq=False), key, get_pq_key(self.dir, ""))
        self.assertEqual(endpoints.learned, ["https://relay.example.com"])

    def test_a_lost_library_keeps_refusing_lists(self):
        """PQ_UNUSABLE is a requirement the agent cannot meet, not an exemption."""
        key = _ring(SERVER)
        endpoints = self.endpoints()
        with self.assertLogs("vigil.failover", level="WARNING"):
            endpoints.learn(relay_list(), key, "pq-required-but-unusable")
        self.assertEqual(endpoints.learned, [])


class CheckListPqTests(_Base):
    def poller(self):
        return agent_poller.Poller(self.config())

    def adopted_ids(self, poller):
        return sorted(poller._checks)

    def test_a_list_signed_by_both_keys_is_adopted(self):
        poller = self.poller()
        poller.learn(check_list(), _ring(SERVER), get_pq_key(self.dir, ""))
        self.assertEqual(self.adopted_ids(poller), ["c-1"])

    def test_a_list_without_the_pq_half_is_ignored(self):
        poller = self.poller()
        with self.assertLogs("vigil.poller", level="WARNING"):
            poller.learn(check_list(with_pq=False), _ring(SERVER), get_pq_key(self.dir, ""))
        self.assertEqual(poller._checks, {})

    def test_a_list_signed_under_another_context_is_ignored(self):
        poller = self.poller()
        with self.assertLogs("vigil.poller", level="WARNING"):
            poller.learn(check_list(context=CTX_SCAN), _ring(SERVER),
                         get_pq_key(self.dir, ""))
        self.assertEqual(poller._checks, {})

    def test_a_pq_half_swapped_from_another_list_is_ignored(self):
        """A genuine `scan_sig_pq` pasted in as `checks_sig_pq`: both halves are
        real signatures and only the context tells them apart."""
        poller = self.poller()
        body = check_list()
        body["checks_sig_pq"] = scan_response()["scan_sig_pq"]
        with self.assertLogs("vigil.poller", level="WARNING"):
            poller.learn(body, _ring(SERVER), get_pq_key(self.dir, ""))
        self.assertEqual(poller._checks, {})

    def test_without_a_pinned_key_nothing_changes(self):
        (self.dir / "server_pq_key.pin").unlink()
        poller = self.poller()
        poller.learn(check_list(with_pq=False), _ring(SERVER), get_pq_key(self.dir, ""))
        self.assertEqual(self.adopted_ids(poller), ["c-1"])


class ScanPqTests(_Base):
    def scanner(self, calls):
        return agent_discovery.Scanner(
            self.config(), run_scan=lambda cidr, ports=None, community=None:
            (calls.append(cidr) or {"cidr": cidr, "scanned": 1, "found": [],
                                    "truncated": False, "seconds": 0.1}),
            start_thread=lambda fn: fn())

    def test_a_scan_signed_by_both_keys_runs(self):
        calls = []
        self.scanner(calls).learn(scan_response(), _ring(SERVER), get_pq_key(self.dir, ""))
        self.assertEqual(calls, ["10.0.0.0/29"])

    def test_a_scan_without_the_pq_half_never_runs(self):
        calls = []
        with self.assertLogs("vigil.discovery", level="WARNING"):
            self.scanner(calls).learn(scan_response(with_pq=False), _ring(SERVER),
                                      get_pq_key(self.dir, ""))
        self.assertEqual(calls, [])

    def test_a_scan_signed_under_another_context_never_runs(self):
        calls = []
        with self.assertLogs("vigil.discovery", level="WARNING"):
            self.scanner(calls).learn(scan_response(context=CTX_RELAYS), _ring(SERVER),
                                      get_pq_key(self.dir, ""))
        self.assertEqual(calls, [])

    def test_without_a_pinned_key_nothing_changes(self):
        (self.dir / "server_pq_key.pin").unlink()
        calls = []
        self.scanner(calls).learn(scan_response(with_pq=False), _ring(SERVER),
                                  get_pq_key(self.dir, ""))
        self.assertEqual(calls, ["10.0.0.0/29"])


class TicketPqTests(_Base):
    def setUp(self):
        super().setUp()
        # Every ticket this class mints lives 60 s from NOW, and the wake thread's
        # own expiry check reads time.time — so it is pinned to the same moment.
        patch = mock.patch.object(sessions.time, "time", return_value=float(NOW))
        patch.start()
        self.addCleanup(patch.stop)

    def check(self, body, pinned=True):
        """The agent's ticket check against a PQ pin that really works: the real
        derived key whenever this build can make one. A test that needs the other
        state — no pin at all — deletes the file and passes `pinned=False`."""
        seen = sessions.SeenNonces()
        return sessions.check_ticket(body, _ring(SERVER), TOKEN, seen, now=float(NOW),
                                     pq_key=_pq_public_key(pq_b64(SERVER)) if pinned
                                     else None)

    def test_a_ticket_signed_by_both_keys_is_accepted(self):
        body = self.check(ticket())
        self.assertEqual(body["sid"], "s-1")

    def test_a_ticket_without_the_pq_half_is_refused(self):
        with self.assertRaises(ValueError) as ctx:
            self.check(ticket(with_pq=False))
        self.assertIn("post-quantum", str(ctx.exception))

    def test_a_ticket_signed_under_another_context_is_refused(self):
        """A genuine ML-DSA signature by the right key over the right bytes, made
        under a relay list's name: only the context tells them apart."""
        body = ticket()
        canonical = _canonical({k: v for k, v in body.items() if k not in ("sig", "sig_pq")})
        body["sig_pq"] = base64.b64encode(
            PQ_SERVER.sign(canonical, context=CTX_RELAYS)).decode()
        with self.assertRaises(ValueError) as ctx:
            self.check(body)
        self.assertIn("post-quantum", str(ctx.exception))

    def test_a_ticket_without_the_pq_half_opens_nothing(self):
        """The refusal where it bites: the wake thread's own door, with the pinned
        PQ key read from this agent's data_dir exactly as in a running agent."""
        config = _remote_shell_config(data_dir=self.dir)
        thread = sessions.WakeThread(config, lambda: _ring(SERVER), lambda: False)
        with self.assertLogs("vigil.sessions", level="WARNING") as logs:
            thread._open(ticket(with_pq=False))
        self.assertEqual(thread._running, [])
        self.assertIn("post-quantum", " ".join(logs.output))

    def test_a_ticket_signed_by_both_keys_reaches_the_session(self):
        config = _remote_shell_config(data_dir=self.dir)
        thread = sessions.WakeThread(config, lambda: _ring(SERVER), lambda: False)
        with mock.patch.object(sessions, "SessionThread", _Started):
            thread._open(ticket())
        self.assertEqual([t.body["sid"] for t in thread._running], ["s-1"])

    def test_a_ticket_from_a_server_the_pq_key_does_not_vouch_for_is_refused(self):
        other = SigningKey.generate()
        with self.assertRaises(ValueError):
            self.check(ticket(signing_key=other, pq=derive_pq(bytes(other))))

    def test_without_a_pinned_key_nothing_changes(self):
        """An agent that never learned a PQ key keeps taking today's tickets:
        `get_pq_key` answers None and the second signature is simply not asked for."""
        (self.dir / "server_pq_key.pin").unlink()
        self.assertIsNone(get_pq_key(self.dir, ""))
        body = self.check(ticket(pq=None, with_pq=False), pinned=False)
        self.assertEqual(body["sid"], "s-1")

    def test_the_field_is_named_exactly_as_the_protocol_says(self):
        """`sig_pq`, the name docs/wire-protocol.md section 4 gives a wake ticket's
        second signature — and not one of the lists' `<part>_sig_pq` names. An agent
        reading a different key would refuse every ticket in silence."""
        body = ticket()
        self.assertIn("sig_pq", body)
        self.assertNotIn("ticket_sig_pq", body)
        # The same field name on the way out of the server: see
        # server/apps/remote/tests/test_ticket_pq.py.

    def test_a_ticket_with_a_garbage_pq_half_is_refused(self):
        for junk in ("", "not-base64!!", base64.b64encode(b"short").decode()):
            with self.subTest(junk=junk[:12]):
                body = ticket()
                body["sig_pq"] = junk
                with self.assertRaises(ValueError) as ctx:
                    self.check(body)
                self.assertIn("post-quantum", str(ctx.exception))


    def test_a_pinned_key_this_build_cannot_use_refuses_every_ticket(self):
        """`get_pq_key` hands back PQ_UNUSABLE when the library lost ML-DSA. That
        is a requirement this agent cannot meet, not an exemption from one."""
        with mock.patch.object(verify, "_mldsa_public_key_class", side_effect=ImportError):
            unusable = get_pq_key(self.dir, "")
        self.assertIs(unusable, verify.PQ_UNUSABLE)
        seen = sessions.SeenNonces()
        with self.assertRaises(ValueError) as ctx:
            sessions.check_ticket(ticket(), _ring(SERVER), TOKEN, seen, now=float(NOW),
                                  pq_key=unusable)
        self.assertIn("post-quantum", str(ctx.exception))


def _pq_public_key(pq_pub_b64: str):
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

    return MLDSA65PublicKey.from_public_bytes(base64.b64decode(pq_pub_b64))


def _ring(key: SigningKey) -> verify.KeyRing:
    """The agent's view of a server key — the same object a check-in builds, so
    what these tests hand a learner is what it gets in production."""
    return verify.KeyRing(base64.b64encode(bytes(key.verify_key)).decode())


class _Started:
    """A SessionThread that never spawns anything: enough to prove the ticket got
    as far as opening a session."""

    def __init__(self, config, body, get_verify_key=None):
        self.body = body

    def is_alive(self):
        return True

    def start(self):
        pass


def _remote_shell_config(**kw):
    """A config with web shells opted in — `_Base.config` alone is a plain agent,
    and the wake thread asks nothing of a host that has not turned sessions on."""
    return AgentConfig(server_url="https://primary.example.com", agent_token=TOKEN,
                       mode="full_control", allow_remote_shell=True, **kw)


class LoopWiringTests(_Base):
    """The run loop hands one PQ key to all three learn calls, and it is the key
    pinned at that moment — not None because nobody thought to look.

    The whole `run_agent` loop is what has to be right here, so this drives it:
    every collector it would otherwise run for real is stubbed where the loop
    reaches it, and one pass is stopped by the sleep that follows it."""

    def test_the_loop_passes_the_pinned_key_to_each_learner(self):
        from contextlib import ExitStack

        from vigil_agent import client as agent_client

        response = {"status": "online",
                    "public_key": base64.b64encode(bytes(SERVER.verify_key)).decode(),
                    "tasks": []}
        with ExitStack() as stack:
            patch = stack.enter_context
            failover = patch(mock.patch.object(agent_main, "failover"))
            poller_cls = patch(mock.patch.object(agent_main, "Poller"))
            scanner_cls = patch(mock.patch.object(agent_main.discovery, "Scanner"))
            patch(mock.patch.object(agent_client, "register", return_value={}))
            patch(mock.patch.object(agent_main, "load_config",
                                    return_value=self.config()))
            # Every collector the loop would otherwise run for real — one of them
            # shells out to a package manager on whatever machine runs the suite.
            for name in ("collect_all", "collect_inventory", "collect_docker_updates",
                         "collect_docker_containers", "collect_docker_resources",
                         "consume_docker_recheck", "reboot_required"):
                patch(mock.patch.object(agent_main.collector, name, return_value=[]))
            patch(mock.patch.object(readings.software, "collect_now"))
            patch(mock.patch.object(readings.software, "take_pending",
                                    return_value=None))
            patch(mock.patch.object(readings.netmap, "collect_network",
                                    return_value=None))
            patch(mock.patch.object(readings.windows_update, "summary",
                                    return_value=None))
            patch(mock.patch.object(readings.windows_update, "take_update_list",
                                    return_value=None))
            patch(mock.patch.object(agent_main, "_container_engines",
                                    return_value=None))
            patch(mock.patch.object(agent_main, "_process_tasks"))
            patch(mock.patch.object(agent_main.sessions, "start"))
            patch(mock.patch.object(agent_main.update_guard, "Probation"))
            patch(mock.patch.object(agent_main, "_warn_on_privilege_mismatch"))
            patch(mock.patch.object(agent_main, "_sleep_interruptible",
                                    side_effect=self._stop_after_one_pass))
            failover.Endpoints.return_value = mock.MagicMock()
            failover.checkin.side_effect = lambda *a, **k: response
            agent_main.run_agent()

        endpoints = failover.Endpoints.return_value
        poller = poller_cls.return_value
        scanner = scanner_cls.return_value
        self.assertEqual(endpoints.learn.call_count, 1,
                         "the loop never learned a relay list")
        # The third argument of each learn: what the server's PQ key is. The
        # loop reads it once per pass and every learner gets that same object.
        loop_pq = get_pq_key(self.dir, "")
        handed = [endpoints.learn.call_args[0][2], poller.learn.call_args[0][2],
                  scanner.learn.call_args[0][2]]
        self.assertEqual(handed, [loop_pq] * 3)
        self.assertEqual(base64.b64encode(loop_pq.public_bytes_raw()).decode(),
                         pq_b64(SERVER))

    def _stop_after_one_pass(self, _seconds):
        agent_main._shutdown = True

    def tearDown(self):
        agent_main._shutdown = False


if __name__ == "__main__":
    unittest.main()
