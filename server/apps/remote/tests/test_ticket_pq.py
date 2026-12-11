"""pq.3 item 5: a wake ticket for a PQ agent carries ML-DSA too.

A ticket is the fourth thing Vigil signs with the task key, and it is the one
that does not travel in a check-in response — so it cannot read the features an
agent just advertised off this request's body. It reads them off the host row the
agent itself wrote at its last check-in, which is what `agent_requests_pq` means
and what these tests pin: the same rule, from a different place on the server.

Both halves are checked against the real primitives, over the exact canonical
bytes the Ed25519 signature covers.
"""
import base64
import json
from types import SimpleNamespace
from unittest import mock

from django.test import TestCase, override_settings

from apps.hosts.models import Host
from vigil import pqsign, signing
from vigil.signing import agent_fingerprint

from ..tickets import make_ticket, verify_ticket

SEED = base64.b64encode(b"\x07" * 32).decode()
TOKEN = "a" * 64


def pq_verify(pub_b64: str, signature_b64: str, payload: bytes, context: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

    try:
        MLDSA65PublicKey.from_public_bytes(base64.b64decode(pub_b64)).verify(
            base64.b64decode(signature_b64), payload, context=context)
    except InvalidSignature:
        return False
    return True


def ticket_body(ticket: dict) -> bytes:
    """The canonical bytes both signatures cover: every field but the two
    signatures themselves."""
    body = {k: v for k, v in ticket.items() if k not in ("sig", "sig_pq")}
    return json.dumps(body, sort_keys=True).encode()


def fake_session(features=(), kind="shell", container="") -> SimpleNamespace:
    """A stand-in row with an agent that advertised *features* last check-in."""
    return SimpleNamespace(
        id="11111111-2222-3333-4444-555555555555",
        host_id="66666666-7777-8888-9999-000000000000",
        kind=kind,
        container=container,
        nonce="ab" * 16,
        host=SimpleNamespace(token_fingerprint=agent_fingerprint(TOKEN),
                             agent_requests_pq=lambda: ("signed_pq" in features
                                                        and "signed_v2" in features)),
    )


@override_settings(VIGIL_SIGNING_KEY_SEED=SEED, VIGIL_SIGNING_KEY_NEXT_SEED="")
class TicketPqTests(TestCase):
    def setUp(self):
        signing.reset_cache()
        self.addCleanup(signing.reset_cache)
        self.pq_pub = pqsign.pq_public_b64(signing.get_signing_key())

    def test_a_pq_agent_is_asked_twice(self):
        ticket = make_ticket(fake_session(features=["signed_v2", "signed_pq"]))
        self.assertIn("sig_pq", ticket)
        self.assertTrue(pq_verify(self.pq_pub, ticket["sig_pq"], ticket_body(ticket),
                                  pqsign.CTX_TICKET))

    def test_the_ed25519_half_still_covers_the_same_bytes(self):
        ticket = make_ticket(fake_session(features=["signed_v2", "signed_pq"]))
        signing.get_signing_key().verify_key.verify(ticket_body(ticket),
                                                   base64.b64decode(ticket["sig"]))

    def test_an_agent_that_did_not_ask_gets_today_s_ticket(self):
        for features in ([], ["relevant"], ["signed_v2"], ["signed_pq"]):
            with self.subTest(features=features):
                ticket = make_ticket(fake_session(features=features))
                self.assertNotIn("sig_pq", ticket)

    def test_the_pq_half_cannot_be_moved_to_another_ticket(self):
        first = make_ticket(fake_session(features=["signed_v2", "signed_pq"],
                                         kind="shell"))
        second = make_ticket(fake_session(features=["signed_v2", "signed_pq"],
                                          kind="container", container="web-1"))
        forged = {**second, "sig_pq": first["sig_pq"]}
        self.assertFalse(pq_verify(self.pq_pub, forged["sig_pq"], ticket_body(forged),
                                   pqsign.CTX_TICKET))

    def test_the_ticket_context_is_not_the_task_one(self):
        """The one payload here that is not a list: it signs under its own name,
        so a task signature can never pass as a wake ticket's PQ half."""
        ticket = make_ticket(fake_session(features=["signed_v2", "signed_pq"]))
        for other in (pqsign.CTX_TASK, pqsign.CTX_RELAYS, pqsign.CTX_CHECKS,
                      pqsign.CTX_SCAN, b""):
            with self.subTest(other=other):
                self.assertFalse(pq_verify(self.pq_pub, ticket["sig_pq"],
                                           ticket_body(ticket), other))

    def test_an_install_without_ml_dsa_sends_no_pq_field(self):
        # The agent that pinned a PQ key will refuse this ticket; the field being
        # absent is what makes that refusal visible rather than a broken session.
        with mock.patch.object(pqsign, "sign_pq", return_value=None):
            ticket = make_ticket(fake_session(features=["signed_v2", "signed_pq"]))
        self.assertNotIn("sig_pq", ticket)
        self.assertIn("sig", ticket)

    def test_the_server_reference_verifier_still_accepts_a_pq_ticket(self):
        """`verify_ticket` is the reference the agent ports: it ignores the new
        field and keeps checking the half it knows."""
        ticket = make_ticket(fake_session(features=["signed_v2", "signed_pq"]))
        body = verify_ticket(ticket, agent_token=TOKEN)
        self.assertEqual(body["kind"], "shell")

    def test_a_stand_in_row_that_carries_no_features_mints_an_ed25519_ticket(self):
        # Test fixtures and any caller with a bare row: nothing asked, nothing added.
        plain = fake_session()
        del plain.host.agent_requests_pq
        ticket = make_ticket(plain)
        self.assertNotIn("sig_pq", ticket)


class HostFeatureTests(TestCase):
    """Where the answer comes from: the agent's own last check-in."""

    def test_a_host_needs_both_features_to_be_asked_twice(self):
        host = Host.objects.create(hostname="pq3-tok", agent_token="tok-" + "q" * 32,
                                   status=Host.Status.ONLINE, mode=Host.Mode.MANAGED)
        self.assertFalse(host.agent_requests_pq())
        host.agent_features = ["signed_v2"]
        self.assertFalse(host.agent_requests_pq())
        host.agent_features = ["signed_pq"]
        self.assertFalse(host.agent_requests_pq())
        host.agent_features = ["relevant", "signed_v2", "signed_pq"]
        self.assertTrue(host.agent_requests_pq())
        host.save()
        host.refresh_from_db()
        self.assertTrue(host.agent_requests_pq())
