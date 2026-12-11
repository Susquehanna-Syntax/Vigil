"""The wire-protocol vectors, run against the server's own code.

`docs/wire-protocol.md` is the prose; `protocol/conformance/*.json` are the
vectors; this is one of the two runners (the other is
`agent/tests/test_conformance.py`). Both sides read the same files, so a change
to signing or to the expression language has to change the vectors in the same
commit — anything else fails here or there.

The signing vectors carry the exact canonical JSON text and its signature,
produced once by `sign_task` / `sign_task_v2` with the test seed in the file.
Ed25519 is deterministic, so re-signing must reproduce them byte for byte.
"""

import base64
import json
import types
from pathlib import Path
from unittest import mock

from django.conf import settings
from django.test import SimpleTestCase
from nacl.signing import SigningKey

from apps.tasks import expression
from vigil import pqsign, signing

VECTORS = Path(settings.BASE_DIR).parent / "protocol" / "conformance"


def _load(name: str) -> dict:
    return json.loads((VECTORS / name).read_text(encoding="utf-8"))


def _task(case: dict):
    return types.SimpleNamespace(**case["task"])


def _fields(case: dict) -> dict:
    """The signed field set, built the way the signer builds it."""
    task = case["task"]
    fields = {
        "id": task["id"],
        "host_id": task["host_id"],
        "action": task["action"],
        "params": task["params"],
        "nonce": task["nonce"],
        "ttl_seconds": task["ttl_seconds"],
    }
    if case["version"] == 2:
        fields.update({
            "dispatched_at": case["dispatched_at"],
            "agent": signing.agent_fingerprint(case["agent_token"]),
            "v": 2,
        })
    return fields


_CASE_NAMES = ({c["name"] for c in _load("signing.json")["cases"]}
               | {c["name"] for c in _load("expressions.json")["cases"]})

#: The one thing that must survive from the file's previous contents whenever the
#: PQ section is regenerated (scripts/gen-pq-conformance.py).
_PQ_KEYS = frozenset({"note", "info", "context", "contexts", "case",
                      "public_key_b64", "signature_b64"})


class ExpressionVectorTests(SimpleTestCase):
    """Every expression vector, evaluated and validated as the server does."""

    def test_every_case_name_says_what_it_pins(self):
        """Case names are the readable half of a failure, so they are part of the
        file's contract rather than decoration."""
        for name in ("v1_flat_params", "v2_nested_list_and_non_ascii",
                     "ordering_against_string_is_false_not_error",
                     "missing_name_compares_equal_to_none"):
            self.assertIn(name, _CASE_NAMES)

    def test_evaluate_vectors(self):
        cases = _load("expressions.json")["cases"]
        evaluated = [c for c in cases if "result" in c]
        self.assertTrue(evaluated)
        for case in evaluated:
            with self.subTest(case["name"]):
                self.assertEqual(expression.evaluate(case["expr"], case["context"]),
                                 case["result"])

    def test_validate_rejects_the_error_vectors(self):
        cases = _load("expressions.json")["cases"]
        refused = [c for c in cases if c.get("error")]
        self.assertTrue(refused)
        for case in refused:
            with self.subTest(case["name"]), self.assertRaises(expression.ExprError):
                expression.validate(case["expr"])

    def test_steps_shape_vectors_are_refused_by_the_step_ref_check(self):
        """`validate` lets a misshapen `steps` read through; the spec layer is
        what refuses it, so those vectors pin `referenced_steps`."""
        cases = _load("expressions.json")["cases"]
        shaped = [c for c in cases if c.get("steps_shape_error")]
        self.assertTrue(shaped)
        for case in shaped:
            with self.subTest(case["name"]), self.assertRaises(expression.ExprError):
                expression.validate(case["expr"])
                expression.referenced_steps(case["expr"])


class SigningVectorTests(SimpleTestCase):
    """The server reproduces every canonical payload and signature."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.vectors = _load("signing.json")
        cls.key = SigningKey(base64.b64decode(cls.vectors["seed_b64"]))
        patcher = mock.patch.object(signing, "get_signing_key", return_value=cls.key)
        patcher.start()
        cls.addClassCleanup(patcher.stop)

    def test_public_key_matches_the_seed(self):
        self.assertEqual(
            self.vectors["public_key_b64"],
            base64.b64encode(bytes(self.key.verify_key)).decode())

    def test_canonical_payload_text(self):
        for case in self.vectors["cases"]:
            with self.subTest(case["name"]):
                self.assertEqual(
                    json.dumps(_fields(case), sort_keys=True), case["canonical"])

    def test_signature_matches_the_vector(self):
        for case in self.vectors["cases"]:
            with self.subTest(case["name"]):
                task = _task(case)
                if case["version"] == 1:
                    signature = signing.sign_task(task)
                else:
                    signature = signing.sign_task_v2(
                        task, case["dispatched_at"],
                        signing.agent_fingerprint(case["agent_token"]))
                self.assertEqual(signature, case["signature_b64"])


class PqVectorTests(SimpleTestCase):
    """The `pq` section: the derived key byte for byte, and the stored signature
    verified — never regenerated.

    ML-DSA signing in `cryptography` is hedged (randomized), so a fresh signature
    over these same bytes is a *different* valid signature. The vector therefore
    pins two things that are stable: which key the derivation produces, and that a
    signature someone recorded once still verifies. Both come from `seed_b64`
    alone, which is the whole promise of the derivation (docs/wire-protocol.md
    section 4) — no new secret to keep, and `signing_key rotate` moves both keys."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.vectors = _load("signing.json")
        cls.pq = cls.vectors["pq"]
        # A missing `case` pointer is a file-shape fault, not behaviour: refused
        # where it is found so one broken name does not hide the six content checks
        # below as a class-level error.
        named = [c for c in cls.vectors["cases"] if c["name"] == cls.pq["case"]]
        if len(named) != 1:
            raise AssertionError(
                f"pq.case names {cls.pq['case']!r}, which is not exactly one case "
                "in this file")
        cls.case = named[0]

    def test_the_pq_key_is_derived_from_the_ed25519_seed(self):
        """The third copy of the rule: `server/vigil/pqsign.py`, the agent's test
        suite, and this one all have to land on the same key."""
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
        from cryptography.hazmat.primitives.hashes import SHA256
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        seed = HKDF(algorithm=SHA256(), length=32, salt=None,
                    info=self.pq["info"].encode()).derive(
            base64.b64decode(self.vectors["seed_b64"]))
        derived = MLDSA65PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()
        self.assertEqual(base64.b64encode(derived).decode(), self.pq["public_key_b64"])

    def test_the_stored_signature_verifies_over_the_case_canonical_bytes(self):
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

        pub = MLDSA65PublicKey.from_public_bytes(
            base64.b64decode(self.pq["public_key_b64"]))
        payload = self.case["canonical"].encode()
        try:
            pub.verify(base64.b64decode(self.pq["signature_b64"]), payload,
                       context=self.pq["context"].encode())
        except InvalidSignature as exc:
            self.fail(f"the pinned ML-DSA signature no longer verifies: {exc}")

    def test_the_signature_is_refused_for_another_payload_or_context(self):
        """Both halves of the rule the contexts exist for: a signature over these
        bytes is worthless under another name, and one under this name worthless
        over another payload. A relay that could move `sig_pq` from a check list to
        a scan would otherwise be moving a genuine signature."""
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

        pub = MLDSA65PublicKey.from_public_bytes(
            base64.b64decode(self.pq["public_key_b64"]))
        signature = base64.b64decode(self.pq["signature_b64"])
        canonical = self.case["canonical"].encode()
        context = self.pq["context"].encode()

        tampered = json.loads(canonical) | {"ttl_seconds": 86_400}
        other_payloads = [b"", json.dumps(tampered, sort_keys=True).encode(),
                          canonical + b" "]
        for payload in other_payloads:
            with self.subTest(payload=payload[:24]), self.assertRaises(InvalidSignature):
                pub.verify(signature, payload, context=context)

        # The three list contexts pq.3 added, and no context at all: a task's PQ
        # half must not pass as any of them.
        for other in (pqsign.CTX_RELAYS, pqsign.CTX_CHECKS, pqsign.CTX_SCAN,
                      pqsign.CTX_TICKET, b""):
            with self.subTest(context=other), self.assertRaises(InvalidSignature):
                pub.verify(signature, canonical, context=other)

    def test_the_server_signer_produces_a_signature_that_verifies(self):
        """The server's own path over the vector's bytes: hedged, so a different
        signature each time — and both valid under the pinned key."""
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

        patcher = mock.patch.object(signing, "get_signing_key",
                                    return_value=SigningKey(
                                        base64.b64decode(self.vectors["seed_b64"])))
        patcher.start()
        self.addCleanup(patcher.stop)
        payload = self.case["canonical"].encode()
        signature = pqsign.sign_pq(payload, self.pq["context"].encode())
        self.assertIsNotNone(signature)
        pub = MLDSA65PublicKey.from_public_bytes(
            base64.b64decode(self.pq["public_key_b64"]))
        try:
            pub.verify(base64.b64decode(signature), payload,
                       context=self.pq["context"].encode())
        except InvalidSignature as exc:
            self.fail(f"a fresh server signature must verify: {exc}")

    def test_the_task_context_is_what_the_wire_names(self):
        """`vigil-task-v2` is the one context a task is signed under, here and in
        `pqsign.CTX_TASK`; a vector that quietly changed context would pin a
        signature no verifier asks for."""
        self.assertEqual(self.pq["context"], "vigil-task-v2")
        self.assertEqual(pqsign.CTX_TASK.decode(), self.pq["context"])
        self.assertEqual(pqsign.PQ_INFO.decode(), self.pq["info"])

    def test_every_payload_kind_the_file_names_is_one_the_server_signs_under(self):
        """The six payload kinds the file names, against the server's own constants.

        A context is invisible to anything that both signs and checks with the same
        wrong name: an install whose ticket signature was made under a relay list's
        context would ship, verify against itself, and have every PQ agent refuse
        its tickets. The file is the only copy of that list outside the code."""
        from vigil import pqsign

        named = {"task": pqsign.CTX_TASK, "relays": pqsign.CTX_RELAYS,
                 "checks": pqsign.CTX_CHECKS, "scan": pqsign.CTX_SCAN,
                 "ticket": pqsign.CTX_TICKET, "rotation": pqsign.CTX_ROTATION}
        self.assertEqual(self.pq["contexts"],
                         {kind: constant.decode() for kind, constant in named.items()})

    def test_the_pinned_case_is_one_of_the_file_s_own_cases(self):
        """`case` names a case this file signs, and a v2 one: `signature_b64` is
        over that case's `canonical`, so a pointer to a v1 payload — or to nothing
        — would leave the pinned key verifying a signature on no named vector.
        Looked up rather than taken from `setUpClass`, which resolves the same name
        and so could not notice a wrong one."""
        named = [c for c in self.vectors["cases"] if c["name"] == self.pq["case"]]
        self.assertEqual(len(named), 1, f"no case named {self.pq['case']!r}")
        self.assertEqual(named[0]["version"], 2)

    def test_the_section_has_the_shape_both_runners_read(self):
        """`_PQ_KEYS`, and the JSON type under each of those keys. The other tests
        in this class each pin one field's *content* — that they would also error
        out on a missing or renamed key is not what this one is for; it fails once,
        naming the field. The types are what `scripts/gen-pq-conformance.py` writes,
        and a third-party implementation reads this file as the shape."""
        self.assertEqual(frozenset(self.pq), _PQ_KEYS)
        for key in ("note", "info", "context", "case",
                    "public_key_b64", "signature_b64"):
            with self.subTest(key=key):
                self.assertIsInstance(self.pq[key], str)
        self.assertEqual(
            {k: type(v).__name__ for k, v in self.pq["contexts"].items()},
            {kind: "str" for kind in ("task", "relays", "checks", "scan",
                                      "ticket", "rotation")})
