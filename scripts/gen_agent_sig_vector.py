"""The agent request signature, written the way `agent_signature` reads it.

One vector, two runners — the sibling file under ``agent/tests/fixtures/`` is a
byte-identical copy (a server test asserts that), so the canonical string and the
signature over it cannot drift apart between the two languages that have to agree
on them: 66.3 has the agent reproduce this signature from the same seed, before
the server ever sees an agent's own bytes.

Written once by PyNaCl from the fixed seed below, like ``protocol/conformance/
signing.json`` was; nothing regenerates it. If a vector has to change, the
protocol changed and the "Agent request signatures" section of `docs/wire-protocol.md` moves in the same commit.
"""

import base64
import hashlib
import json
from pathlib import Path

from nacl.signing import SigningKey

TARGETS = ("server/apps/hosts/test_fixtures/agent_sig_v1.json",
           "agent/tests/fixtures/agent_sig_v1.json")

#: Derived, not typed, so the seed cannot accidentally be a key anyone ever used
#: for something real. This one signs nothing but this vector.
SEED = hashlib.sha256(b"vigil-agent-sig-v1-conformance-vector").digest()

#: Pinned rather than computed from a clock: `verify_request` refuses a request
#: five minutes off our now, and a vector with a fixed ts needs a fixed "now" to
#: be checked against (the tests take it from here). 2026-01-01T00:00:00Z.
TS = "1767225600"

# A task result rather than a check-in: by the time agents sign anything (66.3)
# a check-in is one of the two things still allowed unsigned, so the vector has to
# be a request that enforcement will actually cover. The params carry a task id
# and an "ok" — nothing that could be mistaken for an instruction if this seed
# ever leaked into a test that dispatched it.
METHOD = "POST"
PATH = "/api/v1/tasks/result/"
BODY = json.dumps({"task_id": "5b8f1c93-6d2e-4a77-9c1b-0e2f4a6d8b21",
                   "state": "success", "output": "ok"}, sort_keys=True).encode("utf-8")
NONCE = "3f9a1c72b5e84d016a2c7d90ef4b8153"

COMMENT = (
    "Issue #66 conformance vector: one Ed25519 agent request signature. Generated "
    "once with PyNaCl and never regenerated. Byte-identical copies live in "
    "server/apps/hosts/test_fixtures/ and agent/tests/fixtures/, and a server test "
    "asserts they match — so changing one byte here is a protocol change made on "
    "both sides in the same commit. See docs/wire-protocol.md, \"Agent request signatures\"."
)


def build() -> dict:
    key = SigningKey(SEED)
    public = bytes(key.verify_key)
    canonical = "\n".join([
        "VIGIL-AGENT-SIG-v1",
        METHOD,
        PATH,
        hashlib.sha256(BODY).hexdigest(),
        TS,
        NONCE,
    ])
    signature = bytes(key.sign(canonical.encode("utf-8")).signature)
    assert len(signature) == 64
    return {
        "_comment": COMMENT,
        "seed_b64": base64.b64encode(SEED).decode("ascii"),
        "pubkey_b64": base64.b64encode(public).decode("ascii"),
        # First 16 hex of SHA-256 over the raw public key — the same derivation on
        # both sides, since a signature names its key by this id.
        "kid": hashlib.sha256(public).hexdigest()[:16],
        "method": METHOD,
        "path": PATH,
        "body_b64": base64.b64encode(BODY).decode("ascii"),
        "ts": TS,
        "unix_ts": int(TS),
        "nonce": NONCE,
        "canonical": canonical,
        "sig_b64": base64.b64encode(signature).decode("ascii"),
    }


def main() -> None:
    # scripts/ sits next to server/ and agent/, so its parent *is* the repo root.
    # (An ancestor walk would stop at lanes/<name>, which also holds directories
    # of these names.)
    root = Path(__file__).resolve().parents[1]
    text = json.dumps(build(), indent=2, ensure_ascii=True) + "\n"
    for relative in TARGETS:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
