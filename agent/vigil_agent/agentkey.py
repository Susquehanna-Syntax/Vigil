"""This agent's own Ed25519 signing key (issue #66).

Every request is signed by a per-agent keypair that lives on this machine.
Relays can forward a signature but cannot create one, so the private half never
leaves here: only the public key and its short id go to the server.

The seed is written mode 0600 at creation, before anything else in config.py
writes — the same rule the bearer token follows, because this key is a
credential too.
"""

import base64
import hashlib
import json
import logging
import os
import secrets
import stat
import threading
import time
from pathlib import Path

from nacl.signing import SigningKey

logger = logging.getLogger("vigil.agentkey")

#: The file's name inside data_dir. Raw 32-byte seed, mode 0600.
AGENT_KEY_FILENAME = "agent_key.ed25519"
#: A new key the server asked for, until the server says it holds it.
NEXT_KEY_FILENAME = "agent_key.next"
#: The id of the key the server confirmed, and when it said so.
STATE_FILENAME = "agent_key.json"
#: Check-ins refused in a row before the bearer token is sent again.
REFUSALS_BEFORE_TOKEN = 3
#: The id an agent names its key by: first 16 hex of the public key's SHA-256.
KEY_ID_LENGTH = 16


def key_path(data_dir: Path) -> Path:
    return Path(data_dir) / AGENT_KEY_FILENAME


def load_or_create(data_dir: Path) -> SigningKey:
    """This agent's signing key, generated on first use.

    A file that is unreadable or the wrong length raises rather than silently
    generating a second identity: a new key means the server sees a different
    host and an admin has to enrol it again. Generating one quietly would turn
    a disk hiccup into a fleet-wide re-enrolment.
    """
    path = key_path(Path(data_dir))
    if path.exists():
        return SigningKey(_read_seed(path))

    # Exclusive create inside _write_seed: two agents sharing this data_dir (or
    # a start racing itself) must not both generate and overwrite, or each keeps
    # a different identity. Whoever loses the race adopts the key on disk.
    if not _write_seed(path):
        logger.info("Another agent wrote %s first; using its key", path)
    else:
        logger.info("Generated this agent's signing key at %s (mode 0600)", path)
    return SigningKey(_read_seed(path))


def _read_seed(path: Path) -> bytes:
    try:
        seed = path.read_bytes()
    except OSError as exc:
        raise RuntimeError(f"cannot read the agent signing key at {path}: {exc}") from exc
    if len(seed) != 32:
        raise RuntimeError(
            f"{path} holds {len(seed)} bytes, not a 32-byte Ed25519 seed. "
            "Restore it from backup or remove the file and re-enrol this host.")
    _tighten(path)
    return seed


def _write_seed(path: Path) -> bool:
    """Create the key file at 0600 with a fresh seed. True if we wrote it.

    False means the file already existed — another process won the race, and its
    key is the one every agent on this host will use.
    """
    seed = bytes(SigningKey.generate())
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        # O_EXCL rather than O_TRUNC: a truncating open would replace a key the
        # other process had just written, leaving two identities on one host.
        # The mode is set at creation, so there is no window where the seed is
        # on disk with the umask's permissions on it (0644 by default).
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return False
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(seed)
            # The seed must survive a crash between here and the first request:
            # losing it after the server enrolled the key means a re-enrolment,
            # and a half-written seed is worse than none.
            handle.flush()
            os.fsync(handle.fileno())
    except Exception:
        _tighten(path)
        raise
    return True


def _tighten(path: Path) -> None:
    if os.name != "posix":
        # Windows has no POSIX mode bits; install.ps1 restricts data_dir with
        # icacls, the same arrangement as agent.yml.
        return
    try:
        st = path.stat()
        if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            os.chmod(path, 0o600)
    except OSError:
        logger.warning("Could not confirm 0600 on %s — check it by hand", path)


class Identity:
    """Which key this agent signs with, and whether its token still has to go
    along.

    Every relay on the path can read the token, so it is left out once the
    server confirms, in a statement signed for this agent, that it holds this
    agent's key. A new key is written beside the old one and takes its place
    only when the server confirms that one: whatever is lost on the way, the
    agent still has the key the server knows.
    """

    def __init__(self, data_dir: Path):
        self._dir = Path(data_dir)
        self._lock = threading.RLock()
        self._refusals = 0
        self._try_next = False
        state = self._read_state()
        self._confirmed = state["confirmed"]
        self._issued = state["issued"]

    # ── what a request needs ─────────────────────────────────────────────

    def signing_key(self) -> SigningKey:
        with self._lock:
            if self._try_next and (new := self._next_key()) is not None:
                return new
            return load_or_create(self._dir)

    def is_confirmed(self, key: SigningKey) -> bool:
        """Whether the server holds *key*, so that a signature is enough."""
        with self._lock:
            return bool(self._confirmed) and self._confirmed == key_id(bytes(key.verify_key))

    def next_key_offer(self, agent_token: str) -> dict | None:
        """The new key for a check-in body, with the proof that this agent
        holds its private half; None when the server asked for none."""
        with self._lock:
            new = self._next_key()
        if new is None:
            return None
        public = public_b64(new)
        fingerprint = hashlib.sha256(agent_token.encode()).hexdigest()
        proof = new.sign(proof_bytes(fingerprint, public)).signature
        return {"public_key": public, "proof": base64.b64encode(proof).decode("ascii")}

    # ── what the server says ─────────────────────────────────────────────

    def learn(self, response, agent_token: str, verify_key, pq_key=None) -> None:
        """Act on the ``agent_key`` statement of a check-in response. One that
        does not verify, or is older than one already taken, changes nothing."""
        from . import verify

        statement = response.get("agent_key") if isinstance(response, dict) else None
        if verify_key is None or not isinstance(statement, dict):
            return
        kid, renew, issued = (statement.get("key_id"), statement.get("renew"),
                              statement.get("issued"))
        if not isinstance(kid, str) or not isinstance(renew, bool) \
                or not isinstance(issued, int) or isinstance(issued, bool):
            return
        canonical = json.dumps({
            "v": 1, "type": "agent-key",
            "agent": hashlib.sha256(agent_token.encode()).hexdigest(),
            "issued": issued, "key_id": kid, "renew": renew}, sort_keys=True).encode()
        if reason := verify.learn_signed_payload(
                verify_key, canonical, statement.get("sig"), pq_key,
                verify.PQ_CTX_AGENT_KEY, statement.get("sig_pq")):
            logger.warning("ignored a signing-key statement that %s", reason)
            return
        with self._lock:
            if issued >= self._issued:
                self._apply(kid, renew, issued)

    def _apply(self, kid: str, renew: bool, issued: int) -> None:
        new = self._next_key()
        if new is not None and kid == key_id(bytes(new.verify_key)):
            os.replace(self._dir / NEXT_KEY_FILENAME, key_path(self._dir))
            logger.info("The server holds this agent's new signing key; the old one is gone")
            new = None
        elif new is not None and not renew:
            # The request was withdrawn, or the server took another key.
            (self._dir / NEXT_KEY_FILENAME).unlink(missing_ok=True)
            new = None
        elif renew and new is None:
            _write_seed(self._dir / NEXT_KEY_FILENAME)
            logger.info("Made a new signing key at the server's request")
        self._try_next = False
        self._refusals = 0
        current = key_id(bytes(load_or_create(self._dir).verify_key))
        confirmed = kid if kid == current else ""
        if (confirmed, issued) != (self._confirmed, self._issued):
            self._confirmed, self._issued = confirmed, issued
            self._save_state()

    def refused(self) -> None:
        """The server turned a check-in away with a 401.

        It may already hold the new key while the answer that said so was lost,
        so the two take turns. After a few refusals the token goes along again:
        it is the only way back for a host whose key was revoked.
        """
        with self._lock:
            self._refusals += 1
            self._try_next = not self._try_next and self._next_key() is not None
            if self._confirmed and self._refusals >= REFUSALS_BEFORE_TOKEN:
                logger.warning("The server no longer accepts this agent's signing key; "
                               "sending its token again")
                self._confirmed = ""
                self._save_state()

    # ── files ────────────────────────────────────────────────────────────

    def _next_key(self) -> SigningKey | None:
        path = self._dir / NEXT_KEY_FILENAME
        try:
            return SigningKey(_read_seed(path)) if path.exists() else None
        except RuntimeError as exc:
            # Never confirmed, so nothing depends on it: make another when asked.
            logger.warning("Dropping an unusable new signing key: %s", exc)
            path.unlink(missing_ok=True)
            return None

    def _read_state(self) -> dict:
        try:
            raw = json.loads((self._dir / STATE_FILENAME).read_text())
            confirmed, issued = raw["confirmed"], raw["issued"]
        except (OSError, ValueError, KeyError, TypeError):
            return {"confirmed": "", "issued": 0}
        if not isinstance(confirmed, str) or type(issued) is not int:
            return {"confirmed": "", "issued": 0}
        return {"confirmed": confirmed, "issued": issued}

    def _save_state(self) -> None:
        path = self._dir / STATE_FILENAME
        tmp = path.with_name(path.name + ".tmp")
        try:
            tmp.write_text(json.dumps({"confirmed": self._confirmed, "issued": self._issued}))
            os.replace(tmp, path)
        except OSError:
            logger.warning("Could not save %s", path)


_identities: dict[str, Identity] = {}
_identities_lock = threading.Lock()


def identity(data_dir: Path) -> Identity:
    """The one Identity for *data_dir*: every thread that talks to the server
    must agree on which key is in use."""
    with _identities_lock:
        name = str(data_dir)
        if name not in _identities:
            _identities[name] = Identity(data_dir)
        return _identities[name]


def proof_bytes(token_fingerprint: str, public_key: str) -> bytes:
    """What a new key signs to prove its holder offers it. A copy of the
    server's ``apps/hosts/agent_keys.py:proof_bytes``."""
    return "\n".join(("VIGIL-AGENT-KEY-v1", token_fingerprint, public_key)).encode()


def key_id(public_key_bytes: bytes) -> str:
    """The key's short id: first 16 hex of its SHA-256.

    Must match the server's derivation (`apps/hosts/models.py:agent_key_id`) —
    both sides compute an id from the same 32 raw bytes and must never disagree,
    because a signature names its key by this id.
    """
    return hashlib.sha256(bytes(public_key_bytes)).hexdigest()[:KEY_ID_LENGTH]


def public_b64(key: SigningKey) -> str:
    """The public half, standard base64 — what the server stores."""
    return base64.b64encode(bytes(key.verify_key)).decode()


# ---------------------------------------------------------------------------
# Request signatures (issue #66, phase 66.3)
# ---------------------------------------------------------------------------

#: The header an agent's signed requests carry. Deliberately not `X-Vigil-*`:
#: relays and the server's link drop that prefix off forwarded requests.
SIGNATURE_HEADER = "Vigil-Agent-Signature"
#: Names this agent to the server when the token is left out: its SHA-256.
AGENT_ID_HEADER = "Vigil-Agent-Id"


def canonical_bytes(method: str, path_with_query: str, body: bytes,
                    ts: str, nonce: str) -> bytes:
    """The exact bytes this agent signs, per docs/wire-protocol.md.

    A byte copy of the server's `apps/hosts/agent_signature.py:canonical_bytes`;
    the conformance vector `tests/fixtures/agent_sig_v1.json` is what keeps the
    two copies honest. `path_with_query` is the path *as requests will send it*
    (see client._auth_headers) — signing the URL string a caller passed in would
    break on any character requests re-quotes.
    """
    return "\n".join((
        "VIGIL-AGENT-SIG-v1",
        method.upper(),
        path_with_query,
        hashlib.sha256(body or b"").hexdigest(),
        ts,
        nonce,
    )).encode("utf-8")


def header_value(kid: str, ts: str, nonce: str, sig_b64: str) -> str:
    """`v1 kid="…" ts="…" nonce="…" sig="…"` — four quoted fields, single spaces.

    The shape the server's `parse_header` accepts; anything else is refused as
    `malformed signature`.
    """
    return f'v1 kid="{kid}" ts="{ts}" nonce="{nonce}" sig="{sig_b64}"'


def sign_request(key: SigningKey, method: str, path_with_query: str,
                 body: bytes, ts=None, nonce=None) -> str:
    """The `Vigil-Agent-Signature` value for one request.

    *ts* and *nonce* default to now and a fresh 16-byte hex nonce; a caller
    passes them only to reproduce a vector. The server checks the timestamp is
    within 300 s of its clock and refuses a repeated nonce per key, so both
    must be per-request rather than per-session.
    """
    ts = str(int(time.time())) if ts is None else str(ts)
    nonce = secrets.token_hex(16) if nonce is None else nonce
    message = canonical_bytes(method, path_with_query, body, ts, nonce)
    signature = key.sign(message).signature
    return header_value(key_id(bytes(key.verify_key)), ts, nonce,
                        base64.b64encode(signature).decode("ascii"))
