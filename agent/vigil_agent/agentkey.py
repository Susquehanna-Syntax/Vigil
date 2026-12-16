"""This agent's own Ed25519 signing key (issue #66).

Every agent action beyond check-in and self-update is signed by a per-agent
keypair that lives on this machine. Relays can forward a signature but cannot
create one, so the private half never leaves here: only the public key and its
short id go to the server.

The seed is written mode 0600 at creation, before anything else in config.py
writes — the same rule the bearer token follows, because this key is a
credential too.
"""

import base64
import hashlib
import logging
import os
import secrets
import stat
import time
from pathlib import Path

from nacl.signing import SigningKey

logger = logging.getLogger("vigil.agentkey")

#: The file's name inside data_dir. Raw 32-byte seed, mode 0600.
AGENT_KEY_FILENAME = "agent_key.ed25519"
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
