"""Reading public keys as people paste them."""

from __future__ import annotations

import base64
import binascii
import hashlib
import re

TYPES = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
         "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com",
         "sk-ecdsa-sha2-nistp256@openssh.com")
MIN_RSA_BITS = 3072
MAX_KEYS = 200


class KeyProblem(ValueError):
    """What is wrong with a key, in words for the person who pasted it."""


def _fields(blob: bytes) -> list[bytes]:
    """The length-prefixed fields a public key is made of."""
    found = []
    while blob:
        size = int.from_bytes(blob[:4], "big")
        if len(blob) < 4 + size:
            raise KeyProblem("the key is cut short")
        found.append(blob[4:4 + size])
        blob = blob[4 + size:]
    return found


def clean_key(line: str) -> str:
    """*line* as ``type base64 comment``. Raises KeyProblem."""
    if "PRIVATE KEY" in line:
        raise KeyProblem("that is a private key: paste the .pub file, and replace this key pair")
    parts = line.split(None, 2)
    if len(parts) < 2 or parts[0] not in TYPES:
        raise KeyProblem("a key starts with its type (ssh-ed25519, ecdsa-… or ssh-rsa); "
                         "options in front of it are not supported")
    try:
        fields = _fields(base64.b64decode(parts[1], validate=True))
    except (binascii.Error, ValueError) as exc:
        raise KeyProblem(str(exc) if isinstance(exc, KeyProblem) else "the key is not valid base64") from None
    if len(fields) < 2 or fields[0] != parts[0].encode():
        raise KeyProblem("the key does not match its type")
    if parts[0] == "ssh-rsa":
        bits = int.from_bytes(fields[-1], "big").bit_length()
        if len(fields) != 3 or bits < MIN_RSA_BITS:
            raise KeyProblem(f"RSA keys need at least {MIN_RSA_BITS} bits, this one has {bits}")
    comment = re.sub(r"[^ -~]", "", parts[2]).strip()[:200] if len(parts) > 2 else ""
    return " ".join(filter(None, (parts[0], parts[1], comment)))


def clean_keys(text: str) -> list[str]:
    """One key per line; blank lines and # comments are skipped, repeats dropped."""
    keys: dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            key = clean_key(line)
        except KeyProblem as exc:
            raise KeyProblem(f"line {number}: {exc}") from None
        keys.setdefault(key.split()[1], key)
    if len(keys) > MAX_KEYS:
        raise KeyProblem(f"at most {MAX_KEYS} keys in one set")
    return list(keys.values())


def fingerprint(key: str) -> str:
    """As ``ssh-keygen -l`` prints it."""
    digest = hashlib.sha256(base64.b64decode(key.split()[1])).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")
