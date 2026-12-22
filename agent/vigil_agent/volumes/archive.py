"""The backup file: a gzipped tar in encrypted pieces, and moving it.

The format is the one the server's own sealed backups use (``apps/instance/
sealing.py``) with a random key per backup instead of a passphrase::

    "VIGILVOL" | version | nonce prefix (8) | length (4) + AES-256-GCM piece | ...

Every piece is bound to the header, to its place, and to whether it is the last, so
a file that was cut short, reordered or changed does not open.
"""

import hashlib
import logging
import os
import struct
import time
import zlib

import requests
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from urllib3.exceptions import HTTPError

logger = logging.getLogger("vigil.volumes")

MAGIC = b"VIGILVOL"
VERSION = 1
CHUNK = 1024 * 1024
_HEADER = len(MAGIC) + 1 + 8
#: Some storage wants parts of one size, and none takes more than 10000: 312 GB.
PART_BYTES = 32 * 1024 * 1024
MAX_PARTS = 10000
_TIMEOUT = (10, 300)
_TRIES = 4


def gzipped(read):
    """The gzip of what *read(size)* returns."""
    packer = zlib.compressobj(3, zlib.DEFLATED, 16 + zlib.MAX_WBITS)
    while block := read(CHUNK):
        if packed := packer.compress(block):
            yield packed
    yield packer.flush()


def gunzipped(blocks):
    unpacker = zlib.decompressobj(16 + zlib.MAX_WBITS)
    for block in blocks:
        while block:
            yield unpacker.decompress(block, CHUNK)
            block = unpacker.unconsumed_tail
    yield unpacker.flush()
    if not unpacker.eof:
        raise RuntimeError("the backup ends too early")


def sized(blocks, size: int):
    """The same bytes in pieces of *size*; the last may be shorter."""
    held = bytearray()
    for block in blocks:
        held += block
        while len(held) >= size:
            yield bytes(held[:size])
            del held[:size]
    if held:
        yield bytes(held)


def sealed(blocks, key: bytes):
    prefix = os.urandom(8)
    header = MAGIC + bytes([VERSION]) + prefix
    yield header
    cipher = AESGCM(key)
    pieces = sized(blocks, CHUNK)
    piece, number = next(pieces, b""), 0
    while piece is not None:
        following = next(pieces, None)
        data = cipher.encrypt(prefix + struct.pack(">I", number), piece,
                              header + (b"\x01" if following is None else b"\x00"))
        yield struct.pack(">I", len(data)) + data
        piece, number = following, number + 1


def unsealed(read, key: bytes):
    """What was sealed. Raises RuntimeError on the first piece that is not right."""
    header = _exactly(read, _HEADER)
    if header[:len(MAGIC)] != MAGIC or header[len(MAGIC)] != VERSION:
        raise RuntimeError("this is not a Vigil volume backup")
    prefix, cipher, number = header[len(MAGIC) + 1:], AESGCM(key), 0
    size = _exactly(read, 4)
    while size:
        length = struct.unpack(">I", size)[0]
        if length > CHUNK + 16:
            raise RuntimeError("the backup is damaged")
        data = _exactly(read, length)
        size = read(4)
        if len(size) not in (0, 4):
            raise RuntimeError("the backup ends too early")
        try:
            yield cipher.decrypt(prefix + struct.pack(">I", number), data,
                                 header + (b"\x00" if size else b"\x01"))
        except InvalidTag:
            raise RuntimeError("the backup is damaged, or this is not its key") from None
        number += 1


def _exactly(read, size: int) -> bytes:
    data = read(size)
    if len(data) != size:
        raise RuntimeError("the backup ends too early")
    return data


# ── To and from storage ──────────────────────────────────────────────────────


def upload(blocks, part_url) -> dict:
    """Send *blocks* as the parts of one upload. ``part_url(number)`` gives the address
    for a part; it is asked again when a try fails, because addresses expire."""
    digest, size, etags = hashlib.sha256(), 0, []
    for number, data in enumerate(sized(blocks, PART_BYTES), 1):
        if number > MAX_PARTS:
            raise RuntimeError("the backup is larger than one upload can hold (312 GB)")
        digest.update(data)
        size += len(data)
        etags.append(_send_part(part_url, number, data))
    return {"size": size, "sha256": digest.hexdigest(), "etags": etags}


def _send_part(part_url, number: int, data: bytes) -> str:
    for attempt in range(1, _TRIES + 1):
        try:
            resp = requests.put(part_url(number, fresh=attempt > 1), data=data,
                                timeout=_TIMEOUT, allow_redirects=False)
            if resp.status_code == 200 and resp.headers.get("ETag"):
                return resp.headers["ETag"]
            problem = f"storage answered {resp.status_code}"
        except requests.RequestException as exc:
            problem = type(exc).__name__        # its text holds the signed address
        logger.warning("part %d was not taken (try %d): %s", number, attempt, problem)
        if attempt < _TRIES:
            time.sleep(5 * attempt)
    raise RuntimeError(f"part {number} could not be uploaded: {problem}")


class Download:
    """A backup as a file to read from. A connection that breaks is picked up where
    it stopped, with a new address."""

    def __init__(self, source_url):
        self._source_url = source_url
        self._resp = None
        self._at = 0
        self._total = None
        self._digest = hashlib.sha256()

    @property
    def sha256(self) -> str:
        return self._digest.hexdigest()

    def read(self, size: int) -> bytes:
        """*size* bytes; fewer only at the end."""
        held, tries = bytearray(), 0
        while len(held) < size and self._at != self._total:
            try:
                if self._resp is None:
                    self._connect()
                data = self._resp.raw.read(size - len(held))
                if not data:
                    raise OSError("the connection closed early")
            except (requests.RequestException, HTTPError, OSError) as exc:
                self.close()
                tries += 1
                if tries >= _TRIES:
                    raise RuntimeError(f"the download broke off: {type(exc).__name__}") from None
                time.sleep(5 * tries)
                continue
            held += data
            self._at += len(data)
        self._digest.update(held)
        return bytes(held)

    def _connect(self) -> None:
        resp = requests.get(self._source_url(), stream=True, timeout=_TIMEOUT,
                            allow_redirects=False,
                            headers={"Range": f"bytes={self._at}-", "Accept-Encoding": "identity"})
        left = resp.headers.get("Content-Length", "")
        # A 200 is the whole file again, which only fits at the start.
        if resp.status_code not in ((206,) if self._at else (200, 206)) or not left.isdigit():
            resp.close()
            raise RuntimeError(f"storage answered {resp.status_code}")
        self._resp, self._total = resp, self._at + int(left)

    def close(self) -> None:
        if self._resp is not None:
            self._resp.close()
            self._resp = None
