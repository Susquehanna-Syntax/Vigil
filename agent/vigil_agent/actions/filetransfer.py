"""Chunked file transfer (issue #98): the ``fetch_file`` and ``upload_file``
actions.

The bytes never travel inside a task. A push stages the file once, signs a
sha256, and leaves one ticket per host; ``fetch_file`` redeems ours in Range
pieces, hashes as it goes, and only replaces the destination once the whole
transfer matches the signed hash — a stalled or tampered download leaves
nothing.

A pull (phase 2) flips the direction: ``upload_file`` reads the named file —
never a sensitive one — hashes it as it streams, and PUTs it to the server in
the same 8 MiB pieces, signing the last one with the digest. The task knows
the ticket only, so a refusal mid-way leaves nothing on the server beyond a
part file that is not yet an upload.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import tempfile
from pathlib import Path

from .. import client
from ..config import AgentConfig
from ..executor import (
    ActionOutput,
    _chown,
    _open_for_read,
    _parse_octal_mode,
    _validate_write_path,
)

_TICKET = re.compile(r"^[0-9a-f-]{36}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")

#: The same ceiling the server stages under; a task naming a bigger file is
#: a bug or an attack, and is refused before the first request.
MAX_FILE_BYTES = 2 * 1024 * 1024 * 1024

#: 8 MiB pieces, fixed by product decision — not a setting. A task may name
#: a smaller piece (tests do); it may never name a larger one.
CHUNK_BYTES = 8 * 1024 * 1024

#: A pull refuses anything larger than this unless the task names a limit —
#: "the whole /var/log" by accident must not fill the server's media volume.
SIZE_LIMIT_DEFAULT = 10 * 1024 * 1024

#: And a task's own size_limit is clamped to this: the server-side store
#: keeps the same ceiling, whatever an operator asks past.
SIZE_LIMIT_MAX = 25 * 1024 * 1024


def _fetch_file(params: dict, config: AgentConfig) -> ActionOutput:
    ticket = str(params.get("ticket_id") or "").strip().lower()
    if not _TICKET.match(ticket):
        raise ValueError(f"Invalid ticket_id: {params.get('ticket_id')!r}")
    sha256 = str(params.get("sha256") or "").strip().lower()
    if not _SHA256.match(sha256):
        raise ValueError(f"Invalid sha256: {params.get('sha256')!r}")
    size = params.get("size")
    if isinstance(size, bool) or not isinstance(size, int) or not 0 < size <= MAX_FILE_BYTES:
        raise ValueError(f"Invalid size: {size!r}")
    dest = _validate_write_path(params.get("dest", ""), config)
    chunk = params.get("chunk_bytes") or CHUNK_BYTES
    if isinstance(chunk, bool) or not isinstance(chunk, int) or not 0 < chunk <= CHUNK_BYTES:
        raise ValueError(f"Invalid chunk_bytes: {chunk!r}")
    mode = _parse_octal_mode(params["mode"]) if params.get("mode") else None
    owner = params.get("owner") or ""
    group = params.get("group") or ""

    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=dest.parent, prefix=f".{dest.name}.", suffix=".part")
    digest = hashlib.sha256()
    try:
        written = 0
        with os.fdopen(fd, "wb") as tmp:
            while written < size:
                end = min(written + chunk, size) - 1
                data = client.fetch_file_chunk(config, ticket, written, end)
                if len(data) != end - written + 1:
                    raise RuntimeError(
                        f"the server answered {len(data)} bytes for a "
                        f"{end - written + 1}-byte range")
                digest.update(data)
                tmp.write(data)
                written = end + 1
            tmp.flush()
            os.fsync(tmp.fileno())
        if digest.hexdigest() != sha256:
            raise ValueError("the downloaded file does not match the signed sha256")
        if mode is not None:
            os.chmod(tmp_name, mode)
        if owner or group:
            _chown(Path(tmp_name), owner, group)
        os.replace(tmp_name, dest)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise
    return ActionOutput(f"Fetched {size} bytes to {dest}",
                        {"path": str(dest), "bytes": size, "sha256": sha256})


def _upload_file(params: dict, config: AgentConfig) -> ActionOutput:
    ticket = str(params.get("ticket_id") or "").strip().lower()
    if not _TICKET.match(ticket):
        raise ValueError(f"Invalid ticket_id: {params.get('ticket_id')!r}")
    size_limit = params.get("size_limit") or SIZE_LIMIT_DEFAULT
    if isinstance(size_limit, bool) or not isinstance(size_limit, int) or size_limit <= 0:
        raise ValueError(f"Invalid size_limit: {size_limit!r}")
    size_limit = min(size_limit, SIZE_LIMIT_MAX)
    chunk = params.get("chunk_bytes")
    if chunk is None or chunk == "":
        chunk = CHUNK_BYTES
    if isinstance(chunk, bool) or not isinstance(chunk, int) or not 0 < chunk <= CHUNK_BYTES:
        raise ValueError(f"Invalid chunk_bytes: {chunk!r}")

    path, fh = _open_for_read(params.get("path", ""), config)
    with fh:
        # The size now is the size that is sent: a log that grows meanwhile
        # ends where it ended when we opened it.
        size = os.fstat(fh.fileno()).st_size
        if size == 0:
            raise ValueError(f"refusing to upload an empty file: {path}")
        if size > size_limit:
            raise ValueError(
                f"{path} is {size} bytes, over the {size_limit}-byte size_limit")

        digest = hashlib.sha256()
        sent = 0
        while sent < size:
            data = fh.read(min(chunk, size - sent))
            if not data:
                raise RuntimeError(f"{path} got shorter while it was read, at byte {sent}")
            digest.update(data)
            final = sent + len(data) >= size
            client.upload_file_chunk(
                config, ticket, sent, sent + len(data) - 1, size, data,
                sha256=digest.hexdigest() if final else None)
            sent += len(data)

    sha256 = digest.hexdigest()
    return ActionOutput(f"Uploaded {size} bytes from {path}",
                        {"path": str(path), "bytes": size, "sha256": sha256})
