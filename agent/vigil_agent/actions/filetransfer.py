"""Chunked file transfer (issue #98, phase 1): the ``fetch_file`` action.

The bytes never travel inside a task. The push staged the file once, signed a
sha256, and left one ticket per host; this redeems ours in Range pieces,
hashes as it goes, and only replaces the destination once the whole transfer
matches the signed hash — a stalled or tampered download leaves nothing.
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
