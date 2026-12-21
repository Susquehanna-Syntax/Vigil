"""The live file browser (98.3): what a ``files`` session does when it is asked.

The file browser page lists one directory at a time over the session WebSocket
the server opened with a signed ticket, and this module answers. It is strictly
read-only: ``list``, ``stat`` and ``send`` are the whole vocabulary, there is
no op that writes, and a write op answers as an unknown one. ``send`` is the
only op with a side effect, and what it does is hand one file to the server
through the phase 2 pull path — the same ``_upload_file`` a task would run,
behind the same allowlist check a task would need.

Every path goes through the executor's own validators, so the browser gets
exactly the reads a task could have done anyway: pseudo-filesystems are out
(``_validate_path``), and so are the sensitive files, the agent's own config
and data directory (the checks ``_open_for_read`` makes on a name). A ``..``
component is refused before resolution rather than after it: the page
navigates by absolute path and has no use for one, and refusing it here makes
"escaped the named directory" a shape that cannot arrive, whatever the path
resolves to.

Frames are the docker channel's shape — ``{"id", "op", …}`` in, ``{"id",
"ok": true, "data"}`` or ``{"id", "ok": false, "error"}`` out — and a frame
this module does not own (a shell's ``out``, a stray ``resize``) is ignored
rather than failed, because the session channel carries whatever the page in
front of it happens to send.
"""

from __future__ import annotations

import json
import logging
import os
import re
import stat
import threading
from pathlib import Path

# executor first: it imports the action modules at its end, and importing one
# of those first would find it half-initialised.
from . import executor
from .config import AgentConfig

logger = logging.getLogger("vigil.files")

#: The same ceiling the server puts on a session frame. A request that big is
#: a bug or an attempt to make the agent parse what nobody typed, and it is
#: refused before its op is looked at.
MAX_FRAME_BYTES = 64 * 1024

#: The ceiling on one reply, so a directory cannot turn the session channel
#: into a memory problem. Entries are dropped from the end — a page can ask
#: for less — rather than cutting JSON mid-token.
MAX_OUTPUT_BYTES = 256 * 1024

#: Entries one ``list`` answers with when the page does not ask, and the most
#: it may ever ask for. More than this is a shell's job, not a browser tab's.
DEFAULT_LIMIT = 200
MAX_LIMIT = 500

#: A pull ticket id, exactly as the phase 2 transfer path spells it.
_TICKET = re.compile(r"^[0-9a-f-]{36}$")

#: The ops this handler owns. Anything else is unknown, writes included.
OPS = ("list", "stat", "send")


class Refused(Exception):
    """Why an op will not be run, in words the operator should see."""


def checked_path(value) -> Path:
    """The named path, resolved, with the escapes and pseudo-filesystems the
    executor already refuses — and ``..`` refused on the way in, so a browser
    cannot spell its way out of the directory it named.
    """
    if not isinstance(value, str) or not value.strip():
        raise Refused("path is required")
    if ".." in re.split(r"[/\\]+", value):
        raise Refused("a path may not contain '..'")
    try:
        return executor._validate_path(value, "path")
    except ValueError as exc:
        raise Refused(str(exc)) from None


def not_sensitive(path: Path, config: AgentConfig | None) -> Path:
    """Refuse the paths whose bytes must not leave this host by name, as
    ``_open_for_read`` does before it opens one.
    """
    sensitive = set(executor._SENSITIVE_READ_PATHS)
    if config is not None:
        if executor._is_under(str(path), config.data_dir):
            raise Refused("refusing to read the agent's own data directory")
        if config.config_path is not None:
            sensitive.add(str(Path(config.config_path).resolve()))
        try:
            sensitive.update(str(f) for f in config.data_dir.iterdir())
        except OSError:
            pass
    if os.path.normcase(str(path)) in {os.path.normcase(s) for s in sensitive}:
        raise Refused(f"refusing to read sensitive file: {path}")
    return path


def read_path(value, config: AgentConfig | None) -> Path:
    """Both checks every op runs before it touches the filesystem."""
    return not_sensitive(checked_path(value), config)


def entry_for(name: str, path: Path) -> dict:
    """One directory entry, seen without following its link."""
    info = os.lstat(path)
    kind = ("link" if stat.S_ISLNK(info.st_mode)
            else "dir" if stat.S_ISDIR(info.st_mode) else "file")
    return {"name": name, "type": kind, "size": info.st_size,
            "mtime": int(info.st_mtime), "mode": info.st_mode & 0o7777}


class FilesSession:
    """One live file-browser session: answer requests until the page goes."""

    def __init__(self, config: AgentConfig, ticket: dict, ws):
        self.config = config
        self.sid = str(ticket.get("sid") or "")
        self.ws = ws
        self._send_lock = threading.Lock()
        self._send_thread: threading.Thread | None = None

    def handle(self, raw) -> bool:
        """One text frame. True keeps the session; a reply never ends it."""
        if not isinstance(raw, str):
            return True
        try:
            frame = json.loads(raw)
        except ValueError:
            return True
        if not isinstance(frame, dict):
            return True
        rid = frame.get("id")
        if isinstance(rid, bool) or not isinstance(rid, (int, str)):
            return True
        if len(raw.encode()) > MAX_FRAME_BYTES:
            self._send(rid, error=f"frame is over {MAX_FRAME_BYTES // 1024} KiB")
            return True
        op = frame.get("op")
        if not isinstance(op, str):
            return True
        try:
            if op == "list":
                self._send(rid, data=self._list(frame))
            elif op == "stat":
                self._send(rid, data=self._stat(frame))
            elif op == "send":
                self._send(rid, data=self._send_file(frame))
            else:
                self._send(rid, error=f"unknown op {op!r}")
        except Refused as exc:
            self._send(rid, error=str(exc))
        except ValueError as exc:
            self._send(rid, error=str(exc))
        except OSError as exc:
            self._send(rid, error=f"{type(exc).__name__}: {exc}")
        except Exception:  # noqa: BLE001 - a reply, never a dropped session
            logger.exception("session %s files %s failed", self.sid, op)
            self._send(rid, error="the request failed")
        return True

    def close(self) -> None:
        """Nothing to unwind: a send thread owns its own socket and finishes
        or dies with the process; the session's frame loop has stopped."""

    # -- the ops ---------------------------------------------------------------

    def _list(self, frame: dict) -> dict:
        path = read_path(frame.get("path"), self.config)
        limit = frame.get("limit", DEFAULT_LIMIT)
        if isinstance(limit, bool) or not isinstance(limit, int):
            limit = DEFAULT_LIMIT
        limit = max(1, min(limit, MAX_LIMIT))
        try:
            names = sorted(os.listdir(path), key=str.casefold)
        except NotADirectoryError:
            raise Refused(f"{path} is not a directory") from None
        except FileNotFoundError:
            raise Refused(f"no such directory: {path}") from None
        except PermissionError:
            raise Refused(f"permission denied: {path}") from None
        except OSError as exc:
            raise Refused(f"cannot list {path}: {exc.strerror}") from None
        truncated = len(names) > limit
        entries = []
        for name in names[:limit]:
            try:
                entries.append(entry_for(name, path / name))
            except OSError:
                # Unstatable mid-scan: the entry is gone or moving; a page
                # that shows the rest of the directory is the honest answer.
                continue
        # The frame, not the directory, decides the last entry: shrink from
        # the end until the reply is a size the session channel carries.
        while entries and len(json.dumps(
                {"id": 0, "ok": True,
                 "data": {"path": str(path), "entries": entries,
                          "truncated": True}}).encode()) > MAX_OUTPUT_BYTES:
            entries.pop()
            truncated = True
        return {"path": str(path), "entries": entries, "truncated": truncated}

    def _stat(self, frame: dict) -> dict:
        path = read_path(frame.get("path"), self.config)
        try:
            entry = entry_for(path.name, path)
        except FileNotFoundError:
            raise Refused(f"no such path: {path}") from None
        except PermissionError:
            raise Refused(f"permission denied: {path}") from None
        except OSError as exc:
            raise Refused(f"cannot stat {path}: {exc.strerror}") from None
        return {"path": str(path), "entry": entry}

    def _send_file(self, frame: dict) -> dict:
        path = read_path(frame.get("path"), self.config)
        ticket = str(frame.get("ticket_id") or "").strip().lower()
        if not _TICKET.match(ticket):
            raise Refused("send needs a pull ticket issued for this session")
        if not os.path.isfile(path):
            raise Refused(f"{path} is not a file")
        if not self.config.task_allowed("upload_file"):
            raise Refused("the upload_file action is not permitted on this host")
        with self._send_lock:
            if self._send_thread is not None and self._send_thread.is_alive():
                raise Refused("a send is already running on this session")
            # filetransfer imports executor at its top, which imports the
            # action modules at its end; only a late import is safe here.
            from .actions import filetransfer

            worker = threading.Thread(
                target=self._run_send, args=(filetransfer, ticket, str(path)),
                daemon=True, name=f"vigil-files-send-{self.sid}")
            self._send_thread = worker
            worker.start()
        return {"path": str(path), "transfer_id": ticket}

    def _run_send(self, filetransfer, ticket: str, path: str) -> None:
        """The phase 2 path, in the background: the reply is already on its
        way, and a slow disk must not hold the frame loop off the next click.
        The server watches the transfer itself; a failure lands in the log."""
        try:
            out = filetransfer._upload_file({"ticket_id": ticket, "path": path},
                                            self.config)
            logger.info("session %s sent %s (%s)", self.sid, path, out)
        except Exception as exc:  # noqa: BLE001 - one transfer, logged and done
            logger.warning("session %s send of %s failed: %s", self.sid, path, exc)

    # -- the wire --------------------------------------------------------------

    def _send(self, rid, data: dict | None = None, error: str | None = None) -> None:
        frame = {"id": rid, "ok": error is None}
        if error is None:
            frame["data"] = data
        else:
            frame["error"] = error
        try:
            self.ws.send(json.dumps(frame))
        except Exception as exc:  # noqa: BLE001 - a closed socket is the server's news
            logger.debug("session %s files reply lost: %s", self.sid, exc)
