"""Where the shipper keeps its resume points between runs.

The cursor file is the agent's own record of how far it has read in each
source. It is rewritten atomically — a crash or a full disk mid-write must never
leave a half-written file that would make the agent re-send everything from the
top of every log. It holds only opaque ``str -> str`` resume points, so it is
written ``0600``: whoever can read a log the agent has already been allowed to
read, but there is no reason for the map to be world-readable."""
import json
import os
import tempfile
from pathlib import Path


class CursorStore:
    """A cursor map persisted to one JSON file, replaced atomically."""

    def __init__(self, path):
        self.path = Path(path)

    def load(self) -> dict:
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
        except (OSError, ValueError):
            # Missing, unreadable or corrupt all mean "no resume points"; the
            # worst case is re-sending a little, never a crash.
            return {}
        if not isinstance(raw, dict):
            return {}
        # A hand-edited or half-migrated file must not smuggle a non-string
        # into the ``{str: str}`` the server accepts, so drop anything else.
        return {k: v for k, v in raw.items() if isinstance(k, str) and isinstance(v, str)}

    def save(self, cursors: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps({str(k): str(v) for k, v in cursors.items()},
                             separators=(",", ":"))
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent),
                                   prefix=self.path.name + ".", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)  # atomic on every platform we run on
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
