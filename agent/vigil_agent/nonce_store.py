"""Persistent nonce tracking for replay protection.

Stores each seen nonce with the time it may be forgotten: no earlier than the
task's own TTL has run out (SEC-4). A fixed one-hour memory let a task whose
TTL was longer be replayed once its nonce had been pruned. The keep-until time
is measured from the later of this agent's clock and the task's signed dispatch
time. The file is replaced atomically so a crash mid-write cannot lose the
recorded nonces.
"""

import logging
import os
import time
from pathlib import Path

logger = logging.getLogger("vigil.nonce")

# A new file: entries are expiry times now, where "seen_nonces" held the time a
# nonce was recorded. Reading one as the other would forget nonces too early.
_NONCE_FILENAME = "seen_nonces.v2"
# Never forget a nonce sooner than this, whatever the task's TTL.
_MIN_KEEP_SECONDS = 3600
# Margin past a task's TTL, for clock skew between server and agent.
_SKEW_SECONDS = 600
# How far ahead of this agent's clock a task's dispatch time may be.
MAX_FUTURE_SECONDS = 600


class NonceStore:
    def __init__(self, data_dir: Path):
        self._path = data_dir / _NONCE_FILENAME
        self._entries: dict[str, float] = {}
        self._load()

    def _load(self) -> None:
        if not self._path.exists():
            return
        try:
            for line in self._path.read_text().splitlines():
                parts = line.strip().split("\t", 1)
                if len(parts) == 2:
                    self._entries[parts[0]] = float(parts[1])
        except (OSError, ValueError):
            logger.warning("Failed to load nonce store, starting fresh")
            self._entries = {}

    def _save(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        lines = [f"{nonce}\t{ts}" for nonce, ts in self._entries.items()]
        data = ("\n".join(lines) + "\n") if lines else ""
        tmp = self._path.with_name(self._path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self._path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def seen(self, nonce: str) -> bool:
        """Return True if this nonce was already used (replay attempt)."""
        return nonce in self._entries

    def record(self, nonce: str, ttl_seconds: int | float = 0,
               dispatched_at: float | None = None) -> None:
        """Remember a nonce until the task could no longer pass its TTL check.

        That is the TTL measured from the later of now and the task's signed
        dispatch time (plus a skew margin), never less than one hour — the same
        reference point the TTL check itself uses.
        """
        try:
            ttl = max(0.0, float(ttl_seconds))
        except (TypeError, ValueError):
            ttl = 0.0
        now = time.time()
        start = now
        if dispatched_at is not None:
            try:
                start = max(now, float(dispatched_at))
            except (TypeError, ValueError):
                start = now
        self._entries[nonce] = max(now + _MIN_KEEP_SECONDS, start + ttl + _SKEW_SECONDS)
        self._prune()
        self._save()

    def _prune(self) -> None:
        """Forget nonces whose keep-until time has passed."""
        now = time.time()
        self._entries = {n: until for n, until in self._entries.items() if until > now}
