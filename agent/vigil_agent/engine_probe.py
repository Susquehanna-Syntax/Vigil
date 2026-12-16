"""Is there a container engine on this host, and when did we last ask?

The check-in advertises ``docker_live`` from here (dx.1), and asking means a
socket connect per candidate path plus an HTTP round trip — too much to do on
the check-in thread every 60 s for information that changes about as often as
a host gains a Docker daemon. So the answer is cached for ``TTL_SECONDS`` and
refreshed by whoever finds it stale; the refresh itself runs with a hard time
budget, because an agent whose engine has gone quiet must still check in on time.

The module holds one answer for the process: it describes this machine.
"""

from __future__ import annotations

import logging
import threading
import time

logger = logging.getLogger(__name__)

#: How long an answer stays good. An engine that comes or goes inside this
#: window shows up at the check-in after it, not the current one.
TTL_SECONDS = 600.0
#: The engine's socket is local: a reply slower than this is an engine in
#: trouble, and waiting longer would only delay whoever asked. Probes are cut
#: off at this bound whatever they are doing.
PROBE_TIMEOUT = 2.0

_lock = threading.Lock()
_available = False
_probed_at = float("-inf")


def available(now: float | None = None) -> bool:
    """Whether an engine here answers, probing first when the answer is stale."""
    moment = time.monotonic() if now is None else now
    with _lock:
        if moment - _probed_at < TTL_SECONDS:
            return _available
    return refresh(moment)


def refresh(now: float | None = None) -> bool:
    """Ask the engine now, whatever the cache says, and remember the answer."""
    global _available, _probed_at
    found = _bounded_probe()
    moment = time.monotonic() if now is None else now
    with _lock:
        _available = found
        _probed_at = moment
    return found


def _bounded_probe() -> bool:
    """``_probe``, cut off at ``PROBE_TIMEOUT``.

    The engine client bounds its own socket calls, but a hang outside them — an
    unprivileged agent reading back a rootless filesystem it cannot stat, say —
    would otherwise be borne by the check-in thread that asked. A daemon thread
    abandoned here finishes on its own and simply never reports."""
    result: list[bool] = []

    def ask() -> None:
        try:
            result.append(_probe())
        except Exception as exc:  # noqa: BLE001 — no engine is the answer, not a fault
            logger.debug("engine probe failed: %s", exc)
            result.append(False)

    worker = threading.Thread(target=ask, daemon=True, name="vigil-engine-probe")
    worker.start()
    worker.join(PROBE_TIMEOUT)
    return bool(result[0]) if result else False


def _probe() -> bool:
    from . import engine

    return engine.default_client(timeout=PROBE_TIMEOUT) is not None


def remember(available_now: bool, now: float | None = None) -> None:
    """Say what the engine state is without asking — for a host that learned it
    elsewhere, and for tests that need a known cache."""
    global _available, _probed_at
    moment = time.monotonic() if now is None else now
    with _lock:
        _available = bool(available_now)
        _probed_at = moment
