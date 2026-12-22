"""One thread that takes the jobs in turn. Several stacks often have the same hour,
and two at once would fight over the same disk."""

import logging
import queue
import threading

from . import jobs

logger = logging.getLogger("vigil.volumes")

_waiting: queue.Queue = queue.Queue()
_lock = threading.Lock()
_thread: threading.Thread | None = None


def start(config) -> None:
    """At agent start: only when an earlier run left something to put right."""
    if (config.data_dir / jobs.JOURNAL).exists():
        submit(jobs.put_right, config)


def submit(run, config, *args) -> None:
    global _thread
    _waiting.put((run, config, args))
    with _lock:
        if _thread is None or not _thread.is_alive():
            _thread = threading.Thread(target=_work, name="vigil-volumes", daemon=True)
            _thread.start()


def _work() -> None:
    while True:
        run, config, args = _waiting.get()
        try:
            run(config, *args)
        except Exception:
            logger.exception("a volume job failed")
        finally:
            _waiting.task_done()
