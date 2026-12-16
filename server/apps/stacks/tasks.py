"""Beat tasks for managed stacks / container updates (upd.1)."""

import logging

from celery import shared_task

from vigil import scoping
from vigil.locks import advisory_lock

logger = logging.getLogger(__name__)


@shared_task(name="stacks.container_auto_update_sweep")
@scoping.system_job(reason="background job: auto-update policies span every site's hosts")
def container_auto_update_sweep():
    """Queue and start windowed container updates (container_updates.sweep).

    Runs every few minutes so max_parallel slots refill as results land and
    a window's last containers start right after their predecessors finish."""
    from .container_updates import sweep

    with advisory_lock("stacks.container_auto_update_sweep") as acquired:
        if not acquired:
            return "stacks.container_auto_update_sweep already running — skipped"
        started = sweep()
        if started:
            logger.info("Container auto-update started %d run(s)", len(started))
        return f"container auto-update: {len(started)} run(s) started"
