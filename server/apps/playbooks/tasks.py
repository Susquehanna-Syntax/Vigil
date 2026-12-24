"""The sweep that runs the playbooks of baselines. The name is that of the
scheduled job, which existing installs have in their database."""

import logging

from celery import shared_task
from vigil import scoping

logger = logging.getLogger("vigil.playbooks")

#: Dispatches per pass. A playbook that has just been switched on covers a
#: fleet over a few minutes rather than starting a package operation on every
#: machine at once, and a misconfigured one is noticed before it has run
#: everywhere.
RECONCILE_LIMIT = 25


@shared_task(name="playbooks.reconcile")
@scoping.system_job(reason="background job: baselines run their playbooks on every site, each bounded by its own site")
def reconcile_playbooks():
    from apps.baselines.apply import apply_playbooks

    dispatched = apply_playbooks(limit=RECONCILE_LIMIT)
    if dispatched:
        logger.info("playbook reconcile dispatched %d task(s)", dispatched)
    return f"playbook reconcile: {dispatched} dispatched"
