"""Celery entry points for compliance.

The weekly sweep is a beat job like every other: it runs in a system scope,
because no person is behind it and the fleet it scans spans every site.
"""

import logging

from celery import shared_task

from vigil import scoping

logger = logging.getLogger("vigil.compliance")


@shared_task(name="compliance.weekly_scans")
@scoping.system_job(reason="background job: the weekly CIS benchmark scan covers every site's hosts")
def weekly_scans() -> str:
    """Dispatch a benchmark scan to each host whose window is open and stale."""
    from .schedule import run_weekly_scans

    return run_weekly_scans()
