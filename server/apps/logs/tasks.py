"""Nightly pruning of the log store to the configured retention window."""
import logging
from datetime import timedelta

from celery import shared_task
from django.utils.timezone import now

from vigil import scoping

from .models import LogEntry, LogRetention

logger = logging.getLogger("apps.logs.tasks")

#: Rows per DELETE. A first prune of an over-full store must not hold one
#: long transaction over the search queries that run beside it.
_BATCH_SIZE = 5000


@shared_task(name="logs.prune_old_log_entries")
@scoping.system_job(reason="background job: retention prunes every site's log entries")
def prune_old_log_entries():
    """Delete LogEntries whose ``ts`` is older than the retention window.

    Returns the number of rows removed — 0 on the ordinary night, which is
    why the caller may schedule it lazily.
    """
    cutoff = now() - timedelta(days=LogRetention.load().days)
    deleted = 0
    while True:
        ids = list(LogEntry.objects.filter(ts__lt=cutoff)
                   .values_list("id", flat=True)[:_BATCH_SIZE])
        if not ids:
            break
        count, _ = LogEntry.objects.filter(id__in=ids).delete()
        deleted += count
    if deleted:
        logger.info("Pruned %d log entries older than %s", deleted, cutoff.isoformat())
    return deleted


@shared_task(name="logs.run_due_log_reviews")
@scoping.system_job(reason="background job: scheduled log reviews span every site")
def run_due_log_reviews():
    """Every minute: hand each review whose time has come to a worker."""
    from .reviews import claim_due

    for review_id in claim_due():
        run_log_review.delay(str(review_id))


@shared_task(name="logs.run_log_review")
@scoping.system_job(reason="background job: a log review reads every site's lines")
def run_log_review(review_id):
    """One review's run. The answer may take minutes, so no request waits for it."""
    from .reviews import run_review

    run_review(review_id)
