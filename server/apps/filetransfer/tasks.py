"""Retention for transfers (issue #98, phase 2): the hourly prune.

Staged uploads expire after 24 h, pull tickets after an hour of silence,
pulled files after a week. A blob whose row is gone is bytes nobody can
name, so the row and the file always leave together: each object's blob is
deleted before the object itself. Expired tickets go first and take their
part files: an abandoned pull leaves a half-file in storage that no row
will ever point at. Batches of 200 keep one beat run from locking the
tables on an instance with years of backlog.
"""

import logging

from celery import shared_task
from django.core.files.storage import default_storage
from django.utils.timezone import now

from vigil import scoping

from .models import FileTicket, FileUpload, StagedFile, upload_part_path

logger = logging.getLogger("vigil.filetransfer")

#: Rows (and part files) per delete; the loop runs until a sweep comes back
#: empty, so a big backlog is many small transactions rather than one huge
#: one.
BATCH = 200


@shared_task(name="filetransfer.prune_expired_transfers")
@scoping.system_job(reason="background job: the transfer prune clears expired rows and blobs for every site")
def prune_expired_transfers() -> int:
    """Delete every expired ticket, staged file and upload, plus their
    bytes; return how many rows went."""
    cutoff = now()
    removed = 0

    # Tickets first: deleting a staged file cascades to its push tickets,
    # and only a pull ticket can have a part file for no row to claim.
    while True:
        ids = list(FileTicket.objects.filter(expires_at__lte=cutoff)
                   .values_list("pk", flat=True)[:BATCH])
        if not ids:
            break
        for direction, ticket_id in FileTicket.objects.filter(pk__in=ids)\
                .values_list("direction", "pk"):
            if direction == FileTicket.Direction.PULL:
                default_storage.delete(upload_part_path(ticket_id))
        FileTicket.objects.filter(pk__in=ids).delete()
        removed += len(ids)

    for model in (StagedFile, FileUpload):
        while True:
            ids = list(model.objects.filter(expires_at__lte=cutoff)
                       .values_list("pk", flat=True)[:BATCH])
            if not ids:
                break
            # Instance deletes, not one queryset delete: the blob has to
            # leave with its own row, and Django only drops it when the
            # object says so (agent_dist/views.py does the same).
            for obj in model.objects.filter(pk__in=ids):
                obj.blob.delete(save=False)
                obj.delete()
            removed += len(ids)

    if removed:
        logger.info("pruned %d expired transfer rows", removed)
    return removed
