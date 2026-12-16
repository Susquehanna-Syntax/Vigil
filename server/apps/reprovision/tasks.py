"""Celery tasks for OS images and rebuilds.

``fetch_image`` and ``import_iso`` run for as long as a multi-gigabyte ISO
takes to arrive or unpack, and both are idempotent — the row they land is
keyed by image id and the temp file name is derived from it — so they may be
repeated after a worker restart.

Their options must be read at import time (that is when Celery builds the task),
which ``AppConfig.import_models`` guarantees happens after settings load, so an
operator's environment reaches them. A test cannot move them afterwards with
``override_settings`` — decoration has already run — so it patches the task
object instead, and the numbers themselves are asserted in settings tests.

The sweep task is what makes a *lost* repeat visible to the operator rather
than an eternal "Downloading".
"""
from pathlib import Path

from celery import shared_task
from django.conf import settings

from vigil import scoping
from vigil.locks import advisory_lock


def _limits(kind: str) -> dict:
    """Durability options for one of the two long image tasks."""
    soft = getattr(settings, f"VIGIL_IMAGE_{kind}_SOFT_TIME_LIMIT_SECONDS", 0)
    hard = getattr(settings, f"VIGIL_IMAGE_{kind}_TIME_LIMIT_SECONDS", 0)
    return {
        # Ack only when the work is done, so a restart mid-task leaves the
        # message on the queue instead of in a graveyard.
        "acks_late": True,
        # A task whose worker was killed counts as failure, not success —
        # redeliver it rather than dropping it.
        "reject_on_worker_lost": True,
        "time_limit": hard or None,
        "soft_time_limit": soft or None,
    }


@shared_task(name="reprovision.import_iso", **_limits("IMPORT"))
@scoping.system_job(reason="background job: importing an OS image, which belongs to no site")
def import_iso_task(image_id: str, iso_path: str) -> None:
    from .images import import_iso
    from .models import OSImage

    image = OSImage.objects.filter(pk=image_id).first()
    if image is None:
        return
    import_iso(image, Path(iso_path))


@shared_task(name="reprovision.sweep_deadlines")
@scoping.system_job(reason="background job: rebuild deadlines are swept on every site")
def sweep_rebuild_deadlines() -> int:
    from .jobs import sweep_deadlines

    return sweep_deadlines()


@shared_task(name="reprovision.fetch_image", **_limits("FETCH"))
@scoping.system_job(reason="background job: downloading an OS image, which belongs to no site")
def fetch_image(image_id: str) -> None:
    from .fetcher import download_and_import

    download_and_import(image_id)


@shared_task(name="reprovision.sweep_image_stalls")
@scoping.system_job(reason="background job: stalled image jobs are swept on every site")
def sweep_image_stalls() -> int | str:
    """Fail images stuck in DOWNLOADING/IMPORTING past the stall deadline.

    A worker that died mid-fetch never reports anything; without this the row
    sits at DOWNLOADING forever and looks like a download still in flight.
    """
    with advisory_lock("reprovision.sweep_image_stalls") as acquired:
        if not acquired:
            return "reprovision.sweep_image_stalls already running — skipped"
        from . import images

        return images.sweep_stalled_images()
