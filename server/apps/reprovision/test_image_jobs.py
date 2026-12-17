"""An interrupted image job must not be permanent (issue #68).

A worker restarted mid-`reprovision.fetch_image` or `reprovision.import_iso`
takes its task with it and reports nothing. Three things have to be true for the
library to recover on its own: the tasks must survive the restart (late
acknowledgement, so the broker redelivers), the broker must not redeliver a job
that is still running, and if the task never runs again at all something must
land the row on a terminal state.

`apps.reprovision.tasks` reads its Celery options when it is imported — which
the app registry does once, before any test can override settings — so
ImageTaskDurabilityTests assert on what those options are rather than trying to
move them with override_settings. The numbers behind them are guarded in
CeleryImageSettingsTests, which is where a mis-ordered change shows up.
"""
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.test import TestCase, override_settings
from django.utils.timezone import now

from . import images
from .models import OSImage


#: A short stall window so the "abandoned" cases below are readable (the real
#: default is a day, asserted against the production defaults in
#: CeleryImageSettingsTests). The root points somewhere this never touches:
#: every case that reaches disk uses its own temp directory.
@override_settings(VIGIL_IMAGE_ROOT="/tmp/vigil-image-stall-sweep-unused",
                   VIGIL_IMAGE_STALL_TIMEOUT_SECONDS=6 * 3600)
class ImageStallSweepTests(TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def _image(self, status, age_hours=24, **kw):
        image = OSImage.objects.create(
            name="Ubuntu 24.04", os_family=OSImage.Family.UBUNTU,
            version="24.04", sha256="a" * 64, status=status, **kw)
        # created_at is auto_now_add — push it back through the database the
        # same way a stale row looks to the sweep in production.
        OSImage.objects.filter(pk=image.pk).update(
            created_at=now() - timedelta(hours=age_hours))
        image.refresh_from_db()
        return image

    def _sweep(self):
        with override_settings(VIGIL_IMAGE_ROOT=str(self.root)):
            return images.sweep_stalled_images()

    def test_a_stuck_download_is_failed(self):
        """The issue's repro: the worker died and nothing sweeps DOWNLOADING."""
        image = self._image(OSImage.Status.DOWNLOADING)
        self.assertEqual(self._sweep(), 1)
        image.refresh_from_db()
        self.assertEqual(image.status, OSImage.Status.FAILED)
        self.assertIn("stall", image.import_error.lower())

    def test_a_stuck_import_is_failed(self):
        image = self._image(OSImage.Status.IMPORTING)
        self.assertEqual(self._sweep(), 1)
        image.refresh_from_db()
        self.assertEqual(image.status, OSImage.Status.FAILED)

    def test_the_error_message_says_what_to_do_next(self):
        """The library shows import_error inline; the operator needs the why."""
        image = self._image(OSImage.Status.DOWNLOADING)
        self._sweep()
        image.refresh_from_db()
        self.assertIn("worker", image.import_error.lower())

    def test_a_half_written_temp_download_is_removed(self):
        """Disk is the scarce resource here — a stalled job's bytes are junk."""
        image = self._image(OSImage.Status.DOWNLOADING)
        temp = self.root / f".download-{image.id}.iso"
        temp.write_bytes(b"half an iso")
        self._sweep()
        self.assertFalse(temp.exists())

    def test_a_half_written_temp_upload_is_removed(self):
        """An import interrupted after the ISO landed on disk leaves the spool
        behind too, and it is the same gigabytes of junk."""
        image = self._image(OSImage.Status.IMPORTING)
        temp = self.root / f".upload-{image.id}.iso"
        temp.write_bytes(b"half an iso")
        self._sweep()
        self.assertFalse(temp.exists())

    def test_a_download_still_inside_the_window_is_left_alone(self):
        """A fetch younger than the stall deadline is a worker still working."""
        image = self._image(OSImage.Status.DOWNLOADING, age_hours=1)
        self.assertEqual(self._sweep(), 0)
        image.refresh_from_db()
        self.assertEqual(image.status, OSImage.Status.DOWNLOADING)

    def test_a_ready_or_failed_image_is_never_touched(self):
        ready = self._image(OSImage.Status.READY)
        failed = self._image(OSImage.Status.FAILED, import_error="bad checksum")
        self.assertEqual(self._sweep(), 0)
        ready.refresh_from_db()
        failed.refresh_from_db()
        self.assertEqual(ready.status, OSImage.Status.READY)
        self.assertEqual(failed.import_error, "bad checksum")

    def test_a_row_that_finished_while_the_sweep_ran_keeps_its_outcome(self):
        """The conditional update: the worker came back between the candidate
        query and the write, so its READY must not be rewritten."""
        image = self._image(OSImage.Status.IMPORTING)
        OSImage.objects.filter(pk=image.pk).update(status=OSImage.Status.READY)
        self.assertEqual(self._sweep(), 0)
        image.refresh_from_db()
        self.assertEqual(image.status, OSImage.Status.READY)

    def test_the_window_is_configurable(self):
        """Tests and operators need to shorten it; the default is hours."""
        image = self._image(OSImage.Status.DOWNLOADING, age_hours=3)
        with override_settings(VIGIL_IMAGE_ROOT=str(self.root)):
            self.assertEqual(images.sweep_stalled_images(timeout_seconds=60), 1)
        image.refresh_from_db()
        self.assertEqual(image.status, OSImage.Status.FAILED)

    def test_no_stalled_rows_is_a_no_op(self):
        self.assertEqual(self._sweep(), 0)


class ImageStallSweepTaskTests(TestCase):
    """The beat entry: what turns "stuck forever" into a failed image."""

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        OSImage.objects.create(
            name="Ubuntu 24.04", os_family=OSImage.Family.UBUNTU,
            version="24.04", sha256="a" * 64, status=OSImage.Status.DOWNLOADING)
        OSImage.objects.filter(status=OSImage.Status.DOWNLOADING).update(
            created_at=now() - timedelta(days=2))

    def _failed(self):
        return OSImage.objects.filter(status=OSImage.Status.FAILED).count()

    @override_settings(VIGIL_IMAGE_ROOT="/tmp/vigil-image-stall-task-unused")
    def test_the_beat_task_fails_a_stalled_image(self):
        from . import tasks

        self.assertEqual(tasks.sweep_image_stalls(), 1)
        self.assertEqual(self._failed(), 1)

    @override_settings(VIGIL_IMAGE_ROOT="/tmp/vigil-image-stall-task-unused")
    def test_the_beat_task_skips_when_another_copy_holds_the_lock(self):
        """Two workers running the same sweep at once must not both act."""
        from . import tasks

        with patch("apps.reprovision.tasks.advisory_lock", _lock_held_by_other):
            result = tasks.sweep_image_stalls()
        self.assertIn("already running", str(result))
        self.assertEqual(self._failed(), 0)


@contextmanager
def _lock_held_by_other(_name):
    """advisory_lock's "someone else has it" branch."""
    yield False


class ImageTaskDurabilityTests(TestCase):
    """The other half of the fix: a restart redelivers instead of losing. The
    task objects are configured when the module is imported, so these read
    what settings.py decided rather than anything override_settings could
    change from here."""

    def test_the_image_tasks_are_acked_only_after_they_finish(self):
        """With the default ack-on-receipt a restart drops the message and the
        row stays in-flight with no task left to run it."""
        from . import tasks

        for task in (tasks.fetch_image, tasks.import_iso_task):
            self.assertTrue(task.acks_late, task.name)
            self.assertTrue(task.reject_on_worker_lost, task.name)

    def test_the_image_tasks_cannot_run_unbounded(self):
        """No time limit meant a wedged fetch occupied a worker forever."""
        from . import tasks

        for task in (tasks.fetch_image, tasks.import_iso_task):
            self.assertGreater(task.time_limit or 0, 0, task.name)
            self.assertGreater(task.soft_time_limit or 0, 0, task.name)
            self.assertLess(task.soft_time_limit, task.time_limit, task.name)

    def test_a_sweep_is_repeatable_so_it_need_not_be_acked_late(self):
        """A sweep that runs twice is harmless; an ISO download that runs
        twice is not. Only the second kind needs late acknowledgement."""
        from . import tasks

        for sweep in (tasks.sweep_image_stalls, tasks.sweep_rebuild_deadlines):
            self.assertFalse(sweep.acks_late, sweep.name)
            self.assertFalse(sweep.reject_on_worker_lost, sweep.name)


class CeleryImageSettingsTests(TestCase):
    """The three image-job durations have to be set in order: the sweep fails a
    row, Redis re-delivers an unacked task, and the worker kills itself. Either
    of the first two firing while the third is still working an honest slow ISO
    turns it into a failed image or two workers racing on one file."""

    def test_the_broker_visibility_timeout_clears_a_full_redownload(self):
        """Redis redelivers an unacked task once this elapses. Below the time
        a long ISO fetch takes, one image would download twice at once."""
        from django.conf import settings

        from . import tasks

        timeout = settings.CELERY_BROKER_TRANSPORT_OPTIONS["visibility_timeout"]
        self.assertGreater(timeout, tasks.fetch_image.time_limit)
        self.assertGreater(timeout, tasks.import_iso_task.time_limit)

    def test_the_stall_deadline_clears_the_time_limits(self):
        """An image still inside its task's own time limit must not be failed
        by the sweep underneath the worker running it."""
        from django.conf import settings

        from . import tasks

        self.assertGreater(settings.VIGIL_IMAGE_STALL_TIMEOUT_SECONDS,
                           tasks.fetch_image.time_limit)
        self.assertGreater(settings.VIGIL_IMAGE_STALL_TIMEOUT_SECONDS,
                           tasks.import_iso_task.time_limit)

    def test_the_stall_window_and_the_sweep_are_readable(self):
        # A stuck image stays invisible until the sweep runs, so this entry is
        # what bounds how long an operator watches "Downloading".
        from django.conf import settings

        self.assertGreaterEqual(settings.VIGIL_IMAGE_STALL_TIMEOUT_SECONDS, 6 * 3600)
        entry = settings.CELERY_BEAT_SCHEDULE["reprovision-image-stall-sweep"]
        self.assertEqual(entry["task"], "reprovision.sweep_image_stalls")
        self.assertLessEqual(entry["schedule"], 900)


@override_settings(VIGIL_IMAGE_STALL_TIMEOUT_SECONDS=6 * 3600)
class ImageStallClockTests(TestCase):
    """The stall clock runs from the current attempt, not from row creation."""

    def _old_failed_image(self):
        image = OSImage.objects.create(
            name="Ubuntu 24.04", os_family=OSImage.Family.UBUNTU,
            version="24.04", sha256="b" * 64, status=OSImage.Status.FAILED,
            source_url="https://mirror.example/ubuntu.iso")
        OSImage.objects.filter(pk=image.pk).update(
            created_at=now() - timedelta(days=3))
        return image

    def test_a_retried_pull_on_an_old_row_is_not_swept(self):
        """A failed pull is retried on the same row. Measured from created_at,
        the sweep failed the retry within minutes of it starting."""
        from django.contrib.auth import get_user_model
        from rest_framework.test import APIClient

        image = self._old_failed_image()
        admin = get_user_model().objects.create_superuser(
            username="root", password="x", email="root@example.com")
        client = APIClient()
        client.force_authenticate(admin)
        with patch("apps.reprovision.views.check_url", return_value=None), \
                patch("apps.reprovision.views.fetch_image.delay") as delay:
            response = client.post("/api/v1/reprovision/images/pull/", {
                "url": "https://mirror.example/ubuntu.iso", "sha256": "b" * 64,
                "os_family": "ubuntu", "name": "Ubuntu 24.04"}, format="json")
        self.assertEqual(response.status_code, 202, response.content)
        delay.assert_called_once()
        image.refresh_from_db()
        self.assertEqual(image.status, OSImage.Status.DOWNLOADING)
        self.assertEqual(images.sweep_stalled_images(), 0)
        image.refresh_from_db()
        self.assertEqual(image.status, OSImage.Status.DOWNLOADING)

    def test_an_attempt_older_than_the_window_is_swept(self):
        image = self._old_failed_image()
        OSImage.objects.filter(pk=image.pk).update(
            status=OSImage.Status.DOWNLOADING,
            job_started_at=now() - timedelta(hours=7))
        self.assertEqual(images.sweep_stalled_images(), 1)

    def test_a_redelivered_fetch_restarts_the_clock(self):
        from . import fetcher

        image = self._old_failed_image()
        OSImage.objects.filter(pk=image.pk).update(
            status=OSImage.Status.DOWNLOADING,
            job_started_at=now() - timedelta(hours=7))
        with patch.object(fetcher, "check_url", return_value="refused for test"):
            fetcher.download_and_import(image.id)
        image.refresh_from_db()
        self.assertGreater(image.job_started_at, now() - timedelta(minutes=1))
