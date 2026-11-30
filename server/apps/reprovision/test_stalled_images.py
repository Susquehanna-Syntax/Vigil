"""The stall sweep fails OS images a lost worker left in progress (#68)."""
import tempfile
from datetime import timedelta
from pathlib import Path

from django.test import TestCase, override_settings
from django.utils.timezone import now

from apps.reprovision import fetcher
from apps.reprovision.models import OSImage

S = OSImage.Status


def make_image(status, **extra):
    return OSImage.objects.create(
        name="Debian", os_family=OSImage.Family.DEBIAN, version="13",
        sha256="a" * 64, status=status, **extra)


def age(image, minutes, field="progress_at"):
    OSImage.objects.filter(pk=image.pk).update(
        **{field: now() - timedelta(minutes=minutes)})


@override_settings(VIGIL_IMAGE_STALL_MINUTES=60)
class StampTests(TestCase):
    def test_entering_progress_stamps(self):
        image = make_image(S.DOWNLOADING)
        self.assertIsNotNone(image.progress_at)

    def test_ready_row_is_not_stamped(self):
        self.assertIsNone(make_image(S.READY).progress_at)

    def test_retry_with_update_fields_restamps(self):
        image = make_image(S.FAILED)
        image.status = S.DOWNLOADING
        image.save(update_fields=["status"])
        image.refresh_from_db()
        self.assertIsNotNone(image.progress_at)


@override_settings(VIGIL_IMAGE_STALL_MINUTES=60)
class SweepTests(TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        override = override_settings(VIGIL_IMAGE_ROOT=self.root.name)
        override.enable()
        self.addCleanup(override.disable)

    def test_stalled_download_fails_and_temp_is_removed(self):
        image = make_image(S.DOWNLOADING)
        age(image, 90)
        temp = Path(self.root.name) / f".download-{image.pk}.iso"
        temp.write_bytes(b"partial")
        self.assertEqual(fetcher.sweep_stalled_images(), 1)
        image.refresh_from_db()
        self.assertEqual(image.status, S.FAILED)
        self.assertIn("no progress", image.import_error)
        self.assertFalse(temp.exists())

    def test_stalled_import_fails(self):
        image = make_image(S.IMPORTING)
        age(image, 90)
        self.assertEqual(fetcher.sweep_stalled_images(), 1)
        image.refresh_from_db()
        self.assertEqual(image.status, S.FAILED)

    def test_recent_progress_is_left_alone(self):
        image = make_image(S.DOWNLOADING)
        age(image, 10)
        self.assertEqual(fetcher.sweep_stalled_images(), 0)
        image.refresh_from_db()
        self.assertEqual(image.status, S.DOWNLOADING)

    def test_old_row_without_progress_uses_created_at(self):
        image = make_image(S.IMPORTING)
        OSImage.objects.filter(pk=image.pk).update(progress_at=None)
        age(image, 90, field="created_at")
        self.assertEqual(fetcher.sweep_stalled_images(), 1)

    def test_finished_images_are_never_touched(self):
        for status in (S.READY, S.FAILED):
            image = make_image(status)
            age(image, 600, field="created_at")
        self.assertEqual(fetcher.sweep_stalled_images(), 0)
        self.assertEqual(OSImage.objects.filter(status=S.READY).count(), 1)

    @override_settings(VIGIL_IMAGE_STALL_MINUTES=5)
    def test_threshold_comes_from_settings(self):
        image = make_image(S.DOWNLOADING)
        age(image, 10)
        self.assertEqual(fetcher.sweep_stalled_images(), 1)
