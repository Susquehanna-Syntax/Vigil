"""Retention pruning (Spec 7) and its scheduling."""
from datetime import timedelta
from unittest import mock

from django.conf import settings
from django.test import TestCase
from django.utils.timezone import now

from apps.logs import tasks
from apps.logs.models import LogEntry, LogRetention


def _entry(days_ago=0, **kw):
    base = dict(source="journald", stream="s", severity=6, message="m",
                ts=now() - timedelta(days=days_ago))
    base.update(kw)
    return LogEntry.objects.create(**base)


class RetentionTaskTests(TestCase):
    def test_prunes_only_entries_older_than_window(self):
        LogRetention.load()  # days=14
        keep_new = _entry(days_ago=0)
        keep_edge = _entry(days_ago=13)
        gone = _entry(days_ago=15)
        gone_vigil = _entry(days_ago=20, source="vigil", host=None)

        deleted = tasks.prune_old_log_entries.run()

        self.assertEqual(deleted, 2)
        alive = set(LogEntry.objects.values_list("id", flat=True))
        self.assertEqual(alive, {keep_new.id, keep_edge.id})
        self.assertFalse(LogEntry.objects.filter(pk=gone.id).exists())
        self.assertFalse(LogEntry.objects.filter(pk=gone_vigil.id).exists())

    def test_honours_configured_window(self):
        r = LogRetention.load()
        r.days = 1
        r.save()
        fresh = _entry(ts=now() - timedelta(hours=2))
        old = _entry(days_ago=2)
        deleted = tasks.prune_old_log_entries.run()
        self.assertEqual(deleted, 1)
        self.assertTrue(LogEntry.objects.filter(pk=fresh.id).exists())
        self.assertFalse(LogEntry.objects.filter(pk=old.id).exists())

    def test_batches_and_counts_across_batches(self):
        LogRetention.load()
        for _ in range(7):
            _entry(days_ago=30)
        with mock.patch.object(tasks, "_BATCH_SIZE", 3):
            deleted = tasks.prune_old_log_entries.run()
        self.assertEqual(deleted, 7)
        self.assertEqual(LogEntry.objects.count(), 0)

    def test_nothing_to_do_returns_zero(self):
        self.assertEqual(tasks.prune_old_log_entries.run(), 0)

    def test_task_name_and_schedule_registered(self):
        self.assertEqual(tasks.prune_old_log_entries.name, "logs.prune_old_log_entries")
        self.assertIn(tasks.prune_old_log_entries.name,
                      {entry["task"] for entry in settings.CELERY_BEAT_SCHEDULE.values()})


class RetentionApiRoundsBackTests(TestCase):
    def test_singleton_survives_view(self):
        from rest_framework.test import APIClient
        from django.contrib.auth import get_user_model
        from apps.accounts.models import Role, UserProfile
        user = get_user_model().objects.create_user("ret-api", password="pw")
        UserProfile.objects.create(user=user, role=Role.ADMIN)
        client = APIClient()
        client.force_authenticate(user)
        self.assertEqual(client.put("/api/v1/logs/retention/", {"days": 7},
                                    format="json").status_code, 200)
        self.assertEqual(client.get("/api/v1/logs/retention/").json(), {"days": 7})
