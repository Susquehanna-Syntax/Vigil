"""VIGIL_TIMEZONE is the zone every scheduled hour means (issue #118).

A policy's or a schedule automation's crontab row used to be created without a
timezone, so beat read "02:00" as 02:00 UTC; backups did the same. Both now say
the zone explicitly, and saving a new zone moves the rows that already exist.
"""
import os
from contextlib import contextmanager
from datetime import UTC, datetime
from unittest import mock

from django.conf import settings as django_settings
from django.test import TestCase, override_settings
from django_celery_beat.models import PeriodicTask

from apps.automations.models import Automation
from apps.automations.tasks import sync_periodic_task as sync_automation
from apps.instance import config
from apps.instance.backup import due
from apps.policies.models import UpdatePolicy
from apps.policies.tasks import sync_periodic_task as sync_policy
from apps.tasks.models import TaskDefinition


def beat_zone(beat_name: str) -> str:
    return str(PeriodicTask.objects.get(name=beat_name).crontab.timezone)


@contextmanager
def env(**values):
    """Name every environment variable a test depends on.

    A non-empty variable locks the setting to django.conf.settings, so a test
    holds both still: the checkout may itself pin the zone, and an empty value
    means unset there too.
    """
    patch = mock.patch.dict(os.environ, values)
    patch.start()
    overrides = {name: value for name, value in values.items()
                 if hasattr(django_settings, name)}
    setting_override = override_settings(**overrides) if overrides else None
    if setting_override:
        setting_override.enable()
    try:
        config.invalidate()
        yield
    finally:
        if setting_override:
            setting_override.disable()
        patch.stop()


class CrontabZoneTests(TestCase):
    def test_a_policy_cron_means_the_server_zone(self):
        policy = UpdatePolicy.objects.create(name="Nightly", cron_hour="2")
        with env(VIGIL_TIMEZONE="America/New_York"):
            sync_policy(policy)
            self.assertEqual(beat_zone(f"policy:{policy.id}"), "America/New_York")

    def test_an_automation_cron_means_the_server_zone(self):
        definition = TaskDefinition.objects.create(
            name="nightly-def", risk_level="standard", yaml_source="",
            parsed_spec={"risk": "standard", "actions": [{"type": "pkg_update", "params": {}}]})
        automation = Automation.objects.create(
            name="Nightly backup", trigger=Automation.Trigger.SCHEDULE,
            cron_hour="2", action_kind="task", task_definition=definition)
        with env(VIGIL_TIMEZONE="America/New_York"):
            sync_automation(automation)
            self.assertEqual(beat_zone(f"automation:{automation.id}"), "America/New_York")

    def test_saving_a_new_zone_moves_the_rows_that_exist(self):
        policy = UpdatePolicy.objects.create(name="Nightly", cron_hour="2")
        with env(VIGIL_TIMEZONE=""):
            sync_policy(policy)
            self.assertEqual(beat_zone(f"policy:{policy.id}"), "UTC")

            # A saved Settings change re-syncs the beat rows, not just new ones.
            config.write("VIGIL_TIMEZONE", "America/New_York")
            self.assertEqual(beat_zone(f"policy:{policy.id}"), "America/New_York")

            config.clear("VIGIL_TIMEZONE")
            self.assertEqual(beat_zone(f"policy:{policy.id}"), "UTC")


class ServerZoneTests(TestCase):
    def test_a_zone_from_the_environment_is_honoured(self):
        with env(VIGIL_TIMEZONE="America/New_York"):
            self.assertEqual(str(config.server_zone()), "America/New_York")

    def test_an_unknown_name_is_utc(self):
        with env(VIGIL_TIMEZONE="Mars/Olympus"):
            self.assertEqual(str(config.server_zone()), "UTC")


class BackupDueTests(TestCase):
    def test_the_backup_hour_is_in_the_server_zone(self):
        # 2am in January in New York is 7am UTC.
        with env(VIGIL_TIMEZONE="America/New_York", VIGIL_BACKUP_ENABLED="",
                 VIGIL_BACKUP_HOUR=""):
            config.write("VIGIL_BACKUP_ENABLED", "true")
            config.write("VIGIL_BACKUP_HOUR", "2")
            self.assertTrue(due(datetime(2025, 1, 6, 7, 0, tzinfo=UTC)))
            self.assertFalse(due(datetime(2025, 1, 6, 2, 0, tzinfo=UTC)))
