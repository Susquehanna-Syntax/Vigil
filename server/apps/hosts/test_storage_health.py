"""Disk health snapshots and the alerts they raise (issue #102)."""

from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch

from django.test import TestCase
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.alerts.models import Alert
from apps.alerts.task_actions import _raise, _resolve
from apps.alerts.tasks import evaluate_storage_health

from . import storage_health
from .models import Host

DISK = {"device": "/dev/sda", "model": "WD40", "passed": True, "reallocated": 0, "pending": 0,
        "uncorrectable": 0, "temperature": 38}
ARRAY = {"name": "md0", "level": "raid1", "state": "active", "failed_disks": 0}
FAILING = {**DISK, "passed": False}
UNREAD = {**DISK, "passed": None, "reallocated": None, "pending": None, "uncorrectable": None}
LONG = "/dev/" + "x" * 60


class StorageCase(TestCase):
    def setUp(self):
        self.host = Host.objects.create(hostname="nas", agent_token="t" * 40, mode="managed",
                                        status=Host.Status.ONLINE)
        patcher = patch("apps.alerts.tasks.dispatch_alert_notification")
        self.sent = patcher.start()
        self.addCleanup(patcher.stop)

    def report(self, *devices, arrays=(), **flags):
        storage_health.ingest_storage_health(
            self.host, {"devices": list(devices), "arrays": list(arrays), **flags})

    def alerts(self, *devices, **kwargs):
        """The open alerts after a new report."""
        self.report(*devices, **kwargs)
        return self.evaluate()

    def evaluate(self):
        evaluate_storage_health()
        return list(Alert.objects.exclude(state=Alert.State.RESOLVED)
                    .order_by("source_key").values_list("severity", "message"))


class SnapshotTests(StorageCase):
    def test_the_checkin_stores_it_and_keeps_the_last(self):
        client = APIClient()
        post = {"hostname": "nas", "metrics": []}
        for extra in ({"storage_health": {"devices": [DISK], "arrays": [ARRAY]}}, {},
                      {"storage_health": "nonsense"}):
            response = client.post("/api/v1/checkin", {**post, **extra}, format="json",
                                   HTTP_AUTHORIZATION="Bearer " + "t" * 40)
            self.assertEqual(response.status_code, 200, response.content)
        self.host.refresh_from_db()
        self.assertEqual(self.host.storage_health,
                         {"devices": [DISK], "arrays": [ARRAY], "refresh_interval": 3600})

    def test_what_an_agent_sends_is_not_trusted(self):
        self.report({"device": "/dev/sda", "passed": "yes", "pending": -1, "reallocated": True,
                     "uncorrectable": "9", "extra": "x", "model": "m" * 500},
                    {"device": ""}, {"device": ["x"]}, "x",
                    arrays=[{"name": "md0", "state": "on fire", "failed_disks": None}],
                    refresh_interval=10**9, smartctl_missing="x", scan_failed=True)
        self.assertEqual(self.host.storage_health, {
            "devices": [{"device": "/dev/sda", "model": "m" * 120, "passed": None, "reallocated": None,
                         "pending": None, "uncorrectable": None, "temperature": None}],
            "arrays": [{"name": "md0", "level": "", "state": "degraded", "failed_disks": 0}],
            "refresh_interval": 86400, "scan_failed": True})
        self.report(*[{**DISK, "device": f"/dev/{n}"} for n in range(99)],
                    arrays=[{**ARRAY, "name": f"md{n}"} for n in range(99)])
        self.assertEqual((len(self.host.storage_health["devices"]),
                          len(self.host.storage_health["arrays"])), (64, 32))
        storage_health.ingest_storage_health(self.host, {"devices": None, "arrays": {}})
        self.assertEqual(self.host.storage_health["devices"], [])


class StorageAlertTests(StorageCase):
    def test_what_raises_what(self):
        for devices, arrays, expected in (
            ([DISK], [ARRAY], []),
            ([UNREAD], [], []),
            ([FAILING], [], [("critical", "Disk /dev/sda (WD40) reports that it is failing on nas")]),
            ([{**DISK, "pending": 3, "uncorrectable": 1}], [],
             [("warning", "Disk /dev/sda (WD40) is losing sectors: 3 pending, 1 uncorrectable on nas")]),
            ([{**UNREAD, "model": "", "reallocated": 2}], [],
             [("warning", "Disk /dev/sda is losing sectors: 2 reallocated on nas")]),
            ([], [{**ARRAY, "state": "degraded", "failed_disks": 1}],
             [("critical", "Array md0 is degraded: 1 disk missing or failed on nas")]),
            ([], [{**ARRAY, "state": "inactive"}], [("warning", "Array md0 is not running on nas")]),
            ([], [{**ARRAY, "state": "recovering"}], []),
        ):
            with self.subTest(expected or (devices, arrays)):
                Alert.objects.all().delete()
                self.assertEqual(self.alerts(*devices, arrays=arrays), expected)

    def test_one_notice_and_one_when_it_is_over(self):
        self.alerts(FAILING)
        self.assertEqual(len(self.evaluate()), 1)
        self.assertEqual([c.kwargs["event"] for c in self.sent.call_args_list], ["firing"])
        self.assertEqual(self.alerts(DISK), [])
        self.assertEqual([c.kwargs["event"] for c in self.sent.call_args_list], ["firing", "resolved"])

    def test_silence_is_not_repair(self):
        self.alerts(FAILING, arrays=[{**ARRAY, "state": "degraded"}])
        for report in ({"scan_failed": True}, {"smartctl_missing": True}):
            with self.subTest(report):
                self.assertEqual(len(self.alerts(**report)), 2)
        self.assertEqual([s for s, _ in self.alerts(UNREAD, arrays=[ARRAY])], ["critical"])
        # The disk is gone and the agent could look: somebody replaced it.
        self.assertEqual(self.alerts({**DISK, "device": "/dev/sdb"}), [])

    def test_an_old_report_changes_nothing(self):
        self.alerts(FAILING)
        self.report(DISK)
        Host.objects.update(storage_health_at=now() - timedelta(hours=2, minutes=1))
        self.assertEqual(len(self.evaluate()), 1)
        Host.objects.update(storage_health_at=now() - timedelta(hours=1, minutes=59))
        self.assertEqual(self.evaluate(), [])

    def test_a_disk_that_gets_worse_speaks_up_again(self):
        self.alerts({**DISK, "pending": 1})
        Alert.objects.update(state=Alert.State.ACKNOWLEDGED, acknowledged_until=now())
        [(_, message)] = self.alerts({**DISK, "pending": 2})
        self.assertIn("2 pending", message)
        self.assertEqual(self.sent.call_count, 1)
        self.assertEqual(Alert.objects.get().state, Alert.State.ACKNOWLEDGED)
        self.alerts({**DISK, "pending": 2, "passed": False})
        alert = Alert.objects.get()
        self.assertEqual((alert.severity, alert.state, alert.acknowledged_until),
                         ("critical", Alert.State.FIRING, None))
        self.assertEqual(self.sent.call_count, 2)
        self.alerts({**DISK, "pending": 2})
        self.assertEqual((Alert.objects.get().severity, self.sent.call_count), ("warning", 2))

    def test_a_long_name(self):
        self.alerts({**FAILING, "device": LONG})
        self.assertEqual(len(self.alerts({**UNREAD, "device": LONG})), 1)
        self.assertEqual(self.sent.call_count, 1)
        self.assertEqual(self.alerts({**DISK, "device": LONG}), [])

    def test_hosts_that_do_not_count(self):
        self.report(FAILING)
        for change in ({"status": Host.Status.PENDING}, {"maintenance_until": now() + timedelta(hours=1)}):
            with self.subTest(change):
                Host.objects.update(status=Host.Status.ONLINE, maintenance_until=None)
                Host.objects.update(**change)
                self.assertEqual(self.evaluate(), [])

    def test_a_task_cannot_open_or_close_it(self):
        self.report(FAILING)
        task = SimpleNamespace(pk=1, host=self.host)
        key = storage_health.source_key(self.host.pk, "/dev/sda")
        step = {"params": {"key": key, "severity": "info", "message": "forged"}}
        _raise(task, step, {})
        self.assertFalse(Alert.objects.exists())
        self.evaluate()
        _resolve(task, step, {})
        self.assertEqual(Alert.objects.get().state, Alert.State.FIRING)
        # A key of the task's own is left alone.
        Alert.objects.create(host=self.host, severity="info", message="mine", source_key="storage:mine")
        self.assertEqual(self.alerts(DISK), [("info", "mine")])
