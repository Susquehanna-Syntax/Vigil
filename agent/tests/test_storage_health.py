"""Disk health and RAID state (issue #102). The smartctl samples have the shape
its source writes (json_format_version 1.0)."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import tests._safety_net  # noqa: F401 — the guard, even when this file is run on its own

from vigil_agent import client
from vigil_agent.collector import storage_health
from vigil_agent.config import AgentConfig

SDA = {"name": "/dev/sda", "info_name": "/dev/sda [SAT]", "type": "sat", "protocol": "ATA"}
ATA = {
    "model_name": "WDC WD40EFRX",
    "smart_status": {"passed": True},
    "ata_smart_attributes": {"table": [
        {"id": 5, "name": "Reallocated_Sector_Ct", "value": 200, "raw": {"value": 8, "string": "8"}},
        {"id": 197, "name": "Current_Pending_Sector", "value": 200, "raw": {"value": 0}},
        {"id": 198, "name": "Offline_Uncorrectable", "value": 100, "raw": {"value": 2}},
    ]},
    "temperature": {"current": 38},
}
SDA_RECORD = {"device": "/dev/sda", "model": "WDC WD40EFRX", "passed": True, "reallocated": 8,
              "pending": 0, "uncorrectable": 2, "temperature": 38}
UNREAD = {"model": "", "passed": None, "reallocated": None, "pending": None,
          "uncorrectable": None, "temperature": None}
STANDBY = {"smartctl": {"exit_status": 2, "messages": [
    {"string": "Device is in STANDBY mode, exit(2)", "severity": "information"}]}}

MDSTAT = """Personalities : [raid1] [raid6] [raid5] [raid4] [raid0]
md0 : active raid1 sda2[0] sdb2[1](F)
      488253440 blocks super 1.2 [2/1] [U_]
      bitmap: 0/4 pages [0KB], 65536KB chunk

md1 : active (auto-read-only) raid1 sdc2[0] sdd2[1]
      976408576 blocks super 1.2 [2/2] [UU]
      [>....................]  resync =  0.4% (8514304/976408576) finish=296.4min speed=109199K/sec

md2 : active raid5 sde1[0] sdf1[1] sdg1[3]
      976408576 blocks super 1.2 level 5, 512k chunk, algorithm 2 [3/3] [UUU]
      [==>..................]  check = 12.6% (123/976) finish=100.0min speed=1K/sec

md3 : active raid1 sdh1[2] sdi1[0]
      1000 blocks super 1.2 [2/1] [U_]
      [==>..................]  recovery = 12.6% (123/976) finish=1.0min speed=1K/sec

md4 : inactive sdj1[0](S)
      976630488 blocks super 1.2

md5 : active raid0 sdk1[0] sdl1[1]
      1953260544 blocks super 1.2 512k chunks

md126 : active raid1 sdm[1] sdn[0]
      1000 blocks super external:/md127/0 [2/2] [UU]

md127 : inactive sdn[1](S) sdm[0](S)
      6306 blocks super external:imsm

unused devices: <none>
"""


def answer(data):
    return MagicMock(stdout=json.dumps(data), returncode=0)


class LinuxTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.mdstat = Path(folder.name) / "mdstat"
        self._patch(patch.object(storage_health.sys, "platform", "linux"))
        self._patch(patch.object(storage_health.shutil, "which", return_value="/usr/sbin/smartctl"))
        self._patch(patch.object(storage_health, "_MDSTAT_PATH", str(self.mdstat)))
        self.probe = self._patch(patch.object(storage_health.subprocess, "run"))

    def _patch(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def collect(self, *answers, previous=None):
        self.probe.side_effect = answers
        return storage_health.collect_storage_health(previous)

    def test_a_disk(self):
        snapshot = self.collect(answer({"devices": [SDA]}), answer(ATA))
        self.assertEqual(snapshot, {"devices": [SDA_RECORD], "arrays": []})
        self.assertEqual(self.probe.call_args.args[0],
                         ["smartctl", "-j", "-i", "-H", "-A", "-n", "standby", "-d", "sat", "/dev/sda"])

    def test_a_sas_disk(self):
        sas = {"scsi_model_name": "SEAGATE ST4000", "smart_status": {"passed": False},
               "scsi_grown_defect_list": 12, "temperature": {"current": 30}}
        [disk] = self.collect(answer({"devices": [SDA]}), answer(sas))["devices"]
        self.assertEqual((disk["model"], disk["passed"], disk["reallocated"]),
                         ("SEAGATE ST4000", False, 12))

    def test_disks_behind_a_controller_are_told_apart(self):
        scan = [{"name": "/dev/bus/0", "info_name": f"/dev/bus/0 [megaraid_disk_{n:02}]",
                 "type": f"megaraid,{n}"} for n in (0, 1)]
        snapshot = self.collect(answer({"devices": scan}), answer(ATA), answer(ATA))
        self.assertEqual([d["device"] for d in snapshot["devices"]],
                         ["/dev/bus/0 [megaraid_disk_00]", "/dev/bus/0 [megaraid_disk_01]"])
        self.assertIn("megaraid,1", self.probe.call_args.args[0])

    def test_a_disk_nobody_could_ask_is_unknown(self):
        """What smartctl prints without root."""
        refused = {"smartctl": {"messages": [{"string": "Permission denied"}], "exit_status": 2}}
        previous = {"devices": [SDA_RECORD]}
        snapshot = self.collect(answer({"devices": [SDA]}), answer(refused), previous=previous)
        self.assertEqual(snapshot["devices"], [{"device": "/dev/sda", **UNREAD}])

    def test_a_sleeping_disk_keeps_its_last_reading(self):
        scan = answer({"devices": [SDA]})
        previous = {"devices": [SDA_RECORD]}
        self.assertEqual(self.collect(scan, answer(STANDBY), previous=previous)["devices"], [SDA_RECORD])
        self.assertEqual(self.collect(scan, answer(STANDBY))["devices"], [{"device": "/dev/sda", **UNREAD}])

    def test_a_failed_scan_is_not_an_empty_one(self):
        for wrong in (subprocess.TimeoutExpired("smartctl", 20), OSError("no"), MagicMock(stdout="x")):
            with self.subTest(wrong):
                self.assertEqual(self.collect(wrong), {"devices": [], "arrays": [], "scan_failed": True})

    def test_many_slow_disks_do_not_hold_up_the_checkin(self):
        scan = answer({"devices": [SDA, {**SDA, "name": "/dev/sdb"}]})
        with patch.object(storage_health.time, "monotonic", side_effect=[0, 59, 60]):
            snapshot = self.collect(scan, answer(ATA))
        self.assertEqual([d["passed"] for d in snapshot["devices"]], [True, None])

    def test_without_smartmontools(self):
        self.mdstat.write_text(MDSTAT)
        with patch.object(storage_health.shutil, "which", return_value=None):
            snapshot = self.collect()
        self.assertTrue(snapshot["smartctl_missing"])
        self.assertTrue(snapshot["arrays"])
        self.probe.assert_not_called()

    def test_arrays(self):
        self.mdstat.write_text(MDSTAT)
        arrays = self.collect(answer({}))["arrays"]
        self.assertEqual([(a["name"], a["level"], a["state"], a["failed_disks"]) for a in arrays], [
            ("md0", "raid1", "degraded", 1),
            ("md1", "raid1", "recovering", 0),
            ("md2", "raid5", "active", 0),    # the monthly check is no repair
            ("md3", "raid1", "degraded", 1),  # until the new disk is full
            ("md4", "", "inactive", 0),
            ("md5", "raid0", "active", 0),
            ("md126", "raid1", "active", 0),  # md127 is only its container
        ])


class WindowsTests(unittest.TestCase):
    def collect(self, stdout):
        with patch.object(storage_health.sys, "platform", "win32"), \
                patch.object(storage_health.subprocess, "run", return_value=MagicMock(stdout=stdout)):
            return storage_health.collect_storage_health()

    def test_disks_and_pools(self):
        snapshot = self.collect(json.dumps({
            "disks": [{"DeviceId": str(n), "FriendlyName": "Samsung SSD", "Health": health}
                      for n, health in enumerate(("Healthy", "Warning", "Unhealthy", "Unknown", "0", "1", "2"))],
            "pools": [{"FriendlyName": "Data", "Health": "Warning"},
                      {"FriendlyName": "Fast", "Health": "Healthy"}]}))
        self.assertEqual([d["passed"] for d in snapshot["devices"]],
                         [True, False, False, None, True, False, False])
        self.assertEqual(snapshot["devices"][1]["device"], "Disk 1")
        self.assertEqual([a["state"] for a in snapshot["arrays"]], ["degraded", "active"])

    def test_no_answer(self):
        self.assertEqual(self.collect(""), {"devices": [], "arrays": [], "scan_failed": True})


class OtherTests(unittest.TestCase):
    def test_other_systems_say_nothing(self):
        with patch.object(storage_health.sys, "platform", "darwin"):
            self.assertIsNone(storage_health.collect_storage_health())

    def test_the_checkin_carries_it_only_when_there_is_one(self):
        config = AgentConfig(server_url="http://x", agent_token="t")
        with patch.object(client, "_post") as post:
            client.checkin(config, [], storage_health={"devices": []})
            client.checkin(config, [])
        self.assertEqual([call.args[2].get("storage_health") for call in post.call_args_list],
                         [{"devices": []}, None])

    def test_the_interval_has_bounds(self):
        for seconds in (299, 86401):
            with self.assertRaises(ValueError):
                AgentConfig(server_url="http://x", agent_token="t", storage_health_interval=seconds)


if __name__ == "__main__":
    unittest.main()
