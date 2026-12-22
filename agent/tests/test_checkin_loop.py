"""What each pass of the check-in loop sends, and what it keeps for the next one
when the server could not be reached.

Three passes: the first check-in fails, the next two arrive.
"""

import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own
from vigil_agent import __main__ as agent_main
from vigil_agent import readings
from vigil_agent.config import AgentConfig

SOFTWARE = {"digest": "d1", "items": []}
UPDATES = [{"title": "KB1"}]
CONTAINER_UPDATE = {"category": "docker", "metric": "update_available"}


class CheckinLoopTests(unittest.TestCase):
    PASSES = 3

    def run_loop(self):
        """The arguments of each client.checkin() call, one entry per pass."""
        sent, slept = [], []

        def answer(config, metrics, **reported):
            sent.append({"metrics": list(metrics), **reported})
            if len(sent) == 1:
                raise RuntimeError("no server")
            return {"status": "ok", "tasks": [], "software_digest": "d1"}

        def sleep(seconds):
            slept.append(seconds)
            agent_main._shutdown = len(slept) == self.PASSES

        pending = [dict(SOFTWARE), None, dict(SOFTWARE)]

        def take_pending():
            # What a failed check-in put back comes first, as in software.py.
            put_back, readings.software._pending = readings.software._pending, None
            fresh = pending.pop(0)
            return put_back or fresh

        self.addCleanup(setattr, agent_main, "_shutdown", False)
        self.addCleanup(setattr, readings.software, "_pending", None)
        with tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
            def patch(where, name, **how):
                return stack.enter_context(mock.patch.object(where, name, **how))

            config = AgentConfig(server_url="http://s", agent_token="t", data_dir=Path(folder),
                                 log_ship=False, checkin_interval=60)
            patch(agent_main, "load_config", return_value=config)
            for quiet in ("_warn_on_privilege_mismatch", "_warn_on_bootloader_dir", "_process_tasks"):
                patch(agent_main, quiet)
            patch(agent_main, "_sleep_interruptible", side_effect=sleep)
            patch(agent_main, "_container_engines", return_value=[{"kind": "docker"}])
            for thread in ("sessions", "volume_worker", "backup_watch"):
                patch(agent_main, thread)
            self.probation = patch(agent_main.update_guard, "Probation").return_value
            self.probation.checkin_failed.return_value = False
            self.poller = patch(agent_main, "Poller").return_value
            self.poller.take_results.return_value = ["checked"]
            self.scanner = patch(agent_main.discovery, "Scanner").return_value
            self.scanner.take_result.return_value = "scanned"
            patch(agent_main.failover, "checkin", side_effect=lambda endpoints, call: call())
            patch(agent_main.client, "server_holds_our_key", return_value=True)
            patch(agent_main.client, "learn_agent_key")
            patch(agent_main.client, "checkin", side_effect=answer)
            read = {
                "collect_all": [], "collect_inventory": {"cpu": 1}, "collect_security_posture": {"av": 1},
                "collect_accounts_inventory": [], "collect_storage_health": {"disks": []},
                "collect_docker_updates": [CONTAINER_UPDATE], "collect_docker_containers": [{"name": "web"}],
                "collect_docker_resources": {"images": []}, "consume_docker_recheck": False,
                "reboot_required": None,
            }
            for name, value in read.items():
                patch(agent_main.collector, name, side_effect=lambda *a, value=value, **k: (
                    list(value) if isinstance(value, list) else value))
            patch(readings.software, "collect_now")
            patch(readings.software, "take_pending", side_effect=take_pending)
            patch(readings.netmap, "collect_network", return_value={"sockets": []})
            patch(readings.windows_update, "summary", return_value={"pending": 1})
            patch(readings.windows_update, "take_update_list", return_value=UPDATES)
            self.put_back = patch(readings.windows_update, "restore_update_list")
            agent_main.run_agent()
        self.slept = slept
        return sent

    def test_the_first_pass_reads_and_sends_everything(self):
        first = self.run_loop()[0]
        self.assertEqual(first["metrics"], [CONTAINER_UPDATE])
        self.assertEqual({name: value for name, value in first.items()
                          if name not in ("metrics", "agent_update", "verify_key", "pq_key")}, {
            "inventory": {"cpu": 1},
            "docker_containers": [{"name": "web"}],
            "docker_resources": {"images": []},
            "reboot_required": None,
            "windows_updates": {"pending": 1},
            "software": SOFTWARE,
            "windows_update_list": UPDATES,
            "container_engines": [{"kind": "docker"}],
            "network": {"sockets": []},
            "check_results": ["checked"],
            "scan_result": "scanned",
            "security_posture": {"av": 1},
            "accounts_inventory": [],
            "storage_health": {"disks": [], "refresh_interval": 3600},
        })

    def test_what_a_failed_checkin_carried_is_kept_for_the_next(self):
        second = self.run_loop()[1]
        # These three are too rare to lose; the rest is read again when it is due.
        self.assertEqual(second["software"], SOFTWARE)
        self.assertEqual(second["metrics"], [CONTAINER_UPDATE])
        self.assertIsNotNone(second["storage_health"])
        for hourly in ("inventory", "security_posture", "accounts_inventory", "network"):
            self.assertIsNone(second[hourly], hourly)
        self.put_back.assert_called_once_with(UPDATES)
        self.poller.restore_results.assert_called_once_with(["checked"])
        self.scanner.restore_result.assert_called_once_with("scanned")
        self.probation.checkin_failed.assert_called_once()

    def test_what_arrived_is_not_sent_again(self):
        third = self.run_loop()[2]
        self.assertEqual(third["metrics"], [])
        self.assertIsNone(third["storage_health"])
        self.assertIsNone(third["software"])     # the server holds this very list
        self.assertEqual(third["docker_containers"], [{"name": "web"}])
        self.assertEqual(self.slept, [60, 60, 60])


class ReadingsTests(unittest.TestCase):
    """How often each reading is taken, on a clock the test moves."""

    def setUp(self):
        self.now = 1000.0
        for name in ("collector", "software", "netmap", "windows_update"):
            patcher = mock.patch.object(readings, name)
            self.addCleanup(patcher.stop)
            setattr(self, name, patcher.start())
        clock = mock.patch.object(readings, "time", mock.Mock(monotonic=lambda: self.now))
        self.addCleanup(clock.stop)
        clock.start()
        self.collector.consume_docker_recheck.return_value = False
        self.collector.collect_all.side_effect = lambda *a, **k: []
        self.collector.collect_docker_updates.return_value = [CONTAINER_UPDATE]
        self.readings = readings.Readings(AgentConfig(
            server_url="http://s", agent_token="t", docker_check_interval=7200))

    def after(self, seconds):
        """What a check-in *seconds* later sends. The server takes it."""
        self.now += seconds
        reading = self.readings.gather([], [])
        self.readings.arrived({"software_digest": "d1"})
        return reading

    def test_each_reading_has_its_own_clock(self):
        for seconds, inventories, networks, updates in (
                (0, 1, 1, 1), (299, 1, 1, 1), (1, 1, 2, 1), (3300, 2, 3, 1), (3600, 3, 4, 2)):
            self.after(seconds)
            self.assertEqual(self.collector.collect_inventory.call_count, inventories)
            self.assertEqual(self.netmap.collect_network.call_count, networks)
            self.assertEqual(self.collector.collect_docker_updates.call_count, updates)

    def test_a_changed_container_is_checked_at_once(self):
        self.after(0)
        self.assertEqual(self.after(60)["metrics"], [])
        self.collector.consume_docker_recheck.return_value = True
        self.assertEqual(self.after(60)["metrics"], [CONTAINER_UPDATE])

    def test_one_reading_that_fails_does_not_stop_the_others(self):
        self.collector.collect_inventory.side_effect = OSError("no dmidecode")
        self.collector.collect_storage_health.side_effect = OSError("no smartctl")
        with self.assertLogs("vigil", "ERROR") as logs:
            reading = self.after(0)
        self.assertEqual([record.getMessage() for record in logs.records],
                         ["Inventory collection failed", "Disk health collection failed"])
        self.assertIsNone(reading["inventory"])
        self.assertIsNone(reading["storage_health"])
        self.assertIsNotNone(reading["network"])

    def test_a_software_list_the_server_holds_is_sent_once_a_day(self):
        self.software.take_pending.return_value = SOFTWARE
        self.assertEqual(self.after(0)["software"], SOFTWARE)
        self.assertIsNone(self.after(3600)["software"])
        self.assertEqual(self.after(23 * 3600)["software"], SOFTWARE)


if __name__ == "__main__":
    unittest.main()
