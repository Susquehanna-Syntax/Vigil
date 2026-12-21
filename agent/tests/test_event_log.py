"""Windows Event Log counting for server-pushed rules (issue #100).

The rules arrive in the check-in response; nothing here may reach the
PowerShell argument list unvalidated, and a failure is silence plus one log
line, never a zero.
"""
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# isort: split
from vigil_agent import collector
from vigil_agent.collector import eventlog


def _rule(name="backups-failed", **params):
    p = {"log": "Application", "levels": [1, 2], "window_minutes": 60}
    p.update(params)
    return {"name": name, "kind": "eventlog", "params": p}


def _proc(stdout="0", returncode=0):
    m = MagicMock()
    m.stdout = stdout
    m.stderr = ""
    m.returncode = returncode
    return m


class ValidationTests(unittest.TestCase):
    def setUp(self):
        collector._warned.clear()

    def test_a_pushed_rule_with_a_bad_log_name_is_dropped(self):
        self.assertEqual(
            eventlog.validate_log_watch_rules([_rule(log="Application; Remove-Item C:\\")]),
            [])

    def test_a_level_out_of_range_is_dropped(self):
        self.assertEqual(
            eventlog.validate_log_watch_rules([_rule(levels=[1, 6])]), [])
        self.assertEqual(
            eventlog.validate_log_watch_rules([_rule(levels=[0])]), [])

    def test_more_than_twenty_rules_are_capped(self):
        rules = [_rule(name=f"rule-{i}") for i in range(25)]
        self.assertEqual(len(eventlog.validate_log_watch_rules(rules)), 20)

    def test_a_rule_name_with_a_space_is_refused(self):
        self.assertEqual(
            eventlog.validate_log_watch_rules([_rule(name="bad name")]), [])

    def test_a_bad_entry_is_dropped_and_logged_and_the_good_ones_survive(self):
        with self.assertLogs("vigil.collector", level="WARNING") as logs:
            kept = eventlog.validate_log_watch_rules(
                [_rule(name="keepme"), _rule(name="drop me")])
        self.assertEqual([r["name"] for r in kept], ["keepme"])
        self.assertTrue(any("drop me" in line for line in logs.output))

    def test_window_minutes_out_of_range_is_dropped(self):
        self.assertEqual(
            eventlog.validate_log_watch_rules([_rule(window_minutes=0)]), [])
        self.assertEqual(
            eventlog.validate_log_watch_rules([_rule(window_minutes=1441)]), [])

    def test_a_noninteger_event_id_is_dropped(self):
        self.assertEqual(
            eventlog.validate_log_watch_rules([_rule(event_ids=["7; rm"])]), [])

    def test_a_good_rule_keeps_defaults(self):
        [kept] = eventlog.validate_log_watch_rules(
            [{"name": "n1", "kind": "eventlog", "params": {"log": "System"}}])
        self.assertEqual(kept["params"]["levels"], [1, 2])
        self.assertEqual(kept["params"]["window_minutes"], 60)


class CollectTests(unittest.TestCase):
    def setUp(self):
        collector._warned.clear()

    def test_collect_event_log_on_non_windows_returns_empty(self):
        with patch.object(eventlog, "_windows", return_value=False):
            self.assertEqual(eventlog.collect_event_log([_rule()]), [])

    def test_a_counting_call_emits_one_point_labelled_with_the_rule(self):
        with patch.object(eventlog, "_windows", return_value=True), \
             patch.object(collector.subprocess, "run", return_value=_proc("3")) as run:
            points = eventlog.collect_event_log([_rule(name="backups-failed")])
        self.assertEqual(len(points), 1)
        point = points[0]
        self.assertEqual(point["category"], "eventlog")
        self.assertEqual(point["metric"], "count")
        self.assertEqual(point["value"], 3)
        self.assertEqual(point["labels"], {"rule": "backups-failed"})
        self.assertFalse(run.call_args.kwargs.get("shell", False))
        self.assertEqual(run.call_args.kwargs.get("timeout"), 30)

    def test_no_rule_value_is_ever_on_the_command_line(self):
        # powershell.exe joins everything after -Command into the script it
        # runs, so a value placed there is code. The command line is fixed;
        # the rule's values travel only in the environment.
        rule = _rule(name="ok", provider="Veeam Backup", event_ids=[4625, 190])
        with patch.object(eventlog, "_windows", return_value=True), \
             patch.object(collector.subprocess, "run", return_value=_proc("1")) as run:
            eventlog.collect_event_log([_rule(name="bad name")])  # refused outright
            eventlog.collect_event_log([rule])
        self.assertEqual(run.call_count, 1)
        argv = run.call_args.args[0]
        self.assertEqual(argv, eventlog._ARGV)
        self.assertNotIn("-Command", argv)
        env = run.call_args.kwargs["env"]
        self.assertEqual((env["VIGIL_EL_LOG"], env["VIGIL_EL_LEVELS"], env["VIGIL_EL_IDS"],
                          env["VIGIL_EL_PROVIDER"], env["VIGIL_EL_MINUTES"]),
                         ("Application", "1,2", "4625,190", "Veeam Backup", "60"))
        self.assertIn("PATH", {k.upper() for k in env}, "the rest of the environment is kept")

    def test_the_encoded_script_reads_only_the_environment(self):
        import base64

        script = base64.b64decode(eventlog._ARGV[-1]).decode("utf-16-le")
        self.assertEqual(script, eventlog._COUNT_SCRIPT)
        self.assertNotIn("$args", script)
        for name in ("VIGIL_EL_LOG", "VIGIL_EL_LEVELS", "VIGIL_EL_IDS",
                     "VIGIL_EL_PROVIDER", "VIGIL_EL_MINUTES"):
            self.assertIn(f"$env:{name}", script)

    def test_a_provider_that_is_not_a_plain_name_is_dropped(self):
        for provider in ("x'; Remove-Item C:\\ -Recurse; '", "a$(whoami)", "a`b", 'a"b', "a;b"):
            with self.subTest(provider=provider):
                self.assertEqual(eventlog.validate_log_watch_rules(
                    [_rule(provider=provider)]), [])
        self.assertEqual(len(eventlog.validate_log_watch_rules(
            [_rule(provider="Microsoft-Windows-Security-Auditing")])), 1)

    def test_a_failing_call_emits_no_point_and_logs_once(self):
        with patch.object(eventlog, "_windows", return_value=True), \
             patch.object(collector.subprocess, "run",
                          return_value=_proc("", returncode=1)):
            with self.assertLogs("vigil.collector", level="WARNING") as logs:
                self.assertEqual(eventlog.collect_event_log([_rule(name="failing")]), [])
                self.assertEqual(eventlog.collect_event_log([_rule(name="failing")]), [])
        self.assertEqual(len(logs.output), 1)

    def test_a_timeout_emits_no_point(self):
        with patch.object(eventlog, "_windows", return_value=True), \
             patch.object(collector.subprocess, "run",
                          side_effect=subprocess.TimeoutExpired("powershell.exe", 30)):
            self.assertEqual(eventlog.collect_event_log([_rule()]), [])

    def test_unparseable_output_emits_no_point(self):
        with patch.object(eventlog, "_windows", return_value=True), \
             patch.object(collector.subprocess, "run", return_value=_proc("nope")):
            self.assertEqual(eventlog.collect_event_log([_rule()]), [])

    def test_a_security_rule_with_allow_security_log_false_emits_nothing(self):
        rule = _rule(name="brute-force", log="Security")
        with patch.object(eventlog, "_windows", return_value=True), \
             patch.object(collector.subprocess, "run") as run:
            self.assertEqual(eventlog.collect_event_log([rule]), [])
            self.assertEqual(run.call_count, 0)

    def test_the_security_log_in_any_case_is_still_the_security_log(self):
        # Windows names logs case-insensitively: "security" is the same log.
        with patch.object(eventlog, "_windows", return_value=True), \
             patch.object(collector.subprocess, "run", return_value=_proc("4")) as run:
            for log in ("security", "SECURITY", " Security", "Security "):
                self.assertEqual(eventlog.collect_event_log(
                    [_rule(log=log)], allow_security_log=False), [], log)
        run.assert_not_called()

    def test_two_rules_with_one_name_report_once(self):
        rules = eventlog.validate_log_watch_rules(
            [_rule(name="dup", log="System"), _rule(name="dup", log="Application")])
        self.assertEqual([r["params"]["log"] for r in rules], ["System"])

    def test_a_security_rule_with_allow_security_log_true_runs(self):
        rule = _rule(name="brute-force", log="Security")
        with patch.object(eventlog, "_windows", return_value=True), \
             patch.object(collector.subprocess, "run", return_value=_proc("2")):
            points = eventlog.collect_event_log([rule], allow_security_log=True)
        self.assertEqual(len(points), 1)
        self.assertEqual(points[0]["labels"], {"rule": "brute-force"})


class AggregateIntegrationTests(unittest.TestCase):
    def setUp(self):
        collector._warned.clear()

    def _quiet_aggregate(self, mocks):
        for name in ("collect_cpu", "collect_memory", "collect_disk",
                     "collect_network", "collect_temperatures", "collect_zfs"):
            mocks.append(patch.object(collector.aggregate, name, return_value=[]))
        mocks.append(patch.object(collector.aggregate, "collect_top_processes",
                                  return_value=[]))
        mocks.append(patch.object(collector.aggregate, "collect_gpu",
                                  return_value=[]))

    def _start_quiet(self):
        mocks = []
        self._quiet_aggregate(mocks)
        for m in mocks:
            m.start()
        self.addCleanup(patch.stopall)

    def test_collect_all_passes_rules_and_the_config_flag(self):
        self._start_quiet()
        ev = patch.object(collector.aggregate, "collect_event_log",
                          return_value=[]).start()
        self.addCleanup(patch.stopall)
        config = MagicMock(allow_security_log=True, process_watch=None,
                           gpu_extended=False)
        collector.collect_all(config, log_watch_rules=[_rule()])
        ev.assert_called_once()
        self.assertEqual(ev.call_args.args[0], [_rule()])
        self.assertTrue(ev.call_args.kwargs.get("allow_security_log"))

    def test_collect_all_without_rules_still_calls_the_collector_with_empty(self):
        self._start_quiet()
        ev = patch.object(collector.aggregate, "collect_event_log",
                          return_value=[]).start()
        self.addCleanup(patch.stopall)
        collector.collect_all()
        ev.assert_called_once_with([], allow_security_log=False)


class FeatureAdvertTests(unittest.TestCase):
    def test_event_watch_is_advertised(self):
        from vigil_agent.features import FEATURES
        self.assertIn("event_watch", FEATURES)


class ConfigFlagTests(unittest.TestCase):
    def test_allow_security_log_defaults_false_and_requires_a_real_true(self):
        from vigil_agent.config import AgentConfig
        self.assertFalse(AgentConfig("http://s", "tok").allow_security_log)
        self.assertTrue(AgentConfig("http://s", "tok",
                                    allow_security_log=True).allow_security_log)


if __name__ == "__main__":
    unittest.main()
