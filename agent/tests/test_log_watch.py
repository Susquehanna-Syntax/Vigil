"""Journal/syslog error counts for server-pushed logwatch rules."""
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

import tests._safety_net  # noqa: F401 — keep real system commands out of the tests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# isort: split
from vigil_agent import collector
from vigil_agent.collector import logwatch


def _rule(name="errors", **params):
    p = {"pattern": "error", "window_minutes": 10}
    p.update(params)
    return {"name": name, "kind": "logwatch", "params": p}


def _proc(stdout="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = ""
    result.returncode = returncode
    return result


class ValidationTests(unittest.TestCase):
    def test_a_bad_pattern_is_dropped(self):
        self.assertEqual(logwatch.validate_log_watch_rules([_rule(pattern="[")]), [])

    def test_defaults_and_unit_are_normalized(self):
        [rule] = logwatch.validate_log_watch_rules(
            [{"name": "errors", "kind": "logwatch", "params": {"pattern": "error"}}])
        self.assertEqual(rule["params"], {
            "unit": None, "pattern": "error", "window_minutes": 10,
        })

    def test_bad_units_windows_and_unknown_params_are_dropped(self):
        for params in ({"unit": "bad unit"}, {"unit": ""},
                       {"window_minutes": 0}, {"window_minutes": 1441},
                       {"window_minutes": True}, {"path": "/etc/shadow"}):
            with self.subTest(params=params):
                rule = _rule()
                rule["params"].update(params)
                self.assertEqual(logwatch.validate_log_watch_rules([rule]), [])


class CollectTests(unittest.TestCase):
    def setUp(self):
        collector._warned.clear()

    def test_journalctl_output_is_counted_in_python(self):
        rule = _rule(unit="sshd", window_minutes=15)
        with patch.object(logwatch.sys, "platform", "linux"), \
             patch.object(logwatch.shutil, "which", return_value="/usr/bin/journalctl"), \
             patch.object(collector.subprocess, "run",
                          return_value=_proc("error one\nok\nerror two\n")) as run:
            points = logwatch.collect_log_watch([rule])
        self.assertEqual(len(points), 1)
        self.assertEqual(points[0]["category"], "logwatch")
        self.assertEqual(points[0]["metric"], "matches")
        self.assertEqual(points[0]["value"], 2)
        self.assertEqual(points[0]["labels"], {"rule": "errors"})
        argv = run.call_args.args[0]
        self.assertEqual(argv, [
            "journalctl", "--no-pager", "-q", "-o", "cat", "-n", "10000", "--since", "-15min",
            "-p", "err", "-u", "sshd",
        ])
        self.assertFalse(run.call_args.kwargs["shell"])
        self.assertNotIn("error", argv)

    def test_no_unit_means_all_units(self):
        with patch.object(logwatch.sys, "platform", "linux"), \
             patch.object(logwatch.shutil, "which", return_value="/usr/bin/journalctl"), \
             patch.object(collector.subprocess, "run",
                          return_value=_proc("error\n")) as run:
            logwatch.collect_log_watch([_rule()])
        self.assertNotIn("-u", run.call_args.args[0])

    def test_a_leading_dash_unit_is_not_an_option(self):
        with patch.object(logwatch.sys, "platform", "linux"), \
             patch.object(logwatch.shutil, "which", return_value="/usr/bin/journalctl"), \
             patch.object(collector.subprocess, "run",
                          return_value=_proc("error\n")) as run:
            logwatch.collect_log_watch([_rule(unit="-not-an-option")])
        argv = run.call_args.args[0]
        self.assertNotIn("-not-an-option", argv)
        self.assertFalse(run.call_args.kwargs["shell"])

    def test_missing_journalctl_uses_only_the_last_ten_thousand_syslog_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "syslog"
            now = f"{datetime.now():%b %d %H:%M:%S} box app[1]: "
            path.write_text(f"{now}error old\n" + f"{now}ok\n" * 9999 + f"{now}error new\n",
                            encoding="utf-8")
            with patch.object(logwatch.sys, "platform", "linux"), \
                 patch.object(logwatch.shutil, "which", return_value=None), \
                 patch.object(logwatch, "SYSLOG_PATHS", (str(path),)):
                points = logwatch.collect_log_watch([_rule()])
        self.assertEqual(len(points), 1)
        self.assertEqual(points[0]["value"], 1)

    def test_syslog_keeps_to_the_window_the_unit_and_the_end_of_the_file(self):
        now = datetime.now().astimezone()
        old = now - timedelta(minutes=30)
        rows = [f"{old:%b %d %H:%M:%S} box sshd[1]: error a", f"{now:%b %d %H:%M:%S} box sshd[1]: error b",
                f"{now.isoformat()} box sshd: error c", f"{now:%b %d %H:%M:%S} box cron[2]: error d",
                "error with no time"]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "syslog"
            path.write_text("\n".join(rows) + "\n", encoding="utf-8")

            def count(**params):
                with patch.object(logwatch.sys, "platform", "linux"), \
                     patch.object(logwatch.shutil, "which", return_value=None), \
                     patch.object(logwatch, "SYSLOG_PATHS", (str(path),)):
                    return logwatch.collect_log_watch([_rule(**params)])[0]["value"]
            self.assertEqual(count(), 3)
            self.assertEqual(count(window_minutes=60), 4)
            self.assertEqual(count(unit="sshd.service"), 2)
            with patch.object(logwatch, "_SYSLOG_BYTES", 100):
                self.assertEqual(count(), 1)

    def test_a_december_line_read_in_january_is_last_years(self):
        now = datetime(2027, 1, 1, 0, 5).astimezone()
        self.assertEqual(logwatch._syslog_time("Dec 31 23:59:00 box a: b", now).year, 2026)

    def test_a_pattern_that_never_ends_is_stopped(self):
        started = time.monotonic()
        with patch.object(logwatch.sys, "platform", "linux"), \
             patch.object(logwatch.shutil, "which", return_value="/usr/bin/journalctl"), \
             patch.object(logwatch, "_REGEX_TIMEOUT", 0.2), \
             patch.object(collector.subprocess, "run", return_value=_proc("a" * 60 + "!\n")):
            points = logwatch.collect_log_watch([_rule(pattern="(a+)+$"), _rule(name="fine", pattern="a")])
        self.assertLess(time.monotonic() - started, 3)
        self.assertEqual([p["labels"]["rule"] for p in points], ["fine"])

    def test_all_rules_together_have_a_time_limit(self):
        with patch.object(logwatch.sys, "platform", "linux"), \
             patch.object(logwatch, "_TOTAL_TIMEOUT", -1), \
             patch.object(collector.subprocess, "run") as run:
            self.assertEqual(logwatch.collect_log_watch([_rule()]), [])
        run.assert_not_called()

    def test_other_platforms_return_no_points(self):
        with patch.object(logwatch.sys, "platform", "darwin"), \
             patch.object(collector.subprocess, "run") as run:
            self.assertEqual(logwatch.collect_log_watch([_rule()]), [])
        run.assert_not_called()

    def test_a_failed_journalctl_call_emits_no_zero(self):
        with patch.object(logwatch.sys, "platform", "linux"), \
             patch.object(logwatch.shutil, "which", return_value="/usr/bin/journalctl"), \
             patch.object(collector.subprocess, "run",
                          return_value=_proc("", returncode=1)):
            self.assertEqual(logwatch.collect_log_watch([_rule()]), [])

    def test_a_missing_journalctl_race_also_uses_the_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "messages"
            path.write_text(f"{datetime.now():%b %d %H:%M:%S} box app: error\n", encoding="utf-8")
            with patch.object(logwatch.sys, "platform", "freebsd"), \
                 patch.object(logwatch.shutil, "which", return_value="/usr/bin/journalctl"), \
                 patch.object(collector.subprocess, "run",
                              side_effect=FileNotFoundError("journalctl")), \
                 patch.object(logwatch, "SYSLOG_PATHS", (str(path),)):
                points = logwatch.collect_log_watch([_rule()])
        self.assertEqual(points[0]["value"], 1)


class FeatureAndAggregateTests(unittest.TestCase):
    def test_log_watch_is_advertised(self):
        from vigil_agent.features import FEATURES
        self.assertIn("log_watch", FEATURES)

    def test_collect_all_passes_rules_to_the_logwatch_collector(self):
        names = ("collect_cpu", "collect_memory", "collect_disk", "collect_network",
                 "collect_top_processes", "collect_temperatures", "collect_gpu",
                 "collect_service_state", "collect_zfs", "collect_event_log")
        with patch.multiple(collector.aggregate, **{name: MagicMock(return_value=[])
                                                    for name in names}), \
             patch.object(collector.aggregate, "collect_log_watch", return_value=[]) as collect:
            collector.collect_all(log_watch_rules=[_rule()])
        collect.assert_called_once_with([_rule()])


if __name__ == "__main__":
    unittest.main()
