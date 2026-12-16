"""Service watch (issue #101): server-pushed service names become service points.

The agent matches a requirement the way ``check_service`` does — by the service
manager's own name, not by process name — and reports ``service/running`` 1 or 0
per name every scrape. The names arrive in the check-in response and live only
for that loop: nothing here is written back to ``config`` or ``agent.yml``.
"""

import tests._safety_net  # noqa: F401 — the guard, even when this file is run alone
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import psutil

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vigil_agent import __main__ as agent_main
from vigil_agent import collector
from vigil_agent.collector import services
from vigil_agent.collector.services import collect_service_state
from vigil_agent.config import AgentConfig
from vigil_agent.features import FEATURES


def _config(**kwargs):
    return AgentConfig(server_url="https://vigil.example", agent_token="t", **kwargs)


class FeatureAdvertTests(unittest.TestCase):
    def test_service_watch_is_advertised(self):
        # The server only sends names to hosts that advertise this.
        self.assertIn("service_watch", FEATURES)


class CollectServiceStateTests(unittest.TestCase):
    def _state(self, value):
        return patch("vigil_agent.collector.services._service_state", return_value=value)

    def test_running_service_emits_a_one_point_with_the_name_label(self):
        with self._state(True):
            points = collect_service_state(["nginx"])
        self.assertEqual(len(points), 1)
        self.assertEqual(points[0]["category"], "service")
        self.assertEqual(points[0]["metric"], "running")
        self.assertEqual(points[0]["value"], 1)
        self.assertEqual(points[0]["labels"], {"name": "nginx"})

    def test_stopped_service_emits_a_zero_point(self):
        with self._state(False):
            points = collect_service_state(["nginx"])
        self.assertEqual(points[0]["value"], 0)

    def test_one_point_per_name(self):
        with self._state(True):
            points = collect_service_state(["nginx", "redis"])
        self.assertEqual([p["labels"]["name"] for p in points], ["nginx", "redis"])

    def test_unknown_state_emits_no_point(self):
        # A host with no systemctl cannot answer; that is not "not running".
        with self._state(None):
            self.assertEqual(collect_service_state(["ghost"]), [])

    def test_no_names_is_empty_and_touches_nothing(self):
        with patch("vigil_agent.collector.services._service_state",
                   side_effect=AssertionError("must not run")):
            self.assertEqual(collect_service_state([]), [])


class AdvertisedFeatureTests(unittest.TestCase):
    """The server shows a host as watched on this word alone, so an agent that
    cannot ask a service manager must not say it can."""

    def _supported(self, **patches):
        from vigil_agent import features
        with patch.object(features.sys, "platform", "linux"), \
             patch.object(features, "_systemd_running", **patches):
            return [f for f in features.advertised() if f != "signed_pq"]

    def test_a_systemd_host_advertises_it(self):
        self.assertEqual(self._supported(return_value=True), list(FEATURES))

    def test_a_host_without_systemd_does_not(self):
        without = self._supported(return_value=False)
        self.assertNotIn("service_watch", without)
        self.assertEqual(without, [f for f in FEATURES if f != "service_watch"])

    def test_windows_and_macos_advertise_it(self):
        from vigil_agent import features
        for platform in ("win32", "darwin"):
            with patch.object(features.sys, "platform", platform), \
                 patch.object(features, "_systemd_running", return_value=False):
                self.assertIn("service_watch", features.advertised(), platform)

    def test_freebsd_does_not(self):
        from vigil_agent import features
        with patch.object(features.sys, "platform", "freebsd14"), \
             patch.object(features, "_systemd_running", return_value=False):
            self.assertNotIn("service_watch", features.advertised())


class WindowsServiceStateTests(unittest.TestCase):
    """The answer comes from the Service Control Manager through psutil, which
    only has the call on Windows; it is put there for the test."""

    def _state(self, **get):
        get = Mock(**get)
        with patch.object(services.sys, "platform", "win32"), \
             patch.object(services.psutil, "win_service_get", get, create=True):
            return services._service_state("Spooler")

    def _with_status(self, status):
        return self._state(return_value=Mock(status=Mock(return_value=status)))

    def test_running(self):
        self.assertIs(self._with_status("running"), True)

    def test_every_other_status_is_not_running(self):
        for status in ("stopped", "paused", "start_pending", "stop_pending",
                       "continue_pending", "pause_pending"):
            self.assertIs(self._with_status(status), False, status)

    def test_a_service_that_is_not_installed_is_not_running(self):
        self.assertIs(self._state(side_effect=psutil.NoSuchProcess(None, "Spooler")), False)

    def test_a_service_the_agent_may_not_read_is_unknown(self):
        # The monitor-mode agent is not an administrator, and a few services
        # refuse everyone else. "May not look" is not "stopped".
        self.assertIsNone(self._state(side_effect=psutil.AccessDenied(None, "Spooler")))
        self.assertIsNone(self._state(side_effect=OSError("RPC server unavailable")))


def _job(state, properties="", last_exit="(never exited)", extra=""):
    """What ``launchctl print system/<label>`` says, cut to the shape that
    matters: the job's own keys sit one tab in, other blocks' keys deeper."""
    return (
        "system/com.example.backup = {\n"
        "\tactive count = 1\n"
        "\ttype = LaunchDaemon\n"
        f"\tstate = {state}\n"
        "\tresource coalition = {\n\t\tstate = active\n\t\tname = com.example.backup\n\t}\n"
        f"\tlast exit code = {last_exit}\n"
        f"{extra}"
        f"\tproperties = {properties}\n"
        "}\n")


class LaunchdServiceStateTests(unittest.TestCase):
    NOT_FOUND = (113, "", 'Could not find service "com.example.backup" in domain for system')

    def _state(self, *answers, console_uid=0):
        calls = []
        answers = list(answers)

        def run(argv, **kwargs):
            calls.append(argv)
            answer = answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            code, out, err = answer
            return subprocess.CompletedProcess(argv, code, out, err)

        with patch.object(services.sys, "platform", "darwin"), \
             patch.object(services, "_console_uid", return_value=console_uid), \
             patch.object(services.subprocess, "run", side_effect=run):
            return services._service_state("com.example.backup"), calls

    def test_running(self):
        state, calls = self._state((0, _job("running", "keepalive | runatload"), ""))
        self.assertIs(state, True)
        self.assertEqual(calls, [["/bin/launchctl", "print", "system/com.example.backup"]])

    def test_a_stopped_job_that_should_stay_up_is_not_running(self):
        for properties in ("keepalive | runatload", "runatload", "keepalive"):
            state, _ = self._state((0, _job("not running", properties), ""))
            self.assertIs(state, False, properties)

    def test_a_nested_state_is_not_the_jobs(self):
        out = _job("not running", "keepalive").replace("state = active", "state = running")
        self.assertIs(self._state((0, out, ""))[0], False)

    def test_an_idle_on_demand_job_is_healthy(self):
        # launchd starts it when something asks for it (sshd, for one) and lets
        # it go again. Not running is how it is meant to look in between.
        for last_exit in ("(never exited)", "0"):
            state, _ = self._state((0, _job("not running", "inferred program", last_exit), ""))
            self.assertIs(state, True, last_exit)

    def test_an_on_demand_job_that_failed_is_not(self):
        state, _ = self._state((0, _job("not running", "inferred program", "78: EX_CONFIG"), ""))
        self.assertIs(state, False)
        state, _ = self._state((0, _job(
            "not running", "inferred program", "(never exited)",
            extra="\tlast terminating signal = Segmentation fault: 11\n"), ""))
        self.assertIs(state, False)

    def test_a_job_launchd_does_not_know_is_not_running(self):
        self.assertIs(self._state(self.NOT_FOUND)[0], False)

    def test_the_signed_in_users_jobs_count_too(self):
        # Homebrew starts its services in the user's session unless run with sudo.
        state, calls = self._state(
            self.NOT_FOUND, (0, _job("running", "keepalive"), ""), console_uid=501)
        self.assertIs(state, True)
        self.assertEqual(calls[1][2], "gui/501/com.example.backup")

    def test_no_answer_is_unknown(self):
        self.assertIsNone(self._state(OSError("no launchctl"))[0])
        self.assertIsNone(self._state(subprocess.TimeoutExpired("launchctl", 10))[0])
        self.assertIsNone(self._state((1, "", "Operation not permitted"))[0])
        self.assertIsNone(self._state((0, "something else entirely", ""))[0])
        # Not in the system domain, and the user's could not be read.
        self.assertIsNone(self._state(
            self.NOT_FOUND, (1, "", "Operation not permitted"), console_uid=501)[0])


class CollectAllWiringTests(unittest.TestCase):
    def _run(self, **kwargs):
        with patch.object(collector.aggregate, "collect_cpu", return_value=[]), \
             patch.object(collector.aggregate, "collect_memory", return_value=[]), \
             patch.object(collector.aggregate, "collect_disk", return_value=[]), \
             patch.object(collector.aggregate, "collect_network", return_value=[]), \
             patch.object(collector.aggregate, "collect_temperatures", return_value=[]), \
             patch.object(collector.aggregate, "collect_top_processes", return_value=[]), \
             patch.object(collector.aggregate, "collect_gpu", return_value=[]), \
             patch.object(collector.aggregate, "collect_service_state", return_value=[]) as svcs:
            collector.collect_all(**kwargs)
        return svcs

    def test_service_names_are_passed_to_the_service_collector(self):
        svcs = self._run(service_names=["nginx", "redis"])
        svcs.assert_called_once_with(["nginx", "redis"])

    def test_no_service_names_is_an_empty_list(self):
        svcs = self._run()
        svcs.assert_called_once_with([])


class ServiceWatchNameHandlingTests(unittest.TestCase):
    """__main__ validates the response's ``service_watch`` and unions it with
    the local watch list for that loop only."""

    def test_union_of_config_and_server_names(self):
        config = _config(process_watch=["sshd"])
        names = agent_main._service_watch_names(["nginx"], config)
        self.assertEqual(set(names), {"sshd", "nginx"})

    def test_duplicates_across_config_and_server_are_collapsed(self):
        config = _config(process_watch=["nginx"])
        self.assertEqual(agent_main._service_watch_names(["nginx"], config), ["nginx"])

    def test_absent_list_still_unions_the_local_watch_list(self):
        config = _config(process_watch=["sshd"])
        self.assertEqual(agent_main._service_watch_names(None, config), ["sshd"])

    def test_a_non_list_is_ignored(self):
        config = _config(process_watch=["sshd"])
        self.assertEqual(agent_main._service_watch_names("nginx", config), ["sshd"])

    def test_malformed_entries_are_dropped(self):
        config = _config()
        # Non-strings, a shell metacharacter, a path, a glob and an over-long name all go.
        self.assertEqual(agent_main._service_watch_names(
            [{"a": 1}, "nginx; rm -rf /", "../x", "ngin*", " nginx", "nginx ", "x" * 121,
             "nginx"], config),
            ["nginx"])

    def test_windows_service_names_are_accepted(self):
        names = ["MSSQL$SQLEXPRESS", "Sophos MCS Agent",
                 "ScreenConnect Client (0123456789abcdef)", "Spooler"]
        self.assertEqual(agent_main._service_watch_names(names, _config()), names)

    def test_a_name_never_reads_as_an_option(self):
        # systemctl would take "-Hexample.org" as "ask that machine instead".
        config = _config(process_watch=["-Hlocal", "Google Chrome", "sshd"])
        self.assertEqual(
            agent_main._service_watch_names(["-Hexample.org", "--user", "nginx"], config),
            ["nginx", "sshd"])

    def test_too_many_entries_are_ignored_wholesale(self):
        config = _config()
        too_many = [f"svc{i}" for i in range(201)]
        self.assertEqual(agent_main._service_watch_names(too_many, config), [])

    def test_valid_names_keep_order_and_dedup(self):
        config = _config()
        self.assertEqual(
            agent_main._service_watch_names(["nginx", "redis", "nginx"], config),
            ["nginx", "redis"])

    def test_names_are_never_written_back_to_config(self):
        config = _config(process_watch=["sshd"])
        agent_main._service_watch_names(["nginx"], config)
        self.assertEqual(config.process_watch, ["sshd"])
        self.assertFalse(hasattr(config, "service_watch"))


if __name__ == "__main__":
    unittest.main()
