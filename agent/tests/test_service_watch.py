"""Service watch (issue #101): server-pushed service names become service points.

The agent matches a requirement the way ``check_service`` does — by the service
manager's own name, not by process name — and reports ``service/running`` 1 or 0
per name every scrape. The names arrive in the check-in response and live only
for that loop: nothing here is written back to ``config`` or ``agent.yml``.
"""

import tests._safety_net  # noqa: F401 — the guard, even when this file is run alone
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vigil_agent import __main__ as agent_main
from vigil_agent import collector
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
        with patch.object(features, "_systemd_running", **patches):
            return features.supported()

    def test_a_systemd_host_advertises_it(self):
        self.assertEqual(self._supported(return_value=True), list(FEATURES))

    def test_a_host_without_systemd_does_not(self):
        without = self._supported(return_value=False)
        self.assertNotIn("service_watch", without)
        self.assertEqual(without, [f for f in FEATURES if f != "service_watch"])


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
        # Non-strings, a space, a shell metacharacter and an over-long name all go.
        self.assertEqual(agent_main._service_watch_names(
            [{"a": 1}, "bad name", "nginx; rm -rf /", "x" * 121, "nginx"], config),
            ["nginx"])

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
