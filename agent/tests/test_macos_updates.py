"""The macOS update scan: ``softwareupdate --list`` is read, parsed and capped.

The listing is a captured real one under ``tests/fixtures/``; the command is
never run for real, so the same expectations hold on a Linux CI box.
"""

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vigil_agent import executor
from vigil_agent.actions import macos_updates
from vigil_agent.config import _ALL_ACTIONS, AgentConfig
from vigil_agent.features import FEATURES

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "softwareupdate_list.txt"
LISTING = FIXTURE.read_text(encoding="utf-8")


def _config(**kw):
    base = {"server_url": "https://vigil.example.com", "agent_token": "t",
            "mode": "full_control"}
    base.update(kw)
    return AgentConfig(**base)


def _listing(count, *, restart_every=0, title="macOS 14."):
    blocks = []
    for n in range(count):
        action = "restart" if restart_every and n % restart_every == 0 else "install"
        blocks.append(f"* Label: {title}{n}-23F{n}\n"
                      f"\tTitle: {title}{n}, Version: 14.{n}, "
                      f"Recommended: YES, Action: {action},")
    return ("Software Update Tool\n\nFinding available software\n"
            "Software Update found the following new or updated software:\n"
            + "\n".join(blocks) + "\n")


class MacOSUpdateScanTests(unittest.TestCase):
    def _scan(self, output, calls=None):
        def run(cmd, timeout=None, extra_env=None):
            if calls is not None:
                calls.append(list(cmd))
            return output
        with patch.object(sys, "platform", "darwin"), \
             patch.object(executor, "_run", run):
            return executor._macos_update_scan({}, _config())

    def test_parses_the_captured_listing(self):
        out = self._scan(LISTING)
        data = json.loads(out)
        self.assertEqual(data["count"], 2)
        self.assertEqual(data["supported"], True)
        first, second = data["updates"]
        self.assertEqual(first["label"], "macOS Sonoma 14.5-23F79")
        self.assertEqual(first["title"], "macOS Sonoma 14.5")
        self.assertEqual(first["version"], "14.5")
        self.assertTrue(first["restart_required"])
        self.assertTrue(first["recommended"])
        self.assertEqual(second["label"], "Security Update 2024-004 Ventura 13.6.8-22G720")
        self.assertEqual(second["version"], "13.6.8")
        self.assertFalse(second["restart_required"],
                         "an Action: install row needs no restart")
        self.assertEqual(out.data, {"count": 2})

    def test_no_new_software_is_an_empty_scan(self):
        out = self._scan("Software Update Tool\n\nFinding available software\n"
                         "Software Update found no new software\n")
        data = json.loads(out)
        self.assertEqual(data["count"], 0)
        self.assertEqual(data["updates"], [])

    def test_an_error_is_not_read_as_up_to_date(self):
        with self.assertRaisesRegex(RuntimeError, "connect"):
            self._scan("Software Update Tool\n\nCan't connect to the Apple Software Update server\n")

    def test_lists_with_softwareupdate_no_sudo(self):
        calls = []
        self._scan(LISTING, calls)
        self.assertEqual(calls, [["softwareupdate", "--list"]])

    def test_non_macos_raises(self):
        calls = []

        def run(cmd, timeout=None, extra_env=None):
            calls.append(list(cmd))
            return LISTING
        with patch.object(sys, "platform", "linux"), \
             patch.object(executor, "_run", run), self.assertRaises(ValueError):
            executor._macos_update_scan({}, _config())
        self.assertEqual(calls, [], "the scan must not run the command elsewhere")

    def test_result_stays_under_the_cap(self):
        out = self._scan(_listing(5000, restart_every=7))
        self.assertLessEqual(len(out.encode("utf-8")), macos_updates._MAX_RESULT_BYTES)
        data = json.loads(out)
        self.assertGreater(data["count"], 0)
        self.assertLess(data["count"], 5000)
        self.assertTrue(data["truncated"])
        for row in data["updates"]:
            self.assertIn("label", row)

    def test_a_single_huge_row_is_truncated_to_the_column_widths(self):
        # Every field is cut to what the server's column holds, so no one row
        # can be big enough to break the cap on its own.
        out = self._scan(_listing(1, title="x" * 200000))
        self.assertLessEqual(len(out.encode("utf-8")), macos_updates._MAX_RESULT_BYTES)
        data = json.loads(out)
        self.assertEqual(data["count"], 1)
        self.assertEqual(len(data["updates"][0]["label"]), 300)


class MacOSUpdateInstallTests(unittest.TestCase):
    def _install(self, labels, outputs, *, calls=None, restart=False, platform="darwin",
                 offered=None):
        def run(cmd, timeout=None, extra_env=None):
            if cmd[:2] == ["softwareupdate", "--list"]:
                self.assertEqual(cmd, ["softwareupdate", "--list", "--no-scan"])
                return "".join(f"* Label: {label}\n\tTitle: {label}, Version: 1,\n"
                               for label in (offered if offered is not None else outputs))
            if calls is not None:
                calls.append(list(cmd))
            label = cmd[2]
            value = outputs.get(label, "")
            if isinstance(value, Exception):
                raise value
            return value

        params = {"labels": labels, "restart": restart}
        with patch.object(sys, "platform", platform), patch.object(executor, "_run", run):
            return executor._macos_update_install(params, _config())

    def test_installs_each_label_once_and_never_all(self):
        calls = []
        out = self._install("macOS 14.5,Security Update 2024-004",
                            {"macOS 14.5": "done", "Security Update 2024-004": "done"},
                            calls=calls)
        self.assertEqual(calls, [
            ["softwareupdate", "--install", "macOS 14.5", "--no-scan"],
            ["softwareupdate", "--install", "Security Update 2024-004", "--no-scan"],
        ])
        self.assertNotIn("--all", " ".join(" ".join(call) for call in calls))
        data = json.loads(out)
        self.assertEqual(data["kind"], "macos_update_install")
        self.assertEqual(data["installed"], ["macOS 14.5", "Security Update 2024-004"])
        self.assertEqual(data["failed"], [])
        self.assertFalse(data["reboot_required"])
        self.assertEqual(out.data,
                         {"installed_count": 2, "failed_count": 0, "reboot_required": False})

    def test_restart_notice_from_install_output_sets_reboot_required(self):
        out = self._install("macOS 14.5",
                            {"macOS 14.5": "Software Update Tool\n"
                                            "Installing macOS 14.5\n"
                                            "*** The restart of your system is required ***\n"})
        data = json.loads(out)
        self.assertTrue(data["reboot_required"])
        self.assertTrue(out.data["reboot_required"])

    def test_restart_param_adds_restart_flag(self):
        calls = []
        self._install("macOS 14.5", {"macOS 14.5": "done"}, restart=True, calls=calls)
        self.assertEqual(calls, [
            ["softwareupdate", "--install", "macOS 14.5", "--no-scan", "--restart"],
        ])

    def test_a_false_restart_string_does_not_restart(self):
        # A resolved task input arrives as a string, and "false" is no more a
        # request to reboot the machine than a checkbox left unticked is.
        calls = []
        self._install("macOS 14.5", {"macOS 14.5": "done"}, restart="false", calls=calls)
        self.assertEqual(calls, [
            ["softwareupdate", "--install", "macOS 14.5", "--no-scan"],
        ])

    def test_a_true_restart_string_adds_the_flag(self):
        calls = []
        self._install("macOS 14.5", {"macOS 14.5": "done"}, restart="true", calls=calls)
        self.assertEqual(calls, [
            ["softwareupdate", "--install", "macOS 14.5", "--no-scan", "--restart"],
        ])

    def test_an_unreadable_restart_value_is_refused(self):
        calls = []
        with self.assertRaises(ValueError):
            self._install("macOS 14.5", {"macOS 14.5": "done"}, restart="maybe", calls=calls)
        self.assertEqual(calls, [], "nothing runs until the flag reads cleanly")

    def test_a_value_that_reads_as_a_flag_is_not_a_label(self):
        # Apple never prints a label that begins with "-"; one that does would
        # reach softwareupdate as an option of its own instead of a product.
        calls = []
        with self.assertRaises(ValueError):
            self._install("-force,macOS 14.5", {}, calls=calls)
        self.assertEqual(calls, [])

    def test_failed_label_is_reported_and_later_labels_still_run(self):
        calls = []
        out = self._install("bad,good",
                            {"bad": RuntimeError("softwareupdate failed"),
                             "good": "done"},
                            calls=calls)
        self.assertEqual(calls, [
            ["softwareupdate", "--install", "bad", "--no-scan"],
            ["softwareupdate", "--install", "good", "--no-scan"],
        ])
        data = json.loads(out)
        self.assertEqual(data["installed"], ["good"])
        self.assertEqual([row["label"] for row in data["failed"]], ["bad"])
        self.assertEqual(data["failed"][0]["error"], "softwareupdate failed")
        self.assertEqual(out.data,
                         {"installed_count": 1, "failed_count": 1, "reboot_required": False})

    def test_only_labels_this_mac_was_offered_are_installed(self):
        calls = []
        out = self._install("macOS 14.5,Safari 18", {"Safari 18": "done"},
                            offered=["Safari 18"], calls=calls)
        self.assertEqual(calls, [["softwareupdate", "--install", "Safari 18", "--no-scan"]])
        data = json.loads(out)
        self.assertEqual((data["installed"], data["not_offered"], data["failed"]),
                         (["Safari 18"], ["macOS 14.5"], []))

    def test_a_restart_waits_for_the_last_label(self):
        calls = []
        self._install("A,B", {"A": "done", "B": "done"}, restart=True, calls=calls)
        self.assertEqual(calls, [["softwareupdate", "--install", "A", "--no-scan"],
                                 ["softwareupdate", "--install", "B", "--no-scan", "--restart"]])

    def test_non_macos_raises(self):
        calls = []
        with self.assertRaises(ValueError):
            self._install("macOS 14.5", {"macOS 14.5": "done"}, calls=calls,
                          platform="linux")
        self.assertEqual(calls, [], "the install must not run the command elsewhere")


class MacOSUpdateRegistrationTests(unittest.TestCase):
    def test_action_is_registered_in_the_agent(self):
        self.assertIn("macos_update_scan", _ALL_ACTIONS)
        self.assertIs(executor._HANDLERS["macos_update_scan"],
                      macos_updates._macos_update_scan)
        self.assertIn("macos_update_install", _ALL_ACTIONS)
        self.assertIs(executor._HANDLERS["macos_update_install"],
                      macos_updates._macos_update_install)

    def test_feature_is_announced(self):
        self.assertIn("macos_updates", FEATURES)

    def test_when_context_offers_the_feature_list(self):
        # The scheduled steps ship with when: predicates that read
        # agent.features, so an agent predating them skips those steps
        # instead of failing the whole run. This agent must answer the
        # question with the feature name the steps ask for.
        from vigil_agent.__main__ import _build_when_context
        ctx = _build_when_context(_config(), {})
        self.assertIn("macos_updates", ctx["agent"]["features"])

    def test_a_mac_whose_owner_does_not_allow_the_scan_skips_it(self):
        # Else every patch run on it would read as failed.
        from vigil_agent.__main__ import _build_when_context
        config = _config(mode="managed", allowlist={"run_package_updates"})
        self.assertTrue(config.task_allowed("run_package_updates"))
        self.assertNotIn("macos_updates", _build_when_context(config, {})["agent"]["features"])

    def test_the_shipped_guards_skip_an_old_when_context(self):
        from vigil_agent.expression import evaluate
        scan_guard = ('agent.os in ("macos", "darwin") '
                      'and "macos_updates" in agent.features '
                      'and "macos_update_scan" in agent.features')
        install_guard = ('agent.os in ("macos", "darwin") '
                         'and "macos_updates" in agent.features '
                         'and "macos_update_install" in agent.features')
        old = {"agent": {"os": "darwin", "arch": "arm64",
                         "pkg_manager": "brew", "hostname": "mac"}}
        self.assertFalse(evaluate(scan_guard, old),
                         "an agent without the feature key must skip the step")
        self.assertFalse(evaluate(install_guard, old))
        new = {"agent": {"os": "darwin",
                         "features": list(FEATURES) + ["macos_update_scan",
                                                       "macos_update_install"]}}
        self.assertTrue(evaluate(scan_guard, new))
        self.assertTrue(evaluate(install_guard, new))
        self.assertFalse(evaluate(scan_guard, {"agent": {"os": "linux",
                                                         "features": list(FEATURES)}}))

    def test_the_guards_answer_a_split_allowlist(self):
        # Each step asks for its own action by name, so a Mac whose owner
        # allowed only one of the two runs that one and skips the other
        # instead of failing the whole patch run.
        from vigil_agent.expression import evaluate
        from vigil_agent.__main__ import _build_when_context
        scan_guard = ('agent.os in ("macos", "darwin") '
                      'and "macos_updates" in agent.features '
                      'and "macos_update_scan" in agent.features')
        install_guard = ('agent.os in ("macos", "darwin") '
                         'and "macos_updates" in agent.features '
                         'and "macos_update_install" in agent.features')
        def mac_features(**kw):
            agent = _build_when_context(_config(**kw), {})["agent"]
            agent["os"] = "darwin"  # the CI box is not a Mac; only features vary
            return {"agent": agent}
        scan_only = mac_features(mode="managed", allowlist={"macos_update_scan"})
        self.assertTrue(evaluate(scan_guard, scan_only))
        self.assertFalse(evaluate(install_guard, scan_only))
        install_only = mac_features(mode="managed", allowlist={"macos_update_install"})
        self.assertTrue(evaluate(install_guard, install_only))
        self.assertFalse(evaluate(scan_guard, install_only))
        both = mac_features()
        self.assertTrue(evaluate(scan_guard, both))
        self.assertTrue(evaluate(install_guard, both))


if __name__ == "__main__":
    unittest.main()
