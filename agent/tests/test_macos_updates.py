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


class MacOSUpdateRegistrationTests(unittest.TestCase):
    def test_action_is_registered_in_the_agent(self):
        self.assertIn("macos_update_scan", _ALL_ACTIONS)
        self.assertIs(executor._HANDLERS["macos_update_scan"],
                      macos_updates._macos_update_scan)

    def test_feature_is_announced(self):
        self.assertIn("macos_updates", FEATURES)

    def test_when_context_offers_the_feature_list(self):
        # The scheduled scan ships with a when: predicate that reads
        # agent.features, so an agent predating the scan skips that step
        # instead of failing the whole run. This agent must answer the
        # question with the same list its check-in sends.
        from vigil_agent.__main__ import _build_when_context
        ctx = _build_when_context(_config(), {})
        self.assertIn("macos_updates", ctx["agent"]["features"])

    def test_a_mac_whose_owner_does_not_allow_the_scan_skips_it(self):
        # Else every patch run on it would read as failed.
        from vigil_agent.__main__ import _build_when_context
        config = _config(mode="managed", allowlist={"run_package_updates"})
        self.assertTrue(config.task_allowed("run_package_updates"))
        self.assertNotIn("macos_updates", _build_when_context(config, {})["agent"]["features"])

    def test_the_shipped_guard_skips_an_old_when_context(self):
        from vigil_agent.expression import evaluate
        guard = ('agent.os in ("macos", "darwin") '
                 'and "macos_updates" in agent.features')
        old = {"agent": {"os": "darwin", "arch": "arm64",
                         "pkg_manager": "brew", "hostname": "mac"}}
        self.assertFalse(evaluate(guard, old),
                         "an agent without the feature key must skip the step")
        new = {"agent": {"os": "darwin", "features": list(FEATURES)}}
        self.assertTrue(evaluate(guard, new))
        self.assertFalse(evaluate(guard, {"agent": {"os": "linux",
                                                    "features": list(FEATURES)}}))


if __name__ == "__main__":
    unittest.main()
