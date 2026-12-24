"""Steps Vigil carries out itself: the agent only reports them, and only when allowed."""

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own
import unittest

from vigil_agent.executor import execute_action
from vigil_agent.actions.vigil_steps import VIGIL_STEPS
from vigil_agent.config import AgentConfig


class VigilStepTests(unittest.TestCase):
    def config(self, allowlist):
        return AgentConfig(server_url="https://vigil.example", agent_token="t", mode="managed", allowlist=set(allowlist))

    def test_each_is_reported_and_nothing_more(self):
        for action, required in VIGIL_STEPS.items():
            with self.subTest(action=action):
                out = execute_action(action, dict.fromkeys(required, "Finance"), self.config([action]))
                self.assertEqual(str(out), f"{action}: asked Vigil to do this")
                self.assertEqual(out.data, {"requested": True})

    def test_the_allowlist_of_the_host_decides(self):
        with self.assertRaisesRegex(ValueError, "not allowed"):
            execute_action("lock_device", {"message": "Lost"}, self.config(["run_backup"]))

    def test_one_without_its_name_fails(self):
        with self.assertRaisesRegex(ValueError, "run_backup needs a backup"):
            execute_action("run_backup", {"backup": " "}, self.config(["run_backup"]))


if __name__ == "__main__":
    unittest.main()
