"""The optional ``enroll_key`` from agent.yml reaches the register body.

A reusable enrollment key lets a fleet of hosts register against one key
instead of one approval each. The agent only ever sends it when the config
file actually carries one, so installs without a key register exactly as
before.
"""

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from vigil_agent.client import register
from vigil_agent.config import AgentConfig, load_config

BASE_CONFIG = (
    'server_url: "https://vigil.example.com"\n'
    'agent_token: "%s"\n'
    "mode: monitor\n"
    "checkin_interval: 30\n"
) % ("a" * 64)

KEY = "ek_" + "B" * 40


def _write(text):
    d = tempfile.mkdtemp()
    p = Path(d) / "agent.yml"
    p.write_text(text, encoding="utf-8")
    return p


class EnrollKeyConfig(unittest.TestCase):
    def test_enroll_key_loads_from_agent_yml(self):
        path = _write(BASE_CONFIG + f'enroll_key: "{KEY}"\n')
        config = load_config(path)
        self.assertEqual(config.enroll_key, KEY)

    def test_absent_enroll_key_defaults_to_empty(self):
        path = _write(BASE_CONFIG)
        config = load_config(path)
        self.assertEqual(config.enroll_key, "")


class EnrollKeyInRegisterBody(unittest.TestCase):
    def _config(self, **over):
        defaults = dict(server_url="https://vigil.example.com", agent_token="t" * 32,
                        mode="monitor")
        defaults.update(over)
        return AgentConfig(**defaults)

    def _register_payload(self, config):
        with mock.patch("vigil_agent.client.requests.post") as post:
            post.return_value.json.return_value = {"id": "h1", "status": "pending"}
            register(config)
        return post.call_args.kwargs["json"]

    def test_sent_when_set(self):
        payload = self._register_payload(self._config(enroll_key=KEY))
        self.assertEqual(payload["enroll_key"], KEY)

    def test_not_sent_when_unset(self):
        payload = self._register_payload(self._config())
        self.assertNotIn("enroll_key", payload)


if __name__ == "__main__":
    unittest.main()
