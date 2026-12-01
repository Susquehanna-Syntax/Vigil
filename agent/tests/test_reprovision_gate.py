"""The allow_reprovision carve-out (docs/reprovisioning.md §4.1).

full_control means "run any action the server asks for". Reprovisioning is
excluded from that promise: a compromised server must not be able to order a
fleet to wipe itself. These tests are the executable form of that rule.

The flag is read strictly: only an unquoted YAML `true` enables it, so a
templated `allow_reprovision: "false"` cannot silently arm a host.
"""

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own

import logging
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vigil_agent.config import REPROVISION_ACTIONS, AgentConfig

#: The name config.py logs under — it is "vigil.config", not the module path.
_CONFIG_LOGGER = "vigil.config"


def _config(**kwargs) -> AgentConfig:
    base = dict(server_url="https://vigil.example.com", agent_token="t")
    base.update(kwargs)
    return AgentConfig(**base)


class _RecordingHandler:
    """Fails the test if the logger emits anything inside the block.

    The no-warning cases allow nothing at all, so they watch a whole logger
    instead of using assertLogs — that one passes on *any* warning and would
    let an unrelated one through while claiming none fired.
    """

    def __init__(self, test, logger_name):
        self._test = test
        self._logger_name = logger_name
        self._records = []
        self._handler = None

    def __enter__(self):
        handler = logging.Handler()
        formatter = logging.Formatter()
        records = self._records
        handler.emit = lambda record: records.append(formatter.format(record))
        self._handler = handler
        logging.getLogger(self._logger_name).addHandler(handler)
        return self

    def __exit__(self, exc_type, exc, tb):
        logging.getLogger(self._logger_name).removeHandler(self._handler)
        if exc_type is None and self._records:
            self._test.fail(f"unexpected warnings: {self._records}")
        return False


class ReprovisionGateTests(unittest.TestCase):
    def test_full_control_alone_does_not_permit_reprovision(self):
        cfg = _config(mode="full_control")
        for action in REPROVISION_ACTIONS:
            self.assertFalse(
                cfg.task_allowed(action),
                f"{action} must not be implied by full_control",
            )

    def test_opt_in_permits_reprovision_in_full_control(self):
        cfg = _config(mode="full_control", allow_reprovision=True)
        for action in REPROVISION_ACTIONS:
            self.assertTrue(cfg.task_allowed(action))

    def test_opt_in_permits_reprovision_in_managed_without_allowlist(self):
        # The flag is the whole gate: it does not also need an allowlist entry.
        cfg = _config(mode="managed", allowlist=set(), allow_reprovision=True)
        for action in REPROVISION_ACTIONS:
            self.assertTrue(cfg.task_allowed(action))

    def test_allowlisting_cannot_substitute_for_the_flag(self):
        cfg = _config(mode="managed", allowlist=set(REPROVISION_ACTIONS))
        for action in REPROVISION_ACTIONS:
            self.assertFalse(
                cfg.task_allowed(action),
                f"{action} must not be reachable via the allowlist alone",
            )

    def test_monitor_mode_refuses_even_with_the_flag(self):
        # Monitor mode executes nothing, full stop. The flag does not upgrade it.
        cfg = _config(mode="monitor", allow_reprovision=True)
        for action in REPROVISION_ACTIONS:
            self.assertFalse(cfg.task_allowed(action))

    def test_preflight_is_not_gated_by_the_flag(self):
        # Read-only: allowlistable like any other low-risk action.
        cfg = _config(mode="managed", allowlist={"reprovision_preflight"})
        self.assertTrue(cfg.task_allowed("reprovision_preflight"))

    def test_preflight_is_not_in_the_carve_out(self):
        self.assertNotIn("reprovision_preflight", REPROVISION_ACTIONS)

    def test_default_is_off(self):
        self.assertFalse(_config().allow_reprovision)

    def test_flag_is_read_from_yaml(self):
        cfg = self._load("mode: managed\nallow_reprovision: true\n", warn=False)
        self.assertTrue(cfg.allow_reprovision)

    def test_absent_from_yaml_means_off(self):
        cfg = self._load("", warn=False)
        self.assertFalse(cfg.allow_reprovision)

    def test_quoted_false_does_not_allow_reprovision(self):
        # Templated configs quote the value. A truthy string is not permission
        # to wipe this host — only an unquoted `true` is.
        for value in ('"false"', '"no"', '"0"', '"true"', "1"):
            with self.subTest(value=value):
                cfg = self._load(f"allow_reprovision: {value}\n", warn=True)
                self.assertFalse(cfg.allow_reprovision)
                for action in REPROVISION_ACTIONS:
                    self.assertFalse(cfg.task_allowed(action))

    def test_real_true_allows_it(self):
        cfg = self._load("allow_reprovision: true\n", warn=False)
        self.assertTrue(cfg.allow_reprovision)
        for action in REPROVISION_ACTIONS:
            self.assertTrue(cfg.task_allowed(action))

    def test_absent_is_off_without_warning(self):
        # A config that never mentions the flag must not draw the warning — it
        # is only for a value present-but-unusable.
        cfg = self._load("", warn=False)
        self.assertFalse(cfg.allow_reprovision)

    def _load(self, extra_lines, warn):
        """Write a temp agent.yml and load it, asserting on the warning.

        `warn` says whether the config is expected to draw the
        allow_reprovision warning; no other warning is ever expected.
        """
        from vigil_agent.config import load_config

        body = (
            "server_url: https://vigil.example.com\n"
            "agent_token: t\n"
            "mode: full_control\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "agent.yml"
            path.write_text(body + extra_lines)
            path.chmod(0o600)
            if warn:
                with self.assertLogs(_CONFIG_LOGGER, level="WARNING") as logs:
                    cfg = load_config(path)
                self.assertTrue(
                    any("allow_reprovision" in line for line in logs.output),
                    f"{extra_lines!r} should draw a warning",
                )
            else:
                with _RecordingHandler(self, _CONFIG_LOGGER):
                    cfg = load_config(path)
        return cfg


if __name__ == "__main__":
    unittest.main()
