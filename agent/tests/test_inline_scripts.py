"""Inline script bodies are arbitrary code, so a managed host runs one only if
its owner approved that exact body by hash.

execute_script used to take only a script_name: a file the host owner had
placed in scripts_dir. An inline body arrives from the server instead, so on a
managed host the agent refuses it unless its sha256 is listed in
allowed_script_hashes. Any edit changes the hash and needs a fresh approval;
full_control hosts run any body, exactly as they already run run_command.
"""

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vigil_agent import executor, scripthash
from vigil_agent.config import AgentConfig, load_config


def _config(**kw):
    base = dict(server_url="https://vigil.example.com", agent_token="t",
                mode="full_control")
    base.update(kw)
    return AgentConfig(**base)


def _managed(*hashes):
    return _config(mode="managed", allowlist={"execute_script"},
                   allowed_script_hashes=set(hashes))


VECTOR_BODY = "echo harmless; exit 0\n"
#: sha256 of "shell:sh\necho harmless; exit 0\n". Also asserted in
#: server/apps/tasks/test_inline_script_spec.py — the two copies of
#: scripthash.py must agree on it.
SHELL_BOUND_VECTOR = (
    "sha256:"
    "1fc3d4b135f4ed72b8823d793f4a798125f573aa9650ca52e36b37f264196853"
)

#: sha256 of "echo hi\n" on its own — what `allow-script` wrote before --shell.
_LEGACY_ECHO_HI = (
    "sha256:"
    "ab08508fdf5ca4da5c4995987bc41c56c048aaa5eeb046417ae4049b7d40286e"
)


def _run_body(body, cfg, shell="sh", inputs=None):
    return executor.execute_action(
        "execute_script", {"shell": shell, "script": body}, cfg, inputs=inputs)


class HashTests(unittest.TestCase):
    def test_hash_normalises_line_endings(self):
        a = scripthash.script_hash("echo hi\r\n")
        self.assertEqual(a, scripthash.script_hash("echo hi"))
        self.assertEqual(a, scripthash.script_hash("echo hi\n\n"))
        self.assertTrue(a.startswith("sha256:"))

    def test_shell_is_bound_into_the_hash(self):
        body = "echo hi"
        self.assertNotEqual(scripthash.script_hash(body, "bash"),
                            scripthash.script_hash(body, "sh"))
        self.assertEqual(scripthash.script_hash("echo hi\r\n", "sh"),
                         scripthash.script_hash("echo hi", "sh"))

    def test_legacy_hash_is_the_body_only_form(self):
        # The digest the pre-shell binding CLI wrote for this body.
        self.assertEqual(scripthash.legacy_hash("echo hi"), _LEGACY_ECHO_HI)
        self.assertEqual(scripthash.script_hash("echo hi", ""),
                         scripthash.legacy_hash("echo hi"))

    def test_shared_test_vector(self):
        # The same vector is asserted server-side (apps.tasks). Pinning the
        # digest here means a re-sync of the two copies can't quietly change
        # what an existing approval means.
        self.assertEqual(scripthash.script_hash(VECTOR_BODY, "sh"),
                         SHELL_BOUND_VECTOR)


@unittest.skipUnless(os.name == "posix", "runs a real sh script")
class GateTests(unittest.TestCase):
    def test_full_control_runs_any_body(self):
        self.assertTrue(_run_body("echo ok", _config()).endswith("ok"))

    def test_hash_is_the_shell_bound_form(self):
        digest = scripthash.script_hash("echo ok", "sh")
        with self.assertRaises(ValueError) as ctx:
            _run_body("echo ok", _managed())
        self.assertTrue("script hash not allowlisted" in str(ctx.exception))
        self.assertTrue(digest in str(ctx.exception))

    def test_managed_runs_a_listed_body(self):
        cfg = _managed(scripthash.script_hash("echo ok", "sh"))
        self.assertTrue(_run_body("echo ok", cfg).endswith("ok"))

    def test_editing_the_body_needs_a_new_hash(self):
        cfg = _managed(scripthash.script_hash("echo ok", "sh"))
        with self.assertRaises(ValueError):
            _run_body("echo ok2", cfg)

    def test_monitor_never_runs(self):
        with self.assertRaises(ValueError):
            _run_body("echo ok", _config(mode="monitor"))

    def test_inputs_reach_the_inline_body(self):
        out = _run_body("printf '%s' \"$VIGIL_INPUT_APP\"", _config(),
                        inputs={"app": "nginx"})
        self.assertTrue(out.endswith("nginx"))

    def test_output_names_the_body_that_ran(self):
        out = _run_body("echo ok", _config())
        self.assertEqual(out.splitlines()[0],
                         f"[{scripthash.script_hash('echo ok', 'sh')}]")

    def test_temp_dir_is_removed(self):
        tmp = tempfile.mkdtemp(prefix="vigil-test-")
        with patch.object(executor.tempfile, "mkdtemp", return_value=tmp):
            _run_body("echo ok", _config())
        self.assertFalse(os.path.exists(tmp))


@unittest.skipUnless(os.name == "posix", "runs a real sh script")
class ShellApprovalTests(unittest.TestCase):
    """The approval covers the shell as well as the body (issue #90)."""

    def test_a_task_with_no_shell_is_still_refused(self):
        cfg = _managed(scripthash.legacy_hash("echo ok"))
        with self.assertRaises(ValueError) as ctx:
            executor.execute_action("execute_script", {"script": "echo ok"}, cfg)
        self.assertIn("shell must be one of", str(ctx.exception))

    def test_legacy_hash_still_runs_under_any_shell_with_a_warning(self):
        # 2027.1 is a transition release: approvals made by 2026.x keep
        # working so mixed fleets do not break, but each use is logged.
        cfg = _managed(scripthash.legacy_hash("echo ok"))
        for shell in ("bash", "sh"):
            with self.assertLogs("vigil.executor", "WARNING") as logs:
                self.assertTrue(_run_body("echo ok", cfg, shell=shell).endswith("ok"))
            self.assertIn(scripthash.script_hash("echo ok", shell), logs.output[0])

    def test_shell_bound_hash_runs_without_a_warning(self):
        cfg = _managed(scripthash.script_hash("echo ok", "sh"))
        with self.assertNoLogs("vigil.executor", "WARNING"):
            self.assertTrue(_run_body("echo ok", cfg, shell="sh").endswith("ok"))

    def test_one_approved_body_two_shells_take_two_paths(self):
        # The issue's repro: the body prints one thing under bash and another
        # under sh. Approving it as reviewed-for-bash must not let sh run it.
        body = ('if [ -n "$BASH_VERSION" ]; then echo harmless path; '
                'else echo other branch; fi\n')
        cfg = _managed(scripthash.script_hash(body, "bash"))
        self.assertTrue(_run_body(body, cfg, shell="bash").endswith("harmless path"))
        with self.assertRaises(ValueError):
            _run_body(body, cfg, shell="sh")

    def test_shell_bound_hash_runs_only_for_that_shell(self):
        body = "echo ok\n"
        cfg = _managed(scripthash.script_hash(body, "sh"))
        self.assertTrue(_run_body(body, cfg, shell="sh").endswith("ok"))
        with self.assertRaises(ValueError):
            _run_body(body, cfg, shell="bash")

    def test_refusal_names_the_shell_bound_hash(self):
        body = "echo ok\n"
        wanted = scripthash.script_hash(body, "sh")
        with self.assertRaises(ValueError) as ctx:
            _run_body(body, _managed(), shell="sh")
        message = str(ctx.exception)
        self.assertIn(wanted, message)
        self.assertNotIn(scripthash.legacy_hash(body), message)
        self.assertIn("--shell sh", message)


class ParamTests(unittest.TestCase):
    def test_script_and_script_name_conflict(self):
        with self.assertRaises(ValueError):
            executor.execute_action(
                "execute_script",
                {"shell": "sh", "script": "echo", "script_name": "x.sh"}, _config())

    def test_unknown_shell_is_refused(self):
        with self.assertRaises(ValueError):
            _run_body("print(1)", _config(), shell="python")

    def test_powershell_argv(self):
        seen = {}

        def fake_run(cmd, timeout=None, extra_env=None):
            seen["cmd"] = cmd
            return "ok"

        with patch.object(executor, "_run", fake_run):
            _run_body("Write-Output ok", _config(), shell="pwsh")
        self.assertEqual(seen["cmd"][:-1], ["pwsh", "-NoProfile", "-NonInteractive",
                                            "-ExecutionPolicy", "Bypass", "-File"])
        self.assertTrue(seen["cmd"][-1].endswith("script.ps1"))


class ConfigTests(unittest.TestCase):
    def test_bad_hash_entries_are_dropped(self):
        good = scripthash.script_hash("echo ok")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "agent.yml"
            path.write_text(
                "server_url: https://vigil.example.com\n"
                f"agent_token: {'a' * 32}\n"
                "mode: managed\n"
                "allowed_script_hashes:\n"
                f"  - {good.upper().replace('SHA256:', 'sha256:')}\n"
                "  - sha256:nothex\n")
            os.chmod(path, 0o600)
            cfg = load_config(path)
        self.assertEqual(cfg.allowed_script_hashes, {good})


if __name__ == "__main__":
    unittest.main()
