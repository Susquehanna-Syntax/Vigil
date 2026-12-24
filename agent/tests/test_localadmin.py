"""local_admin_rotate: only with consent, only an admin, never on a command line."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import tests._safety_net  # noqa: F401
from vigil_agent.config import _NEVER_ALLOWLISTABLE, AgentConfig, load_config
from vigil_agent.executor import execute_action
from vigil_agent.features import advertised

from vigil_agent.actions import localadmin  # isort: skip  (executor first: it imports this one)

PASSWORD = "Abc4%efghJKmnp7="


def config(**extra):
    return AgentConfig(**{"server_url": "https://v.test", "agent_token": "t", "mode": "managed",
                          "allow_local_admin": True, **extra})


class LocalAdminTests(unittest.TestCase):
    def setUp(self):
        self.users = {"root": (0, 0), "helpdesk": (1001, 1001), "sam": (1002, 1002), "ops": (1003, 27)}
        self.groups = {"sudo": SimpleNamespace(gr_mem=["helpdesk", "root"], gr_gid=27)}
        self.code, self.stderr, self.platform = 0, "", "linux"
        self.calls = []

    def rotate(self, account="helpdesk", conf=None, **params):
        def run(cmd, **kwargs):
            self.calls.append((cmd, kwargs.get("input")))
            return SimpleNamespace(returncode=self.code, stdout="changed\n", stderr=self.stderr)

        def user(name):
            uid, gid = self.users[name]
            return SimpleNamespace(pw_uid=uid, pw_gid=gid)

        with (patch.object(localadmin.sys, "platform", self.platform), patch.object(subprocess, "run", run),
              patch("pwd.getpwnam", user), patch("grp.getgrnam", lambda name: self.groups[name])):
            return execute_action("local_admin_rotate",
                                  {"account": account, "password": PASSWORD, **params}, conf or config())

    def test_the_password_goes_in_on_stdin_and_nowhere_else(self):
        with self.assertLogs("vigil", "INFO") as logs:
            out = self.rotate()
        self.assertEqual(self.calls, [(["chpasswd"], f"helpdesk:{PASSWORD}\n")])
        self.assertNotIn(PASSWORD, "".join(logs.output) + out + str(out.data))

    def test_only_the_hosts_own_switch_grants_it(self):
        for conf in (config(allow_local_admin=False), config(allow_local_admin=False, mode="full_control"),
                     config(allow_local_admin=False, allowlist={"local_admin_rotate"}), config(mode="monitor")):
            with self.assertRaises(ValueError):
                self.rotate(conf=conf)
        self.assertEqual(self.calls, [])

    def test_the_switch_is_checked_twice_and_only_true_turns_it_on(self):
        off = config(allow_local_admin=False, mode="full_control")
        self.assertFalse(off.task_allowed("local_admin_rotate"))
        with self.assertRaisesRegex(ValueError, "allow_local_admin"):
            localadmin._local_admin_rotate({"account": "helpdesk", "password": PASSWORD}, off)
        self.assertIn("local_admin_rotate", _NEVER_ALLOWLISTABLE)
        for text, wanted in (("true", True), ("'true'", False), ("1", False)):
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "agent.yml"
                path.write_text("server_url: https://v.test\nagent_token: " + "a" * 64
                                + f"\nallow_local_admin: {text}\n")
                path.chmod(0o600)
                self.assertIs(load_config(path).allow_local_admin, wanted, text)

    def test_only_an_admin_that_is_not_root(self):
        self.rotate("ops")      # an admin by primary group
        self.calls.clear()
        for name in ("sam", "root", "nobody-here", "a:b", "-x", ""):
            with self.assertRaises(ValueError, msg=name):
                self.rotate(name)
        self.assertEqual(self.calls, [])

    def test_create(self):
        self.assertIn("created", self.rotate("vigiladmin", create_if_missing=True))
        self.assertEqual([c[0][0] for c in self.calls], ["useradd", "chpasswd"])
        self.assertNotIn(PASSWORD, str(self.calls[0]))
        self.groups.clear()
        with self.assertRaises(RuntimeError):
            self.rotate("vigiladmin", create_if_missing=True)

    def test_a_tool_that_repeats_the_password(self):
        self.code, self.stderr = 1, f"BAD PASSWORD {PASSWORD}"
        with self.assertRaises(RuntimeError) as caught:
            self.rotate()
        self.assertNotIn(PASSWORD, str(caught.exception))

    def test_a_timeout_does_not_carry_it(self):
        def slow(cmd, **kwargs):
            raise subprocess.TimeoutExpired(cmd, 1, output=PASSWORD)
        with patch.object(subprocess, "run", slow), self.assertRaises(RuntimeError) as caught:
            localadmin._feed(["chpasswd"], "x", PASSWORD)
        self.assertTrue(caught.exception.__suppress_context__, "a traceback would print the output")
        self.assertNotIn(PASSWORD, str(caught.exception))

    def test_a_password_that_could_mean_something_else_is_refused(self):
        for word in ("short", "a" * 12 + "\nroot:x", "a" * 12 + ":", None, 5):
            with self.assertRaises(ValueError):
                self.rotate(password=word)
        self.assertEqual(self.calls, [])

    def test_windows(self):
        self.platform = "win32"
        self.assertIn("changed", self.rotate("Administrator"))
        [(cmd, fed)] = self.calls
        self.assertEqual(fed, f"Administrator\n{PASSWORD}\nkeep\n")
        self.assertNotIn(PASSWORD, " ".join(cmd))
        for name in ("DOM\\x", "a'b", "x\ny", "a" * 21, "trailing "):
            with self.assertRaises(ValueError):
                self.rotate(name)

    def test_not_on_a_mac(self):
        self.platform = "darwin"
        with self.assertRaises(ValueError):
            self.rotate()
        with patch("vigil_agent.features.sys.platform", "darwin"):
            self.assertNotIn("local_admin", advertised(config()))
        with patch("vigil_agent.features.sys.platform", "win32"):
            self.assertIn("local_admin", advertised(config()))


if __name__ == "__main__":
    unittest.main()
