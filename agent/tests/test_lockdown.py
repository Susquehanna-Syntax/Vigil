"""Lost-device lock, unlock and wipe (lock.1a).

Every system command is mocked: the tests pin the argv each platform gets,
the state file that records what the lock touched, and the refusal rules.
Nothing here ever disables a real account or touches a real /etc/issue.
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vigil_agent import client, executor, features
from vigil_agent.actions import lockdown
from vigil_agent.config import AgentConfig, load_config

LINUX_PASSWD = "\n".join([  # noqa: FLY002 — one row per line reads as /etc/passwd
    "root:x:0:0:root:/root:/bin/bash",
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
    "systemd-network:x:101:102::/run/systemd:/usr/sbin/nologin",
    "alice:x:1000:1000:Alice:/home/alice:/bin/bash",
    "bob:x:1001:1001:Bob:/home/bob:/bin/zsh",
    "carol:x:1002:1002:Carol:/home/carol:/usr/sbin/nologin",
    "vigiladmin:x:1003:1003:Vigil:/home/vigiladmin:/bin/bash",
    "",
])


def _config(tmp: str, **flags) -> AgentConfig:
    return AgentConfig(
        server_url="https://vigil.example.com",
        agent_token="t",
        mode="managed",
        data_dir=Path(tmp),
        **flags,
    )


class FakeRun:
    """Records every argv executor._run receives; canned replies by prefix.

    replies is a list of (prefix, reply) pairs; the first prefix that matches
    the start of the argv wins, and an Exception reply is raised instead.
    """

    def __init__(self, replies=None):
        self.calls = []
        if isinstance(replies, dict):
            replies = replies.items()
        self.replies = [(list(prefix), reply) for prefix, reply in (replies or [])]

    def __call__(self, cmd, timeout=None, **kwargs):
        argv = list(cmd)
        self.calls.append(argv)
        for prefix, reply in self.replies:
            if argv[:len(prefix)] == list(prefix):
                if isinstance(reply, Exception):
                    raise reply
                return reply
        return "ok"

    def argv_starting_with(self, prefix):
        return [c for c in self.calls if c[:len(prefix)] == list(prefix)]

    def all_locked_names(self, verb):
        return [c[2] for c in self.calls if len(c) >= 3 and c[:2] == verb]


class LinuxLockUnlockTests(unittest.TestCase):
    """usermod -L / -U round-trip, /etc/issue restore, admin and root
    untouched, unlock limited to what lock recorded."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.passwd = Path(self.tmp.name) / "passwd"
        self.passwd.write_text(LINUX_PASSWD)
        self.issue = Path(self.tmp.name) / "issue"
        self.issue.write_text("Debian GNU/Linux 12\\n \\l\n")
        patcher_passwd = patch.object(lockdown, "PASSWD_PATH", self.passwd)
        patcher_issue = patch.object(lockdown, "ISSUE_PATH", self.issue)
        patcher_plat = patch.object(sys, "platform", "linux")
        for p in (patcher_passwd, patcher_issue, patcher_plat):
            p.start()
            self.addCleanup(p.stop)

    def _lock(self, runs, config=None, message="This laptop is lost. Call 555-0100."):
        with patch.object(executor, "_run", runs):
            return lockdown._device_lock({"message": message},
                                         config or _config(self.tmp.name,
                                                           allow_device_lock=True))

    def _unlock(self, runs, config=None):
        with patch.object(executor, "_run", runs):
            return lockdown._device_unlock({}, config or _config(
                self.tmp.name, allow_device_lock=True))

    def _state(self):
        path = Path(self.tmp.name) / "device_lock_state.json"
        return json.loads(path.read_text()) if path.exists() else None

    def test_lock_then_unlock_round_trips_state_and_issue(self):
        runs = FakeRun()
        self._lock(runs)
        self.assertEqual(runs.all_locked_names(["usermod", "-L"]),
                         ["alice", "bob"])
        self.assertEqual(self.issue.read_text(),
                         "This laptop is lost. Call 555-0100.\n")
        state = self._state()
        self.assertEqual(state["platform"], "linux")
        self.assertEqual(state["locked_users"], ["alice", "bob"])
        self.assertEqual(state["previous"]["issue"],
                         "Debian GNU/Linux 12\\n \\l\n")

        runs2 = FakeRun()
        self._unlock(runs2)
        self.assertEqual(runs2.all_locked_names(["usermod", "-U"]),
                         ["alice", "bob"])
        self.assertEqual(self.issue.read_text(),
                         "Debian GNU/Linux 12\\n \\l\n")
        self.assertIsNone(self._state())

    def test_root_and_managed_admin_are_never_locked(self):
        runs = FakeRun()
        self._lock(runs)
        locked = runs.all_locked_names(["usermod", "-L"])
        self.assertNotIn("root", locked)
        self.assertNotIn("vigiladmin", locked)
        self.assertNotIn("daemon", locked)  # service uid, no login shell
        self.assertNotIn("carol", locked)   # nologin shell

    def test_unlock_touches_only_what_lock_recorded(self):
        # bob was already locked before the task; unlock must not open him.
        runs = FakeRun([
            (["passwd", "-S", "bob"], "bob L 11/02/2025 0 99999 7 -1"),
        ])
        self._lock(runs)
        self.assertEqual(runs.all_locked_names(["usermod", "-L"]), ["alice"])
        self.assertEqual(self._state()["locked_users"], ["alice"])

        runs2 = FakeRun()
        self._unlock(runs2)
        self.assertEqual(runs2.all_locked_names(["usermod", "-U"]), ["alice"])

    def test_sessions_terminated_for_locked_users(self):
        runs = FakeRun()
        self._lock(runs)
        self.assertEqual(
            runs.argv_starting_with(["loginctl", "terminate-user"]),
            [["loginctl", "terminate-user", "alice"],
             ["loginctl", "terminate-user", "bob"]])

    def test_termination_failure_does_not_fail_the_lock(self):
        runs = FakeRun({
            ("loginctl", "terminate-user", "bob"): RuntimeError("no sessions"),
        })
        out = self._lock(runs)
        self.assertIn("alice", out)
        self.assertEqual(self._state()["locked_users"], ["alice", "bob"])

    def test_unlock_after_a_partial_lock_keeps_etc_issue(self):
        # The lock died after usermod, before it recorded /etc/issue.
        (Path(self.tmp.name) / "device_lock_state.json").write_text(json.dumps({
            "version": 1, "platform": "linux", "managed_admins": ["vigiladmin"],
            "locked_users": ["alice"], "skipped_users": [], "previous": {}}))
        self._unlock(FakeRun())
        self.assertEqual(self.issue.read_text(), "Debian GNU/Linux 12\\n \\l\n")

    def test_an_unvalidatable_name_is_reported_as_skipped(self):
        self.passwd.write_text(LINUX_PASSWD + "Weird.Name:x:1005:1005::/home/w:/bin/bash\n")
        out = self._lock(FakeRun())
        self.assertIn("skipped", out)
        self.assertEqual(out.data["skipped_users"], ["Weird.Name"])

    def test_missing_issue_file_restores_as_absent(self):
        self.issue.unlink()
        runs = FakeRun()
        self._lock(runs)
        self.assertIsNone(self._state()["previous"]["issue"])
        runs2 = FakeRun()
        self._unlock(runs2)
        self.assertFalse(self.issue.exists())

    def test_double_lock_is_refused(self):
        self._lock(FakeRun())
        with self.assertRaises(ValueError):
            self._lock(FakeRun())

    def test_unlock_without_state_is_refused(self):
        with self.assertRaises(ValueError):
            self._unlock(FakeRun())

    def test_state_written_atomically_and_private(self):
        self._lock(FakeRun())
        state_path = Path(self.tmp.name) / "device_lock_state.json"
        leftovers = [p.name for p in Path(self.tmp.name).iterdir()
                     if p.name != "device_lock_state.json"
                     and not p.name.startswith(("passwd", "issue"))]
        self.assertEqual(leftovers, [])
        if os.name == "posix":
            self.assertEqual(state_path.stat().st_mode & 0o777, 0o600)

    def test_message_required_and_control_chars_stripped(self):
        with self.assertRaises(ValueError):
            self._lock(FakeRun(), message="   ")
        runs = FakeRun()
        self._lock(runs, message="stolen!\n\rcall\t\t555")
        self.assertEqual(self._state()["message"], "stolen! call 555")

    def test_lock_refused_when_not_allowed(self):
        config = _config(self.tmp.name)  # allow_device_lock unset -> False
        with patch.object(executor, "_run") as runs, \
                self.assertRaises(ValueError):
            lockdown._device_lock({"message": "lost"}, config)
        runs.assert_not_called()
        with patch.object(executor, "_run") as runs, \
                self.assertRaises(ValueError):
            executor.execute_action("device_lock", {"message": "lost"}, config)
        runs.assert_not_called()


class MacOSLockUnlockTests(unittest.TestCase):
    """dscl AuthenticationAuthority round-trip, login-window message,
    admins never disabled, reboot queued."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patcher = patch.object(sys, "platform", "darwin")
        patcher.start()
        self.addCleanup(patcher.stop)
        self.runs = FakeRun({
            ("dscl", ".", "-list", "/Users", "UniqueID"):
                "admin                   501\nalice                   502\n"
                "_bob                    503\ndaemon                  1\n"
                "root                    0\nvigiladmin              504\n"
                "carol                   505\n",
            ("dscl", ".", "-read", "/Groups/admin", "GroupMembership"):
                "GroupMembership: root admin vigiladmin\n",
            ("dscl", ".", "-read", "/Users/alice", "AuthenticationAuthority"):
                "AuthenticationAuthority: ;ShadowHash;\n",
            ("dscl", ".", "-read", "/Users/carol", "AuthenticationAuthority"):
                "AuthenticationAuthority: ;DisabledUser;\n",
            ("defaults", "read"): RuntimeError(
                "Does not exist"),
        })

    def _state(self):
        return json.loads((Path(self.tmp.name) / "device_lock_state.json")
                          .read_text())

    def test_lock_then_unlock_round_trips(self):
        with patch.object(executor, "_run", self.runs):
            lockdown._device_lock({"message": "Return to HQ"},
                                  _config(self.tmp.name,
                                          allow_device_lock=True))
        self.assertEqual(self.runs.argv_starting_with(["dscl", ".", "-create"]), [])
        disabled = self.runs.argv_starting_with(["dscl", ".", "-append"])
        self.assertEqual(disabled, [["dscl", ".", "-append", "/Users/alice",
                                     "AuthenticationAuthority", ";DisabledUser;"]])
        self.assertEqual(self._state()["locked_users"], ["alice"])
        self.assertIsNone(self._state()["previous"]["loginwindow_text"])
        self.assertEqual(
            self.runs.argv_starting_with(["defaults", "write"]),
            [["defaults", "write", "/Library/Preferences/com.apple.loginwindow",
              "LoginwindowText", "-string", "Return to HQ"]])
        self.assertEqual(
            self.runs.argv_starting_with(["shutdown"]),
            [["shutdown", "-r", "+1"]])
        self.assertTrue(self.runs.argv_starting_with(
            ["osascript", "-e"]))

        runs2 = FakeRun()
        with patch.object(executor, "_run", runs2):
            lockdown._device_unlock({}, _config(self.tmp.name,
                                                allow_device_lock=True))
        self.assertEqual(
            runs2.argv_starting_with(["dscl", ".", "-delete"]),
            # Only the appended value goes: the ShadowHash entry stays.
            [["dscl", ".", "-delete", "/Users/alice",
              "AuthenticationAuthority", ";DisabledUser;"]])
        # Nothing was set before, so unlock deletes the key it wrote.
        self.assertEqual(
            runs2.argv_starting_with(["defaults", "delete"]),
            [["defaults", "delete", "/Library/Preferences/com.apple.loginwindow",
              "LoginwindowText"]])
        self.assertFalse(
            (Path(self.tmp.name) / "device_lock_state.json").exists())

    def test_admins_console_and_managed_admin_are_never_disabled(self):
        with patch.object(executor, "_run", self.runs):
            lockdown._device_lock({"message": "gone"},
                                  _config(self.tmp.name,
                                          allow_device_lock=True))
        create_calls = self.runs.argv_starting_with(["dscl", ".", "-append"])
        for user in ("root", "admin", "vigiladmin", "carol", "daemon", "_bob"):
            self.assertNotIn(f"/Users/{user}", [c[3] for c in create_calls])

    def test_previous_login_message_is_restored_not_deleted(self):
        runs = FakeRun({
            ("defaults", "read"): "Welcome back\n",
        })
        with patch.object(executor, "_run", runs):
            lockdown._device_lock({"message": "gone"},
                                  _config(self.tmp.name,
                                          allow_device_lock=True))
        self.assertEqual(self._state()["previous"]["loginwindow_text"],
                         "Welcome back\n")
        runs2 = FakeRun()
        with patch.object(executor, "_run", runs2):
            lockdown._device_unlock({}, _config(self.tmp.name,
                                                allow_device_lock=True))
        self.assertEqual(
            runs2.argv_starting_with(["defaults", "write"]),
            [["defaults", "write", "/Library/Preferences/com.apple.loginwindow",
              "LoginwindowText", "-string", "Welcome back\n"]])
        self.assertEqual(runs2.argv_starting_with(["defaults", "delete"]), [])


class WindowsLockUnlockTests(unittest.TestCase):
    """net user disable round-trip, legal notice set and restored, sessions
    disconnected, reboot queued, managed admin never disabled."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patcher = patch.object(sys, "platform", "win32")
        patcher.start()
        self.addCleanup(patcher.stop)
        self.runs = FakeRun({
            ("query", "session"):
                " SESSIONNAME       USERNAME              ID  STATE   TYPE\n"
                " services                                0  Disc\n"
                " console           alice                 1  Conn\n"
                " rdp-tcp                                 65536  Listen\n"
                " rdp-tcp#0         bob                   2  Active\n",
            ("powershell",): "Administrator\nAlice\nBob\n",
            ("reg", "query", lockdown.LEGAL_NOTICE_KEY, "/v",
             "LegalNoticeCaption"):
                "\n    LegalNoticeCaption    REG_SZ    Old caption\n",
            ("reg", "query", lockdown.LEGAL_NOTICE_KEY, "/v",
             "LegalNoticeText"): RuntimeError(
                "ERROR: The system was unable to find the specified registry "
                "key or value."),
        })

    def _state(self):
        return json.loads((Path(self.tmp.name) / "device_lock_state.json")
                          .read_text())

    def test_lock_then_unlock_round_trips(self):
        with patch.object(executor, "_run", self.runs):
            lockdown._device_lock({"message": "Lost. Call security."},
                                  _config(self.tmp.name,
                                          allow_device_lock=True))
        disabled = [c[2] for c in self.runs.argv_starting_with(["net", "user"])
                    if len(c) > 3 and c[3] == "/active:no"]
        # Administrator is acct.2's default managed admin on Windows.
        self.assertEqual(disabled, ["Alice", "Bob"])

        state = self._state()
        self.assertEqual(state["locked_users"], ["Alice", "Bob"])
        self.assertEqual(state["previous"]["legal_notice_caption"],
                         "Old caption")
        self.assertIsNone(state["previous"]["legal_notice_text"])
        self.assertEqual(
            self.runs.argv_starting_with(
                ["reg", "add", lockdown.LEGAL_NOTICE_KEY, "/v",
                 "LegalNoticeCaption"]),
            [["reg", "add", lockdown.LEGAL_NOTICE_KEY, "/v",
              "LegalNoticeCaption", "/t", "REG_SZ", "/d",
              "Lost. Call security.", "/f"]])
        self.assertEqual(
            self.runs.argv_starting_with(["tsdiscon"]),
            [["tsdiscon", "1"], ["tsdiscon", "2"]])
        self.assertEqual(
            self.runs.argv_starting_with(["shutdown"]),
            [["shutdown", "/r", "/t", "15", "/f"]])

        runs2 = FakeRun()
        with patch.object(executor, "_run", runs2):
            lockdown._device_unlock({}, _config(self.tmp.name,
                                                allow_device_lock=True))
        enabled = [c[2] for c in runs2.argv_starting_with(["net", "user"])
                   if len(c) > 3 and c[3] == "/active:yes"]
        self.assertEqual(enabled, ["Alice", "Bob"])
        # Caption had a value: it is written back. Text was absent: deleted.
        self.assertEqual(
            runs2.argv_starting_with(
                ["reg", "add", lockdown.LEGAL_NOTICE_KEY, "/v",
                 "LegalNoticeCaption"]),
            [["reg", "add", lockdown.LEGAL_NOTICE_KEY, "/v",
              "LegalNoticeCaption", "/t", "REG_SZ", "/d", "Old caption", "/f"]])
        self.assertEqual(
            runs2.argv_starting_with(
                ["reg", "delete", lockdown.LEGAL_NOTICE_KEY]),
            [["reg", "delete", lockdown.LEGAL_NOTICE_KEY, "/v",
              "LegalNoticeText", "/f"]])
        self.assertFalse(
            (Path(self.tmp.name) / "device_lock_state.json").exists())

    def test_managed_admin_never_disabled(self):
        with patch.object(executor, "_run", self.runs):
            lockdown._device_lock({"message": "x"},
                                  _config(self.tmp.name,
                                          allow_device_lock=True))
        self.assertNotIn(
            "Administrator",
            [c[2] for c in self.runs.argv_starting_with(["net", "user"])])

    def test_the_task_names_every_managed_admin(self):
        with patch.object(executor, "_run", self.runs):
            lockdown._device_lock({"message": "x", "managed_admins": ["bob", "Administrator"]},
                                  _config(self.tmp.name,
                                          allow_device_lock=True))
        disabled = [c[2] for c in self.runs.argv_starting_with(["net", "user"])]
        self.assertEqual(disabled, ["Alice"])

    def test_an_odd_managed_admin_name_does_not_stop_the_lock(self):
        with patch.object(executor, "_run", self.runs):
            lockdown._device_lock({"message": "x", "managed_admins": ["Help Desk", "_ops", "a b; c"]},
                                  _config(self.tmp.name,
                                          allow_device_lock=True))
        self.assertIn(["net", "user", "Alice", "/active:no"], self.runs.calls)
        self.assertFalse([c for c in self.runs.calls if "a b; c" in c])

    def test_unlock_after_a_partial_lock_leaves_the_notice_alone(self):
        # The lock died after disabling Alice, before any legal notice change.
        (Path(self.tmp.name) / "device_lock_state.json").write_text(json.dumps({
            "version": 1, "platform": "win32", "managed_admins": ["Administrator"],
            "locked_users": ["Alice"], "skipped_users": [], "previous": {}}))
        runs = FakeRun()
        with patch.object(executor, "_run", runs):
            lockdown._device_unlock({}, _config(self.tmp.name,
                                                allow_device_lock=True))
        self.assertEqual(runs.argv_starting_with(["reg"]), [])
        self.assertEqual(runs.argv_starting_with(["net", "user"]),
                         [["net", "user", "Alice", "/active:yes"]])


class WipeTests(unittest.TestCase):
    """Windows-only MDM_RemoteWipe call; refused off-Windows and when not
    allowed."""

    def test_wmi_call_construction(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(sys, "platform", "win32"), \
                patch.object(executor, "_run") as runs:
            runs.return_value = "ReturnValue : 0"
            out = lockdown._device_wipe(
                {}, _config(tmp, allow_device_wipe=True))
        argv = runs.call_args[0][0]
        self.assertEqual(argv[:4], ["powershell", "-NoProfile",
                                    "-NonInteractive", "-Command"])
        script = argv[4]
        self.assertIn(r'ROOT\cimv2\mdm\dmmap', script)
        self.assertIn("MDM_RemoteWipe", script)
        self.assertIn("doWipeMethod", script)
        self.assertIn("InstanceID='RemoteWipe'", script)
        self.assertIn("-Arguments @{param=''}", script)
        self.assertNotIn("doWipeProtectedMethod", script)
        self.assertIn("ReturnValue", out)

    def test_protected_param_picks_protected_method(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(sys, "platform", "win32"), \
                patch.object(executor, "_run") as runs:
            runs.return_value = "ok"
            lockdown._device_wipe({"protected": True},
                                  _config(tmp, allow_device_wipe=True))
        self.assertIn("doWipeProtectedMethod", runs.call_args[0][0][4])

    def test_refused_off_windows(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(sys, "platform", "linux"), \
                patch.object(executor, "_run") as runs:
            with self.assertRaises(RuntimeError):
                lockdown._device_wipe({}, _config(tmp,
                                                  allow_device_wipe=True))
            runs.assert_not_called()

    def test_refused_when_not_allowed(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(sys, "platform", "win32"), \
                patch.object(executor, "_run") as runs:
            with self.assertRaises(ValueError):
                lockdown._device_wipe({}, _config(tmp))
            with self.assertRaises(ValueError):
                executor.execute_action("device_wipe", {}, _config(tmp))
            runs.assert_not_called()


class GatingTests(unittest.TestCase):
    """allow_device_lock / allow_device_wipe gate their actions exactly
    like allow_reprovision: no flag, no run — not even in full_control."""

    def test_task_allowed_matrix(self):
        off = AgentConfig(server_url="https://x", agent_token="t",
                          mode="full_control")
        self.assertFalse(off.task_allowed("device_lock"))
        self.assertFalse(off.task_allowed("device_unlock"))
        self.assertFalse(off.task_allowed("device_wipe"))

        lock_only = AgentConfig(server_url="https://x", agent_token="t",
                                mode="managed", allow_device_lock=True)
        self.assertTrue(lock_only.task_allowed("device_lock"))
        self.assertTrue(lock_only.task_allowed("device_unlock"))
        self.assertFalse(lock_only.task_allowed("device_wipe"))

        wipe_only = AgentConfig(server_url="https://x", agent_token="t",
                                mode="full_control", allow_device_wipe=True)
        self.assertTrue(wipe_only.task_allowed("device_wipe"))
        self.assertFalse(wipe_only.task_allowed("device_lock"))

        monitor = AgentConfig(server_url="https://x", agent_token="t",
                              mode="monitor", allow_device_lock=True,
                              allow_device_wipe=True)
        self.assertFalse(monitor.task_allowed("device_lock"))
        self.assertFalse(monitor.task_allowed("device_wipe"))

    def test_device_actions_are_never_allowlistable(self):
        config = AgentConfig(
            server_url="https://x", agent_token="t", mode="managed",
            allowlist={"device_lock", "device_wipe", "device_unlock"})
        self.assertEqual(config.allowlist, set())
        self.assertFalse(config.task_allowed("device_lock"))

    def test_execute_action_routes_registered_handlers(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(sys, "platform", "linux"), \
                patch.object(executor, "_run") as runs:
            runs.return_value = "ok"
            config = _config(tmp, allow_device_lock=True)
            passwd = Path(tmp) / "passwd"
            passwd.write_text(LINUX_PASSWD)
            issue = Path(tmp) / "issue"
            with patch.object(lockdown, "PASSWD_PATH", passwd), \
                    patch.object(lockdown, "ISSUE_PATH", issue):
                executor.execute_action("device_lock",
                                        {"message": "lost"}, config)
                executor.execute_action("device_unlock", {}, config)
        verbs = [c[0][0][1] for c in runs.call_args_list
                 if c[0][0][:1] == ["usermod"]]
        self.assertEqual(verbs, ["-L", "-L", "-U", "-U"])


class ConfigParsingTests(unittest.TestCase):
    """#89 strict booleans: only an unquoted true arms these switches."""

    def _load(self, body):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "agent.yml"
            path.write_text("server_url: https://x\nagent_token: t\n" + body)
            return load_config(path)

    def test_absent_defaults_false(self):
        config = self._load("")
        self.assertFalse(config.allow_device_lock)
        self.assertFalse(config.allow_device_wipe)

    def test_unquoted_true_arms(self):
        config = self._load("allow_device_lock: true\n"
                            "allow_device_wipe: true\n")
        self.assertTrue(config.allow_device_lock)
        self.assertTrue(config.allow_device_wipe)

    def test_quoted_true_does_not_arm_and_warns(self):
        with self.assertLogs("vigil.config", level="WARNING") as logs:
            config = self._load('allow_device_lock: "true"\n'
                                "allow_device_wipe: yes_please\n")
        self.assertFalse(config.allow_device_lock)
        self.assertFalse(config.allow_device_wipe)
        joined = "\n".join(logs.output)
        self.assertIn("allow_device_lock", joined)
        self.assertIn("allow_device_wipe", joined)


class AdvertTests(unittest.TestCase):
    """The server only offers the feature for hosts that advertise it, and
    only offers lock/wipe UI for hosts whose config arms them."""

    def test_features_advertised(self):
        self.assertIn("device_lock", features.FEATURES)
        self.assertIn("device_wipe_windows", features.FEATURES)

    def test_checkin_payload_carries_the_two_flags(self):
        sent = {}

        class _Resp:
            def raise_for_status(self): pass
            def json(self): return {}

        def fake_post(url, json=None, headers=None, timeout=None):
            sent.update(json)
            return _Resp()

        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(client.requests, "post", fake_post):
            client.checkin(
                _config(tmp, allow_device_lock=True, allow_device_wipe=False),
                metrics=[])
        self.assertTrue(sent["allow_device_lock"])
        self.assertFalse(sent["allow_device_wipe"])


if __name__ == "__main__":
    unittest.main()
