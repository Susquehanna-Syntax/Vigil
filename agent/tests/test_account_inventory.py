"""Local account inventory and the account mutation safeguards."""

import base64
import hashlib
import inspect
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import tests._safety_net  # noqa: F401

from vigil_agent import executor
from vigil_agent.actions import accounts
from vigil_agent import account_inventory
from vigil_agent import client, features
from vigil_agent.config import AgentConfig


KEY1 = "ssh-ed25519 " + "A" * 68 + " alice@laptop"
KEY2 = "ssh-rsa " + "B" * 68 + " bob@desktop"


def fingerprint(key):
    blob = key.split()[1]
    raw = base64.b64decode(blob + "=" * (-len(blob) % 4))
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode()


class InventoryFixtureTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        self.home.mkdir(mode=0o755)
        self.ssh = self.home / ".ssh"
        self.ssh.mkdir(mode=0o700)
        self.keys = self.ssh / "authorized_keys"
        self.keys.write_text(KEY1 + "\n" + KEY2 + "\n")
        self.keys.chmod(0o600)
        self.passwd = self.root / "passwd"
        self.group = self.root / "group"
        self.sudoers = self.root / "sudoers"
        self.shadow = self.root / "shadow"
        uid = os.getuid()
        self.passwd.write_text(
            "root:x:0:0:root:/root:/bin/bash\n"
            f"alice:x:{uid}:100:Alice:{self.home}:/bin/bash\n"
            "primary:x:1001:200:Primary:/nonexistent:/bin/bash\n"
            "sudoer:x:1002:100:Sudoer:/nonexistent:/bin/bash\n"
            "service:x:999:999:Service:/nonexistent:/usr/sbin/nologin\n"
        )
        self.group.write_text("sudo:x:27:alice\nwheel:x:200:\n")
        self.sudoers.write_text("sudoer ALL=(ALL) ALL\n")
        self.shadow.write_text("root:!:1:0:99999:7:::\nalice:$y$x:1:0:99999:7::1:\n"
                               "primary:!:1:0:99999:7:::\nsudoer:x:1:0:99999:7::999999:\n")

    def collect(self, platform="linux"):
        with patch.object(account_inventory.sys, "platform", platform), \
                patch.object(account_inventory, "_ETC_PASSWD", self.passwd), \
                patch.object(account_inventory, "_ETC_GROUP", self.group), \
                patch.object(account_inventory, "_ETC_SUDOERS", self.sudoers), \
                patch.object(account_inventory, "_ETC_SHADOW", self.shadow):
            return account_inventory.collect_accounts_inventory()

    def test_fixture_accounts_admins_primary_group_and_service_filter(self):
        result = self.collect()
        by_name = {item["name"]: item for item in result}
        self.assertEqual(set(by_name), {"root", "alice", "primary", "sudoer"})
        self.assertTrue(by_name["root"]["admin"])
        self.assertTrue(by_name["alice"]["admin"])
        self.assertTrue(by_name["primary"]["admin"], "primary group membership counts")
        self.assertTrue(by_name["sudoer"]["admin"], "a sudoers rule counts")
        self.assertNotIn("service", by_name)
        self.assertEqual(by_name["alice"]["uid"], os.getuid())
        self.assertEqual(by_name["alice"]["shell"], "/bin/bash")
        self.assertIs(by_name["alice"]["disabled"], True)
        self.assertIs(by_name["primary"]["disabled"], False, "a locked password still lets a key in")
        self.assertIs(by_name["sudoer"]["disabled"], False, "expires in the future")
        self.assertIsNone(by_name["primary"]["last_login"])

    def test_sudoers_aliases_continued_lines_and_repeated_names(self):
        self.sudoers.write_text("User_Alias OPS = primary, \\\n  %staff\nOPS ALL=(ALL) ALL\n")
        self.group.write_text("staff:x:300:helper\n")
        with self.passwd.open("a") as f:
            f.write("helper:x:1005:100::/nonexistent:/bin/sh\nhelper:x:1006:100::/nonexistent:/bin/sh\n"
                    "nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n")
        rows = {item["name"]: item for item in self.collect()}
        self.assertTrue(rows["primary"]["admin"])
        self.assertTrue(rows["helper"]["admin"])
        self.assertEqual(rows["helper"]["uid"], 1005)
        self.assertNotIn("nobody", rows)

    def test_the_cap_keeps_admins(self):
        with self.passwd.open("a") as f:
            for i in range(505):
                f.write(f"user{i}:x:{2000 + i}:100:User:/nonexistent:/bin/bash\n")
            f.write("late:x:9000:200::/nonexistent:/bin/bash\n")
        self.assertIn("late", {item["name"] for item in self.collect()})

    def test_macos_reads_dscl_columns(self):
        def run(cmd):
            if "-list" in cmd:
                return "_www                   70\nalice                  501\nbob                    502\n"
            if "/Groups/admin" in cmd:
                return "GroupMembership: root alice\n"
            return "UserShell: /bin/zsh\n" + ("AuthenticationAuthority: ;DisabledUser;\n" if "/Users/bob" in cmd else "")
        with patch.object(account_inventory.sys, "platform", "darwin"), \
                patch.object(account_inventory, "_run", side_effect=run):
            result = account_inventory.collect_accounts_inventory()
        self.assertEqual([(r["name"], r["uid"], r["admin"], r["disabled"]) for r in result],
                         [("alice", 501, True, False), ("bob", 502, False, True)])

    def test_authorized_keys_are_fingerprints_and_comments_only(self):
        result = self.collect()
        alice = next(item for item in result if item["name"] == "alice")
        self.assertEqual(alice["keys"], [
            {"fingerprint": fingerprint(KEY1), "comment": "alice@laptop"},
            {"fingerprint": fingerprint(KEY2), "comment": "bob@desktop"},
        ])
        self.assertNotIn(KEY1, json.dumps(result))
        self.assertNotIn("AAAA", json.dumps(result))

    def test_linked_authorized_keys_is_reported_unreadable_and_not_read(self):
        target = self.root / "target"
        target.write_text(KEY1 + "\n")
        self.keys.unlink()
        self.keys.symlink_to(target)
        result = self.collect()
        alice = next(item for item in result if item["name"] == "alice")
        self.assertEqual(alice["keys"], [])
        self.assertIs(alice["keys_unreadable"], True)
        self.assertNotIn(KEY1, json.dumps(result))
        self.assertEqual(target.read_text(), KEY1 + "\n")

    def test_account_and_key_caps(self):
        lines = self.passwd.read_text().splitlines()
        lines += [f"user{i}:x:{2000 + i}:100:User:/nonexistent:/bin/bash"
                  for i in range(505)]
        self.passwd.write_text("\n".join(lines) + "\n")
        self.keys.write_text("\n".join([KEY1] * 55) + "\n")
        result = self.collect()
        self.assertEqual(len(result), 500)
        alice = next(item for item in result if item["name"] == "alice")
        self.assertEqual(len(alice["keys"]), 50)

    def test_one_probe_failure_does_not_stop_the_inventory(self):
        original = account_inventory._read_safe

        def flaky(path, *args, **kwargs):
            if Path(path) == self.group:
                raise OSError("group probe failed")
            return original(path, *args, **kwargs)

        with patch.object(account_inventory, "_read_safe", side_effect=flaky):
            result = self.collect()
        self.assertIn("alice", {item["name"] for item in result})

    def test_windows_uses_local_users_and_admin_sid(self):
        users = json.dumps([
            {"Name": "alice", "SID": "S-1-5-21-1-1001", "Enabled": True,
             "LastLogonTime": "2026-12-01T10:00:00Z"},
            {"Name": "bob", "SID": "S-1-5-21-1-1002", "Enabled": False},
        ])
        admins = json.dumps(["S-1-5-21-1-1001"])

        def run(cmd, **kwargs):
            if "Get-LocalGroup " in " ".join(cmd):
                return SimpleNamespace(returncode=0, stdout=admins, stderr="")
            if "Get-LocalUser" in " ".join(cmd):
                return SimpleNamespace(returncode=0, stdout=users, stderr="")
            return SimpleNamespace(returncode=1, stdout="", stderr="")

        with patch.object(account_inventory.sys, "platform", "win32"), \
                patch.object(account_inventory.subprocess, "run", side_effect=run):
            result = account_inventory.collect_accounts_inventory()
        self.assertEqual([item["uid"] for item in result],
                         ["S-1-5-21-1-1001", "S-1-5-21-1-1002"])
        self.assertEqual([item["admin"] for item in result], [True, False])
        self.assertEqual([item["disabled"] for item in result], [False, True])
        self.assertEqual(result[0]["last_login"], "2026-12-01T10:00:00Z")

        admins = "[]"       # never true of a real host, so nothing is reported
        with patch.object(account_inventory.sys, "platform", "win32"), \
                patch.object(account_inventory.subprocess, "run", side_effect=run):
            self.assertIsNone(account_inventory.collect_accounts_inventory())


class AccountActionTests(unittest.TestCase):
    def setUp(self):
        self.config = AgentConfig(server_url="https://v.test", agent_token="t",
                                  mode="full_control")
        self.users = {
            "root": SimpleNamespace(pw_uid=0),
            "toor": SimpleNamespace(pw_uid=0),
            "alice": SimpleNamespace(pw_uid=1001),
            "vigiladmin": SimpleNamespace(pw_uid=1002),
            "helpdesk": SimpleNamespace(pw_uid=1003),
        }

    def call(self, action, params, platform="linux"):
        def lookup(name):
            if name not in self.users:
                raise KeyError(name)
            return self.users[name]

        with patch.object(accounts.sys, "platform", platform), \
                patch.object(executor, "_run", return_value="ok") as run, \
                patch("pwd.getpwnam", side_effect=lookup):
            output = executor.execute_action(action, params, self.config)
        return output, run

    def test_set_user_disabled_refuses_root_and_uid_zero(self):
        for name in ("root", "toor"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.call("set_user_disabled", {"username": name, "disabled": True})

    def test_set_user_disabled_refuses_default_and_custom_managed_admin(self):
        for params in ({"username": "vigiladmin", "disabled": True},
                       {"username": "helpdesk", "disabled": True,
                        "managed_admin": "helpdesk"}):
            with self.subTest(params=params), self.assertRaises(ValueError):
                self.call("set_user_disabled", params)

    def test_custom_managed_admin_list_is_refused(self):
        with self.assertRaises(ValueError):
            self.call("set_user_disabled",
                      {"username": "helpdesk", "disabled": True,
                       "managed_admins": ["helpdesk"]})

    def test_delete_user_has_the_same_protections(self):
        for name in ("root", "toor", "vigiladmin"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.call("delete_user", {"username": name})

    def test_disable_and_enable_are_registered_and_report_state(self):
        output, run = self.call("set_user_disabled",
                                {"username": "alice", "disabled": True})
        self.assertEqual(run.call_args.args[0], ["usermod", "-e", "1", "alice"])
        self.assertEqual(output.data, {"username": "alice", "disabled": True})
        output, run = self.call("set_user_disabled",
                                {"username": "alice", "disabled": False})
        self.assertEqual(run.call_args.args[0], ["usermod", "-e", "", "alice"])
        self.assertEqual(output.data, {"username": "alice", "disabled": False})
        self.assertTrue(self.config.task_allowed("set_user_disabled"))

    def test_delete_uses_each_systems_own_way(self):
        _, run = self.call("delete_user", {"username": "alice"}, platform="win32")
        self.assertIn("Remove-LocalUser -Name 'alice'", run.call_args.args[0][-1])
        with self.assertRaises(ValueError):
            self.call("delete_user", {"username": "alice"}, platform="darwin")

    def test_windows_managed_admin_is_refused(self):
        with self.assertRaises(ValueError):
            self.call("set_user_disabled",
                      {"username": "Administrator", "disabled": True}, platform="win32")


class CheckinWiringTests(unittest.TestCase):
    def test_feature_and_client_payload(self):
        self.assertIn("accounts_inventory", features.FEATURES)
        sent = {}

        class Response:
            status_code = 200

            def raise_for_status(self):
                pass

            def json(self):
                return {}

        def post(url, json=None, headers=None, timeout=None):
            sent.update(json)
            return Response()

        with tempfile.TemporaryDirectory() as tmp:
            config = AgentConfig(server_url="https://v.test", agent_token="t",
                                 mode="monitor", data_dir=Path(tmp))
            with patch.object(client, "_system_info", return_value={}), \
                    patch.object(client, "_checkin_agent_fields", return_value={}), \
                    patch.object(client, "advertised", return_value=("accounts_inventory",)), \
                    patch.object(client, "_auth_headers", return_value={}), \
                    patch.object(client.requests, "post", side_effect=post), \
                    patch("vigil_agent.verify.pending_next_key", return_value=None):
                client.checkin(config, [])
                self.assertNotIn("accounts_inventory", sent)
                client.checkin(config, [], accounts_inventory=[{"name": "alice"}])
                self.assertEqual(sent["accounts_inventory"], [{"name": "alice"}])

    def test_loop_has_an_hourly_accounts_refresh(self):
        from vigil_agent import __main__ as agent_main
        source = inspect.getsource(agent_main.run_agent)
        self.assertIn("accounts_refresh_after", source)
        self.assertIn("collect_accounts_inventory", source)
        self.assertIn("accounts_inventory=accounts", source)

    def test_an_empty_report_is_sent_to_clear_old_rows(self):
        from vigil_agent import __main__ as agent_main
        source = inspect.getsource(agent_main.run_agent)
        self.assertIn("accounts_inventory_payload = accounts\n", source)
        self.assertNotIn("accounts_inventory_payload = accounts or None", source)

    def test_a_total_probe_failure_omits_the_report(self):
        with patch.object(account_inventory, "_read_safe", return_value=None):
            self.assertIsNone(account_inventory.collect_accounts_inventory())


if __name__ == "__main__":
    unittest.main()
