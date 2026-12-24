"""baseline_apply: only with the host's consent, only what drifted, and never through a link (cfg.2)."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import tests._safety_net  # noqa: F401

from vigil_agent import executor as ex
from vigil_agent.actions import baseline_apply, baselines
from vigil_agent.config import _NEVER_ALLOWLISTABLE, AgentConfig


class ApplyCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.etc = self.root / "etc"
        self.etc.mkdir()
        self.file = self.etc / "app.conf"
        self.file.write_text("one\ntwo\n")
        os.chmod(self.file, 0o640)
        self.config = self.make_config()

    def make_config(self, **fields):
        return AgentConfig(**{"server_url": "https://vigil.example.com", "agent_token": "t", "mode": "managed",
                              "data_dir": self.root / "data", "allow_baseline_enforce": True,
                              # The tests run as an ordinary user, who owns their folder.
                              "file_actions_allow_user_dirs": True, **fields})

    def apply(self, *rules, platform="linux", config=None, **params):
        rules = [{"id": str(n), "kind": kind, "params": wanted} for n, (kind, wanted) in enumerate(rules)]
        with patch.object(baselines.sys, "platform", platform):
            return json.loads(str(ex.execute_action(
                "baseline_apply", {"rules": rules, **params}, config or self.config)))

    def one(self, kind, params, **kw):
        return self.apply((kind, params), **kw)[0]

    def kept(self):
        folder = self.root / "data" / "baseline_backups"
        return [p.read_text() for p in folder.iterdir()] if folder.exists() else []


class ConsentTests(ApplyCase):
    def test_only_the_hosts_own_switch_grants_it(self):
        rule = ("file_absent", {"path": str(self.file)})
        for fields in ({"allow_baseline_enforce": False}, {"mode": "monitor"},
                       {"allow_baseline_enforce": False, "mode": "full_control"},
                       {"allow_baseline_enforce": False, "allowlist": {"baseline_apply"}}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.apply(rule, config=self.make_config(**fields))
        self.assertTrue(self.file.exists())
        self.assertIn("baseline_apply", _NEVER_ALLOWLISTABLE)
        with self.assertRaises(ValueError):
            baseline_apply._baseline_apply({"rules": []}, self.make_config(allow_baseline_enforce=False))


class FileTests(ApplyCase):
    def test_contents_are_replaced_and_the_old_ones_kept(self):
        row = self.one("file_content", {"path": str(self.file), "text": "new\n"})
        self.assertEqual((row["state"], row["changed"], row["error"]), ("compliant", True, ""))
        self.assertNotEqual(row["before"]["sha256"], row["after"]["sha256"])
        self.assertEqual(self.file.read_text(), "new\n")
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o640)
        self.assertEqual(self.kept(), ["one\ntwo\n"])
        self.assertEqual((self.root / "data" / "baseline_backups").stat().st_mode & 0o777, 0o700)

    def test_what_is_right_is_left_alone(self):
        row = self.one("line_in_file", {"path": str(self.file), "line": "one"})
        self.assertEqual((row["state"], row["changed"]), ("compliant", False))
        self.assertEqual(self.kept(), [])

    def test_a_missing_file_is_made_and_a_mode_is_set(self):
        path = self.etc / "sub" / "new.conf"
        self.assertEqual(self.one("file_content", {"path": str(path), "text": "x", "mode": "0600"})["state"], "compliant")
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        row = self.one("file_content", {"path": str(self.file), "mode": "0600"})
        self.assertEqual((row["state"], self.file.read_text()), ("compliant", "one\ntwo\n"))

    def test_a_hash_alone_cannot_be_put_right(self):
        row = self.one("file_content", {"path": str(self.file), "sha256": "0" * 64})
        self.assertEqual((row["state"], row["changed"]), ("drift", False))
        self.assertTrue(row["error"])

    def test_lines(self):
        self.file.write_text("one\r\ntwo")
        self.assertEqual(self.one("line_in_file", {"path": str(self.file), "line": "three"})["state"], "compliant")
        self.assertEqual(self.file.read_bytes(), b"one\r\ntwo\r\nthree\r\n")
        self.assertEqual(self.one("line_in_file", {"path": str(self.file), "line": "one", "present": False})["state"],
                         "compliant")
        self.assertEqual(self.file.read_bytes(), b"two\r\nthree\r\n")
        self.assertTrue(self.one("line_in_file", {"path": str(self.file), "line": "a\nb"})["error"])

    def test_files_go_folders_stay(self):
        row, folder = self.apply(("file_absent", {"path": str(self.file)}), ("file_absent", {"path": str(self.etc)}))
        self.assertEqual((row["state"], self.file.exists(), self.kept()), ("compliant", False, ["one\ntwo\n"]))
        self.assertEqual(folder["state"], "drift")
        self.assertTrue(self.etc.is_dir())

    def test_links_and_protected_files_are_never_written(self):
        target = self.root / "target"
        target.write_text("keep")
        (self.etc / "link").symlink_to(target)
        (self.root / "data").mkdir()
        (self.root / "data" / "state.json").write_text("keep")
        with patch.object(ex, "_SENSITIVE_WRITE_PATHS", frozenset({str(self.file)})):
            rows = self.apply(*[("file_content", {"path": str(path), "text": "x"}) for path in (
                self.etc / "link", self.root / "data" / "state.json", self.file)],
                ("file_absent", {"path": str(self.etc / "link")}))
        self.assertTrue(all(row["error"] and not row["changed"] for row in rows), rows)
        self.assertEqual((target.read_text(), self.file.read_text()), ("keep", "one\ntwo\n"))
        self.assertTrue((self.etc / "link").is_symlink())

    def test_a_folder_others_can_write_to_is_refused(self):
        row = self.one("file_content", {"path": str(self.file), "text": "x"},
                       config=self.make_config(file_actions_allow_user_dirs=False))
        self.assertIn("non-root user can change", row["error"])
        self.assertEqual(self.file.read_text(), "one\ntwo\n")


class SystemTests(ApplyCase):
    """Commands are recorded; the state they would change is faked."""

    def setUp(self):
        super().setUp()
        self.commands = []

    def run_fake(self, cmd, **_kw):
        self.commands.append(cmd)
        return ""

    def test_a_sysctl_is_set_now_and_for_the_next_boot(self):
        values = iter(["1", "0"])
        conf = self.etc / "90-vigil.conf"
        conf.write_text("# mine\nnet.ipv4.ip_forward = 1\nkernel.x = 2\n")

        def run(cmd, **_kw):
            self.commands.append(cmd)
            return next(values) if "-n" in cmd else ""
        with patch.object(ex, "_run", run), patch.object(baseline_apply, "_SYSCTL_FILE", str(conf)):
            row = self.one("sysctl", {"key": "net.ipv4.ip_forward", "value": "0"})
        self.assertEqual((row["state"], row["error"]), ("compliant", ""))
        self.assertIn(["sysctl", "-w", "--", "net.ipv4.ip_forward=0"], self.commands)
        self.assertEqual(conf.read_text(), "# mine\nkernel.x = 2\nnet.ipv4.ip_forward = 0\n")

    def test_a_service_gets_only_the_commands_it_needs(self):
        state = {"is-active": "inactive", "is-enabled": "enabled"}

        def run(cmd, **_kw):
            self.commands.append(cmd)
            state["is-active"] = "active"
        with patch.object(ex, "_run", run), patch.object(ex, "_systemctl_query", lambda verb, _n: state[verb]):
            row = self.one("service", {"name": "sshd", "state": "running", "enabled": True})
        self.assertEqual(self.commands, [["systemctl", "start", "--", "sshd"]])
        self.assertEqual((row["state"], row["changed"]), ("compliant", True))

    def test_the_agent_does_not_stop_itself(self):
        with patch.object(ex, "_run", self.run_fake), patch.object(ex, "_systemctl_query", return_value="active"):
            for name in ("vigil-agent", "Vigil-Agent.service"):
                self.assertTrue(self.one("service", {"name": name, "state": "stopped"})["error"])
        self.assertEqual(self.commands, [])

    def test_packages_come_and_go(self):
        found = SimpleNamespace(name="apt-get", version="", installed_version=lambda _n: found.version)
        with patch.object(ex, "detect_pkg_manager", return_value=found), \
                patch.object(ex, "_install_package", side_effect=lambda p, _c: setattr(found, "version", "2")) as add, \
                patch.object(ex, "_remove_package", side_effect=lambda p, _c: setattr(found, "version", "")) as remove:
            self.assertEqual(self.one("package", {"name": "curl"})["state"], "compliant")
            self.assertEqual(self.one("package", {"name": "curl", "present": False})["state"], "compliant")
        self.assertEqual(add.call_args.args[0], {"package_name": "curl"})
        self.assertEqual(remove.call_args.args[0], {"package_name": "curl"})

    def test_an_account_is_disabled_and_never_the_managed_admin(self):
        disabled = {"old": False, "helpdesk": False}

        def run(cmd, **_kw):
            self.commands.append(cmd)
            disabled[cmd[-1]] = True
        with patch.object(ex, "_run", run), \
                patch.object(baselines.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=1001)), \
                patch.object(baselines.account_inventory, "collect_accounts_inventory",
                             lambda: [{"name": n, "disabled": d} for n, d in disabled.items()]):
            old, managed = self.apply(("user_absent", {"name": "old"}), ("user_absent", {"name": "helpdesk"}),
                                      managed_admins=["helpdesk"])
        self.assertEqual((old["state"], old["changed"]), ("compliant", True))
        self.assertEqual((managed["state"], managed["changed"]), ("drift", False))
        self.assertEqual(self.commands, [["usermod", "-e", "1", "old"]])

    def test_kinds_that_are_only_reported(self):
        with patch.object(baselines.pwd, "getpwnam", side_effect=KeyError):
            row = self.one("user_present", {"name": "nobody-here"})
        self.assertIn("only reports", row["error"])

    def test_one_failure_does_not_stop_the_next(self):
        with patch.object(baseline_apply, "_keep", side_effect=OSError("disk full")):
            first, second = self.apply(("file_content", {"path": str(self.file), "text": "x"}),
                                       ("file_content", {"path": str(self.etc / "b"), "text": "x"}))
        self.assertIn("disk full", first["error"])
        self.assertEqual((second["state"], self.file.read_text()), ("compliant", "one\ntwo\n"))

    def test_registry_data(self):
        convert = baseline_apply._registry_bytes
        self.assertEqual(convert("REG_DWORD", "5"), 5)
        self.assertEqual(convert("REG_MULTI_SZ", "a\nb"), ["a", "b"])
        self.assertEqual(convert("REG_BINARY", "ff00"), b"\xff\x00")
        for kind, data in (("REG_DWORD", "4294967296"), ("REG_DWORD", "x"), ("REG_LINK", "x")):
            with self.assertRaises(ValueError):
                convert(kind, data)


if __name__ == "__main__":
    unittest.main()
