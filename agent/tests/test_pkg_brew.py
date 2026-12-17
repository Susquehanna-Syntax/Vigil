"""brew: package updates take the brew path, and the outdated report covers
formulae AND casks in the JSON v2 form the server reads."""

import json
import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vigil_agent import executor, pkg_manager, software
from vigil_agent.config import AgentConfig
from vigil_agent.pkg_manager import PackageManager, parse_brew_outdated_json


def _config(**kw):
    base = dict(server_url="https://vigil.example.com", agent_token="t", mode="full_control",
                data_dir=Path("/nonexistent-vigil-data"))
    base.update(kw)
    return AgentConfig(**base)


def _recorder(reply="ok"):
    calls = []

    def run(cmd, timeout=None, env=None):
        calls.append(list(cmd))
        return reply
    return calls, run


class BrewUpdateTests(unittest.TestCase):
    def _updates(self, params):
        pm = PackageManager(name="brew")
        calls, run = _recorder()
        with patch.object(executor, "detect_pkg_manager", return_value=pm), \
             patch.object(pkg_manager, "_run", run), \
             patch.object(executor, "_run", run), \
             patch.object(executor, "_assert_initramfs_clean", side_effect=lambda t: t):
            out = executor._run_package_updates(params, _config())
        return calls, out

    def test_brew_upgrade_runs_the_brew_path(self):
        calls, out = self._updates({"security_only": False})
        self.assertIn(["brew", "update", "--quiet"], calls)
        self.assertIn(["brew", "upgrade", "--quiet"], calls)
        self.assertEqual(out.data, {"manager": "brew", "security_only": False})

    def test_security_only_on_brew_still_takes_the_brew_path(self):
        calls, out = self._updates({"security_only": True})
        self.assertIn(["brew", "upgrade", "--quiet"], calls)
        self.assertEqual(out.data, {"manager": "brew", "security_only": True})
        for cmd in calls:
            self.assertNotIn("apt-get", cmd[0], "no apt path on a brew host")
            self.assertNotIn("dnf", cmd[0])


class BrewOutdatedListingTests(unittest.TestCase):
    def test_list_upgradable_asks_for_json_v2(self):
        calls, run = _recorder('{"formulae": [], "casks": []}')
        with patch.object(pkg_manager, "_run", run):
            PackageManager(name="brew").list_upgradable()
        self.assertEqual(calls, [["brew", "outdated", "--json=v2"]])


OUTDATED = {
    "formulae": [
        {"name": "curl", "token": "curl", "installed_version": "8.4.0",
         "current_version": "8.5.0"},
        {"name": "wget", "token": "wget", "installed_version": "1.25",
         "current_version": "1.25"},
    ],
    "casks": [
        {"name": "firefox", "token": "firefox", "installed_version": "130.0",
         "current_version": "131.0"},
        {"name": "iterm2", "token": "iterm2", "installed_version": "3.5.3",
         "current_version": "3.5.4"},
    ],
}


class BrewOutdatedParseTests(unittest.TestCase):
    def test_formulae_and_casks_both_parse(self):
        updates = parse_brew_outdated_json(json.dumps(OUTDATED))
        self.assertEqual(updates, {"curl": "8.5.0", "wget": "1.25",
                                   "firefox": "131.0", "iterm2": "3.5.4"})

    def test_empty_and_junk_are_empty_maps(self):
        self.assertEqual(parse_brew_outdated_json(json.dumps(
            {"formulae": [], "casks": []})), {})
        self.assertEqual(parse_brew_outdated_json(""), {})
        self.assertEqual(parse_brew_outdated_json("not json"), {})
        self.assertEqual(parse_brew_outdated_json(json.dumps(
            {"formulae": [{"name": "x"}], "casks": None})), {})


class BrewInventoryTests(unittest.TestCase):
    FORMULAE = "curl 8.4.0\nwget 1.25\n"
    CASKS = "firefox 130.0\niterm2 3.5.3\n"

    def _run(self, argv, timeout=60, env=None):
        joined = " ".join(argv)
        self.calls.append(joined)
        if "--cask" in argv:
            return 0, self.CASKS, ""
        if "outdated" in argv:
            return 0, json.dumps(OUTDATED), ""
        return 0, self.FORMULAE, ""

    def setUp(self):
        self.calls = []

    def test_collect_macos_reports_formulae_and_casks(self):
        with patch.object(software, "_run", side_effect=self._run), \
             patch.object(software, "_which", return_value=True):
            payload = software.collect_macos()
        self.assertEqual(payload["errors"], {})
        items = {i["id"]: i for i in payload["items"]}
        self.assertEqual(set(items), {"curl", "wget", "firefox", "iterm2"})
        self.assertTrue(all(i["source"] == "brew" for i in items.values()))
        self.assertEqual(items["firefox"]["latest"], "131.0")
        self.assertEqual(items["iterm2"]["latest"], "3.5.4")
        self.assertEqual(items["curl"]["latest"], "8.5.0")
        self.assertEqual(items["wget"]["latest"], "1.25",
                         "already current: latest equals version")
        self.assertEqual(items["wget"]["version"], "1.25")

    def test_brew_absent_is_an_empty_list_not_an_error(self):
        with patch.object(software, "_which", return_value=False):
            payload = software.collect_macos()
        self.assertEqual(payload["items"], [])
        self.assertEqual(payload["errors"], {})

    def test_collect_dispatches_darwin_to_macos(self):
        with patch.object(software.sys, "platform", "darwin"), \
             patch.object(software, "_which", return_value=False), \
             patch.object(software, "collect_linux",
                          side_effect=AssertionError("must not run on macOS")):
            payload = software.collect()
        self.assertEqual(payload["items"], [])


if __name__ == "__main__":
    unittest.main()


class BrewAsOwnerTests(unittest.TestCase):
    """Homebrew refuses to run as root, and the agent runs as root: every brew
    command has to run as the account that owns the Homebrew install."""

    def _argv(self, euid, owner_uid, name="alice"):
        import pwd
        st = type("St", (), {"st_uid": owner_uid})()
        with patch.object(pkg_manager.os, "geteuid", return_value=euid, create=True), \
             patch.object(pkg_manager.shutil, "which", return_value="/opt/homebrew/bin/brew"), \
             patch.object(pkg_manager.os.path, "realpath", side_effect=lambda p: p), \
             patch.object(pkg_manager.os, "stat", return_value=st), \
             patch.object(pwd, "getpwuid", return_value=type("P", (), {"pw_name": name})()):
            return pkg_manager.brew_argv(["upgrade", "--quiet"])

    def test_root_runs_brew_as_the_install_owner(self):
        self.assertEqual(self._argv(0, 501),
                         ["sudo", "-n", "-H", "-u", "alice", "--", "/opt/homebrew/bin/brew",
                          "upgrade", "--quiet"])

    def test_a_non_root_agent_runs_brew_directly(self):
        self.assertEqual(self._argv(501, 501)[:1], ["/opt/homebrew/bin/brew"])

    def test_a_root_owned_install_is_not_wrapped(self):
        self.assertEqual(self._argv(0, 0)[0], "/opt/homebrew/bin/brew")

    def test_an_odd_owner_name_is_not_passed_to_sudo(self):
        self.assertNotIn("sudo", self._argv(0, 501, name="-rf"))

    def test_upgrade_goes_through_the_owner_wrapper(self):
        seen = []
        with patch.object(pkg_manager, "brew_argv", side_effect=lambda a: ["WRAP", *a]), \
             patch.object(pkg_manager, "_run", side_effect=lambda cmd, *a, **k: seen.append(cmd) or ""):
            pkg_manager.PackageManager("brew").upgrade_all()
        self.assertTrue(seen and seen[0][0] == "WRAP", seen)

    def test_inventory_goes_through_the_owner_wrapper(self):
        seen = []
        with patch.object(pkg_manager, "brew_argv", side_effect=lambda a: ["WRAP", *a]), \
             patch.object(software, "_run", side_effect=lambda argv, *a, **k: seen.append(argv) or (0, "", "")), \
             patch.object(software, "_which", return_value=True):
            software.collect_macos()
        self.assertTrue(seen and all(argv[0] == "WRAP" for argv in seen), seen)
