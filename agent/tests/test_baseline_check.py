"""Read-only configuration baseline evaluation (cfg.1)."""

import hashlib
import json
import ntpath
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import tests._safety_net  # noqa: F401

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vigil_agent import executor, features
from vigil_agent.actions import baselines
from vigil_agent.config import AgentConfig, _ALL_ACTIONS


def _config(**kw):
    base = dict(server_url="https://vigil.example.com", agent_token="t",
                mode="full_control", data_dir=Path("/nonexistent-vigil-data"))
    base.update(kw)
    return AgentConfig(**base)


def _evaluate(rules, platform="linux"):
    with patch.object(baselines.sys, "platform", platform):
        output = baselines._baseline_check({"rules": rules}, _config())
    return json.loads(str(output))


def _rule(kind, params=None, ident="rule", **extra):
    return {"id": ident, "kind": kind, "params": params or {}, **extra}


def _one(kind, params=None, platform="linux", **extra):
    return _evaluate([_rule(kind, params, **extra)], platform)[0]


class _FakePackageManager:
    name = "apt-get"

    def __init__(self, version):
        self.version = version

    def installed_version(self, _name):
        return self.version


class _FakeWinreg:
    HKEY_LOCAL_MACHINE = "HKLM-root"
    HKEY_CURRENT_USER = "HKCU-root"
    HKEY_USERS = "HKU-root"
    KEY_READ = 1
    REG_SZ = 1
    REG_DWORD = 4

    def __init__(self, data="expected", value_type=REG_SZ, missing=False):
        self.data = data
        self.value_type = value_type
        self.missing = missing
        self.closed = False

    def OpenKey(self, _root, _path, _reserved, _access):
        if self.missing:
            raise FileNotFoundError("missing key")
        return object()

    def QueryValueEx(self, _handle, _name):
        if self.missing:
            raise FileNotFoundError("missing value")
        return self.data, self.value_type

    def CloseKey(self, _handle):
        self.closed = True


class BaselineFileTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.file = self.root / "config.txt"
        self.file.write_text("hello\nworld\n", encoding="utf-8")
        os.chmod(self.file, 0o644)

    def test_file_content_sha256_compliant_and_drift(self):
        digest = hashlib.sha256(self.file.read_bytes()).hexdigest()
        good = _one("file_content", {"path": str(self.file), "sha256": digest})
        self.assertEqual(good["state"], "compliant")
        self.assertEqual(good["observed"]["sha256"], digest)

        bad = _one("file_content", {"path": str(self.file), "sha256": "0" * 64})
        self.assertEqual(bad["state"], "drift")
        self.assertEqual(bad["observed"]["sha256"], digest)

    def test_file_content_exact_text_and_metadata(self):
        if os.name != "posix":
            self.skipTest("POSIX ownership and mode bits")
        import grp
        import pwd

        owner = pwd.getpwuid(os.getuid()).pw_name
        group = grp.getgrgid(os.getgid()).gr_name
        params = {"path": str(self.file), "text": "hello\nworld\n",
                  "owner": owner, "group": group, "mode": "0644"}
        good = _one("file_content", params)
        self.assertEqual(good["state"], "compliant")
        self.assertEqual(good["observed"]["mode"], "0644")

        bad = _one("file_content", {**params, "text": "different"})
        self.assertEqual(bad["state"], "drift")
        integer_mode = _one("file_content", {**params, "mode": 0o644})
        self.assertEqual(integer_mode["state"], "compliant")

    def test_file_absent_compliant_and_drift(self):
        missing = self.root / "missing"
        good = _one("file_absent", {"path": str(missing)})
        self.assertEqual(good["state"], "compliant")
        self.assertFalse(good["observed"]["present"])

        bad = _one("file_absent", {"path": str(self.file)})
        self.assertEqual(bad["state"], "drift")
        self.assertTrue(bad["observed"]["present"])

    def test_line_in_file_present_and_absent(self):
        good = _one("line_in_file", {"path": str(self.file), "line": "world",
                                     "present": True})
        self.assertEqual(good["state"], "compliant")
        self.assertTrue(good["observed"]["present"])

        good_absent = _one("line_in_file", {"path": str(self.file), "line": "missing",
                                            "present": False})
        self.assertEqual(good_absent["state"], "compliant")
        self.assertFalse(good_absent["observed"]["present"])

        bad = _one("line_in_file", {"path": str(self.file), "line": "world",
                                    "present": False})
        self.assertEqual(bad["state"], "drift")

        blank = self.root / "blank"
        blank.write_text("\n  \n", encoding="utf-8")
        blank_line = _one("line_in_file", {"path": str(blank), "line": "",
                                           "present": True})
        whitespace_line = _one("line_in_file", {"path": str(blank), "line": "  ",
                                                "present": True})
        self.assertEqual(blank_line["state"], "compliant")
        self.assertEqual(whitespace_line["state"], "compliant")

    def test_symlink_is_drift_and_target_is_not_read(self):
        target = self.root / "target"
        target.write_text("secret", encoding="utf-8")
        link = self.root / "link"
        link.symlink_to(target)
        with patch("builtins.open", side_effect=AssertionError("target opened")), \
                patch("io.open", side_effect=AssertionError("target opened")):
            result = _one("file_content", {"path": str(link), "text": "secret"})
        self.assertEqual(result["state"], "drift")
        self.assertIs(result["observed"]["symlink"], True)
        self.assertEqual(target.read_text(encoding="utf-8"), "secret")

    def test_a_linked_folder_is_followed_a_linked_file_is_not(self):
        (self.root / "etc").symlink_to(self.root)       # /etc on macOS, /bin on Linux
        through = str(self.root / "etc" / "config.txt")
        self.assertEqual(_one("line_in_file", {"path": through, "line": "world"})["state"], "compliant")
        (self.root / "link").symlink_to(self.root)
        self.assertIs(_one("file_absent", {"path": str(self.root / "link") + "/"})["observed"]["symlink"], True)

    def test_paths_that_are_refused(self):
        (self.root / "kernel").symlink_to("/proc")
        for path in ("relative.txt", "/", "/proc/1/environ", str(self.root / "kernel" / "version"), "/dev/../proc/x"):
            with self.subTest(path=path):
                self.assertEqual(_one("file_content", {"path": path})["state"], "error")

    def test_a_huge_file_is_an_error_not_a_full_memory(self):
        with patch.object(baselines, "_MAX_FILE", 4):
            result = _one("file_content", {"path": str(self.file), "sha256": "0" * 64})
        self.assertEqual(result["state"], "error")

    def test_file_rules_do_not_write(self):
        if os.name != "posix":
            self.skipTest("POSIX write guards")
        before = self.file.read_bytes()
        with patch("os.chmod", side_effect=AssertionError("chmod")), \
                patch("os.chown", side_effect=AssertionError("chown")), \
                patch("pathlib.Path.write_text", side_effect=AssertionError("write_text")), \
                patch("pathlib.Path.write_bytes", side_effect=AssertionError("write_bytes")), \
                patch("shutil.chown", side_effect=AssertionError("chown")):
            _evaluate([
                _rule("file_content", {"path": str(self.file), "text": "hello\nworld\n"}),
                _rule("file_absent", {"path": str(self.root / "absent")}),
                _rule("line_in_file", {"path": str(self.file), "line": "world"}),
            ])
        self.assertEqual(self.file.read_bytes(), before)


class BaselineCommandTests(unittest.TestCase):
    def test_sysctl_compliant_and_drift(self):
        with patch.object(baselines.ex, "_run", return_value="1"):
            good = _one("sysctl", {"key": "net.ipv4.ip_forward", "value": "1"})
            bad = _one("sysctl", {"key": "net.ipv4.ip_forward", "value": "0"})
        self.assertEqual(good["state"], "compliant")
        self.assertEqual(good["observed"]["value"], "1")
        self.assertEqual(bad["state"], "drift")

    def test_service_compliant_and_drift(self):
        answers = {"is-active": "active", "is-enabled": "enabled"}
        with patch.object(baselines.ex, "_systemctl_query",
                          side_effect=lambda verb, _name: answers[verb]):
            good = _one("service", {"name": "sshd", "state": "running",
                                    "enabled": True})
            bad = _one("service", {"name": "sshd", "state": "stopped",
                                   "enabled": True})
        self.assertEqual(good["state"], "compliant")
        self.assertEqual(good["observed"]["state"], "running")
        self.assertEqual(bad["state"], "drift")

    def test_a_sysctl_with_several_numbers(self):
        with patch.object(baselines.ex, "_run", return_value="4096\t87380\t6291456\n"):
            result = _one("sysctl", {"key": "net.ipv4.tcp_rmem", "value": "4096 87380 6291456"})
        self.assertEqual(result["state"], "compliant")

    def test_windows_and_macos_services(self):
        def answer(text):
            return patch.object(baselines, "_process", return_value=SimpleNamespace(
                returncode=0, stdout=text, stderr=""))
        want = {"name": "Spooler", "state": "running", "enabled": True}
        with answer('{"Status":"Running","StartType":"Automatic"}') as run:
            self.assertEqual(_one("service", want, platform="win32")["state"], "compliant")
        self.assertIn('Status="$($s.Status)"', run.call_args.args[0][-1])
        with answer('{"Status":"Stopped","StartType":"Disabled"}'):
            self.assertEqual(_one("service", want, platform="win32")["state"], "drift")
        with answer('{\n\t"Label" = "com.x";\n\t"PID" = 412;\n};\n'):
            self.assertEqual(_one("service", {**want, "name": "com.x"}, platform="darwin")["state"], "compliant")
        with answer('{\n\t"Label" = "com.x";\n\t"LastExitStatus" = 0;\n};\n'):
            self.assertEqual(_one("service", {**want, "name": "com.x"}, platform="darwin")["state"], "drift")

    def test_a_rule_never_becomes_an_option_of_a_command(self):
        with patch.object(baselines.ex, "_run") as run, patch.object(baselines, "_process") as process:
            for key in ("--system", "-w", "-p"):
                self.assertEqual(_one("sysctl", {"key": key, "value": "1"})["state"], "error")
            for name in ("bob/delete", "-x", "a'b", "a b"):
                self.assertEqual(_one("user_absent", {"name": name}, platform="win32")["state"], "error")
        run.assert_not_called()
        process.assert_not_called()

    def test_a_network_path_is_not_looked_at(self):
        with patch.object(baselines.os, "lstat", side_effect=AssertionError("looked")), \
                patch.object(baselines.ex, "_validate_path", side_effect=AssertionError("looked")):
            for path in ("//server/share/x", "\\\\server\\share\\x", "\\\\?\\UNC\\server\\share\\x"):
                result = _one("file_absent", {"path": path})
                self.assertEqual(result["state"], "error")
                self.assertNotIn("looked", result["observed"]["error"])
            # As Windows reads them, after its own tidying of the path.
            with patch.object(baselines.os, "path", ntpath):
                for path in ("/??/UNC/server/share/x", "\\??\\UNC\\server\\share\\x", "/./??/UNC/s/x",
                             "\\\\.\\pipe\\x", "/etc/hosts", "\\\\server\\share\\x"):
                    result = _one("file_absent", {"path": path}, platform="win32")
                    self.assertEqual(result["state"], "error", path)
                    self.assertNotIn("looked", result["observed"]["error"])

    def test_a_windows_account(self):
        def answer(text, code=0):
            return patch.object(baselines, "_process", return_value=SimpleNamespace(
                returncode=code, stdout=text, stderr="denied"))
        for text, code, state in (("1\n", 0, "compliant"), ("0\n", 0, "drift"), ("", 1, "error")):
            with answer(text, code):
                self.assertEqual(_one("user_present", {"name": "ops"}, platform="win32")["state"], state)

    def test_the_registrys_credentials_are_not_read(self):
        with patch.dict(sys.modules, {"winreg": _FakeWinreg()}):
            for path in ("SAM\\SAM", "\\security\\Policy"):
                result = _one("registry_value", {"hive": "HKLM", "path": path, "name": "V", "type": "REG_SZ",
                                                 "data": "x"}, platform="win32")
                self.assertEqual(result["state"], "error", path)
                self.assertNotIn("data", result["observed"])

    def test_package_present_and_min_version(self):
        with patch.object(baselines.ex, "detect_pkg_manager",
                          return_value=_FakePackageManager("1.2.3")):
            good = _one("package", {"name": "curl", "present": True,
                                    "min_version": "1.2"})
            bad = _one("package", {"name": "curl", "present": False})
            old = _one("package", {"name": "curl", "present": True,
                                   "min_version": "2.0"})
        self.assertEqual(good["state"], "compliant")
        self.assertEqual(good["observed"]["version"], "1.2.3")
        self.assertEqual(bad["state"], "drift")
        self.assertEqual(old["state"], "drift")

        with patch.object(baselines.ex, "detect_pkg_manager",
                          return_value=_FakePackageManager("")):
            absent = _one("package", {"name": "curl", "present": False})
            missing = _one("package", {"name": "curl", "present": True})
        self.assertEqual(absent["state"], "compliant")
        self.assertEqual(missing["state"], "drift")

    def test_user_present_and_absent(self):
        if baselines.pwd is None:
            self.skipTest("POSIX account database")
        with patch.object(baselines.pwd, "getpwnam", return_value=object()):
            present = _one("user_present", {"name": "alice"})
            absent_drift = _one("user_absent", {"name": "alice"})
        with patch.object(baselines.pwd, "getpwnam", side_effect=KeyError("alice")):
            absent = _one("user_absent", {"name": "alice"})
            present_drift = _one("user_present", {"name": "alice"})
        self.assertEqual(present["state"], "compliant")
        self.assertEqual(absent_drift["state"], "drift")
        self.assertEqual(absent["state"], "compliant")
        self.assertEqual(present_drift["state"], "drift")

    def test_firewall_enabled_compliant_and_drift(self):
        for enabled, expected in ((True, "compliant"), (False, "drift")):
            backend = SimpleNamespace(snapshot=lambda enabled=enabled: {
                "enabled": enabled, "tool": "ufw"})
            with patch.object(baselines.ex.firewall, "detect", return_value=backend):
                result = _one("firewall_enabled")
            self.assertEqual(result["state"], expected)
            self.assertEqual(result["observed"]["enabled"], enabled)

    def test_registry_value_compliant_and_drift(self):
        fake = _FakeWinreg()
        with patch.dict(sys.modules, {"winreg": fake}):
            good = _one("registry_value", {
                "hive": "HKLM", "path": "SOFTWARE\\Vigil", "name": "Mode",
                "type": "REG_SZ", "data": "expected"}, platform="win32")
            bad = _one("registry_value", {
                "hive": "HKLM", "path": "SOFTWARE\\Vigil", "name": "Mode",
                "type": "REG_SZ", "data": "other"}, platform="win32")
        self.assertEqual(good["state"], "compliant")
        self.assertEqual(good["observed"]["data"], "expected")
        self.assertEqual(bad["state"], "drift")
        self.assertTrue(fake.closed)

    def test_rules_for_other_os_are_not_applicable(self):
        registry = _one("registry_value", {"hive": "HKLM", "path": "x", "name": "y"})
        self.assertEqual(registry["state"], "n/a")
        targeted = _one("file_absent", {"path": "/does/not/matter"}, os="windows")
        self.assertEqual(targeted["state"], "n/a")
        sysctl = _one("sysctl", {"key": "kern.hostname", "value": "x"},
                      platform="win32")
        self.assertEqual(sysctl["state"], "n/a")

    def test_unknown_kind_is_an_error_result(self):
        results = _evaluate([_rule("not_a_real_kind"), _rule("file_absent",
                                                            {"path": "/missing"})])
        self.assertEqual(results[0]["state"], "error")
        self.assertIn("unknown", results[0]["observed"]["error"].lower())
        self.assertEqual(results[1]["state"], "compliant")


class BaselineRegistrationTests(unittest.TestCase):
    def test_action_feature_and_allowlist_registration(self):
        self.assertIs(executor._HANDLERS["baseline_check"], baselines._baseline_check)
        self.assertIn("baselines", features.FEATURES)
        self.assertIn("baseline_check", _ALL_ACTIONS)


if __name__ == "__main__":
    unittest.main()
