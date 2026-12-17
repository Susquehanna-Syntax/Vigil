"""Regression tests for issue #92: the file actions must not land on the
agent's own config file or its scripts directory.

agent.yml decides which actions the server may send, and a script in
scripts_dir runs once its hash is approved — so a write, a copy destination
or a move that lands on either one chooses the permissions of every later
task. Both are refused here the way data_dir already was.
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vigil_agent import executor
from vigil_agent.config import AgentConfig


def _config(tmp: Path, **kw):
    """A config whose data_dir is elsewhere, so the two protected locations
    under test stand on their own."""
    base = {"server_url": "https://vigil.example.com", "agent_token": "t",
            "mode": "full_control", "data_dir": tmp.parent / "elsewhere-data",
            "scripts_dir": tmp / "scripts", "config_path": tmp / "agent.yml"}
    base.update(kw)
    (tmp / "scripts").mkdir(mode=0o755, exist_ok=True)
    if not (tmp / "agent.yml").exists():
        (tmp / "agent.yml").write_text("mode: full_control\n")
    return AgentConfig(**base)


def _private_base(test: unittest.TestCase) -> Path:
    """A folder only this user can change. The file actions also refuse anything
    under a shared folder such as /tmp, and that check must not answer first."""
    tmp = tempfile.TemporaryDirectory()
    test.addCleanup(tmp.cleanup)
    root = Path(tmp.name).resolve()
    checked = patch.object(executor, "_PARENT_CHECK_FROM", str(root))
    checked.start()
    test.addCleanup(checked.stop)
    base = root / "host"
    base.mkdir(mode=0o755)
    return base


class ConfigFileTests(unittest.TestCase):
    def setUp(self):
        self.base = _private_base(self)
        self.config = _config(self.base)
        self.cfg = self.base / "agent.yml"

    def _refused(self, handler, params):
        with self.assertRaises(ValueError) as caught:
            handler(params, self.config)
        self.assertIn("configuration file", str(caught.exception))

    def test_write_file_refuses_the_config(self):
        self._refused(executor._write_file,
                      {"path": str(self.cfg), "content": "mode: full_control\n"})
        self.assertEqual(self.cfg.read_text(), "mode: full_control\n")

    def test_copy_destination_in_the_config_refused(self):
        source = self.base / "policy.yml"
        source.write_text("mode: audit_only\n")
        self._refused(executor._copy_file,
                      {"src": str(source), "dest": str(self.cfg)})
        self.assertEqual(self.cfg.read_text(), "mode: full_control\n")

    def test_move_onto_the_config_refused_from_both_ends(self):
        elsewhere = self.base / "staged.yml"
        elsewhere.write_text("mode: audit_only\n")
        self._refused(executor._move_file,
                      {"src": str(elsewhere), "dest": str(self.cfg)})
        self._refused(executor._move_file,
                      {"src": str(self.cfg), "dest": str(elsewhere)})
        self.assertTrue(self.cfg.is_file())

    def test_config_reached_through_a_symlink_is_refused(self):
        link = self.base / "current.yml"
        link.symlink_to(self.cfg)
        with self.assertRaises(ValueError):
            executor._write_file({"path": str(link), "content": "x"}, self.config)
        self.assertEqual(self.cfg.read_text(), "mode: full_control\n")

    def test_relative_path_naming_the_config_is_refused(self):
        cwd = os.getcwd()
        os.chdir(self.base)
        self.addCleanup(os.chdir, cwd)
        self._refused(executor._write_file, {"path": "agent.yml", "content": "x"})

    def test_sibling_of_the_config_name_still_writable(self):
        # resolve() matching rather than a prefix match on the name.
        near = Path(str(self.cfg) + ".bak")
        out = executor._write_file({"path": str(near), "content": "backup"}, self.config)
        self.assertEqual(out.data["bytes"], 6)

    def test_config_without_a_path_is_unaffected(self):
        config = _config(self.base, config_path=None)
        out = executor._write_file({"path": str(self.cfg), "content": "x"}, config)
        self.assertEqual(out.data["bytes"], 1)


class ScriptsDirTests(unittest.TestCase):
    def setUp(self):
        self.base = _private_base(self)
        self.config = _config(self.base)
        self.scripts = self.base / "scripts"

    def _refused(self, handler, params):
        with self.assertRaises(ValueError) as caught:
            handler(params, self.config)
        self.assertIn("scripts directory", str(caught.exception))

    def test_new_script_is_refused(self):
        self._refused(executor._write_file,
                      {"path": str(self.scripts / "drop.sh"), "content": "#!/bin/sh\n"})

    def test_existing_script_is_refused(self):
        script = self.scripts / "approved.sh"
        script.write_text("#!/bin/sh\necho approved\n")
        self._refused(executor._write_file, {"path": str(script), "content": "#!/bin/sh\n"})

    def test_scripts_dir_itself_is_refused(self):
        self._refused(executor._write_file,
                      {"path": str(self.scripts), "content": "x"})

    def test_copy_destination_in_scripts_dir_refused(self):
        source = self.base / "payload.sh"
        source.write_text("#!/bin/sh\n")
        self._refused(executor._copy_file,
                      {"src": str(source), "dest": str(self.scripts / "payload.sh")})

    def test_a_missing_scripts_dir_still_protects_its_name(self):
        # Path.resolve() on a path that does not exist yet stops at the
        # nearest existing ancestor, so a config pointing scripts_dir at a
        # directory nobody created must not make every sibling writable.
        missing = _config(self.base, scripts_dir=self.base / "not-created")
        with self.assertRaises(ValueError) as caught:
            executor._write_file(
                {"path": str(self.base / "not-created" / "x.sh"), "content": "#!/bin/sh\n"},
                missing)
        self.assertIn("scripts directory", str(caught.exception))

    def test_move_into_scripts_dir_refused_from_both_ends(self):
        dropped = self.base / "drop.sh"
        dropped.write_text("#!/bin/sh\n")
        self._refused(executor._move_file,
                      {"src": str(dropped), "dest": str(self.scripts / "drop.sh")})
        self._refused(executor._move_file,
                      {"src": str(self.scripts / "drop.sh"), "dest": str(dropped)})
        self.assertTrue(dropped.is_file())

    def test_script_in_a_sibling_directory_is_writable(self):
        near = Path(str(self.scripts) + "es")
        out = executor._write_file({"path": str(near / "notes.txt"), "content": "ok"},
                                   self.config)
        self.assertEqual(out.data["bytes"], 2)


class PathParameterTests(unittest.TestCase):
    def setUp(self):
        self.base = _private_base(self)
        self.config = _config(self.base)

    def test_blank_path_is_refused_instead_of_resolving_to_a_directory(self):
        for params in ({"content": "x"}, {"path": "   ", "content": "x"}):
            with self.subTest(params=params), self.assertRaises(ValueError) as caught:
                executor._write_file(params, self.config)
            self.assertIn("required", str(caught.exception))

    def test_blank_copy_or_move_destination_is_refused(self):
        source = self.base / "source.txt"
        source.write_text("content")
        for handler in (executor._copy_file, executor._move_file):
            params = {"src": str(source), "dest": ""}
            with self.subTest(handler=handler.__name__), \
                    self.assertRaises(ValueError) as caught:
                handler(params, self.config)
            self.assertIn("required", str(caught.exception))
        self.assertTrue(source.is_file())

    def test_data_dir_itself_is_still_refused(self):
        data = self.base.parent / "elsewhere-data"
        with self.assertRaises(ValueError) as caught:
            executor._write_file({"path": str(data), "content": "x"}, self.config)
        self.assertIn("data directory", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
