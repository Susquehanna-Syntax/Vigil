"""The file actions refuse symlinked or non-root-writable paths.

write_file, create_directory, delete_path, copy_file, move_file and
set_permissions run as root. ``_validate_path`` resolves a path before it
checks it, which is too late for an operation that follows the resolved result:
whoever can write a directory above the target can replace one of its
components with a symlink after the check, and root would follow it into
whatever that link points at. So those six actions use ``_validate_mutation_path``
and, on POSIX, operate through descriptors opened with O_NOFOLLOW.

The tests build their own tree under a temporary directory and point
executor._PARENT_CHECK_FROM at it: the temporary directory itself is 0700 and
belongs to the test user, which counts as a trusted uid here (in production the
agent runs as root, so its own uid *is* root's).
"""

import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vigil_agent import config as agent_config
from vigil_agent import executor
from vigil_agent.config import AgentConfig, load_config

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own


def _config(**kw) -> AgentConfig:
    base = {"server_url": "https://vigil.example.com", "agent_token": "t",
            "mode": "full_control", "data_dir": Path("/nonexistent-vigil-data")}
    base.update(kw)
    return AgentConfig(**base)


class FileActionPathTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(_rmtree, self.base)
        self._patcher = patch.object(executor, "_PARENT_CHECK_FROM", str(self.base))
        self._patcher.start()
        self.addCleanup(self._patcher.stop)

        # A directory only its owner can touch, with a file in it that the
        # task has no business reaching.
        self.protected = self.base / "protected"
        self.protected.mkdir()
        os.chmod(self.protected, 0o755)
        self.secret = self.protected / "secret"
        self.secret.write_text("original")
        os.chmod(self.secret, 0o600)

        # A directory anyone can write: whoever owns it decides what the paths
        # below it turn out to be.
        self.shared = self.base / "shared"
        self.shared.mkdir()
        os.chmod(self.shared, 0o777)

        self.ok = self.base / "ok"
        self.ok.mkdir()
        os.chmod(self.ok, 0o755)

    # ── symbolic links ───────────────────────────────────────────────────────

    def test_chmod_through_a_symlink_is_refused(self):
        link = self.base / "link"
        link.symlink_to(self.secret)
        with self.assertRaises(ValueError) as ctx:
            executor._set_permissions({"path": str(link), "mode": "0666"}, _config())
        self.assertIn("symbolic link", str(ctx.exception))
        self.assertEqual(stat.S_IMODE(os.lstat(self.secret).st_mode), 0o600)

    def test_write_through_a_symlink_is_refused(self):
        link = self.base / "link"
        link.symlink_to(self.secret)
        with self.assertRaises(ValueError):
            executor._write_file({"path": str(link), "content": "clobbered"}, _config())
        self.assertEqual(self.secret.read_text(), "original")

    def test_symlinked_parent_is_refused(self):
        dirlink = self.base / "dirlink"
        dirlink.symlink_to(self.protected)
        with self.assertRaises(ValueError):
            executor._write_file({"path": str(dirlink / "new"), "content": "x"}, _config())
        self.assertFalse((self.protected / "new").exists())

    def test_a_link_only_root_could_have_made_is_followed(self):
        link = next((p for p in ("/etc", "/lib", "/bin") if os.path.islink(p)), None)
        if link is None or os.lstat("/").st_mode & 0o022:
            self.skipTest("this system ships no such link")
        real = os.path.realpath(link)
        self._patcher.stop()
        try:
            got = executor._validate_mutation_path(f"{link}/vigil-test-missing")
        finally:
            self._patcher.start()
        self.assertEqual(str(got), f"{real}/vigil-test-missing")
        # The link itself is still not a target.
        with self.assertRaises(ValueError):
            executor._validate_mutation_path(link)

    def test_a_case_difference_is_not_a_link(self):
        # What Windows does with a path typed in another case.
        target = self.ok / "File.txt"
        with patch.object(executor.os.path, "normcase", str.lower), \
                patch.object(executor.os.path, "realpath", lambda p: str(p).upper()):
            got = executor._validate_mutation_path(str(target), allow_user_dirs=True)
        self.assertEqual(got, target)

    def test_recursive_delete_through_a_symlink_is_refused(self):
        dirlink = self.base / "dirlink"
        dirlink.symlink_to(self.protected)
        with self.assertRaises(ValueError):
            executor._delete_path({"path": str(dirlink), "recursive": True}, _config())
        self.assertTrue(self.protected.is_dir())
        self.assertEqual(self.secret.read_text(), "original")

    def test_copy_destination_symlink_is_refused(self):
        link = self.base / "link"
        link.symlink_to(self.secret)
        src = self.ok / "src.txt"
        src.write_text("payload")
        with self.assertRaises(ValueError):
            executor._copy_file({"src": str(src), "dest": str(link)}, _config())
        self.assertEqual(self.secret.read_text(), "original")

    def test_move_source_symlink_is_refused(self):
        link = self.base / "link"
        link.symlink_to(self.secret)
        with self.assertRaises(ValueError):
            executor._move_file({"src": str(link), "dest": str(self.ok / "gone.txt")}, _config())
        self.assertTrue(self.secret.exists())
        self.assertFalse((self.ok / "gone.txt").exists())

    def test_copytree_keeps_inner_links_as_links(self):
        src = self.ok / "tree"
        (src / "sub").mkdir(parents=True)
        (src / "sub" / "file.txt").write_text("contents")
        (src / "sub" / "inner").symlink_to(self.secret)
        dest = self.ok / "copy"

        executor._copy_file({"src": str(src), "dest": str(dest)}, _config())

        copied = dest / "sub" / "inner"
        self.assertTrue(copied.is_symlink(), "the link was followed and its target copied")
        self.assertEqual(os.readlink(copied), str(self.secret))
        self.assertEqual((dest / "sub" / "file.txt").read_text(), "contents")

    # ── directories a non-root user can change ───────────────────────────────

    def test_paths_inside_a_world_writable_dir_are_refused(self):
        config = _config()
        target = self.shared / "payload.txt"
        target.write_text("here already")
        cases = [
            ("write", lambda: executor._write_file({"path": str(self.shared / "new.txt"),
                                                    "content": "x"}, config)),
            ("chmod", lambda: executor._set_permissions({"path": str(target),
                                                         "mode": "0600"}, config)),
            ("delete", lambda: executor._delete_path({"path": str(target)}, config)),
        ]
        for what, call in cases:
            with self.subTest(what=what):
                with self.assertRaises(ValueError) as ctx:
                    call()
                self.assertIn("a non-root user can change", str(ctx.exception))
        self.assertEqual(target.read_text(), "here already")

    def test_user_dirs_opt_out_skips_only_the_parent_rule(self):
        config = _config(file_actions_allow_user_dirs=True)
        out = executor._write_file({"path": str(self.shared / "new.txt"), "content": "x"}, config)
        self.assertEqual(Path(out.data["path"]).read_text(), "x")

        link = self.base / "link"
        link.symlink_to(self.secret)
        with self.assertRaises(ValueError) as ctx:
            executor._write_file({"path": str(link), "content": "clobbered"}, config)
        self.assertIn("symbolic link", str(ctx.exception))
        self.assertEqual(self.secret.read_text(), "original")

    # ── everything else still works ──────────────────────────────────────────

    def test_normal_paths_still_work(self):
        config = _config()
        f = self.ok / "a.txt"
        out = executor._write_file({"path": str(f), "content": "hello"}, config)
        self.assertEqual(out.data, {"path": str(f), "bytes": 5})
        self.assertEqual(f.read_text(), "hello")

        d = self.ok / "dir"
        self.assertEqual(executor._create_directory({"path": str(d), "mode": "0750"}, config).data,
                         {"path": str(d)})
        self.assertEqual(stat.S_IMODE(os.lstat(d).st_mode), 0o750)

        mode_and_owner = self.ok / "b.txt"
        mode_and_owner.write_text("b")
        os.chmod(mode_and_owner, 0o644)
        executor._set_permissions({"path": str(mode_and_owner), "mode": "0600"}, config)
        self.assertEqual(stat.S_IMODE(os.lstat(mode_and_owner).st_mode), 0o600)

        copied = self.ok / "c.txt"
        self.assertEqual(executor._copy_file({"src": str(f), "dest": str(copied)}, config).data,
                         {"src": str(f), "dest": str(copied)})
        moved = self.ok / "d.txt"
        self.assertEqual(executor._move_file({"src": str(copied), "dest": str(moved)}, config).data,
                         {"src": str(copied), "dest": str(moved)})
        self.assertEqual(moved.read_text(), "hello")

        self.assertEqual(executor._delete_path({"path": str(moved)}, config).data,
                         {"path": str(moved), "recursive": False})
        self.assertFalse(moved.exists())
        self.assertEqual(executor._delete_path({"path": str(d), "recursive": True}, config).data,
                         {"path": str(d), "recursive": True})
        self.assertFalse(d.exists())

    def test_write_creates_the_parent_directories_it_was_checked_for(self):
        deep = self.ok / "a" / "b" / "c.txt"
        executor._write_file({"path": str(deep), "content": "x"}, _config())
        self.assertEqual(deep.read_text(), "x")

    def test_a_missing_directory_above_the_target_ends_the_walk(self):
        # base/unmade does not exist yet, so nothing there is already somebody
        # else's to change; the walk stops and root creates it on the way down.
        unmade = self.base / "unmade"
        out = executor._write_file({"path": str(unmade / "f.txt"), "content": "x"}, _config())
        self.assertEqual(Path(out.data["path"]).read_text(), "x")

    # ── the rest of the surface is untouched ─────────────────────────────────

    def test_other_actions_still_use_the_lenient_check(self):
        link = self.base / "link"
        link.symlink_to(self.secret)
        self.assertEqual(executor._validate_path(str(link)), self.secret.resolve())


class ConfigFlagTests(unittest.TestCase):
    def _load(self, body: str):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.yml"
            # A token here keeps the loader from writing one back to the file
            # while its warning is being observed.
            path.write_text("server_url: https://vigil.example.com\n"
                            "agent_token: " + "t" * 40 + "\n" + body)
            os.chmod(path, 0o600)
            with patch.object(agent_config.logger, "warning") as warn:
                cfg = load_config(path)
        return cfg, warn

    def test_opt_out_must_be_a_real_true(self):
        quoted, warn = self._load('file_actions_allow_user_dirs: "true"\n')
        self.assertFalse(quoted.file_actions_allow_user_dirs)
        self.assertTrue(warn.called)

        real, warn = self._load("file_actions_allow_user_dirs: true\n")
        self.assertTrue(real.file_actions_allow_user_dirs)
        self.assertFalse(warn.called)

        absent, warn = self._load("")
        self.assertFalse(absent.file_actions_allow_user_dirs)
        self.assertFalse(warn.called)


def _rmtree(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
