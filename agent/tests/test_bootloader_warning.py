"""72.2 (issue #72): startup warning for a one-file build that unpacked to a
folder it cannot write or execute from (/tmp mounted noexec is the usual
cause). The agent must warn once, never error: monitoring still works."""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vigil_agent import procenv


class BundleDirProblemTests(unittest.TestCase):
    def _frozen_at(self, path):
        return (patch.object(sys, "frozen", True, create=True),
                patch.object(sys, "_MEIPASS", str(path), create=True))

    def test_not_frozen_has_no_problem(self):
        self.assertEqual(procenv.bundle_dir_problem(), "")

    def test_a_usable_unpack_dir_has_no_problem(self):
        with tempfile.TemporaryDirectory() as tmp:
            guards = self._frozen_at(tmp)
            with guards[0], guards[1]:
                self.assertEqual(procenv.bundle_dir_problem(), "")

    def test_a_missing_unpack_dir_has_no_problem_to_name(self):
        guards = self._frozen_at("/nonexistent/_MEIgone")
        with guards[0], guards[1]:
            self.assertEqual(procenv.bundle_dir_problem(), "")

    def test_a_folder_without_write_access_is_reported(self):
        guards = self._frozen_at("/tmp/_MEIabc")
        with guards[0], guards[1], \
                patch.object(procenv.os.path, "isdir", return_value=True), \
                patch.object(procenv.os, "access", return_value=False):
            problem = procenv.bundle_dir_problem()
        self.assertIn("not writable", problem)
        self.assertIn("not executable", problem)

    def test_a_noexec_folder_is_reported(self):
        guards = self._frozen_at("/tmp/_MEIabc")
        with guards[0], guards[1], \
                patch.object(procenv.os.path, "isdir", return_value=True), \
                patch.object(procenv.os, "access",
                             side_effect=lambda p, mode: mode != os.X_OK):
            problem = procenv.bundle_dir_problem()
        self.assertIn("not executable", problem)
        self.assertNotIn("not writable", problem)

    @unittest.skipIf(os.geteuid() == 0, "root ignores the execute bit")
    def test_a_real_noexec_folder_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o600)  # writable, not executable: noexec /tmp
            guards = self._frozen_at(tmp)
            with guards[0], guards[1]:
                problem = procenv.bundle_dir_problem()
            os.chmod(tmp, 0o700)  # let the tempdir clean up
        self.assertIn("not executable", problem)
        self.assertNotIn("not writable", problem)


class NoexecMountTests(unittest.TestCase):
    """The folder's execute bit says nothing about a noexec mount, and root
    ignores the bit: the check has to read the mount flags."""

    def _problem_with_flags(self, flags):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(sys, "frozen", True, create=True), \
                patch.object(sys, "_MEIPASS", tmp, create=True), \
                patch.object(procenv.os, "statvfs",
                             return_value=MagicMock(f_flag=flags)):
            return procenv.bundle_dir_problem()

    @unittest.skipUnless(hasattr(os, "ST_NOEXEC"), "no ST_NOEXEC on this platform")
    def test_a_noexec_mount_is_reported_even_with_the_execute_bit_set(self):
        self.assertEqual(self._problem_with_flags(os.ST_NOEXEC), "not executable")

    def test_an_exec_mount_is_fine(self):
        self.assertEqual(self._problem_with_flags(0), "")


class StartupWarningTests(unittest.TestCase):
    def _warn(self, problem, log):
        from vigil_agent.__main__ import _warn_on_bootloader_dir
        with patch("vigil_agent.__main__.procenv.bundle_dir",
                   return_value="/tmp/_MEIabc"), \
                patch("vigil_agent.__main__.procenv.bundle_dir_problem",
                      return_value=problem), \
                patch("vigil_agent.__main__.logger", log):
            _warn_on_bootloader_dir()

    def test_a_bad_unpack_dir_warns(self):
        log = MagicMock()
        self._warn("not executable", log)
        self.assertTrue(log.warning.called)
        self.assertFalse(log.error.called, "the agent must not error out over this")
        said = " ".join(str(a) for a in log.warning.call_args.args)
        self.assertIn("/tmp/_MEIabc", said)
        self.assertIn("not executable", said)

    def test_a_usable_unpack_dir_is_silent(self):
        log = MagicMock()
        self._warn("", log)
        self.assertFalse(log.warning.called)
        self.assertFalse(log.error.called)


if __name__ == "__main__":
    unittest.main()
