"""Backups of a machine's own folders and restoring them, on the agent's side."""

import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import tests._safety_net  # noqa: F401
from tests import test_volumes as volumes
from vigil_agent import features
from vigil_agent.actions import folders as actions
from vigil_agent.config import AgentConfig, load_config
from vigil_agent.volumes import archive, folders, jobs, worker

ID, OTHER = volumes.ID, volumes.OTHER


class RequestTests(unittest.TestCase):
    def config(self, **over):
        return AgentConfig(server_url="https://v", agent_token="t" * 64,
                           **{"mode": "full_control", **over})

    def test_only_the_hosts_own_file_allows_it_and_docker_is_not_needed(self):
        with mock.patch.object(features.engine_probe, "available", return_value=False):
            for action in ("folder_backup", "folder_restore"):
                allowed = {f"allow_{action}": True}
                self.assertFalse(self.config(allowlist={action}).task_allowed(action))
                self.assertFalse(self.config(**allowed, mode="monitor").task_allowed(action))
                self.assertNotIn(action, features.advertised(self.config()))
                self.assertIn(action, features.advertised(self.config(**allowed)))
        self.assertFalse(self.config(allow_folder_backup=True).task_allowed("folder_restore"))
        self.assertFalse(self.config(allow_volume_backup=True).task_allowed("folder_backup"))

    def test_only_a_plain_true_in_the_file_counts(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "agent.yml"
            for value, on in (("true", True), ('"true"', False), ("1", False)):
                path.write_text(f"server_url: https://v\nagent_token: {'t' * 64}\n"
                                f"mode: managed\ndata_dir: {folder}\n"
                                f"allow_folder_backup: {value}\nallow_folder_restore: {value}\n")
                config = load_config(path)
                self.assertIs(config.task_allowed("folder_backup"), on, value)
                self.assertIs(config.task_allowed("folder_restore"), on, value)

    @unittest.skipIf(sys.platform == "win32", "the paths are POSIX")
    def test_only_a_full_path_is_taken(self):
        good = {"id": ID, "path": "/srv/data", "key": "aaaa"}
        with mock.patch.object(worker, "submit") as submit:
            actions._folder_backup({"backups": [good]}, None)
            for path in ("", "srv", "/srv/../etc", "/a\0b", 7, "/" + "a" * 300):
                with self.assertRaises(ValueError, msg=path):
                    actions._folder_backup({"backups": [{**good, "path": path}]}, None)
            submit.assert_called_once()

    @unittest.skipIf(sys.platform == "win32", "the paths are POSIX")
    def test_a_restore_does_not_go_where_another_account_could_change_it(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(worker, "submit") as submit:
            os.chmod(folder, 0o777)
            with self.assertRaises(ValueError):
                actions._folder_restore({"id": ID, "path": "/srv/data", "key": "aaaa",
                                         "sha256": "a" * 64, "target": f"{folder}/back"},
                                        self.config(data_dir=Path("/var/lib/none")))
            submit.assert_not_called()


@unittest.skipUnless(sys.platform == "win32", "how Windows says where a file is")
class WindowsTests(unittest.TestCase):
    def test_files_are_read_from_where_they_are_and_not_through_a_junction(self):
        import _winapi
        with tempfile.TemporaryDirectory() as tmp:
            top, away = Path(tmp) / "data", Path(tmp) / "away"
            (top / "Sub").mkdir(parents=True)
            away.mkdir()
            (top / "Sub" / "file.txt").write_text("content")
            (away / "secret.txt").write_text("secret")
            _winapi.CreateJunction(str(away), str(top / "door"))
            with folders.FolderTar(str(top)) as tar:
                names = folders.tarfile.open(fileobj=tar, mode="r|").getnames()
                tar.finish()
            self.assertIn("./Sub/file.txt", names)
            self.assertFalse([name for name in names if "secret" in name], names)
            self.assertEqual(len(tar.missed), 1, tar.missed)
            with open(top / "door" / "secret.txt", "rb") as file:
                self.assertFalse(folders._is_the_file_at(file, str(top / "door" / "secret.txt")))


@unittest.skipIf(sys.platform == "win32", "links and modes are POSIX")
class JobTests(unittest.TestCase):
    """Whole runs, with the storage and the server of the volume tests."""

    server, put, get = (volumes.JobTests.server, volumes.JobTests.put, volumes.JobTests.get)
    look = volumes.JobTests.look

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(os.path.realpath(tmp.name))
        self.config = volumes.SimpleNamespace(server_url="https://v", data_dir=self.dir / "agent",
                                              config_path=self.dir / "agent.yml")
        box = volumes.SealedBox(volumes.load_or_create(
            self.config.data_dir).verify_key.to_curve25519_public_key())
        self.key = volumes.base64.b64encode(
            box.encrypt(volumes.base64.b64encode(volumes.KEY))).decode()
        self.stored, self.told, self.happened, self.refuse = b"", {}, [], False
        for patcher in (
                mock.patch.object(jobs.client, "_post", side_effect=self.server),
                mock.patch.object(archive.requests, "put", side_effect=self.put),
                mock.patch.object(archive.requests, "get", side_effect=self.get),
                mock.patch.object(jobs.time, "sleep"), mock.patch.object(archive.time, "sleep")):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.folder = self.dir / "data"
        (self.folder / "sub").mkdir(parents=True)
        (self.folder / "sub/file").write_text("content")
        (self.folder / "sub/file").chmod(0o640)
        (self.folder / ".hidden").write_text("dot")
        (self.folder / "link").symlink_to("/etc/hostname")
        (self.folder / "elsewhere").symlink_to("sub")
        os.link(self.folder / "sub/file", self.folder / "twin")
        (self.folder / "empty").mkdir()
        self.folder.chmod(0o750)
        self.target = str(self.dir / "data-restore-1")

    def back_up(self, path=None):
        folders.back_up(self.config, {"backups": [
            {"id": ID, "path": str(path or self.folder), "key": self.key}]})
        return self.told.get(ID)

    def restore(self, **over):
        folders.restore(self.config, {"id": OTHER, "path": str(self.folder), "key": self.key,
                                      "target": self.target, "sha256": self.told[ID]["sha256"],
                                      **over})
        return self.told.get(OTHER)

    def test_what_goes_out_comes_back(self):
        done = self.back_up()
        self.assertEqual(set(done), {"size", "sha256", "etags"})
        self.assertNotIn(b"sub/file", self.stored)
        self.assertEqual(self.restore(), {"volume": self.target})
        target = Path(self.target)
        self.assertEqual(self.look(target), self.look(self.folder))
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o750)
        self.assertEqual((target / "twin").stat().st_ino, (target / "sub/file").stat().st_ino)
        self.assertFalse((self.config.data_dir / jobs.JOURNAL).exists())

    def test_the_agents_own_folder_and_key_are_left_out(self):
        self.back_up(self.dir)
        self.restore()
        self.assertTrue((Path(self.target) / "data/sub/file").exists())
        self.assertFalse((Path(self.target) / "agent").exists())
        self.assertIn("cannot be backed up", self.back_up(self.config.data_dir)["error"])

    def test_what_would_let_someone_pass_for_this_agent_is_left_out_by_any_name(self):
        (self.config.data_dir / "deeper").mkdir()
        self.config.config_path.write_text("agent_token: x")
        os.link(self.config.config_path, self.folder / "same file")
        self.back_up(self.dir)
        self.restore()
        self.assertFalse((Path(self.target) / "agent.yml").exists())
        self.assertFalse((Path(self.target) / "data/same file").exists())
        for inside in (self.config.data_dir / "deeper", "/proc/self"):
            self.assertIn("cannot be backed up", self.back_up(inside)["error"], inside)

    def test_a_folder_that_was_a_link_when_it_was_read_has_nothing_below_it(self):
        real, sub, away = folders.FolderTar._add, self.folder / "sub", self.dir / "away"

        def swapping(tar_, tar, path, handle):
            if path != str(sub):
                return real(tar_, tar, path, handle)
            sub.rename(away)
            sub.symlink_to("/etc")
            went_in = real(tar_, tar, path, handle)
            sub.unlink()
            away.rename(sub)
            return went_in
        with mock.patch.object(folders.FolderTar, "_add", swapping):
            self.back_up()
        self.assertEqual(self.restore(), {"volume": self.target})
        self.assertEqual(os.readlink(Path(self.target) / "sub"), "/etc")

    def test_a_folder_that_changes_places_is_not_read_in_place_of_the_listed_one(self):
        secret, sub, away = self.config.data_dir / "file", self.folder / "sub", self.dir / "away"
        secret.write_text("the key")
        real = folders.FolderTar._add

        def swapping(tar_, tar, path, handle):
            if path != str(sub / "file"):
                return real(tar_, tar, path, handle)
            sub.rename(away)
            sub.symlink_to(self.config.data_dir)
            try:
                return real(tar_, tar, path, handle)
            finally:
                sub.unlink()
                away.rename(sub)
        (self.folder / "twin").unlink()
        with mock.patch.object(folders.FolderTar, "_add", swapping):
            self.back_up()
        self.assertEqual(self.restore(), {"volume": self.target})
        self.assertEqual((Path(self.target) / "sub/file").read_text(), "content")

    def test_without_folder_handles_it_works_the_same(self):
        real = folders.FolderTar._walk

        def as_on_windows(tar_):
            with mock.patch.object(folders, "hasattr", lambda *a: False, create=True):
                yield from real(tar_)
        with mock.patch.object(folders.FolderTar, "_walk", as_on_windows):
            self.back_up()
        self.restore()
        self.assertEqual(self.look(Path(self.target)), self.look(self.folder))

    def test_a_windows_junction_is_named_and_not_followed(self):
        self.assertTrue(folders._is_junction(volumes.SimpleNamespace(st_reparse_tag=0xA0000003)))
        self.assertFalse(folders._is_junction(os.lstat(self.folder / "link")))
        sub = os.lstat(self.folder / "sub")
        with mock.patch.object(folders, "_is_junction", lambda found: found.st_ino == sub.st_ino):
            self.assertIn("a junction is not kept", self.back_up()["warning"])
        self.restore()
        self.assertFalse((Path(self.target) / "sub").exists())

    def test_nothing_is_written_through_a_link_in_the_backup(self):
        outside = self.dir / "outside"
        outside.mkdir()

        def member(name, kind=folders.tarfile.REGTYPE, to=""):
            info = folders.tarfile.TarInfo(name)
            info.type, info.linkname = kind, to
            return info
        link = member("./a", folders.tarfile.SYMTYPE, str(outside))
        for bad in (member("./a/file"), member("a//b/file"),
                    member("./b", folders.tarfile.LNKTYPE, "a/file"),
                    member("./b", folders.tarfile.LNKTYPE, "./a"),
                    member("./a"), member("a", folders.tarfile.DIRTYPE)):
            with self.assertRaisesRegex(RuntimeError, "link"):
                list(folders._inside([link, bad]))
        with mock.patch.object(folders.sys, "platform", "win32"):
            for bad in ("./A/file", "./a./file", "./a /file", ".\\a\\file", "./x:y"):
                with self.assertRaises(RuntimeError, msg=bad):
                    list(folders._inside([link, member(bad)]))
        order = [m.name for m in folders._inside([link, member("./ab/file"), member("./z")])]
        self.assertEqual(order, ["./ab/file", "./z", "./a"], "links are made last")

    def test_no_such_folder_is_an_error_and_not_an_empty_backup(self):
        self.assertIn("there is no folder", self.back_up(self.dir / "nothing")["error"])
        self.assertEqual(self.stored, b"")

    def test_a_file_that_cannot_be_read_is_named(self):
        real = os.open

        def refusing(path, *args, **kw):
            if str(path) == "file":
                raise PermissionError(13, "Permission denied", str(path))
            return real(path, *args, **kw)
        with mock.patch.object(folders.os, "open", side_effect=refusing):
            done = self.back_up()
        self.assertIn("sub/file: Permission denied", done["warning"])
        self.restore()
        # Its twin was read, and is a whole file, not a link to one that is missing.
        self.assertEqual((Path(self.target) / "twin").read_text(), "content")

    def test_a_file_that_shrinks_does_not_damage_the_ones_after_it(self):
        steady = folders._Steady(volumes._bytes_file(b"abc"), 5)
        self.assertEqual(steady.read(10), b"abc\0\0")
        self.assertIn("shorter", steady.problem)

    def test_a_tar_that_fails_is_not_a_backup(self):
        with mock.patch.object(folders.os, "fwalk", side_effect=RuntimeError("disk")):
            self.assertIn("disk", self.back_up()["error"])

    def test_nothing_is_ever_restored_over(self):
        self.back_up()
        os.mkdir(self.target)
        self.assertIn("already", self.restore()["error"])
        self.assertTrue(os.path.isdir(self.target))
        self.assertIn("there is no folder",
                      self.restore(target=str(self.dir / "no/such"))["error"])

    def test_a_backup_that_is_not_right_leaves_nothing_behind(self):
        self.back_up()
        whole = self.stored
        for stored, sha in ((whole[:-20], None), (whole, "0" * 64)):
            self.stored = stored
            over = {"sha256": sha} if sha else {}
            self.assertIn("error", self.restore(**over))
            self.assertFalse(os.path.lexists(self.target))

    def test_a_member_that_points_outside_is_refused(self):
        import tarfile
        for name, linkname in (("../x", ""), ("/x", ""), ("x", "../../y")):
            member = tarfile.TarInfo(name)
            if linkname:
                member.type, member.linkname = tarfile.LNKTYPE, linkname
            with self.assertRaises(RuntimeError, msg=name):
                list(folders._inside([member]))

    def test_only_root_can_enter_it_until_it_is_complete(self):
        self.back_up()
        seen = []
        real = folders._inside

        def looking(tar):
            for member in real(tar):
                seen.append(stat.S_IMODE(os.stat(self.target).st_mode))
                yield member
        with mock.patch.object(folders, "_inside", side_effect=looking):
            self.restore()
        self.assertEqual(set(seen), {0o700})

    def test_a_restore_cut_off_is_removed_at_the_next_start(self):
        os.mkdir(self.target)
        jobs.journal(self.config, restore=OTHER, folder=self.target)
        with mock.patch.object(jobs.engine, "start", return_value=""):
            jobs.put_right(self.config)
        self.assertFalse(os.path.exists(self.target))
        self.assertIn("agent stopped", self.told[OTHER]["error"])
        shutil.rmtree(self.target, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
