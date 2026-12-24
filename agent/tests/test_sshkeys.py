"""ssh_keys_apply on a real folder: what is kept, and what it refuses to follow."""

import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import tests._safety_net  # noqa: F401
from vigil_agent.config import AgentConfig
from vigil_agent.executor import execute_action

from vigil_agent.actions import sshkeys  # isort: skip  (executor first: it imports this one)

A, B = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
KEY1 = "ssh-ed25519 " + "A" * 68 + " sam@laptop"
KEY2 = "ssh-ed25519 " + "B" * 68
OWN = 'command="backup" ssh-rsa ' + "C" * 60 + " mine"


@unittest.skipIf(os.name == "nt", "POSIX only")
class SshKeysTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name) / "home"
        self.home.mkdir(mode=0o755)
        self.ssh, self.file = self.home / ".ssh", self.home / ".ssh" / "authorized_keys"
        self.user = SimpleNamespace(pw_name="sam", pw_uid=os.getuid(), pw_gid=os.getgid(), pw_dir=str(self.home))

    def apply(self, keys=(KEY1,), set_id=A, user="sam", conf=None, **params):
        def lookup(name):
            if name != "sam":
                raise KeyError(name)
            return self.user
        conf = conf or AgentConfig(server_url="https://v.test", agent_token="t", mode="managed",
                                   allowlist={"ssh_keys_apply"})
        with patch("pwd.getpwnam", lookup):
            return execute_action("ssh_keys_apply",
                                  {"user": user, "set_id": set_id, "keys": list(keys), **params}, conf)

    def write(self, text):
        self.ssh.mkdir(mode=0o700, exist_ok=True)
        self.file.write_bytes(text if isinstance(text, bytes) else text.encode())
        self.file.chmod(0o600)

    def block(self, set_id, *keys):
        return "\n".join([f"# BEGIN VIGIL MANAGED ({set_id})", *keys, "# END VIGIL MANAGED"]) + "\n"

    def test_a_user_without_the_file_gets_one(self):
        self.assertTrue(self.apply().data["changed"])
        self.assertEqual(self.file.read_text(), self.block(A, KEY1))
        self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.ssh.stat().st_mode), 0o700)
        before = self.file.stat().st_ino
        self.assertFalse(self.apply().data["changed"])
        self.assertEqual(self.file.stat().st_ino, before, "not written again")
        self.assertEqual(os.listdir(self.ssh), ["authorized_keys"])

    def test_the_users_own_lines_stay(self):
        self.write(OWN + "\n\n# note caf\xe9\n".encode("latin-1").decode("latin-1") + self.block(B, KEY2))
        mine = self.file.read_text().split("# BEGIN")[0]
        self.apply()
        self.apply([KEY2])
        self.assertEqual(self.file.read_text(), mine + self.block(B, KEY2) + self.block(A, KEY2))
        self.apply([])
        self.assertEqual(self.file.read_text(), mine + self.block(B, KEY2))

    def test_bytes_that_are_not_text_survive(self):
        self.write(b"# caf\xe9\n")
        self.apply()
        self.assertTrue(self.file.read_bytes().startswith(b"# caf\xe9\n"))

    def test_exclusive_keeps_only_what_vigil_manages(self):
        self.write(OWN + "\n" + self.block(B, KEY2))
        self.apply(exclusive=True)
        self.assertEqual(self.file.read_text(), self.block(B, KEY2) + self.block(A, KEY1))
        with self.assertRaises(ValueError):
            self.apply([], exclusive=True)

    def test_a_marker_without_a_partner_hides_no_key(self):
        self.write(f"# BEGIN VIGIL MANAGED ({A})\n{OWN}\n" + self.block(B, KEY2) + "# END VIGIL MANAGED\n")
        self.apply()
        self.assertEqual(self.file.read_text(), OWN + "\n" + self.block(B, KEY2) + self.block(A, KEY1))

    def test_removing_makes_nothing(self):
        self.assertFalse(self.apply([]).data["changed"])
        self.assertFalse(self.ssh.exists())
        self.assertFalse(self.apply([], user="gone").data["changed"])
        with self.assertRaises(ValueError):
            self.apply(user="gone")

    def test_links_are_not_followed(self):
        target = self.home.parent / "shadow"
        target.write_text("root secret\n")
        target.chmod(0o600)     # nothing about the file itself is a reason to refuse
        elsewhere = self.home.parent / "elsewhere"
        elsewhere.mkdir()

        self.ssh.mkdir(mode=0o700)
        self.file.symlink_to(target)
        self.assertRaises(RuntimeError, self.apply)
        self.file.unlink()
        os.link(target, self.file)
        self.assertRaises(RuntimeError, self.apply)
        self.file.unlink()
        os.mkfifo(self.file, 0o600)
        self.assertRaises(RuntimeError, self.apply)
        self.file.unlink()
        self.ssh.rmdir()
        self.ssh.symlink_to(elsewhere)
        self.assertRaises(RuntimeError, self.apply)
        self.ssh.unlink()
        self.user.pw_dir = str(self.home.parent / "link")
        os.symlink(self.home, self.user.pw_dir)
        self.assertRaises(RuntimeError, self.apply)

        self.assertEqual(target.read_text(), "root secret\n")
        self.assertEqual((os.listdir(elsewhere), os.listdir(self.home)), ([], []))

    def test_a_folder_swapped_after_it_was_opened(self):
        """The write lands in the folder that was checked, not in what now has its name."""
        self.write(OWN + "\n")
        elsewhere = self.home.parent / "elsewhere"
        elsewhere.mkdir()
        real = sshkeys._replace

        def swap(ssh, user, text):
            self.ssh.rename(self.home / "moved")
            self.ssh.symlink_to(elsewhere)
            real(ssh, user, text)

        with patch.object(sshkeys, "_replace", swap):
            self.apply()
        self.assertEqual(os.listdir(elsewhere), [])
        self.assertIn(KEY1, (self.home / "moved" / "authorized_keys").read_text())

    def test_a_huge_file_is_left_alone(self):
        self.write("# x\n" * 300_000)
        self.assertRaises(RuntimeError, self.apply)

    def test_what_others_can_write_is_refused(self):
        self.write("")
        for path in (self.home, self.ssh, self.file):
            mode = stat.S_IMODE(path.stat().st_mode)
            path.chmod(mode | stat.S_IWGRP)
            self.assertRaises(RuntimeError, self.apply)
            path.chmod(mode)
        self.user.pw_uid += 1
        if os.getuid() != 0:
            self.assertRaises(RuntimeError, self.apply)

    def test_a_failed_write_leaves_the_old_file(self):
        self.write(OWN + "\n")
        with patch.object(sshkeys.os, "rename", side_effect=OSError("disk")), self.assertRaises(OSError):
            self.apply()
        self.assertEqual(self.file.read_text(), OWN + "\n")
        self.assertEqual(os.listdir(self.ssh), ["authorized_keys"])

    def test_only_plain_public_keys(self):
        for bad in (OWN, KEY1 + "\n" + OWN, "ssh-dss " + "A" * 60, "ssh-ed25519 short", "", None,
                    KEY1 + "\x1b[2J", "# END VIGIL MANAGED"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.apply([bad])
        for params in ({"set_id": "x"}, {"user": "../sam"}, {"user": ""}):
            with self.assertRaises(ValueError):
                self.apply(**params)
        self.assertRaises(ValueError, self.apply, [KEY1] * 201)
        self.assertFalse(self.ssh.exists())

    def test_the_allowlist_decides(self):
        with self.assertRaises(ValueError):
            self.apply(conf=AgentConfig(server_url="https://v.test", agent_token="t", mode="managed"))


if __name__ == "__main__":
    unittest.main()
