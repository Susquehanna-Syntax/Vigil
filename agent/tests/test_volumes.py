"""Backups of stack volumes and restoring them, on the agent's side (vbk.1, vbk.2).

The helper container is a stand-in script that runs the same tar and sh against
folders, so what is checked here is real files going out and coming back.
"""

import base64
import json
import os
import shutil
import stat
import sys
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import requests
from nacl.public import SealedBox

import tests._safety_net  # noqa: F401
from vigil_agent import executor, features  # noqa: F401 — executor first: import cycle
from vigil_agent.actions import volumes as actions
from vigil_agent.agentkey import load_or_create
from vigil_agent.config import AgentConfig, load_config
from vigil_agent.volumes import archive, engine, jobs, worker

KEY = bytes(range(32))
IMAGE = "alpine@sha256:" + "a" * 64
ID = "11111111-1111-1111-1111-111111111111"
OTHER = "22222222-2222-2222-2222-222222222222"

#: docker run/rm/exec, with each volume a folder under $VOLUMES.
DOCKER = r"""#!/usr/bin/env python3
import json, os, subprocess, sys
args, volumes = sys.argv[1:], os.environ["VOLUMES"]
with open(volumes + "/../calls", "a") as fh: fh.write(json.dumps(args) + "\n")
if args[0] != "run": sys.exit(int(os.environ.get("HOOK_EXIT", "0")) if args[0] == "exec" else 0)
mounts, rest = {}, args[1:]
while rest[0].startswith("-"):
    flag = rest.pop(0)
    if flag == "-v":
        name, path = rest.pop(0).split(":")[:2]; mounts[path] = volumes + "/" + name
    elif flag == "--entrypoint": program = rest.pop(0)
    elif flag == "--name": rest.pop(0)
words = rest[1:]
for path, folder in mounts.items():
    words = [w.replace(path, folder) if w.startswith(path) or program == "sh" else w for w in words]
box = os.environ.get("BUSYBOX")
sys.exit(subprocess.run(([box] if box else []) + [program, *words]).returncode)
"""


def _bytes_file(data: bytes):
    import io

    return io.BytesIO(data)


def _bytes_reader(data: bytes):
    import io

    return io.BytesIO(data).read


class ArchiveTests(unittest.TestCase):
    def seal(self, data):
        return b"".join(archive.sealed([data], KEY))

    def test_what_goes_in_comes_out(self):
        for size in (0, 1, archive.CHUNK, archive.CHUNK + 1, 3 * archive.CHUNK):
            data = os.urandom(size)
            sealed = self.seal(b"".join(archive.gzipped(_bytes_reader(data))))
            out = b"".join(archive.gunzipped(archive.unsealed(_bytes_reader(sealed), KEY)))
            self.assertEqual(out, data, size)

    def test_a_changed_cut_or_reordered_file_does_not_open(self):
        data = os.urandom(2 * archive.CHUNK + 10)
        good = self.seal(data)
        piece = archive.CHUNK + 16 + 4
        head, first, second, last = (good[:17], good[17:17 + piece],
                                     good[17 + piece:17 + 2 * piece], good[17 + 2 * piece:])
        flipped = bytearray(good)
        flipped[100] ^= 1
        for bad in (bytes(flipped), head + first + second, head + second + first + last,
                    good[:-1], good[:-len(last) + 2], head, b"", good + b"x"):
            with self.assertRaises(RuntimeError):
                b"".join(archive.unsealed(_bytes_reader(bad), KEY))
        with self.assertRaises(RuntimeError):
            b"".join(archive.unsealed(_bytes_reader(good), bytes(32)))


    def test_a_piece_that_claims_to_be_huge_is_not_read(self):
        asked = []
        whole = _bytes_reader(self.seal(b"x")[:17] + b"\xff" * 4)

        def read(size):
            asked.append(size)
            return whole(size)

        with self.assertRaisesRegex(RuntimeError, "damaged"):
            b"".join(archive.unsealed(read, KEY))
        self.assertLess(max(asked), 100)


class TransferTests(unittest.TestCase):
    def setUp(self):
        for patcher in (mock.patch.object(archive.time, "sleep"),
                        mock.patch.object(archive, "PART_BYTES", 10)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_a_part_is_tried_again_at_a_new_address(self):
        answers = [requests.ConnectionError(), mock.Mock(status_code=403, headers={}),
                   mock.Mock(status_code=200, headers={"ETag": '"a"'}),
                   mock.Mock(status_code=200, headers={"ETag": '"b"'})]
        asked = []
        with mock.patch.object(archive.requests, "put", side_effect=answers) as put:
            result = archive.upload([b"0123456789ab"],
                                    lambda n, fresh: asked.append((n, fresh)) or f"u{n}")
        self.assertEqual(asked, [(1, False), (1, True), (1, True), (2, False)])
        self.assertEqual(result["etags"], ['"a"', '"b"'])
        self.assertEqual(result["size"], 12)
        self.assertFalse(put.call_args.kwargs["allow_redirects"])

    def test_a_part_that_is_never_taken_fails_without_showing_the_address(self):
        error = requests.ConnectionError("https://s3/?X-Amz-Signature=secret")
        with mock.patch.object(archive.requests, "put", side_effect=error), \
                self.assertLogs("vigil.volumes") as logs, \
                self.assertRaisesRegex(RuntimeError, "part 1") as caught:
            archive.upload([b"x"], lambda n, fresh: "u")
        self.assertNotIn("secret", str(caught.exception) + "".join(logs.output))

    def test_a_download_goes_on_where_it_broke_off(self):
        data = os.urandom(100)
        ranges = []

        class Raw:
            def __init__(self, at, breaks):
                self.at, self.breaks = at, breaks

            def read(self, size):
                if self.breaks and self.at >= 40:
                    raise OSError("reset")
                out = data[self.at:self.at + min(size, 20)]
                self.at += len(out)
                return out

        def get(url, headers, **kw):
            at = int(headers["Range"][6:-1])
            ranges.append((url, at))
            return mock.Mock(status_code=206 if at else 200, raw=Raw(at, breaks=not at),
                             headers={"Content-Length": str(100 - at)})

        urls = iter(["first", "second"])
        with mock.patch.object(archive.requests, "get", side_effect=get):
            source = archive.Download(lambda: next(urls))
            self.assertEqual(source.read(70) + source.read(70), data)
            self.assertEqual(source.read(1), b"")
        self.assertEqual(ranges, [("first", 0), ("second", 40)])


class RequestTests(unittest.TestCase):
    def test_only_the_hosts_own_file_allows_it(self):
        def config(**over):
            return AgentConfig(server_url="https://v", agent_token="t" * 64,
                               **{"mode": "full_control", **over})
        for action, flag in (("volume_backup", "allow_volume_backup"),
                             ("volume_restore", "allow_volume_restore")):
            self.assertFalse(config(allowlist={action}).task_allowed(action))
            self.assertTrue(config(**{flag: True}).task_allowed(action))
            self.assertFalse(config(**{flag: True}, mode="monitor").task_allowed(action))
            with mock.patch.object(features.engine_probe, "available", return_value=True):
                self.assertNotIn(action, features.advertised(config()))
                self.assertIn(action, features.advertised(config(**{flag: True})))
        self.assertFalse(config(allow_volume_backup=True).task_allowed("volume_restore"))

    def test_only_a_plain_true_in_the_file_counts(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "agent.yml"
            for value, on in (("true", True), ('"true"', False), ("1", False), ("", False)):
                path.write_text(f"server_url: https://v\nagent_token: {'t' * 64}\n"
                                "mode: managed\nallowlist: [volume_backup, volume_restore]\n"
                                f"data_dir: {folder}\n"
                                f"allow_volume_backup: {value}\nallow_volume_restore: {value}\n")
                config = load_config(path)
                for action in ("volume_backup", "volume_restore"):
                    self.assertIs(config.task_allowed(action), on, value)
                    self.assertNotIn(action, config.allowlist)

    def test_nothing_but_the_expected_shapes_reaches_docker(self):
        good = {"project": "web", "helper_image": IMAGE,
                "backups": [{"id": ID, "volume": "data", "key": "aaaa"}]}
        with mock.patch.object(worker, "submit") as submit:
            actions._volume_backup(good, None)
            submit.assert_called_once()
            for change in ({"project": "../x"}, {"helper_image": "alpine:latest"},
                           {"backups": []}, {"backups": ["x"]},
                           {"backups": [{"id": ID, "volume": "-v", "key": "a"}]},
                           {"pre_hook": {"service": "db", "argv": "rm -rf"}},
                           {"pre_hook": {"service": "--x", "argv": ["a"]}}):
                with self.assertRaises(ValueError, msg=change):
                    actions._volume_backup({**good, **change}, None)
            submit.assert_called_once()


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("tar"), "needs tar")
class JobTests(unittest.TestCase):
    """Whole runs: real tar, real files, a storage and a server that live in memory."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.volumes = self.dir / "volumes"
        self.volumes.mkdir()
        docker = self.dir / "stand-in-engine"
        docker.write_text(DOCKER)
        docker.chmod(0o755)
        self.config = SimpleNamespace(server_url="https://v", data_dir=self.dir / "agent")
        box = SealedBox(load_or_create(self.config.data_dir).verify_key.to_curve25519_public_key())
        self.key = base64.b64encode(box.encrypt(base64.b64encode(KEY))).decode()
        self.stored = b""
        self.told = {}
        self.happened = []
        self.refuse = False
        self.start_fails = False
        fake = SimpleNamespace(get=self.engine_get, post=self.engine_post,
                               delete=self.engine_delete)
        for patcher in (
                mock.patch.dict(os.environ, {"VOLUMES": str(self.volumes)}),
                mock.patch.object(engine, "cli", return_value=str(docker)),
                mock.patch.object(engine, "_env", side_effect=lambda: dict(os.environ)),
                mock.patch.object(engine.ex, "_engine", return_value=fake),
                mock.patch.object(jobs.client, "_post", side_effect=self.server),
                mock.patch.object(archive.requests, "put", side_effect=self.put),
                mock.patch.object(archive.requests, "get", side_effect=self.get),
                mock.patch.object(jobs.time, "sleep"), mock.patch.object(archive.time, "sleep")):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.volume = self.volumes / "web_data"
        (self.volume / "sub").mkdir(parents=True)
        (self.volume / "sub/file").write_text("old")
        (self.volume / ".hidden").write_text("dot")
        (self.volume / "link").symlink_to("sub/file")
        (self.volume / "sub/file").chmod(0o640)
        self.volume.chmod(0o750)

    # -- the engine --

    def engine_get(self, path, query=None, **kw):
        if path == "/volumes":
            return {"Volumes": [{"Name": "web_data", "Labels": {
                "com.docker.compose.project": "web", "com.docker.compose.volume": "data"}}]}
        if path.startswith("/volumes/"):
            if (self.volumes / path[9:]).exists():
                return {}
            raise engine.EngineError("no such volume", 404)
        filters = json.loads(query["filters"])
        return [] if "name" in filters else [{"Id": "c1"}, {"Id": "c2"}]

    def engine_post(self, path, body=None, **kw):
        if path == "/volumes/create":
            (self.volumes / body["Name"]).mkdir()
            return
        self.happened.append(path.split("/", 2)[2])
        if self.start_fails and path == "/containers/c1/start":
            raise engine.EngineError("port is taken", 500)

    def engine_delete(self, path, **kw):
        shutil.rmtree(self.volumes / path[9:])

    # -- the server and its storage --

    def server(self, config, url, body, **kw):
        item, what = url.split("/")[-3:-1]
        if self.refuse:
            return mock.Mock(status_code=404)
        if what == "finish":
            self.told[item] = body
        answer = {"parts": [{"part": body.get("from_part"), "url": "s3"}], "url": "s3"}
        return mock.Mock(status_code=200, **{"json.return_value": answer})

    def put(self, url, data, **kw):
        self.happened.append("upload")
        self.stored += data
        return mock.Mock(status_code=200, headers={"ETag": "e"})

    def get(self, url, **kw):
        import io

        return mock.Mock(status_code=200, raw=io.BytesIO(self.stored),
                         headers={"Content-Length": str(len(self.stored))})

    # -- helpers --

    def back_up(self, **over):
        jobs.back_up(self.config, {
            "project": "web", "helper_image": IMAGE, "stop_services": False, "pre_hook": None,
            "post_hook": None, "backups": [{"id": ID, "volume": "data", "key": self.key}], **over})
        return self.told.get(ID)

    def restore(self, **over):
        done = self.back_up()
        self.happened.clear()
        self.change()
        jobs.restore(self.config, {
            "id": OTHER, "project": "web", "volume": "data", "target": "web_data-restore-1",
            "in_place": True, "helper_image": IMAGE, "key": self.key, "sha256": done["sha256"],
            **over})
        return self.told.get(OTHER)

    def change(self):
        (self.volume / "sub/file").write_text("new")
        (self.volume / "extra").write_text("x")
        self.volume.chmod(0o700)

    def look(self, folder):
        return {str(p.relative_to(folder)): (os.readlink(p) if p.is_symlink() else
                                             p.read_text() if p.is_file() else "/",
                                             stat.S_IMODE(p.lstat().st_mode))
                for p in folder.rglob("*")}

    def assert_nothing_left(self):
        self.assertFalse((self.config.data_dir / jobs.JOURNAL).exists())
        for folder in self.volumes.iterdir():
            self.assertFalse(list(folder.glob(".vigil-*")))

    # -- backing up --

    def test_a_backup_is_encrypted_and_complete(self):
        done = self.back_up()
        self.assertEqual(set(done), {"size", "sha256", "etags"})
        self.assertEqual(done["size"], len(self.stored))
        self.assertTrue(self.stored.startswith(archive.MAGIC))
        self.assertNotIn(b"sub/file", self.stored)
        calls = (self.dir / "calls").read_text()
        self.assertIn("web_data:/data:ro", calls)
        self.assertIn("--network=none", calls)
        self.assert_nothing_left()

    def test_the_stack_is_down_only_while_its_files_are_read(self):
        self.back_up(stop_services=True)
        self.assertEqual(self.happened,
                         ["c1/stop", "c2/stop", "upload", "c1/start", "c2/start"])

    def test_the_stack_comes_back_when_the_backup_fails(self):
        (self.volume / "big").write_bytes(os.urandom(4 * archive.CHUNK))
        with mock.patch.object(archive.requests, "put", side_effect=requests.ConnectionError()), \
                mock.patch.object(archive, "PART_BYTES", archive.CHUNK):
            done = self.back_up(stop_services=True)
        self.assertIn("could not be uploaded", done["error"])
        self.assertEqual(self.happened, ["c1/stop", "c2/stop", "c1/start", "c2/start"])
        self.assertIn('"rm", "-f"', (self.dir / "calls").read_text())
        self.assert_nothing_left()

    def test_a_container_that_does_not_start_is_told_and_the_rest_start(self):
        self.start_fails = True
        done = self.back_up(stop_services=True)
        self.assertIn("port is taken", done["warning"])
        self.assertIn("sha256", done)
        self.assertEqual(self.happened[-1], "c2/start")

    def test_nothing_is_stopped_for_a_run_the_server_gave_up_on(self):
        self.refuse = True
        with self.assertRaises(jobs.Refused):
            self.back_up(stop_services=True)
        self.assertEqual(self.happened, [])

    def test_a_command_that_fails_first_means_no_backup(self):
        with mock.patch.dict(os.environ, {"HOOK_EXIT": "3"}):
            done = self.back_up(pre_hook={"service": "db", "argv": ["pg_dump"]})
        self.assertIn("ended with 3", done["error"])
        self.assertEqual(self.stored, b"")

    def test_an_unknown_volume_is_an_error_and_not_an_empty_backup(self):
        done = self.back_up(backups=[{"id": ID, "volume": "dta", "key": self.key}])
        self.assertIn("no volume dta", done["error"])

    def test_a_tar_that_fails_is_not_a_backup(self):
        shutil.rmtree(self.volume)
        self.assertIn("failed", self.back_up()["error"])

    # -- restoring --

    def test_in_place_brings_everything_back_as_it_was(self):
        before = self.look(self.volume)
        self.assertEqual(self.restore(), {"volume": "web_data"})
        self.assertEqual(self.look(self.volume), before)
        self.assertEqual(stat.S_IMODE(self.volume.stat().st_mode), 0o750)
        self.assertEqual(self.happened, ["c1/stop", "c2/stop", "c1/start", "c2/start"])
        self.assertEqual([p.name for p in self.volumes.iterdir()], ["web_data"])
        self.assert_nothing_left()

    def test_the_top_folder_gets_its_owner_and_mode_from_the_archive(self):
        entry = tarfile.TarInfo("./")
        entry.type, entry.mode, entry.uid, entry.gid = tarfile.DIRTYPE, 0o711, os.getuid(), os.getgid()
        engine.set_root(IMAGE, "web_data", entry.tobuf())
        self.assertEqual(stat.S_IMODE(self.volume.stat().st_mode), 0o711)
        entry.name = "sub"
        with self.assertRaises(RuntimeError):
            engine.set_root(IMAGE, "web_data", entry.tobuf())

    def test_a_new_volume_leaves_the_old_one_and_the_stack_alone(self):
        before = self.look(self.volume)
        self.assertEqual(self.restore(in_place=False), {"volume": "web_data-restore-1"})
        self.assertEqual(self.look(self.volumes / "web_data-restore-1"), before)
        self.assertEqual((self.volume / "sub/file").read_text(), "new")
        self.assertEqual(self.happened, [])

    def test_a_backup_that_is_not_right_touches_nothing(self):
        def flip():
            self.stored = self.stored[:60] + bytes([self.stored[60] ^ 1]) + self.stored[61:]

        def cut():
            self.stored = self.stored[:-5]

        for spoil, over in ((flip, {}), (cut, {}), (lambda: None, {"sha256": "0" * 64})):
            self.stored = b""
            with mock.patch.object(self, "change", side_effect=[None]):
                done_look = self.look(self.volume)
                original = self.server

                def server(config, url, body, original=original, spoil=spoil, **kw):
                    if url.endswith("/source/"):
                        spoil()
                    return original(config, url, body, **kw)

                with mock.patch.object(jobs.client, "_post", side_effect=server):
                    done = self.restore(**over)
            self.assertIn("error", done)
            self.assertEqual(self.happened, [])
            self.assertEqual(self.look(self.volume), done_look)
            self.assertEqual([p.name for p in self.volumes.iterdir()], ["web_data"])

    def test_an_existing_volume_is_never_restored_over(self):
        (self.volumes / "web_data-restore-1").mkdir()
        self.assertIn("already is", self.restore(in_place=False)["error"])
        self.assertTrue((self.volumes / "web_data-restore-1").exists())

    def test_a_copy_that_fails_puts_the_old_files_back(self):
        shims = self.dir / "bin"
        shims.mkdir()
        (shims / "cp").write_text("#!/bin/sh\necho partial > half; exit 1\n")
        (shims / "cp").chmod(0o755)
        with mock.patch.dict(os.environ, {"PATH": f"{shims}:{os.environ['PATH']}",
                                          "BUSYBOX": ""}):
            done = self.restore()
        self.assertIn("error", done)
        self.assertEqual((self.volume / "sub/file").read_text(), "new")
        self.assertFalse((self.volume / "half").exists())
        self.assertEqual(self.happened[-2:], ["c1/start", "c2/start"])
        self.assert_nothing_left()

    # -- after a crash --

    def test_a_restore_cut_off_at_either_stage_is_undone_at_the_next_start(self):
        before = self.look(self.volume)
        for stage, half in ((".vigil-moving", None), (".vigil-before", "half")):
            aside = self.volume / stage
            aside.mkdir()
            shutil.move(self.volume / "sub", aside)
            if half:
                for name in (".hidden", "link"):
                    shutil.move(self.volume / name, aside)
                (self.volume / half).write_text("x")
            (self.volumes / "tmp").mkdir()
            self.happened.clear()
            jobs.journal(self.config, restore=OTHER, temporary="tmp", containers=["c1", "c2"],
                         swap=[IMAGE, "web_data"])
            jobs.put_right(self.config)
            self.assertEqual(self.look(self.volume), before, stage)
            self.assertEqual(self.happened, ["c1/start", "c2/start"])
            self.assertIn("agent stopped", self.told[OTHER]["error"])
            self.assertFalse((self.volumes / "tmp").exists())
            self.assert_nothing_left()

    def test_the_worker_takes_jobs_in_turn_and_outlives_a_bad_one(self):
        done, seen = threading.Event(), []
        worker.submit(lambda c: 1 / 0, None)
        worker.submit(lambda c, n: seen.append(n), None, 1)
        worker.submit(lambda c: done.set(), None)
        self.assertTrue(done.wait(5))
        self.assertEqual(seen, [1])


if __name__ == "__main__":
    unittest.main()
