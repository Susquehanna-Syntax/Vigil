"""Issue #97: attended remote control on the agent's side.

What must hold: nothing without agent.yml, nobody gets in before the person at the
screen agreed, the password shows up nowhere, and whatever goes wrong the client
is gone afterwards. RustDesk itself is a stand-in here; ``helper.py`` runs for real.
"""

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import requests
from nacl.public import SealedBox

import tests._safety_net  # noqa: F401
from vigil_agent import executor, features, sessions  # noqa: F401 — executor first
from vigil_agent.agentkey import load_or_create
from vigil_agent.config import AgentConfig, RustdeskSettings, _rustdesk_settings
from vigil_agent.rustdesk import client, dialogs, helper, launch, offered, session

AGENT = Path(__file__).resolve().parents[1]
PASSWORD = "Abcd1234efgh"
JOB = {"id": "123456789", "password": PASSWORD, "relay": "rd.example.com",
       "key": "cHVibGljLWtleQ==", "by": "alice", "client": "/nowhere"}


def _wait(cond, seconds=10.0):
    end = time.monotonic() + seconds
    while not cond() and time.monotonic() < end:
        time.sleep(0.02)
    return cond()


def _config(**over):
    return AgentConfig(server_url="https://vigil.example.com", agent_token="t" * 64, **over)


class OptInTests(unittest.TestCase):
    def test_only_a_real_true_turns_it_on(self):
        for value in (None, True, "yes", [], {}, {"enabled": "true"}, {"enabled": 1}):
            self.assertFalse(_rustdesk_settings(value).enabled, value)
        settings = _rustdesk_settings({"enabled": True, "install": "true"})
        self.assertTrue(settings.enabled)
        self.assertFalse(settings.install)

    def test_another_copy_of_the_client_needs_https_and_a_checksum(self):
        good = {"client_url": "https://mirror/rd.AppImage", "client_sha256": "a" * 64}
        self.assertEqual(_rustdesk_settings(good).client_sha256, "a" * 64)
        for bad in ({"client_sha256": ""}, {"client_url": "http://mirror/rd.AppImage"}):
            with self.assertRaises(ValueError):
                _rustdesk_settings({**good, **bad})

    def test_tickets_need_the_switch_and_not_monitor_mode(self):
        on = RustdeskSettings(enabled=True)
        self.assertFalse(sessions.allowed(_config(allow_remote_shell=True), "rustdesk"))
        self.assertFalse(sessions.allowed(_config(rustdesk=on, mode="monitor"), "rustdesk"))
        self.assertTrue(sessions.allowed(_config(rustdesk=on), "rustdesk"))
        self.assertFalse(sessions.allowed(_config(rustdesk=on), "shell"))

    def test_only_a_host_that_can_ask_offers_it(self):
        on = _config(rustdesk=RustdeskSettings(enabled=True), log_ship=False)
        with mock.patch.object(sys, "platform", "linux"), \
                mock.patch("platform.machine", return_value="x86_64"), \
                mock.patch.object(os, "geteuid", return_value=0), \
                mock.patch("shutil.which", side_effect=lambda name: f"/usr/bin/{name}"):
            self.assertTrue(offered(on))
            self.assertIn("rustdesk", features.advertised(on))
            self.assertFalse(offered(_config()))
            with mock.patch("shutil.which", return_value=None):
                self.assertFalse(offered(on))


class ClientTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name) / "rd"
        self.data = b"#!/bin/sh\nexit 0\n"
        self.settings = RustdeskSettings(
            enabled=True, install=True, client_url="https://mirror/client.bin",
            client_sha256=hashlib.sha256(self.data).hexdigest())

    def ensure(self, settings=None, data=None):
        resp = mock.MagicMock()
        resp.__enter__.return_value.iter_content.return_value = [data or self.data]
        with mock.patch.object(client.requests, "get", return_value=resp) as self.get:
            return client.ensure(settings or self.settings, folder=self.folder)

    def test_it_is_downloaded_once(self):
        path = self.ensure()
        self.assertEqual(path.read_bytes(), self.data)
        self.assertEqual(path.stat().st_mode & 0o777, 0o755)
        self.ensure()
        self.get.assert_not_called()

    def test_a_changed_copy_is_replaced(self):
        self.ensure().write_bytes(b"something else")
        self.assertEqual(self.ensure().read_bytes(), self.data)

    def test_a_download_that_does_not_match_is_never_kept(self):
        with self.assertRaisesRegex(RuntimeError, "checksum"):
            self.ensure(data=b"evil")
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_nothing_is_downloaded_without_permission(self):
        with self.assertRaisesRegex(RuntimeError, "agent.yml"):
            self.ensure(RustdeskSettings(enabled=True, client_url=self.settings.client_url,
                                         client_sha256=self.settings.client_sha256))
        self.get.assert_not_called()

    def test_a_folder_others_can_change_is_refused(self):
        self.folder.mkdir()
        self.folder.chmod(0o777)
        with self.assertRaisesRegex(RuntimeError, "changed by others"):
            self.ensure()

    def test_an_appimage_is_unpacked_for_reading_only(self):
        data = (b"#!/bin/sh\n[ \"$1\" = --appimage-extract ] || exit 1\n"
                b"mkdir squashfs-root && echo run > squashfs-root/AppRun\n"
                b"chmod 777 squashfs-root squashfs-root/AppRun\n")
        program = self.ensure(RustdeskSettings(
            enabled=True, install=True, client_url="https://mirror/rd.AppImage",
            client_sha256=hashlib.sha256(data).hexdigest()), data)
        self.assertEqual(program.name, "AppRun")
        self.assertEqual(program.stat().st_mode & 0o777, 0o755)
        self.assertEqual(program.parent.stat().st_mode & 0o777, 0o755)


class RequestTests(unittest.TestCase):
    def test_nothing_can_be_smuggled_into_the_configuration(self):
        helper.check(JOB)
        for name, value in (("id", "12345678'"), ("password", "abc'\nx = 'y"),
                            ("relay", "a b"), ("key", "k'\n"), ("client", None)):
            with self.assertRaises((ValueError, TypeError)):
                helper.check({**JOB, name: value})


class WindowsSettingsTests(unittest.TestCase):
    """Windows gives RustDesk no other folder, so the person's own steps aside."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name) / "RustDesk"
        self.saved = Path(tmp.name) / "RustDesk.before-vigil"
        for folder, text in ((self.saved, "theirs"), (self.base, PASSWORD)):
            (folder / "config").mkdir(parents=True)
            (folder / "config/RustDesk.toml").write_text(text)
        patcher = mock.patch.dict(os.environ, {"APPDATA": tmp.name})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_persons_own_settings_come_back(self):
        self.assertTrue(helper.restore_windows())
        self.assertEqual((self.base / "config/RustDesk.toml").read_text(), "theirs")
        self.assertFalse(self.saved.exists())
        self.assertTrue(helper.restore_windows())       # nothing to do is fine
        self.assertEqual((self.base / "config/RustDesk.toml").read_text(), "theirs")

    def test_the_password_is_gone_even_when_the_files_are_held(self):
        with mock.patch.object(helper.os, "replace", side_effect=PermissionError), \
                mock.patch.object(helper.shutil, "rmtree"), \
                mock.patch.object(helper.time, "sleep"):
            self.assertFalse(helper.restore_windows())
        self.assertEqual((self.base / "config/RustDesk.toml").read_text(), "")
        self.assertEqual((self.saved / "config/RustDesk.toml").read_text(), "theirs")


class LogTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.log = Path(tmp.name) / "server/rustdesk.log"
        self.log.parent.mkdir()
        self.reader = helper.LogReader(Path(tmp.name))

    def add(self, text):
        with self.log.open("a") as fh:
            fh.write(text)
        self.reader.read()

    def test_only_an_accepted_login_counts(self):
        self.add("#1 Connection opened from 10.0.0.9\n#1 Connection closed: wrong password\n")
        self.assertEqual(self.reader.live, set())
        self.add("#2 Connection opened from 10.0.0.9\npeer info supported_enc")
        self.assertEqual(self.reader.live, set())       # half a line
        self.add("oding: x\n")
        self.assertEqual(self.reader.live, {"2"})
        self.add("#2 Connection closed: bye\n")
        self.assertEqual(self.reader.live, set())

    def test_the_session_ends_when_nobody_comes_back(self):
        notice = mock.Mock(**{"closed.return_value": False})
        running = mock.Mock(**{"poll.return_value": None})
        said = []
        self.add("#1 Connection opened from x\npeer info supported_encoding: x\n")
        with mock.patch.object(helper, "_POLL_SECONDS", 0.01), \
                mock.patch.object(helper, "RECONNECT_SECONDS", 0.1):
            thread = threading.Thread(target=lambda: said.append(helper.watch(
                running, notice, self.reader, said.append, threading.Event())))
            thread.start()
            self.assertTrue(_wait(lambda: said == ["connected"]))
            with self.log.open("a") as fh:
                fh.write("#1 Connection closed: bye\n")
            thread.join(5)
        self.assertEqual(said, ["connected", "the technician disconnected"])


@unittest.skipUnless(sys.platform.startswith("linux"), "uses a stand-in zenity")
class HelperProcessTests(unittest.TestCase):
    """The real helper process with a stand-in dialog and client."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        (self.dir / "tmp").mkdir()
        self.script("zenity", """
            case "$1" in --question) echo "$@" > {d}/asked; exit $(cat {d}/answer);; esac
            echo $$ > {d}/notice; exec sleep 60""")
        self.script("fakedesk", """
            echo $$ > {d}/client; cp -r "$HOME/.config/rustdesk" {d}/config
            mkdir -p "$HOME/.local/share/logs/RustDesk/server"
            printf '#1 Connection opened from x\\npeer info supported_encoding: y\\n' \\
                > "$HOME/.local/share/logs/RustDesk/server/a.log"
            sleep 60 & echo $! > {d}/child; wait""")

    def script(self, name, body):
        path = self.dir / name
        path.write_text("#!/bin/sh\n" + body.replace("{d}", str(self.dir)))
        path.chmod(0o755)

    def start(self, answer):
        (self.dir / "answer").write_text(str(answer))
        env = {**os.environ, "PATH": f"{self.dir}:{os.environ['PATH']}",
               "TMPDIR": str(self.dir / "tmp"), "HOME": str(self.dir)}
        # The machine the tests run on may have a RustDesk of its own running.
        code = ("from vigil_agent.rustdesk import helper; "
                "helper.rustdesk_running = lambda: False; raise SystemExit(helper.main())")
        proc = subprocess.Popen(
            [sys.executable, "-c", code], cwd=AGENT, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.kill)
        proc.stdin.write(json.dumps({**JOB, "client": str(self.dir / "fakedesk")}) + "\n")
        proc.stdin.flush()
        return proc

    def said(self, proc):
        return json.loads(proc.stdout.readline())["state"]

    def alive(self, name):
        pid = int((self.dir / name).read_text())
        try:
            return Path(f"/proc/{pid}/stat").read_text().split(")")[1].split()[0] != "Z"
        except FileNotFoundError:
            return False

    def assert_nothing_left(self):
        for name in ("client", "child", "notice"):
            self.assertTrue(_wait(lambda name=name: not self.alive(name)), name)
        self.assertEqual(list((self.dir / "tmp").iterdir()), [])

    def test_no_means_the_client_never_starts(self):
        proc = self.start(1)
        self.assertEqual(self.said(proc), "refused")
        proc.stdin.close()
        self.assertEqual(proc.wait(10), 0)
        self.assertFalse((self.dir / "client").exists())
        self.assertIn("alice", (self.dir / "asked").read_text())
        self.assertNotIn(PASSWORD, (self.dir / "asked").read_text())

    def test_a_session_from_yes_until_the_agent_lets_go(self):
        proc = self.start(0)
        self.assertEqual([self.said(proc), self.said(proc)], ["consented", "connected"])
        self.assertIn(f"password = '{PASSWORD}'", (self.dir / "config/RustDesk.toml").read_text())
        options = (self.dir / "config/RustDesk2.toml").read_text()
        for line in ("custom-rendezvous-server = 'rd.example.com'", "enable-tunnel = 'N'",
                     "enable-file-transfer = 'N'", "enable-terminal = 'N'",
                     "verification-method = 'use-permanent-password'"):
            self.assertIn(line, options)
        proc.stdin.close()              # also what happens when the agent dies
        self.assertEqual(self.said(proc), "ended")
        self.assertEqual(proc.wait(10), 0)
        self.assert_nothing_left()

    def test_the_person_can_end_it(self):
        proc = self.start(0)
        self.assertEqual([self.said(proc), self.said(proc)], ["consented", "connected"])
        self.assertTrue(_wait((self.dir / "notice").exists))
        os.kill(int((self.dir / "notice").read_text()), 15)
        self.assertIn("person at the computer", proc.stdout.readline())
        proc.stdin.close()
        proc.wait(10)
        self.assert_nothing_left()


class OtherRustdeskTests(unittest.TestCase):
    def test_a_rustdesk_that_is_already_running_is_left_alone(self):
        said = []
        with mock.patch.object(helper.psutil, "process_iter", return_value=[
                mock.Mock(info={"name": None}), mock.Mock(info={"name": "RustDesk.exe"})]), \
                mock.patch.object(dialogs, "ask") as ask:
            helper.run(JOB, lambda *event: said.append(event[0]), threading.Event())
        self.assertEqual(said, ["failed"])
        ask.assert_not_called()

    def test_cleaning_up_only_touches_our_own_copy(self):
        ours = mock.Mock(info={"exe": str(client.install_dir() / "a.dir/usr/rustdesk")})
        theirs = mock.Mock(info={"exe": "/usr/share/rustdesk/rustdesk"})
        with mock.patch.object(client.psutil, "process_iter", return_value=[theirs, ours]):
            client.kill_running()
        ours.kill.assert_called_once()
        theirs.kill.assert_not_called()


class DialogTests(unittest.TestCase):
    def test_whatever_goes_wrong_is_a_no(self):
        with mock.patch.object(sys, "platform", "linux"):
            with mock.patch.object(dialogs, "linux_tool", return_value=None):
                self.assertFalse(dialogs.ask("?", 1))
            for error in (OSError(), subprocess.TimeoutExpired("x", 1)):
                with mock.patch.object(dialogs, "linux_tool", return_value="/bin/zenity"), \
                        mock.patch.object(dialogs.subprocess, "run", side_effect=error):
                    self.assertFalse(dialogs.ask("?", 1))

    def test_a_mac_dialog_that_timed_out_is_a_no(self):
        for out, expected in (("button returned:Allow, gave up:false", True),
                              ("button returned:, gave up:true", False),
                              ("button returned:Refuse, gave up:false", False)):
            with mock.patch.object(sys, "platform", "darwin"), \
                    mock.patch.object(dialogs.subprocess, "run", return_value=SimpleNamespace(
                        returncode=0, stdout=out)):
                self.assertIs(dialogs.ask("?", 1), expected)


class LaunchTests(unittest.TestCase):
    ROW = {"Id": "5", "User": "1000", "Type": "x11", "Class": "user", "Active": "yes",
           "Remote": "no"}

    def sessions(self, **change):
        shown = "\n".join(f"{k}={v}" for k, v in {**self.ROW, **change}.items())
        return mock.patch.object(launch, "_loginctl", side_effect=lambda verb, *a: (
            "5 1000 bob seat0\n" if verb == "list-sessions" else shown))

    def test_only_the_session_on_the_screen_counts(self):
        with self.sessions():
            self.assertEqual(launch._linux_session()["User"], "1000")
        for change in ({"Active": "no"}, {"Remote": "yes"}, {"Type": "tty"},
                       {"Class": "greeter"}):
            with self.sessions(**change):
                self.assertIsNone(launch._linux_session(), change)

    def test_it_runs_as_that_person_with_their_desktop_and_nothing_else(self):
        env = {"DISPLAY": ":0", "XAUTHORITY": "/run/x", "LD_PRELOAD": "/evil.so"}
        process = mock.Mock(info={"uids": SimpleNamespace(real=1000)},
                            **{"environ.return_value": env})
        with self.sessions(), \
                mock.patch.object(launch.psutil, "process_iter", return_value=[process]), \
                mock.patch.object(launch.subprocess, "Popen") as popen:
            launch._LinuxHelper("11111111-1111-1111-1111-111111111111")
        argv = popen.call_args.args[0]
        self.assertIn("--uid=1000", argv)
        self.assertIn("--setenv=DISPLAY=:0", argv)
        self.assertNotIn("LD_PRELOAD", " ".join(argv))


class FakeHelper:
    """Says what a test tells it to; records what it was given."""

    def __init__(self):
        read, write = os.pipe()
        self.stdout, self._say = os.fdopen(read, "rb"), os.fdopen(write, "wb", buffering=0)
        self.stdin = mock.Mock()
        self.killed = False
        self.obeys = True

    def say(self, state, reason=""):
        self.raw(json.dumps({"state": state, "reason": reason}).encode())

    def raw(self, line):
        self._say.write(line + b"\n")

    def wait(self, _timeout):
        return self.obeys

    def kill(self):
        self.killed = True


class SessionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.config = _config(data_dir=Path(tmp.name),
                              rustdesk=RustdeskSettings(enabled=True))
        box = SealedBox(load_or_create(Path(tmp.name)).verify_key.to_curve25519_public_key())
        self.ticket = {"sid": "s-1", "rd_id": JOB["id"], "rd_relay": JOB["relay"],
                       "rd_key": JOB["key"], "rd_by": "alice", "rd_password_sealed":
                       base64.b64encode(box.encrypt(PASSWORD.encode())).decode()}
        self.helper = self.new_helper()
        self.reports = []
        self.answer = lambda state: (200, state)
        for target, value in ((client, {"ensure": mock.Mock(return_value=Path("/opt/rd")),
                                        "kill_running": mock.Mock()}),
                              (launch, {"start": mock.Mock(return_value=self.helper)}),
                              (session, {"REPORT_SECONDS": 0.05})):
            patcher = mock.patch.multiple(target, **value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def new_helper(self):
        made = FakeHelper()
        self.addCleanup(made._say.close)
        return made

    def post(self, url, data, headers, **kw):
        body = json.loads(data)
        self.assertEqual(url, "https://vigil.example.com/api/v1/agent/rustdesk/sessions/s-1/state/")
        self.assertIn("Authorization", headers)
        self.reports.append((body["state"], body["reason"]))
        answer = self.answer(body["state"])
        if isinstance(answer, Exception):
            raise answer
        return mock.Mock(status_code=answer[0], **{"json.return_value": {"state": answer[1]}})

    def run_session(self):
        run = session.Session(self.config, self.ticket)
        run.http = SimpleNamespace(post=self.post)
        thread = threading.Thread(target=run.run, daemon=True)
        thread.start()
        return thread

    def states(self):
        return [state for state, _ in self.reports if state != "running"]

    def assert_stopped(self, thread):
        thread.join(10)
        self.assertFalse(thread.is_alive())
        self.helper.stdin.close.assert_called()
        client.kill_running.assert_called()
        self.assertFalse(session._busy.locked())

    def test_the_whole_way(self):
        for state in ("consented", "connected"):
            self.helper.say(state)
        self.helper.say("ended", "the technician disconnected")
        with self.assertLogs("vigil.rustdesk", "DEBUG") as logs:
            self.assert_stopped(self.run_session())
        self.assertIn("s-1 (alice): connected", "\n".join(logs.output))
        self.assertNotIn(PASSWORD, "\n".join(logs.output))
        self.assertEqual(self.states(), ["consented", "connected", "ended"])
        self.assertEqual(self.reports[-1][1], "the technician disconnected")
        job = json.loads(self.helper.stdin.write.call_args.args[0])
        self.assertEqual(job, {**JOB, "client": "/opt/rd"})

    def test_it_stops_when_the_server_ended_it_or_no_longer_knows_this_host(self):
        for answer in ((200, "ended"), (200, "expired"), (401, ""), (403, ""), (404, "")):
            self.helper = self.new_helper()
            launch.start.return_value = self.helper
            self.answer = lambda state: (200, state)
            thread = self.run_session()
            self.assertTrue(_wait(lambda: len(self.reports) > 2))
            self.answer = lambda _state, answer=answer: answer
            self.assert_stopped(thread)
            self.reports.clear()

    def test_it_stops_when_the_server_stays_silent(self):
        for silence in (requests.ConnectionError(), (502, "")):
            self.helper = self.new_helper()
            launch.start.return_value = self.helper
            self.answer = lambda state: (200, state)
            with mock.patch.object(session, "UNHEARD_SECONDS", 0.3):
                thread = self.run_session()
                self.assertTrue(_wait(lambda: len(self.reports) > 2))
                self.answer = lambda _state, silence=silence: silence
                self.assert_stopped(thread)

    def test_a_helper_that_hangs_is_killed(self):
        self.helper.obeys = False
        self.helper.say("ended")
        self.assert_stopped(self.run_session())
        self.assertTrue(self.helper.killed)

    def test_a_helper_that_vanishes_is_a_failure(self):
        self.helper.raw(b"not json")
        self.helper.raw(b'{"state": "approved", "reason": ""}')
        self.helper._say.close()
        self.assert_stopped(self.run_session())
        self.assertEqual(self.states(), ["failed"])

    def test_the_reason_reaches_the_technician_when_nothing_could_start(self):
        launch.start.side_effect = RuntimeError(launch.NOBODY)
        self.run_session().join(10)
        self.assertEqual(self.reports[-1], ("failed", launch.NOBODY))

    def test_a_password_for_another_key_opens_nothing(self):
        self.ticket["rd_password_sealed"] = base64.b64encode(b"x" * 60).decode()
        self.run_session().join(10)
        self.assertEqual(self.states(), ["failed"])
        launch.start.assert_not_called()

    def test_one_session_at_a_time(self):
        with session._busy:
            self.run_session().join(10)
        self.assertEqual(self.states(), ["failed"])
        launch.start.assert_not_called()


if __name__ == "__main__":
    unittest.main()
