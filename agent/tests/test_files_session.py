"""98.3: the agent side of the live file browser session.

The handler answers list/stat/send and nothing else: every path goes through
the same validators a task would, pseudo-filesystems and sensitive files are
refused, a ``..`` never escapes the named directory, and a write op does not
exist. The reply shape is the docker channel's — ``id`` echoed, ``ok``, then
``data`` or ``error``.
"""

import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import tests._safety_net  # noqa: F401

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vigil_agent import executor, features, sessions  # executor first: see the cycle note
from vigil_agent.config import AgentConfig
from vigil_agent.files_session import FilesSession

TOKEN = "agent-token-98-3"
SID = "sid-983"


def _wait(cond, seconds=3.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.01)
    return cond()


class FakeWs:
    def __init__(self):
        self.sent = []
        self.closed = False

    def send(self, text):
        self.sent.append(json.loads(text))

    def close(self):
        self.closed = True

    def reply(self, rid):
        return next((f for f in self.sent if f.get("id") == rid), None)

    def texts(self):
        return [json.dumps(f) for f in self.sent]


def _config(mode="full_control", allowlist=(), data_dir=None, config_path=None, **over):
    return AgentConfig(server_url="http://server", agent_token=TOKEN, mode=mode,
                       allowlist=set(allowlist),
                       data_dir=Path(data_dir or tempfile.mkdtemp()),
                       config_path=Path(config_path) if config_path else None,
                       **over)


class _Handler(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        (self.root / "a.txt").write_text("hello")
        os.chmod(self.root / "a.txt", 0o600)
        (self.root / "sub").mkdir()
        (self.root / "sub" / "b.bin").write_bytes(b"\x00\x01")
        os.symlink(self.root / "a.txt", self.root / "link.txt")
        self.ws = FakeWs()
        self.config = _config()
        self.handler = FilesSession(self.config, {"sid": SID, "kind": "files"}, self.ws)
        self.addCleanup(self.handler.close)

    def call(self, rid=1, **fields):
        frame = {"id": rid, **fields}
        self.assertTrue(self.handler.handle(json.dumps(frame)))
        return self.ws.reply(rid)

    # -- list ---------------------------------------------------------------

    def test_list_returns_named_typed_sized_entries(self):
        reply = self.call(op="list", path=str(self.root))
        self.assertTrue(reply["ok"], reply)
        by_name = {e["name"]: e for e in reply["data"]["entries"]}
        self.assertEqual(set(by_name), {"a.txt", "sub", "link.txt"})
        self.assertEqual(by_name["a.txt"]["type"], "file")
        self.assertEqual(by_name["a.txt"]["size"], 5)
        self.assertEqual(by_name["a.txt"]["mode"], 0o600)
        self.assertEqual(by_name["sub"]["type"], "dir")
        self.assertEqual(by_name["link.txt"]["type"], "link")
        self.assertIsInstance(by_name["a.txt"]["mtime"], int)
        self.assertFalse(reply["data"]["truncated"])

    def test_list_limit_is_honoured_and_clamped(self):
        reply = self.call(op="list", path=str(self.root), limit=0)
        self.assertTrue(reply["ok"])
        self.assertEqual(len(reply["data"]["entries"]), 1)
        self.assertTrue(reply["data"]["truncated"])
        reply = self.call(2, op="list", path=str(self.root), limit=10 ** 6)
        self.assertEqual(len(reply["data"]["entries"]), 3)
        self.assertFalse(reply["data"]["truncated"])

    def test_list_of_three_hundred_entries_reports_truncated(self):
        many = self.root / "many"
        many.mkdir()
        for n in range(300):
            (many / f"f{n:03d}").write_text("x")
        reply = self.call(op="list", path=str(many))
        self.assertTrue(reply["ok"])
        self.assertTrue(reply["data"]["truncated"])
        self.assertLess(len(reply["data"]["entries"]), 300)

    def test_list_output_stays_under_256_kib(self):
        wide = self.root / "wide"
        wide.mkdir()
        for n in range(500):
            (wide / ("w" * 250 + f"-{n}")).write_text("x")
        reply = self.call(op="list", path=str(wide), limit=500)
        self.assertTrue(reply["ok"])
        self.assertLess(len(json.dumps(reply).encode()), 256 * 1024)
        with mock.patch("vigil_agent.files_session.MAX_OUTPUT_BYTES", 4096):
            reply = self.call(2, op="list", path=str(wide), limit=500)
        self.assertTrue(reply["ok"])
        self.assertTrue(reply["data"]["truncated"])
        self.assertLess(len(json.dumps(reply).encode()), 4096)

    def test_list_refuses_a_file_and_a_missing_path(self):
        for bad in (str(self.root / "a.txt"), str(self.root / "nope")):
            reply = self.call(op="list", path=bad)
            self.assertFalse(reply["ok"])
            self.assertTrue(reply["error"])

    def test_list_refuses_pseudo_filesystems(self):
        for bad in ("/proc/self", "/sys/class", "/dev/null"):
            reply = self.call(op="list", path=bad)
            self.assertFalse(reply["ok"], bad)
            self.assertNotIn("entries", reply.get("data", {}))

    def test_list_refuses_dot_dot_escapes(self):
        reply = self.call(op="list", path=str(self.root / "sub") + "/..")
        self.assertFalse(reply["ok"])
        reply = self.call(2, op="list", path="/etc/passwd/../../etc/shadow")
        self.assertFalse(reply["ok"])

    # -- stat ---------------------------------------------------------------

    def test_stat_returns_one_entry(self):
        reply = self.call(op="stat", path=str(self.root / "a.txt"))
        self.assertTrue(reply["ok"])
        entry = reply["data"]["entry"]
        self.assertEqual(entry["name"], "a.txt")
        self.assertEqual(entry["type"], "file")
        self.assertEqual(entry["size"], 5)

    def test_stat_refuses_sensitive_paths(self):
        for bad in ("/etc/shadow", "/etc/sudoers"):
            reply = self.call(op="stat", path=bad)
            self.assertFalse(reply["ok"], bad)
            self.assertNotIn("entry", reply.get("data", {}))

    def test_stat_refuses_the_agents_own_files(self):
        (self.config.data_dir / "state.db").write_text("secret")
        cfg = self.root / "agent.yml"
        cfg.write_text("mode: monitor\n")
        handler = FilesSession(_config(data_dir=self.config.data_dir, config_path=cfg),
                               {"sid": SID, "kind": "files"}, self.ws)
        self.addCleanup(handler.close)
        for bad in (str(self.config.data_dir / "state.db"), str(cfg)):
            reply = self.call(7, op="stat", path=bad)
            self.assertFalse(reply["ok"], bad)

    # -- send ---------------------------------------------------------------

    def test_send_starts_the_phase_two_path_and_returns_the_transfer(self):
        done = threading.Event()
        seen = {}

        def fake_upload(params, config):
            seen.update(params)
            seen["config"] = config
            done.set()

        ticket_id = "0f479248-925b-4e7e-9c9b-1234567890ab"
        with mock.patch("vigil_agent.actions.filetransfer._upload_file", fake_upload):
            reply = self.call(op="send", path=str(self.root / "a.txt"),
                              ticket_id=ticket_id)
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["data"]["transfer_id"], ticket_id)
        self.assertTrue(done.wait(3))
        self.assertEqual(seen["ticket_id"], ticket_id)
        self.assertEqual(seen["path"], str(self.root / "a.txt"))
        self.assertIs(seen["config"], self.config)

    def test_send_requires_a_ticket_and_a_plain_file(self):
        reply = self.call(op="send", path=str(self.root / "a.txt"))
        self.assertFalse(reply["ok"])
        reply = self.call(2, op="send", path=str(self.root / "sub"),
                          ticket_id="0f479248-925b-4e7e-9c9b-1234567890ab")
        self.assertFalse(reply["ok"])

    def test_send_refuses_sensitive_and_escaping_paths(self):
        ticket = "0f479248-925b-4e7e-9c9b-1234567890ab"
        reply = self.call(op="send", path="/etc/shadow", ticket_id=ticket)
        self.assertFalse(reply["ok"])
        reply = self.call(2, op="send", path=str(self.root) + "/../escape",
                          ticket_id=ticket)
        self.assertFalse(reply["ok"])

    def test_send_is_refused_when_upload_file_is_not_permitted(self):
        handler = FilesSession(_config(mode="managed"),
                               {"sid": SID, "kind": "files"}, self.ws)
        self.addCleanup(handler.close)
        reply = handler_reply = None
        frame = json.dumps({"id": 3, "op": "send", "path": str(self.root / "a.txt"),
                            "ticket_id": "0f479248-925b-4e7e-9c9b-1234567890ab"})
        self.assertTrue(handler.handle(frame))
        reply = next(f for f in self.ws.sent if f.get("id") == 3)
        self.assertFalse(reply["ok"])

    def test_send_only_one_at_a_time(self):
        hold = threading.Event()
        release = threading.Event()

        def fake_upload(params, config):
            hold.set()
            release.wait(5)

        ticket = "0f479248-925b-4e7e-9c9b-1234567890ab"
        with mock.patch("vigil_agent.actions.filetransfer._upload_file", fake_upload):
            self.assertTrue(self.call(op="send", path=str(self.root / "a.txt"),
                                      ticket_id=ticket)["ok"])
            self.assertTrue(_wait(lambda: hold.is_set()))
            reply = self.call(2, op="send", path=str(self.root / "sub" / "b.bin"),
                              ticket_id="1e479248-925b-4e7e-9c9b-1234567890ab")
            self.assertFalse(reply["ok"])
            release.set()

    # -- framing --------------------------------------------------------------

    def test_unknown_ops_answer_an_error_frame(self):
        for op in ("write", "delete", "mkdir", "move", "chmod"):
            reply = self.call(op=op, path=str(self.root))
            self.assertFalse(reply["ok"], op)
            self.assertIn("unknown op", reply["error"])

    def test_frames_without_an_id_are_ignored(self):
        for junk in (json.dumps({"op": "list", "path": str(self.root)}),
                     json.dumps({"t": "in", "d": "aGk="}),
                     json.dumps([1, 2]),
                     "not json",
                     json.dumps({"id": 1})):
            self.assertTrue(self.handler.handle(junk))
        self.assertEqual(self.ws.sent, [])

    def test_oversized_frames_are_refused_not_run(self):
        big = {"id": 4, "op": "list", "path": " " * 70000}
        self.assertTrue(self.handler.handle(json.dumps(big)))
        reply = self.ws.reply(4)
        self.assertFalse(reply["ok"])
        self.assertIn("64 KiB", reply["error"])

    def test_handle_survives_a_broken_socket(self):
        self.ws.send = mock.Mock(side_effect=ConnectionError("gone"))
        self.assertTrue(self.handler.handle(json.dumps(
            {"id": 1, "op": "list", "path": str(self.root)})))


class KindRegistration(unittest.TestCase):
    def test_files_is_an_allowed_kind_following_the_shell_switch(self):
        self.assertIn("files", sessions.KINDS)
        self.assertIn("files", getattr(sessions, "KINDS", ()))
        self.assertTrue(sessions.allowed(_config(allow_remote_shell=True), "files"))
        self.assertFalse(sessions.allowed(_config(allow_remote_shell=False), "files"))
        self.assertFalse(sessions.allowed(
            _config(allow_remote_shell=True, mode="monitor"), "files"))

    def test_file_browse_is_advertised(self):
        self.assertIn("file_browse", features.FEATURES)


if __name__ == "__main__":
    unittest.main()
