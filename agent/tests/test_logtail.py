"""logs.3: the agent side of a live log tail.

One ``start`` frame, an answer, the last few lines, and then whatever is new
once a second. Every reader is logship's own, here against made-up answers:
nothing in these tests runs journalctl or docker, or reads outside a temp
folder.
"""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import tests._safety_net  # noqa: F401
from vigil_agent import features, logtail, sessions
from vigil_agent.config import AgentConfig
from vigil_agent.logship.sources import JournaldReader, SyslogFileReader


def _config(**over):
    return AgentConfig(server_url="http://server", agent_token="agent-token", mode="monitor",
                       data_dir=Path(tempfile.gettempdir()), **over)


class FakeWs:
    def __init__(self, frames=()):
        self.sent = []
        self.frames = list(frames)

    def send(self, text):
        self.sent.append(json.loads(text))

    def recv(self):
        if self.frames:
            return self.frames.pop(0)
        raise ConnectionError("closed")

    def close(self):
        pass


def journal(*messages, first=1, unit="nginx.service", program="nginx", priority="6"):
    return "".join(json.dumps({
        "__CURSOR": f"c{n}", "PRIORITY": priority, "MESSAGE": message, "_SYSTEMD_UNIT": unit,
        "SYSLOG_IDENTIFIER": program, "__REALTIME_TIMESTAMP": "1700000000000000"}) + "\n"
        for n, message in enumerate(messages, first))


class _TailCase(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.ws = FakeWs()
        self.calls = []
        self.answers = []          # what each command prints, in order; then nothing
        self.patch(logtail.sources, "run", self._run)
        self.patch(JournaldReader, "available", staticmethod(lambda: True))
        self.tail = self.make()

    def patch(self, target, name, value):
        patcher = mock.patch.object(target, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def make(self, **config):
        return logtail.LogTail(_config(**config), self.ws, clock=lambda: self.now)

    def _run(self, argv, timeout, merge_stderr=False):
        self.calls.append(argv)
        return self.answers.pop(0) if self.answers else ""

    def start(self, source="journald", **over):
        return self.tail.handle(json.dumps({"op": "start", "source": source, **over}))

    def later(self, seconds=1.0):
        self.now += seconds
        return self.tail.tick()

    def messages(self):
        return [e["message"] for f in self.ws.sent for e in f.get("lines", ())]


class StartTests(_TailCase):
    def test_it_answers_and_shows_the_last_lines_first(self):
        self.answers = [journal(*[f"old {n}" for n in range(50)])]
        self.assertTrue(self.start())
        self.assertEqual(self.ws.sent[0], {"ok": True})
        self.assertEqual(self.messages(), [f"old {n}" for n in range(30, 50)])

    def test_it_reads_on_from_the_last_line(self):
        self.answers = [journal("one"), journal("two", first=2)]
        self.start()
        self.assertTrue(self.later())
        self.assertIn("--after-cursor=c1", self.calls[1])
        self.assertEqual(self.messages(), ["one", "two"])
        self.assertNotIn("_cursor", self.ws.sent[-1]["lines"][0])

    def test_it_asks_no_more_than_once_a_second(self):
        self.start()
        for _ in range(4):
            self.later(0.2)
        self.assertEqual(len(self.calls), 1)
        self.later(0.2)
        self.assertEqual(len(self.calls), 2)

    def test_nothing_is_read_before_the_start(self):
        for raw in ("not json", "[1]", '{"op": "other"}'):
            self.assertTrue(self.tail.handle(raw))
        self.later(5)
        self.assertEqual((self.calls, self.ws.sent), ([], []))

    def test_a_second_start_changes_nothing(self):
        self.start()
        self.start("syslog")
        self.assertEqual(self.ws.sent, [{"ok": True}])

    def test_what_cannot_be_tailed_is_refused_with_a_reason(self):
        self.assertFalse(self.start("file"))
        self.assertEqual(self.ws.sent, [{"ok": False, "error": "bad_source"}])
        self.patch(JournaldReader, "available", staticmethod(lambda: False))
        self.assertFalse(self.start())
        self.assertEqual(self.ws.sent[-1], {"ok": False, "error": "no_journal"})
        self.assertEqual(self.calls, [])

    def test_a_close_ends_it(self):
        self.start()
        self.assertFalse(self.tail.handle({"t": "close"}))


class FilterTests(_TailCase):
    def test_a_stream_is_a_unit_with_or_without_its_ending_or_a_program(self):
        for stream, found in (("nginx.service", True), ("nginx", True), ("sudo", True),
                              ("ngi*", True), ("ssh", False)):
            with self.subTest(stream=stream):
                self.ws.sent.clear()
                self.tail = self.make()
                self.answers = [journal("x", program="sudo")]
                self.start(stream=stream)
                self.assertEqual(self.messages(), ["x"] if found else [])

    def test_severity_and_text(self):
        self.answers = [journal("Disk FULL", priority="3") + journal("disk full", priority="6")
                        + journal("other", priority="3")]
        self.start(min_severity=3, grep="disk full")
        self.assertEqual(self.messages(), ["Disk FULL"])

    def test_the_text_is_not_a_pattern(self):
        self.answers = [journal("a.b", "aXb")]
        self.start(grep="a.b")
        self.assertEqual(self.messages(), ["a.b"])


class LimitTests(_TailCase):
    def test_a_frame_holds_a_hundred_lines_and_a_second_two_hundred(self):
        self.answers = ["", journal(*[str(n) for n in range(250)])]
        self.start()
        self.later()
        self.assertEqual(self.ws.sent[1], {"dropped": 50})
        self.assertEqual([len(f["lines"]) for f in self.ws.sent[2:]], [100, 100])
        self.assertEqual(self.messages()[0], "50")     # the newest are the ones kept

    def test_long_lines_count_by_their_length(self):
        self.answers = ["", journal(*["x" * 9000 for _ in range(200)])]
        self.start()
        self.later()
        sent = sum(len(m) for m in self.messages())
        self.assertLessEqual(sent, logtail.CHARS_PER_SECOND)
        self.assertEqual(self.ws.sent[1]["dropped"] + len(self.messages()), 200)
        for frame in self.ws.sent[2:]:
            self.assertLessEqual(sum(len(e["message"]) for e in frame["lines"]), logtail.FRAME_CHARS)

    def test_it_ends_after_half_an_hour_and_reads_no_more(self):
        self.start()
        self.assertFalse(self.later(logtail.MAX_SECONDS))
        self.assertEqual(self.ws.sent[-1], {"done": "time_limit"})
        self.assertEqual(len(self.calls), 1)

    def test_a_log_that_keeps_refusing_ends_it(self):
        self.answers = [journal("x"), None, None, None]
        self.start()
        self.assertEqual([self.later(), self.later(), self.later()], [True, True, False])
        self.assertEqual(self.ws.sent[-1], {"done": "log_gone"})

    def test_one_refusal_is_forgiven(self):
        self.answers = [journal("x"), None, None, journal("y", first=2), None, None]
        self.start()
        self.assertTrue(all([self.later() for _ in range(5)]))


class FileTests(_TailCase):
    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve() / "log"
        self.root.mkdir()
        self.patch(SyslogFileReader, "ROOT", str(self.root))
        (self.root / "syslog").write_text("<11>first\n")

    def append(self, name, text):
        with (self.root / name).open("a") as fh:
            fh.write(text)

    def test_the_systems_own_log_is_followed(self):
        self.start("syslog")
        self.append("syslog", "<11>second\n")
        self.later()
        self.assertEqual(self.messages(), ["first", "second"])
        self.assertEqual(self.calls, [])

    def test_a_file_is_named_with_or_without_its_folder(self):
        (self.root / "app").mkdir()
        (self.root / "app" / "web.log").write_text("hi\n")
        for stream in ("app/web.log", f"{self.root}/app/web.log"):
            self.tail = self.make()
            self.start("syslog", stream=stream)
        self.assertEqual(self.messages(), ["hi", "hi"])

    def test_nothing_outside_the_log_folder_is_read(self):
        secret = self.root.parent / "shadow"
        secret.write_text("root:secret\n")
        (self.root / "link.log").symlink_to(secret)
        (self.root / "syslog.1").write_text("rotated\n")
        for stream in ("../shadow", str(secret), "link.log", "syslog.1", "missing.log", "app"):
            with self.subTest(stream=stream):
                self.tail = self.make()
                self.assertFalse(self.start("syslog", stream=stream))
                self.assertEqual(self.ws.sent[-1], {"ok": False, "error": "no_file"})
        self.assertEqual(self.messages(), [])

    def test_a_file_swapped_for_a_link_stops_giving_lines(self):
        secret = self.root.parent / "shadow"
        secret.write_text("root:secret\n")
        self.start("syslog", stream="syslog")
        (self.root / "syslog").unlink()
        (self.root / "syslog").symlink_to(secret)
        self.later()
        self.assertEqual(self.messages(), ["first"])


class EventLogTests(_TailCase):
    def setUp(self):
        super().setUp()
        self.patch(logtail.sys, "platform", "win32")

    @staticmethod
    def events(*records, level=2):
        return json.dumps([{"Id": 1, "Level": level, "Provider": "p", "RecordId": r,
                            "TimeCreated": "2026-12-16T12:00:00Z", "Message": f"event {r}"}
                           for r in records])

    def test_events_are_read_on_from_their_record_every_few_seconds(self):
        self.answers = [self.events(8, 9), self.events(10)]
        self.start("eventlog", stream="system")
        self.assertIn("-MaxEvents 50", self.calls[0][-1])
        self.later()
        self.assertEqual(len(self.calls), 1)
        self.later(2)
        self.assertIn("$floor=[int64]9", self.calls[1][-1])
        self.assertEqual(self.messages(), ["event 8", "event 9", "event 10"])

    def test_the_security_log_needs_this_hosts_own_permission(self):
        self.assertFalse(self.start("eventlog", stream="Security"))
        self.assertEqual(self.ws.sent, [{"ok": False, "error": "security_log_off"}])
        self.start("eventlog")          # everything means everything allowed
        self.assertFalse(any("'Security'" in call[-1] for call in self.calls))
        self.tail = self.make(allow_security_log=True)
        self.assertTrue(self.start("eventlog", stream="Security"))

    def test_an_unknown_channel_never_reaches_powershell(self):
        self.assertFalse(self.start("eventlog", stream="x'; calc"))
        self.assertEqual(self.ws.sent, [{"ok": False, "error": "no_channel"}])
        self.assertEqual(self.calls, [])

    def test_there_is_none_elsewhere(self):
        self.patch(logtail.sys, "platform", "linux")
        self.assertFalse(self.start("eventlog"))
        self.assertEqual(self.ws.sent, [{"ok": False, "error": "no_event_log"}])


class ContainerTests(_TailCase):
    PS = "web\tUp 2 minutes\nold\tExited (0) 1 hour ago\n"

    def test_a_running_container_is_read_on_from_its_last_line(self):
        one, two = "2026-12-16T12:00:00.000000000Z", "2026-12-16T12:00:01.000000000Z"
        self.answers = [self.PS, f"{one} first\n", f"{one} first\n{two} second\n"]
        self.start("container", stream="web")
        self.later()
        self.assertEqual(self.messages(), ["first", "second"])
        self.assertIn(one, self.calls[-1])
        self.assertEqual(self.calls[-1][-2:], ["--", "web"])

    def test_a_container_that_is_not_there_is_refused(self):
        for stream, listed, code in (("old", self.PS, "container_not_running"),
                                     ("--help", self.PS, "container_not_running"),
                                     ("web", "", "no_docker"), ("web", None, "no_docker")):
            with self.subTest(stream=stream, listed=listed):
                self.answers = [listed]
                self.tail = self.make()
                self.assertFalse(self.start("container", stream=stream))
                self.assertEqual(self.ws.sent[-1], {"ok": False, "error": code})
        self.assertFalse(self.start("container"))
        self.assertEqual(self.ws.sent[-1], {"ok": False, "error": "no_container_name"})


class SessionTests(unittest.TestCase):
    def test_the_log_switch_decides(self):
        self.assertTrue(sessions.allowed(_config(), "logtail"))
        self.assertFalse(sessions.allowed(_config(log_ship=False), "logtail"))
        self.assertIn("log_tail", features.advertised(_config()))
        self.assertNotIn("log_tail", features.advertised(_config(log_ship=False)))

    def test_a_session_ends_when_the_tail_does(self):
        ws = FakeWs([json.dumps({"op": "start", "source": "nope"})])
        thread = sessions.SessionThread(_config(), {"sid": "s", "kind": "logtail"},
                                        ws_factory=lambda url, token: ws)
        thread.run()
        self.assertEqual(thread.reason, "bad_source")
        self.assertEqual(ws.sent, [{"ok": False, "error": "bad_source"}])

    def test_tails_and_shells_do_not_take_each_others_places(self):
        class Busy:
            def __init__(self, kind):
                self.kind = kind

            def is_alive(self):
                return True

        for kind, held, opened in (("shell", ["logtail"] * 5, True), ("shell", ["docker"] * 3, False),
                                   ("logtail", ["shell"] * 3, True), ("logtail", ["logtail"] * 5, False)):
            with self.subTest(kind=kind, held=held):
                wake = sessions.WakeThread(_config(), lambda: None, lambda: True)
                wake._running = [Busy(k) for k in held]
                with mock.patch.object(sessions, "check_ticket", return_value={"sid": "s", "kind": kind}), \
                        mock.patch.object(sessions, "allowed", return_value=True), \
                        mock.patch.object(sessions, "SessionThread") as made:
                    wake._open({"kind": kind})
                self.assertEqual(made.called, opened)


if __name__ == "__main__":
    unittest.main()
