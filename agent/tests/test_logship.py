"""logs.2: the agent log-ship feature — readers, rules, batching, cursors.

The safety net blocks the real journald/docker/powershell binaries, so the
readers are exercised through their pure ``parse``/``build_command`` halves and
the shipper through a fake ``run`` and a fake server; files are real ones in a
temporary ``/var/log``. Nothing here runs a system tool.
"""
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import tests._safety_net  # noqa: F401 — the guard, even when this file is run on its own

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# isort: split
from vigil_agent import features
from vigil_agent.config import AgentConfig, load_config
from vigil_agent.logship import shipper, sources
from vigil_agent.logship.shipper import BatchTooLarge, RateCap, RuleSet, Shipper
from vigil_agent.logship.sources import (ContainerLogReader, JournaldReader,
                                         SyslogFileReader, WindowsEventLogReader)
from vigil_agent.logship.state import CursorStore


def _entry(source="journald", stream="x", severity=6, message="m", ts=None):
    return {"source": source, "stream": stream, "severity": severity,
            "ts": ts, "message": message, "fields": {}}


# ── feature advertisement + config kill switch ───────────────────────────────

class FeatureTests(unittest.TestCase):
    def _cfg(self, **kw):
        return AgentConfig(server_url="https://v", agent_token="t", mode="monitor", **kw)

    def test_log_ship_is_a_static_feature(self):
        self.assertIn("log_ship", features.FEATURES)

    def test_advertised_by_default(self):
        self.assertIn("log_ship", features.advertised(None))
        self.assertIn("log_ship", features.advertised(self._cfg()))

    def test_kill_switch_removes_the_feature(self):
        self.assertNotIn("log_ship", features.advertised(self._cfg(log_ship=False)))


class ConfigTests(unittest.TestCase):
    def _write(self, text):
        fd, path = tempfile.mkstemp(suffix=".yml")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        self.addCleanup(os.unlink, path)
        return Path(path)

    def _base(self, extra=""):
        return self._write('server_url: "https://v"\nagent_token: "t"\nmode: monitor\n' + extra)

    def test_defaults(self):
        cfg = load_config(self._base())
        self.assertTrue(cfg.log_ship)
        self.assertFalse(cfg.allow_security_log)

    def test_kill_switch_parses_off(self):
        self.assertFalse(load_config(self._base("log_ship: false\n")).log_ship)
        self.assertFalse(load_config(self._base("log_ship: off\n")).log_ship)
        self.assertTrue(load_config(self._base("log_ship: true\n")).log_ship)

    def test_allow_security_log_is_strict(self):
        self.assertTrue(load_config(self._base("allow_security_log: true\n")).allow_security_log)
        # A quoted "true" must not arm reading the Security log.
        self.assertFalse(load_config(self._base('allow_security_log: "true"\n')).allow_security_log)


# ── journald ─────────────────────────────────────────────────────────────────

def _journal(*records):
    return "\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n"


class JournaldTests(unittest.TestCase):
    def test_parse_maps_severity_stream_time_and_cursor(self):
        entries, cursor = JournaldReader.parse(_journal(
            {"__CURSOR": "v=1", "PRIORITY": "3", "MESSAGE": "disk failing",
             "_SYSTEMD_UNIT": "nginx.service", "SYSLOG_IDENTIFIER": "nginx", "__REALTIME_TIMESTAMP": "1790856000000000"},
            {"__CURSOR": "v=2", "MESSAGE": "job ran", "SYSLOG_IDENTIFIER": "cron"}))
        self.assertEqual([(e["severity"], e["stream"], e["message"]) for e in entries],
                         [(3, "nginx.service", "disk failing"), (6, "cron", "job ran")])
        self.assertEqual(datetime.fromisoformat(entries[0]["ts"]).timestamp(), 1790856000)
        self.assertEqual(entries[0]["fields"], {"program": "nginx"})
        self.assertEqual(cursor, "v=2")

    def test_every_form_a_message_takes(self):
        for value, text in (([0x63, 0x61, 0x66, 0xe9], "caf\ufffd"), (["one", "two"], "one\ntwo"),
                            (None, ""), ("@alice logged in", "@alice logged in"),
                            ("a\u2028b", "a\u2028b")):
            entries, _ = JournaldReader.parse(_journal({"MESSAGE": value}))
            self.assertEqual([e["message"] for e in entries], [text])

    def test_parse_skips_garbage(self):
        entries, cursor = JournaldReader.parse("not json\n[1]\n" + _journal({"MESSAGE": "x"}))
        self.assertEqual([e["message"] for e in entries], ["x"])
        self.assertIsNone(cursor)

    def test_every_read_is_bounded(self):
        for cursor in (None, "s=1"):
            argv = JournaldReader.build_command(cursor)
            self.assertTrue(any(a.startswith("--lines=") for a in argv))
            self.assertIn("--all", argv)  # without it a long message is null
        self.assertIn("--after-cursor=s=1", argv)


# ── files under /var/log ─────────────────────────────────────────────────────

class VarLogCase(unittest.TestCase):
    """A real folder standing in for ``/var/log``."""

    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.root = os.path.join(self.dir, "log")
        os.mkdir(self.root)
        patcher = patch.object(SyslogFileReader, "ROOT", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.path = os.path.join(self.root, "app.log")

    def write(self, text, path=None, mode="w"):
        with open(path or self.path, mode) as fh:
            fh.write(text)

    def read(self, state=None, path=None):
        lines, after = SyslogFileReader.read(path or self.path, state)
        return [text for text, _ in lines], after


@unittest.skipIf(sys.platform == "win32", "files are read on unix only")
class SyslogPathTests(VarLogCase):
    def test_only_files_below_the_root_open(self):
        self.write("x\n")
        outside = os.path.join(self.dir, "shadow")
        self.write("secret\n", outside)
        os.symlink(outside, os.path.join(self.root, "link"))
        os.symlink(self.dir, os.path.join(self.root, "folder"))
        os.mkfifo(os.path.join(self.root, "pipe"))
        for path in (outside, self.root, "app.log", f"{self.root}/../shadow", f"{self.root}/link",
                     f"{self.root}/folder/shadow", f"{self.root}/pipe", f"{self.root}/gone", None):
            self.assertIsNone(SyslogFileReader.open(path), path)
        with SyslogFileReader.open(self.path) as fh:
            self.assertEqual(fh.read(), b"x\n")

    def test_the_root_may_itself_be_a_link(self):
        """On a Mac /var is one."""
        self.write("x\n")
        link = os.path.join(self.dir, "var")
        os.symlink(self.root, link)
        with patch.object(SyslogFileReader, "ROOT", link):
            self.assertEqual(self.read(path=f"{link}/app.log")[0], ["x"])

    def test_a_file_swapped_for_a_link_after_the_check_is_not_read(self):
        folder = os.path.join(self.root, "db")
        os.mkdir(folder)
        self.write("ok\n", f"{folder}/shadow")
        self.write("secret\n", os.path.join(self.dir, "shadow"))
        real_open = os.open

        def swap(path, flags, *a, **kw):
            os.rename(folder, folder + ".moved")
            os.symlink(self.dir, folder)
            return real_open(path, flags, *a, **kw)

        with patch.object(sources.os, "open", swap):
            self.assertIsNone(SyslogFileReader.open(f"{folder}/shadow"))

    def test_files_named_by_a_rule_match_as_the_server_matches(self):
        os.mkdir(os.path.join(self.root, "nginx"))
        for name in ("syslog", "nginx/access.log", "nginx/access.log.1", "nginx/access.log.2.gz",
                     "cron-20261201", "app.log"):
            self.write("", os.path.join(self.root, name))
        def found(patterns, defaults=False):
            return [os.path.relpath(p, self.root) for p in SyslogFileReader.files(patterns, defaults)]
        self.assertEqual(found([f"{self.root}/*"]), ["app.log", "syslog", "nginx/access.log"])
        self.assertEqual(found(["*/nginx/*"]), ["nginx/access.log"])
        self.assertEqual(found(["access.log"]), [])  # the server would refuse it too
        self.assertEqual(found([], defaults=True), ["syslog"])


@unittest.skipIf(sys.platform == "win32", "files are read on unix only")
class SyslogReadTests(VarLogCase):
    def test_only_new_complete_lines(self):
        self.write("a\r\nb\npart")
        lines, state = self.read()
        self.assertEqual(lines, ["a", "b"])
        self.write("ial\nc\n", mode="a")
        lines, state = self.read(state)
        self.assertEqual(lines, ["partial", "c"])
        self.assertEqual(self.read(state)[0], [])

    def test_the_state_after_each_line_resumes_there(self):
        self.write("a\nb\nc\n")
        lines, _ = SyslogFileReader.read(self.path, None)
        self.assertEqual(self.read(lines[0][1])[0], ["b", "c"])

    def test_rotation_finishes_the_old_file_first(self):
        self.write("one\n")
        _, state = self.read()
        self.write("two\n", mode="a")
        os.rename(self.path, self.path + ".1")
        self.write("three\n")
        lines, state = self.read(state)
        self.assertEqual(lines, ["two"])
        self.assertEqual(self.read(state)[0], ["three"])

    def test_a_file_cut_short_in_place_starts_over(self):
        self.write("a long first line\n")
        _, state = self.read()
        self.write("new\n")
        self.assertEqual(self.read(state)[0], ["new"])

    def test_the_first_read_of_a_big_file_takes_its_end(self):
        self.write("".join(f"line {i}\n" for i in range(100)))
        with patch.object(SyslogFileReader, "INITIAL_BYTES", 30):
            self.assertEqual(self.read()[0], ["line 97", "line 98", "line 99"])

    def test_one_read_is_bounded_and_the_next_goes_on(self):
        self.write("aaaa\nbbbb\nx" + "y" * 40 + "\nend\n")
        seen, state = [], None
        with patch.object(SyslogFileReader, "PASS_BYTES", 12):
            for _ in range(8):
                lines, state = self.read(state)
                seen += lines
        self.assertEqual("".join(seen), "aaaabbbbx" + "y" * 40 + "end")

    def test_a_file_that_is_not_text_is_passed_over(self):
        with open(self.path, "wb") as fh:
            fh.write(b"\0\1binary\n")
        lines, state = self.read()
        self.assertEqual(lines, [])
        self.write("text\n", mode="a")
        self.assertEqual(self.read(state)[0], ["text"])

    def test_parse_line(self):
        now = datetime(2026, 1, 2, tzinfo=timezone.utc)
        entry = SyslogFileReader.parse("/var/log/x", "<3>kernel: failing", now)
        self.assertEqual((entry["severity"], entry["message"], entry["ts"], entry["stream"]),
                         (3, "kernel: failing", None, "/var/log/x"))
        iso = "2026-01-01T10:00:00.123456+02:00"
        self.assertEqual(SyslogFileReader.parse("f", iso + " h app: x", now)["ts"], iso)
        for line, year in (("Dec 31 23:00:00 h app: x", 2025), ("Jan  1 08:00:00 h app: x", 2026)):
            self.assertEqual(datetime.fromisoformat(
                SyslogFileReader.parse("f", line, now)["ts"]).year, year)
        for line in ("Feb 31 10:00:00 h", "Foo 1 10:00:00 h", "no time"):
            self.assertIsNone(SyslogFileReader.parse("f", line, now)["ts"])


# ── Windows Event Log ────────────────────────────────────────────────────────

class WindowsEventLogTests(unittest.TestCase):
    def test_channels_gate_security(self):
        self.assertEqual(WindowsEventLogReader.channels(False), ["Application", "System"])
        self.assertIn("Security", WindowsEventLogReader.channels(True))

    def test_parse(self):
        event = {"Id": 41, "Level": 2, "Provider": "Kernel-Power", "Message": "rebooted",
                 "TimeCreated": "2026-10-01T12:00:00.0000000Z", "RecordId": 5001}
        entries, floor = WindowsEventLogReader.parse(
            "System", json.dumps([event, {**event, "Level": 0, "RecordId": 5002, "Message": None}]))
        self.assertEqual([(e["severity"], e["message"]) for e in entries], [(3, "rebooted"), (6, "")])
        self.assertEqual(entries[0]["fields"], {"id": 41, "provider": "Kernel-Power"})
        self.assertEqual(floor, "5002")
        self.assertEqual(WindowsEventLogReader.parse("System", json.dumps(event))[1], "5001")
        for nothing in ("", "[]", "oops"):
            self.assertEqual(WindowsEventLogReader.parse("System", nothing), ([], None))

    def test_the_script_holds_its_values(self):
        """-Command passes no arguments on, so they must be in the script."""
        argv = WindowsEventLogReader.build_command("System", "5002")
        self.assertEqual(len(argv), 5)
        self.assertIn("-LogName 'System'", argv[-1])
        self.assertIn("[int64]5002", argv[-1])
        self.assertIn("[int64]0;", WindowsEventLogReader.build_command("System", "1;evil")[-1])
        for channel in ("System; rm", "Setup", "'"):
            with self.assertRaises(ValueError):
                WindowsEventLogReader.build_command(channel, 0)


# ── container logs ───────────────────────────────────────────────────────────

class ContainerReaderTests(unittest.TestCase):
    ONE, TWO, THREE = (f"2026-10-01T12:00:0{i}.000000000Z" for i in (1, 2, 3))

    def test_parse_orders_both_outputs_and_skips_what_was_read(self):
        text = f"{self.ONE} out\r\n{self.THREE} last\n{self.TWO} err\nError response from daemon\n"
        entries, last = ContainerLogReader.parse("api", text, None)
        self.assertEqual([e["message"] for e in entries], ["out", "err", "last"])
        self.assertEqual((entries[0]["ts"], entries[0]["stream"], last), (self.ONE, "api", self.THREE))
        # --since includes its own moment
        self.assertEqual([e["message"] for e in ContainerLogReader.parse("api", text, self.TWO)[0]], ["last"])

    def test_every_read_is_bounded(self):
        self.assertIn("--tail", ContainerLogReader.build_command("api", None))
        argv = ContainerLogReader.build_command("api", self.ONE)
        self.assertIn("--tail", argv)
        self.assertEqual(argv[argv.index("--since") + 1], self.ONE)
        self.assertEqual(argv[-1], "api")

    def test_list(self):
        self.assertEqual(ContainerLogReader.parse_list("web\tUp 3 hours\nold,x/y\tExited (1) 2 days ago\n"),
                         (["web"], ["old"]))


class RunTests(unittest.TestCase):
    def test_bad_bytes_and_both_outputs(self):
        code = "import sys;sys.stdout.buffer.write(b'caf\\xe9');sys.stdout.flush();sys.stderr.write('err')"
        self.assertEqual(sources.run([sys.executable, "-c", code], 20), "caf\ufffd")
        self.assertIn("err", sources.run([sys.executable, "-c", code], 20, merge_stderr=True))

    def test_refused_missing_and_slow_are_told_apart(self):
        self.assertIsNone(sources.run([sys.executable, "-c", "raise SystemExit(1)"], 20))
        self.assertEqual(sources.run(["no-such-program-here"], 1), "")
        self.assertEqual(sources.run([sys.executable, "-c", "import time;time.sleep(9)"], 0.2), "")


# ── rule matching + rate cap + batching ──────────────────────────────────────

class RuleSetTests(unittest.TestCase):
    def _rules(self, entries, mlpm=100):
        return RuleSet({"rules": entries, "max_lines_per_minute": mlpm})

    def test_empty_rules_ship_nothing(self):
        self.assertFalse(self._rules([]).ships("journald", "x", 3, "hi"))

    def test_one_entry_admits_never_across_entries(self):
        # Entry A allows journald only; B allows syslog only. A journald line
        # must be judged against A, not widened by B.
        rs = self._rules([
            {"sources": ["journald"], "streams": [], "min_severity": 7, "exclude_patterns": []},
            {"sources": ["syslog"], "streams": ["/var/log/*"], "min_severity": 3, "exclude_patterns": []},
        ])
        self.assertTrue(rs.ships("journald", "unit", 7, "hi"))
        self.assertFalse(rs.ships("journald", "unit", 7, "hi") and rs.ships("container", "x", 1, "hi"))

    def test_severity_is_inclusive_lower_is_worse(self):
        rs = self._rules([{"sources": [], "streams": [], "min_severity": 3, "exclude_patterns": []}])
        self.assertTrue(rs.ships("journald", "u", 2, "x"))   # worse than 3
        self.assertTrue(rs.ships("journald", "u", 3, "x"))   # exactly at min
        self.assertFalse(rs.ships("journald", "u", 4, "x"))  # above min is dropped

    def test_stream_globs_are_fnmatch(self):
        rs = self._rules([{"sources": [], "streams": ["nginx*"], "min_severity": 7, "exclude_patterns": []}])
        self.assertTrue(rs.ships("journald", "nginx.service", 7, "x"))
        self.assertFalse(rs.ships("journald", "redis.service", 7, "x"))

    def test_excludes_are_per_entry(self):
        # Entry A excludes "heartbeat"; entry B (also journald) does not, so a
        # journald heartbeat still ships through B.
        rs = self._rules([
            {"sources": ["journald"], "streams": [], "min_severity": 7, "exclude_patterns": ["heartbeat"]},
            {"sources": ["journald"], "streams": ["redis*"], "min_severity": 7, "exclude_patterns": []},
        ])
        self.assertFalse(rs.ships("journald", "nginx", 7, "a heartbeat line"))
        self.assertTrue(rs.ships("journald", "redis-0", 7, "a heartbeat line"))

    def test_bad_regex_is_skipped_not_fatal(self):
        rs = self._rules([{"sources": [], "streams": [], "min_severity": 7, "exclude_patterns": ["[unclosed"]}])
        self.assertTrue(rs.ships("journald", "x", 7, "anything"))  # the broken pattern just isn't applied

    def test_an_exclude_sees_the_start_of_a_line(self):
        rs = self._rules([{"sources": [], "streams": [], "min_severity": 7, "exclude_patterns": ["needle"]}])
        self.assertFalse(rs.ships("journald", "x", 7, "x" * (shipper.EXCLUDE_WINDOW - 6) + "needle"))
        self.assertTrue(rs.ships("journald", "x", 7, "x" * shipper.EXCLUDE_WINDOW + "needle"))

    def test_a_slow_exclude_sees_less_each_time(self):
        rs = self._rules([{"sources": [], "streams": [], "min_severity": 7, "exclude_patterns": ["a"]}])
        with patch.object(shipper, "SLOW_MATCH", -1):
            for _ in range(9):
                rs.ships("journald", "x", 7, "b")
        self.assertEqual(rs.rules[0]["excludes"][0][1], shipper.EXCLUDE_WINDOW_MIN)
        self.assertFalse(rs.ships("journald", "x", 7, "a"))

    def test_a_payload_of_the_wrong_shape_ships_nothing_or_falls_back(self):
        for payload in (None, [], {"rules": "x"}, {"rules": [3]}):
            self.assertFalse(RuleSet(payload).ships("journald", "x", 0, "m"))
        self.assertEqual(RuleSet({"max_lines_per_minute": "x"}).max_lines_per_minute, 600)


class RateCapTests(unittest.TestCase):
    def test_caps_within_a_minute(self):
        cap = RateCap(10)
        self.assertEqual([cap.allow(7, 0.0), cap.allow(7, 30.0), cap.allow(1, 30.0), cap.allow(10, 61.0)],
                         [7, 3, 0, 10])
        self.assertEqual(RateCap(0).allow(5, 0.0), 0)


class BatchTests(unittest.TestCase):
    def test_respects_both_limits_as_sent(self):
        entries = [_entry(message=f"é{i} " + "x" * 1000) for i in range(50)]
        self.assertEqual([len(b) for b in shipper.batch(entries, max_entries=20)], [20, 20, 10])
        groups = shipper.batch(entries, max_bytes=20_000)
        self.assertGreater(len(groups), 1)
        self.assertEqual([e for g in groups for e in g], entries)
        for group in groups:
            self.assertLessEqual(len(json.dumps(group)), 20_000)

    def test_an_oversized_entry_stands_alone(self):
        huge = _entry(message="x" * 30_000)
        self.assertEqual([len(b) for b in shipper.batch([_entry(), huge, _entry()], max_bytes=20_000)], [1, 1, 1])


# ── cursor store ─────────────────────────────────────────────────────────────

class CursorStoreTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = Path(self.dir) / "log_cursors.json"
        self.store = CursorStore(self.path)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_round_trip(self):
        self.store.save({"journald": "s=1", "container:api": "2026-10-01T00:00:00Z"})
        self.assertEqual(self.store.load(), {"journald": "s=1", "container:api": "2026-10-01T00:00:00Z"})

    def test_missing_file_loads_empty(self):
        self.assertEqual(self.store.load(), {})

    def test_corrupt_file_loads_empty(self):
        self.path.write_text("{not json")
        self.assertEqual(self.store.load(), {})

    def test_written_mode_is_0600(self):
        self.store.save({"a": "b"})
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)

    def test_written_atomically_leaves_no_temp_and_keeps_old_on_failure(self):
        self.store.save({"keep": "old"})
        real_replace = os.replace
        with patch("vigil_agent.logship.state.os.replace",
                   side_effect=OSError("simulated crash")) as rep:
            with self.assertRaises(OSError):
                self.store.save({"keep": "new"})
            rep.assert_called_once()
        # The original content survived the failed replace...
        self.assertEqual(self.store.load(), {"keep": "old"})
        # ...and no temp file was left behind.
        leftovers = [p for p in os.listdir(self.dir) if p != self.path.name]
        self.assertEqual(leftovers, [])
        self.assertEqual(os.replace, real_replace)


# ── the shipper ──────────────────────────────────────────────────────────────

ALL = {"sources": [], "streams": [], "min_severity": 7, "exclude_patterns": []}


class _Store:
    def __init__(self, cursors=None):
        self.saved = [dict(cursors or {})]

    def load(self):
        return dict(self.saved[-1])

    def save(self, cursors):
        self.saved.append(dict(cursors))


class _Server:
    """Takes what it is sent, or refuses it."""

    def __init__(self):
        self.lines, self.cursors, self.calls = [], {}, 0
        self.down, self.most = False, 10_000

    def __call__(self, config, entries, cursors):
        self.calls += 1
        if self.down:
            raise ConnectionError("down")
        if len(entries) > self.most:
            raise BatchTooLarge
        assert not any("_cursor" in e for e in entries)
        self.lines += [e["message"] for e in entries]
        self.cursors = cursors


class ShipperCase(unittest.TestCase):
    def setUp(self):
        self.server, self.store, self.log, self.now = _Server(), _Store(), [], 100.0
        self.shipper = self.make()

    def make(self, *rules, cap=100_000, **kw):
        config = AgentConfig(server_url="https://v", agent_token="t", mode="monitor")
        kw.setdefault("collect", self.collect)
        made = Shipper(config, store=self.store, send=self.server, **kw)
        made.learn({"log_ship": {"rules": list(rules) or [ALL], "max_lines_per_minute": cap}})
        return made

    def collect(self, rules, now):
        """A journal whose cursor is a line number."""
        start = int(self.shipper.position("journald") or 0)
        for i, message in enumerate(self.log[start:], start + 1):
            yield {**_entry(message=message), "_cursor": {"key": "journald", "value": str(i)}}
        self.shipper.advance("journald", str(len(self.log)))

    def step(self, seconds=5.0):
        self.now += seconds
        self.shipper.run_once(self.now)


class ShipperTests(ShipperCase):
    def test_each_line_is_sent_once_in_order(self):
        for count in (3, 0, 4500, 1):  # 4500 takes three requests
            self.log += [f"{len(self.log) + i}" for i in range(count)]
            self.step()
        self.assertEqual(self.server.lines, self.log)
        self.assertEqual(self.server.cursors, {"journald": str(len(self.log))})

    def test_lines_not_to_be_sent_are_read_once(self):
        self.shipper = self.make({**ALL, "exclude_patterns": ["noise"]})
        self.log += ["noise"] * 5
        self.step()
        self.assertEqual(self.shipper.position("journald"), "5")
        self.assertEqual((self.server.calls, self.store.saved[-1]), (0, {"journald": "5"}))

    def test_an_outage_loses_nothing_and_holds_one_read(self):
        self.log += ["a", "b"]
        self.server.down = True
        self.step()
        self.log += ["c", "d"]
        self.step(6)
        self.assertEqual(len(self.store.saved), 1)  # nothing delivered, nothing written down
        self.assertEqual(len(self.shipper._pending), 2)
        self.server.down = False
        self.step(400)
        self.assertEqual(self.server.lines, ["a", "b", "c", "d"])

    def test_a_restart_during_an_outage_loses_nothing(self):
        self.log += ["a"]
        self.step()
        self.server.down = True
        self.log += ["b", "c"]
        self.step()
        self.server.down, self.shipper = False, self.make()
        self.step()
        self.assertEqual(self.server.lines, ["a", "b", "c"])

    def test_a_down_server_is_asked_less_and_less_often(self):
        self.log += ["a"]
        self.server.down = True
        waits = []
        for _ in range(8):
            self.step(1000)
            waits.append(self.shipper.backoff)
            calls = self.server.calls
            self.shipper.run_once(self.now + self.shipper.backoff - 1)
            self.assertEqual(self.server.calls, calls)
        self.assertEqual(waits, [5, 10, 20, 40, 80, 160, 300, 300])

    def test_a_batch_too_large_is_split(self):
        self.server.most = 2
        self.log += list("abcdefg")
        self.step()
        self.assertEqual(self.server.lines, self.log)

    def test_half_a_batch_taken_is_not_sent_again(self):
        self.log += list("abcd")
        taken = []

        def send(config, entries, cursors):
            if len(entries) > 2:
                raise BatchTooLarge
            if taken and not self.server.down:
                self.server.down = True
                raise ConnectionError
            taken.extend(e["message"] for e in entries)

        self.shipper = self.make()
        self.shipper._send = send
        self.step()
        self.assertEqual((taken, self.store.saved[-1]), (["a", "b"], {"journald": "2"}))
        self.step(10)
        self.assertEqual(taken, list("abcd"))

    def test_a_line_the_server_cannot_take_does_not_block_the_rest(self):
        self.server.most = 0
        self.log += ["huge"]
        self.step()
        self.server.most = 9
        self.log += ["next"]
        self.step()
        self.assertEqual(self.server.lines, ["next"])

    def test_the_allowance_holds_across_check_ins_and_keeps_the_worst(self):
        entries = [_entry(severity=s, message=str(s)) for s in (6, 3, 7, 2)]
        self.shipper = self.make(cap=2, collect=lambda rules, now: entries)
        self.step()
        self.assertEqual(self.server.lines, ["3", "2"])
        self.shipper.learn({"log_ship": {"rules": [ALL], "max_lines_per_minute": 2}})
        self.step()
        self.assertEqual(len(self.server.lines), 2)
        self.step(60)
        self.assertEqual(len(self.server.lines), 4)

    def test_the_position_is_not_written_on_every_idle_pass(self):
        self.shipper = self.make({**ALL, "exclude_patterns": ["."]})
        for _ in range(12):
            self.log.append("x")
            self.step(5)
        self.assertEqual(len(self.store.saved), 2)

    def test_a_check_in_never_waits_for_a_slow_log(self):
        reading, done = threading.Event(), threading.Event()
        self.addCleanup(done.set)

        def slow(rules, now):
            reading.set()
            done.wait(10)
            return []

        made = self.make(collect=slow)
        threading.Thread(target=made.run_once, args=(1.0,), daemon=True).start()
        self.assertTrue(reading.wait(5))
        learned = threading.Thread(target=made.learn, args=({"log_ship": {"rules": []}},), daemon=True)
        learned.start()
        learned.join(5)
        self.assertFalse(learned.is_alive())

    def test_learn(self):
        made = self.shipper
        made.learn({"log_cursors": {"journald": "7", "bad": 3}})
        self.assertEqual(made.position("journald"), "7")  # a reinstalled agent goes on from there
        made.learn({"log_cursors": {"journald": "5"}})
        self.assertEqual(made.position("journald"), "7")  # an older answer takes nothing back
        rules = made.rules
        made.learn({"log_ship": {"rules": [ALL], "max_lines_per_minute": 100_000}})
        self.assertIs(made.rules, rules)
        for nothing in (None, [], {"tasks": []}, {"log_ship": 3, "log_cursors": 3}):
            made.learn(nothing)
        self.assertIs(made.rules, rules)
        made.learn({"log_ship": {"rules": []}})
        self.log += ["a"]
        self.step()
        self.assertEqual(self.server.calls, 0)


class CollectTests(VarLogCase):
    """What the rules make the shipper read, with ``run`` faked."""

    def collect(self, *rules, platform="linux", journal=True, now=0.0, cursors=None, security=False):
        self.argv = []
        config = AgentConfig(server_url="https://v", agent_token="t", mode="monitor",
                             allow_security_log=security)
        self.shipper = made = getattr(self, "shipper", None) or Shipper(config, store=_Store(cursors))
        with patch.object(shipper, "run", self.run_fake), \
             patch.object(shipper.sys, "platform", platform), \
             patch.object(JournaldReader, "available", staticmethod(lambda: journal)):
            return made._collect_sources(RuleSet({"rules": list(rules)}), now)

    def run_fake(self, argv, timeout, merge_stderr=False):
        self.argv.append(argv)
        answer = self.answers.get(argv[0], "")
        return answer(argv) if callable(answer) else answer

    def setUp(self):
        super().setUp()
        self.answers = {}
        self.write("line\n", os.path.join(self.root, "syslog"))
        self.write("app\n")

    def test_only_the_sources_a_rule_names_are_read(self):
        self.collect({**ALL, "sources": ["container"]})
        self.assertEqual({argv[0] for argv in self.argv}, {"docker"})
        self.collect({**ALL, "sources": ["journald"]})
        self.assertEqual({argv[0] for argv in self.argv}, {"journalctl"})

    def test_system_files_do_not_repeat_the_journal(self):
        def files(*rules, **kw):
            self.shipper = None
            return [e["message"] for e in self.collect(*rules, **kw) if e["source"] == "syslog"]
        self.assertEqual(files(ALL), [])
        self.assertEqual(files(ALL, journal=False), ["line"])
        self.assertEqual(files({**ALL, "sources": ["syslog"]}), ["line"])
        self.assertEqual(files({**ALL, "streams": ["*/app.log"]}), ["app"])
        self.assertEqual(files({**ALL, "sources": ["syslog"]}, platform="win32"), [])

    def test_a_cursor_the_journal_refuses_is_forgotten(self):
        self.answers["journalctl"] = None
        self.collect({**ALL, "sources": ["journald"]}, cursors={"journald": "bad"})
        self.assertIn("--after-cursor=bad", self.argv[0])
        self.collect({**ALL, "sources": ["journald"]})
        self.assertFalse(any("after-cursor" in a for a in self.argv[0]))

    def test_security_needs_this_hosts_consent(self):
        rule = {**ALL, "sources": ["eventlog"], "streams": ["S*"]}
        for security, count in ((False, 1), (True, 2)):
            self.shipper = None
            self.collect(rule, platform="win32", security=security)
            self.assertEqual(len([a for a in self.argv if a[0] == "powershell"]), count)

    def test_containers(self):
        listing = ["web\tUp 1 hour\ndb\tUp 1 hour\nold\tExited (0)\n"]
        stamp = "2026-10-01T12:00:01.000000000Z"
        self.answers["docker"] = lambda argv: listing[0] if argv[1] == "ps" else f"{stamp} hi from {argv[-1]}\n"
        rule = {**ALL, "sources": ["container"], "streams": ["web"]}
        self.assertEqual([e["message"] for e in self.collect(rule)], ["hi from web"])
        self.assertEqual(self.collect(rule, now=5.0), [])
        self.assertEqual(self.argv, [])  # docker is not asked every pass
        # It stopped: its last words are read once more, from where we were.
        listing[0] = "web\tExited (1)\n"
        self.assertEqual(self.collect(rule, now=20.0), [])
        self.assertIn(stamp, self.argv[-1])
        self.collect(rule, now=40.0)
        self.assertEqual(len(self.argv), 1)
        listing[0] = "db\tUp 1 hour\n"  # it is gone, and so is its place
        self.collect(rule, now=60.0)
        self.assertIsNone(self.shipper.position("container:web"))

    def test_one_source_failing_costs_no_line_of_any(self):
        real = SyslogFileReader.read

        def read(path, state):
            if path.endswith("syslog"):
                raise RuntimeError
            return real(path, state)

        rule = {**ALL, "sources": ["journald", "syslog"], "streams": [f"{self.root}/*", "u"]}
        self.answers["journalctl"] = _journal({"MESSAGE": "j", "SYSLOG_IDENTIFIER": "u", "__CURSOR": "1"})
        with patch.object(SyslogFileReader, "read", read):
            self.assertEqual([e["message"] for e in self.collect(rule)], ["j", "app"])


if __name__ == "__main__":
    unittest.main()
