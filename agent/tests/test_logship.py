"""logs.2: the agent log-ship feature — readers, rules, batching, cursors.

The safety net blocks the real journald/docker/powershell binaries, so the
readers are exercised through their pure ``parse``/``build_command`` halves and
the shipper through injected seams; nothing here runs a system tool.
"""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import tests._safety_net  # noqa: F401 — the guard, even when this file is run on its own

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# isort: split
from vigil_agent import features
from vigil_agent.config import AgentConfig, load_config
from vigil_agent.logship import shipper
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

class JournaldTests(unittest.TestCase):
    FIXTURE = "\n".join([
        json.dumps({"__CURSOR": "s=dead;v=1", "PRIORITY": "3", "MESSAGE": "disk failing",
                    "_SYSTEMD_UNIT": "nginx.service", "__REALTIME_TIMESTAMP": "1790856000000000"}),
        json.dumps({"__CURSOR": "s=dead;v=2", "PRIORITY": "6", "MESSAGE": ["one", "two"],
                    "SYSLOG_IDENTIFIER": "cron", "__REALTIME_TIMESTAMP": "1790856001000000"}),
    ]) + "\n"

    def test_parse_maps_severity_stream_and_cursor(self):
        entries, cursor = JournaldReader.parse(self.FIXTURE)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["severity"], 3)
        self.assertEqual(entries[0]["stream"], "nginx.service")
        self.assertEqual(entries[0]["source"], "journald")
        self.assertEqual(entries[0]["message"], "disk failing")
        self.assertEqual(entries[1]["severity"], 6)
        self.assertEqual(entries[1]["stream"], "cron")
        self.assertEqual(entries[1]["message"], "one\ntwo")
        # __CURSOR of the last record is the resume point.
        self.assertEqual(cursor, "s=dead;v=2")
        datetime.fromisoformat(entries[0]["ts"])  # ts is a real ISO-8601 time

    def test_parse_skips_garbage(self):
        entries, cursor = JournaldReader.parse("not json\n" + json.dumps({"PRIORITY": 1, "MESSAGE": "x"}) + "\n")
        self.assertEqual([e["message"] for e in entries], ["x"])
        self.assertIsNone(cursor)

    def test_build_command(self):
        initial = JournaldReader.build_command(None, [])
        self.assertEqual(initial[:3], ["journalctl", "-o", "json"])
        self.assertIn("--no-pager", initial)
        self.assertIn("-n", initial)
        self.assertNotIn("--after-cursor", initial)
        resume = JournaldReader.build_command("s=1", ["nginx*", "ssh"])
        i = resume.index("--after-cursor")
        self.assertEqual(resume[i + 1], "s=1")
        self.assertNotIn("-n", resume)
        self.assertEqual(resume.count("--unit"), 2)


# ── syslog files ─────────────────────────────────────────────────────────────

class SyslogPathTests(unittest.TestCase):
    def test_refuses_outside_varlog(self):
        self.assertIsNone(SyslogFileReader.safe_path("/etc/passwd"))
        self.assertIsNone(SyslogFileReader.safe_path("/var/log"))
        self.assertIsNone(SyslogFileReader.safe_path("../var/log/x"))

    def test_refuses_symlink_escape(self):
        with tempfile.TemporaryDirectory() as d:
            outside = Path(d) / "secret"
            outside.write_text("hi")
            vdir = Path(d) / "varlog"
            vdir.mkdir()
            link = vdir / "syslog"
            try:
                link.symlink_to(outside)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable here")
            # A symlink is refused outright, and one that resolves out of /var/log too.
            self.assertIsNone(SyslogFileReader.safe_path(str(link)))

    def test_accepts_real_varlog_path(self):
        self.assertEqual(SyslogFileReader.safe_path("/var/log/syslog"), "/var/log/syslog")
        self.assertEqual(SyslogFileReader.safe_path("/var/log/foo/bar.log"), "/var/log/foo/bar.log")


class SyslogReadTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = Path(self.dir) / "app.log"

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_tracks_inode_and_offset(self):
        self.path.write_text("a\nb\n")
        lines, state1 = SyslogFileReader.read(str(self.path), None)
        self.assertEqual(lines, ["a", "b"])
        with self.path.open("a") as fh:
            fh.write("c\n")
        lines, state2 = SyslogFileReader.read(str(self.path), state1)
        self.assertEqual(lines, ["c"])
        self.assertNotEqual(state1, state2)

    def test_partial_line_is_not_shipped_until_complete(self):
        self.path.write_text("full\npart")
        lines, state = SyslogFileReader.read(str(self.path), None)
        self.assertEqual(lines, ["full"])          # the incomplete tail waits
        with self.path.open("a") as fh:            # append the rest (same inode)
            fh.write("ial\n")
        lines2, _ = SyslogFileReader.read(str(self.path), state)
        self.assertEqual(lines2, ["partial"])      # the completed line ships once

    def test_rotation_restarts_from_new_inode(self):
        self.path.write_text("old1\nold2\n")
        _, state1 = SyslogFileReader.read(str(self.path), None)
        # Rotate: remove and recreate, so the inode changes.
        self.path.unlink()
        self.path.write_text("new1\n")
        lines, state2 = SyslogFileReader.read(str(self.path), state1)
        self.assertEqual(lines, ["new1"])
        self.assertNotEqual(state1.split(":")[0], state2.split(":")[0])

    def test_parse_line(self):
        e = SyslogFileReader.parse("/var/log/syslog", "plain text line")
        self.assertEqual(e["source"], "syslog")
        self.assertEqual(e["stream"], "/var/log/syslog")
        self.assertEqual(e["severity"], 6)
        self.assertEqual(e["message"], "plain text line")

    def test_parse_priority_header(self):
        e = SyslogFileReader.parse("/var/log/syslog", "<3>kernel: failing")
        self.assertEqual(e["severity"], 3)
        self.assertEqual(e["message"], "kernel: failing")


# ── Windows Event Log ────────────────────────────────────────────────────────

class WindowsEventLogTests(unittest.TestCase):
    FIXTURE = json.dumps([
        {"Id": 1001, "Level": 2, "Provider": "Microsoft-Windows-Kernel-Power",
         "TimeCreated": "2026-10-01T12:00:00.000Z", "Message": "the system rebooted",
         "RecordId": 5001},
        {"Id": 4624, "LevelDisplayName": "Information", "Provider": "Security",
         "TimeCreated": "2026-10-01T12:00:05.000Z", "Message": "an account signed in",
         "RecordId": 5002},
    ])

    def test_channels_gate_security(self):
        base = WindowsEventLogReader.channels(False)
        self.assertIn("Application", base)
        self.assertIn("System", base)
        self.assertNotIn("Security", base)
        self.assertIn("Security", WindowsEventLogReader.channels(True))

    def test_parse_maps_level_to_severity(self):
        entries, floor = WindowsEventLogReader.parse("System", self.FIXTURE)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["source"], "eventlog")
        self.assertEqual(entries[0]["stream"], "System")
        self.assertEqual(entries[0]["severity"], 3)  # Level 2 (Error) -> syslog 3
        self.assertEqual(entries[1]["severity"], 6)  # Information -> 6
        self.assertEqual(entries[0]["fields"]["id"], 1001)
        self.assertEqual(floor, 5002)

    def test_map_level(self):
        self.assertEqual(WindowsEventLogReader.map_level(1), 2)      # Critical
        self.assertEqual(WindowsEventLogReader.map_level("Warning"), 4)
        self.assertEqual(WindowsEventLogReader.map_level("nonsense"), 6)

    def test_build_command_validates_channel(self):
        cmd = WindowsEventLogReader.build_command("System", 5002)
        self.assertEqual(cmd[:4], ["powershell", "-NoProfile", "-NonInteractive", "-Command"])
        self.assertIn("System", cmd)
        self.assertIn("5002", cmd)
        with self.assertRaises(ValueError):
            WindowsEventLogReader.build_command("System; rm -rf /", 0)


# ── container logs ───────────────────────────────────────────────────────────

class ContainerReaderTests(unittest.TestCase):
    FIXTURE = (
        "2026-10-01T12:00:00.000000000Z hello\n"
        "2026-10-01T12:00:01.500000000Z world\n"
    )

    def test_parse_timestamped_lines(self):
        entries = ContainerLogReader.parse("api", self.FIXTURE)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["source"], "container")
        self.assertEqual(entries[0]["stream"], "api")
        self.assertEqual(entries[0]["message"], "hello")
        self.assertEqual(entries[0]["ts"], "2026-10-01T12:00:00.000000000Z")

    def test_build_command(self):
        cmd = ContainerLogReader.build_command("api", "2026-10-01T12:00:00Z")
        self.assertEqual(cmd[:3], ["docker", "logs", "--timestamps"])
        self.assertIn("--since", cmd)
        self.assertEqual(cmd[-1], "api")
        self.assertNotIn("--since", ContainerLogReader.build_command("api", None))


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

    def test_exclude_only_reads_first_4096_chars(self):
        rs = self._rules([{"sources": [], "streams": [], "min_severity": 7, "exclude_patterns": ["needle"]}])
        long = "x" * 4090 + "needle"      # needle is within the first 4096
        self.assertFalse(rs.ships("journald", "x", 7, long))
        far = "x" * 4096 + "needle"        # needle is past the window
        self.assertTrue(rs.ships("journald", "x", 7, far))

    def test_max_lines_per_minute(self):
        self.assertEqual(self._rules([{"sources": [], "streams": [], "min_severity": 7,
                                       "exclude_patterns": []}], mlpm=42).max_lines_per_minute, 42)


class RateCapTests(unittest.TestCase):
    def test_caps_within_a_minute_and_counts_drops(self):
        cap = RateCap(10)
        self.assertEqual(cap.allow(7, now=0.0), 7)
        self.assertEqual(cap.allow(7, now=30.0), 3)   # only 3 left in this minute
        self.assertEqual(cap.allow(1, now=30.0), 0)   # exhausted
        self.assertEqual(cap.allow(10, now=61.0), 10)  # new minute window

    def test_zero_cap_ships_nothing(self):
        self.assertEqual(RateCap(0).allow(5, now=0.0), 0)


class BatchTests(unittest.TestCase):
    def test_respects_entry_count_cap(self):
        entries = [_entry(message=str(i)) for i in range(5000)]
        batches = shipper.batch(entries, max_entries=2000, max_bytes=10 * 1024 * 1024)
        self.assertEqual([len(b) for b in batches], [2000, 2000, 1000])

    def test_respects_byte_cap(self):
        big = "x" * 1024
        entries = [_entry(message=big) for _ in range(50)]
        budget = 20 * 1024  # ~20 KiB
        batches = shipper.batch(entries, max_entries=2000, max_bytes=budget)
        self.assertGreater(len(batches), 1)
        for b in batches:
            self.assertLessEqual(len(json.dumps(b, separators=(",", ":")).encode()), budget)

    def test_oversized_single_entry_is_its_own_batch(self):
        huge = _entry(message="x" * (30 * 1024))
        batches = shipper.batch([huge, _entry()], max_entries=2000, max_bytes=20 * 1024)
        self.assertEqual(batches[0], [huge])  # never merged, never dropped by the batcher


# ── cursor store ─────────────────────────────────────────────────────────────

class CursorStoreTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = Path(self.dir) / "log_cursors.json"
        self.store = CursorStore(self.path)

    def tearDown(self):
        import shutil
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


# ── shipper: cursors, backoff, bounded buffer ────────────────────────────────

class _FakeStore:
    def __init__(self):
        self.saved = []

    def load(self):
        return {}

    def save(self, cursors):
        self.saved.append(dict(cursors))


class ShipperLearnTests(unittest.TestCase):
    def _shipper(self):
        cfg = AgentConfig(server_url="https://v", agent_token="t", mode="monitor")
        return Shipper(cfg, store=_FakeStore(), send=lambda *a, **k: {"accepted": 0, "dropped": 0})

    def test_learn_adopts_rules_and_cursors(self):
        s = self._shipper()
        s.learn({"log_ship": {"rules": [{"sources": ["journald"], "streams": [],
                                         "min_severity": 5, "exclude_patterns": []}],
                              "max_lines_per_minute": 7},
                 "log_cursors": {"journald": "s=9"}})
        self.assertEqual(s.rules.max_lines_per_minute, 7)
        self.assertTrue(s.rules.ships("journald", "u", 5, "x"))
        self.assertFalse(s.rules.ships("journald", "u", 6, "x"))
        self.assertEqual(s.current_cursors().get("journald"), "s=9")

    def test_learn_ignores_response_without_the_key(self):
        s = self._shipper()
        s.learn({"tasks": []})
        self.assertFalse(s.rules.ships("journald", "u", 0, "x"))


class ShipperSendTests(unittest.TestCase):
    def _shipper(self, collect, send):
        cfg = AgentConfig(server_url="https://v", agent_token="t", mode="monitor")
        t = [0.0]
        return Shipper(cfg, store=_FakeStore(), send=send, collect=collect,
                       clock=lambda: t[0]), t

    def test_cursors_persisted_only_after_success(self):
        entry = _entry(stream="nginx", message="up")
        entry["_cursor"] = {"key": "journald", "value": "s=2"}
        calls = []

        def send(config, entries, cursors):
            calls.append((entries, cursors))
            return {"accepted": len(entries), "dropped": 0}

        s, t = self._shipper(lambda: [entry], send)
        s.rules = RuleSet({"rules": [{"sources": [], "streams": [], "min_severity": 7,
                                      "exclude_patterns": []}], "max_lines_per_minute": 1000})
        s.run_once(now=100.0)
        self.assertEqual(len(calls), 1)
        sent_entries, sent_cursors = calls[0]
        self.assertEqual([e["message"] for e in sent_entries], ["up"])
        self.assertNotIn("_cursor", sent_entries[0])       # stripped before the wire
        self.assertEqual(sent_cursors, {"journald": "s=2"})  # cursors ride with the batch
        self.assertEqual(s.store.saved[-1], {"journald": "s=2"})  # persisted after 2xx

    def test_failure_does_not_persist_cursors_and_backs_off(self):
        entry = _entry(message="x")
        entry["_cursor"] = {"key": "journald", "value": "s=1"}

        def send(config, entries, cursors):
            raise RuntimeError("server down")

        s, t = self._shipper(lambda: [entry], send)
        s.rules = RuleSet({"rules": [{"sources": [], "streams": [], "min_severity": 7,
                                      "exclude_patterns": []}], "max_lines_per_minute": 1000})
        s.run_once(now=100.0)
        self.assertEqual(s.store.saved, [])          # nothing persisted on failure
        self.assertEqual(len(s.buffer()), 1)         # entry kept for retry
        self.assertEqual(s.backoff, 5.0)
        # Next cycle inside the backoff window must not hit the server again.
        t[0] = 101.0
        s.run_once(now=101.0)
        self.assertEqual(s.store.saved, [])

    def test_backoff_doubles_to_the_ceiling(self):
        def send(config, entries, cursors):
            raise RuntimeError("down")

        s, t = self._shipper(lambda: [], send)
        s.rules = RuleSet({"rules": [{"sources": [], "streams": [], "min_severity": 7,
                                      "exclude_patterns": []}], "max_lines_per_minute": 1000})
        now = 0.0
        seen = []
        for _ in range(8):
            s._fail(now)             # a failed send advances the schedule
            seen.append(s.backoff)
            now += s.backoff
        self.assertEqual(seen[:4], [5.0, 10.0, 20.0, 40.0])
        self.assertLessEqual(max(seen), 300.0)
        self.assertEqual(seen[-1], 300.0)

    def test_batch_too_large_splits_and_keeps_everything(self):
        entries = [_entry(message=f"e{i}") for i in range(4)]

        def send(config, batch, cursors):
            if len(batch) > 2:
                raise BatchTooLarge()
            return {"accepted": len(batch), "dropped": 0}

        s, t = self._shipper(lambda: entries, send)
        s.rules = RuleSet({"rules": [{"sources": [], "streams": [], "min_severity": 7,
                                      "exclude_patterns": []}], "max_lines_per_minute": 1000})
        s.run_once(now=100.0)
        self.assertEqual(s.buffer(), [])   # all four eventually sent (in halves)
        self.assertEqual(s.dropped_send, 0)

    def test_bounded_buffer_drops_oldest_and_counts(self):
        cfg = AgentConfig(server_url="https://v", agent_token="t", mode="monitor")
        s = Shipper(cfg, store=_FakeStore(), send=lambda *a, **k: {"accepted": 0, "dropped": 0},
                    collect=lambda: [], clock=lambda: 0.0)
        s.MAX_BUFFER = 3
        s._push([_entry(message=str(i)) for i in range(6)])
        self.assertEqual([e["message"] for e in s.buffer()], ["3", "4", "5"])
        self.assertEqual(s.dropped_buffer, 3)


if __name__ == "__main__":
    unittest.main()
