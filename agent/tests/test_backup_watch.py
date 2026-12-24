"""Native Windows Server Backup and restic heartbeat reports (issue #102.3)."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import tests._safety_net  # noqa: F401 — the guard, even when this file is run alone

from vigil_agent import backup_watch
from vigil_agent.config import load_config


JOB_ID = "12345678-1234-5678-1234-567812345678"
TOKEN = "vbj_" + "t" * 40
BASE_CONFIG = (
    'server_url: "https://vigil.example.com"\n'
    'agent_token: "%s"\n'
    "mode: monitor\n"
    "checkin_interval: 30\n"
) % ("a" * 64)


def _entry(kind="restic", **overrides):
    entry = {
        "job_id": JOB_ID,
        "token": TOKEN,
        "kind": kind,
        "expected": 900,
    }
    if kind == "restic":
        entry.update(repository="/srv/backups/repo", password_file="/etc/vigil/restic-password")
    entry.update(overrides)
    return entry


def _write_config(entries):
    folder = tempfile.TemporaryDirectory()
    path = Path(folder.name) / "agent.yml"
    path.write_text(BASE_CONFIG + "backup_watch:\n" + "".join(
        "  - job_id: \"%s\"\n    token: \"%s\"\n    kind: \"%s\"\n"
        "    expected: %s\n%s"
        % (item["job_id"], item["token"], item["kind"], item.get("expected", 3600),
           "".join("    %s: \"%s\"\n" % (key, value)
                   for key, value in item.items()
                   if key not in {"job_id", "token", "kind", "expected"}))
        for item in entries
    ), encoding="utf-8")
    return folder, path


def _completed(stdout="", stderr="", returncode=0):
    return MagicMock(stdout=stdout, stderr=stderr, returncode=returncode)


class BackupWatchConfigTests(unittest.TestCase):
    def test_default_is_empty_and_valid_entries_load(self):
        folder, path = _write_config([])
        self.addCleanup(folder.cleanup)
        self.assertEqual(load_config(path).backup_watch, [])
        folder, path = _write_config([_entry()])
        self.addCleanup(folder.cleanup)
        loaded = load_config(path).backup_watch
        self.assertEqual(loaded[0]["job_id"], JOB_ID)
        self.assertEqual(loaded[0]["expected"], 900)

    def test_bad_uuid_is_rejected(self):
        folder, path = _write_config([_entry(job_id="not-a-uuid")])
        self.addCleanup(folder.cleanup)
        with self.assertRaises(ValueError):
            load_config(path)

    def test_relative_password_file_is_rejected(self):
        folder, path = _write_config([_entry(password_file="relative/password")])
        self.addCleanup(folder.cleanup)
        with self.assertRaises(ValueError):
            load_config(path)

    def test_more_than_ten_entries_are_rejected(self):
        entries = [_entry(job_id=f"00000000-0000-0000-0000-{i:012d}") for i in range(11)]
        folder, path = _write_config(entries)
        self.addCleanup(folder.cleanup)
        with self.assertRaises(ValueError):
            load_config(path)

    def test_expected_interval_has_a_fifteen_minute_floor(self):
        folder, path = _write_config([_entry(expected=899)])
        self.addCleanup(folder.cleanup)
        with self.assertRaises(ValueError):
            load_config(path)


class CollectorTests(unittest.TestCase):
    def test_windows_summary_hr_zero_is_success_and_uses_run_time(self):
        finished = "2026-12-22T10:00:00+00:00"
        with patch.object(backup_watch.subprocess, "run",
                          return_value=_completed(json.dumps({
                              "LastBackupResultHR": 0,
                              "LastBackupTime": finished,
                              "LastSuccessfulBackupTime": finished,
                          }))) as run:
            result = backup_watch.collect_windows_server_backup(_entry("windows_server_backup"))
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["finished_at"], finished)
        argv = run.call_args.args[0]
        self.assertIn("Get-WBSummary", argv[-1])
        self.assertEqual(run.call_args.kwargs["timeout"], backup_watch.COMMAND_TIMEOUT)

    def test_windows_summary_nonzero_hr_is_failure(self):
        with patch.object(backup_watch.subprocess, "run", return_value=_completed(json.dumps({
                "LastBackupResultHR": 1,
                "LastBackupTime": "2026-12-22T10:00:00+00:00"}))):
            result = backup_watch.collect_windows_server_backup(_entry("windows_server_backup"))
        self.assertEqual(result["status"], "failure")
        self.assertIn("1", result["message"])

    def test_windows_powershell_dates_are_sent_as_iso_and_never_is_no_run(self):
        def read(hr, last, good):
            with patch.object(backup_watch.subprocess, "run", return_value=_completed(json.dumps({
                    "LastBackupResultHR": hr, "LastBackupTime": last, "LastSuccessfulBackupTime": good}))):
                return backup_watch.collect_windows_server_backup(_entry("windows_server_backup"))
        self.assertEqual(read(0, "/Date(1766397600000)/", "/Date(1766397600000)/")["finished_at"],
                         "2025-12-22T10:00:00+00:00")
        never = "/Date(-62135596800000)/"
        self.assertIsNone(read(0, never, never))
        self.assertIsNone(read(5, never, never))

    def test_restic_reports_the_newest_of_several_snapshots(self):
        rows = [{"time": "2026-12-20T10:00:00.123456789+01:00"}, {"time": "2026-12-22T01:00:00Z"},
                {"time": "2026-12-22T01:30:00+01:00"}, {"time": "nonsense"}]
        with patch.object(backup_watch.subprocess, "run", return_value=_completed(json.dumps(rows))):
            self.assertEqual(backup_watch.collect_restic(_entry())["finished_at"], "2026-12-22T01:00:00+00:00")

    def test_missing_windows_feature_reports_nothing(self):
        with patch.object(backup_watch.subprocess, "run", side_effect=FileNotFoundError("powershell")):
            self.assertIsNone(backup_watch.collect_windows_server_backup(_entry("windows_server_backup")))

    def test_restic_snapshot_time_is_the_finished_time_not_an_interval_verdict(self):
        for finished in ("2026-12-22T10:00:00+00:00", "2020-01-01T00:00:00+00:00"):
            with self.subTest(finished=finished), patch.object(
                    backup_watch.subprocess, "run",
                    return_value=_completed(json.dumps([{"time": finished, "id": "snapshot"}]))):
                result = backup_watch.collect_restic(_entry())
            self.assertEqual(result["status"], "success")
            self.assertEqual(result["finished_at"], finished)

    def test_restic_without_a_snapshot_reports_nothing(self):
        with patch.object(backup_watch.subprocess, "run", return_value=_completed("[]")):
            self.assertIsNone(backup_watch.collect_restic(_entry()))

    def test_restic_failure_uses_first_stderr_line_and_caps_it(self):
        error = "first line\nsecond line"
        with patch.object(backup_watch.subprocess, "run",
                          return_value=_completed(stderr=error, returncode=1)):
            result = backup_watch.collect_restic(_entry())
        self.assertEqual(result["status"], "failure")
        self.assertEqual(result["message"], "first line")
        with patch.object(backup_watch.subprocess, "run", return_value=_completed(
                stderr="x" * 600, returncode=1)):
            result = backup_watch.collect_restic(_entry())
        self.assertEqual(len(result["message"]), 500)

    def test_restic_password_file_is_environment_not_argv(self):
        with patch.object(backup_watch.subprocess, "run", return_value=_completed("[]")) as run:
            backup_watch.collect_restic(_entry(password_file="/secret/password-file"))
        argv = run.call_args.args[0]
        self.assertEqual(argv, ["restic", "snapshots", "--no-lock", "--json", "--latest", "1"])
        self.assertNotIn("/secret/password-file", argv)
        self.assertEqual(run.call_args.kwargs["env"]["RESTIC_REPOSITORY"], "/srv/backups/repo")
        self.assertEqual(run.call_args.kwargs["env"]["RESTIC_PASSWORD_FILE"], "/secret/password-file")
        self.assertEqual(run.call_args.kwargs["timeout"], backup_watch.COMMAND_TIMEOUT)


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.config = MagicMock(server_url="https://vigil.example.com")
        self.entry = _entry()
        self.result = {"status": "success", "message": "ok",
                       "finished_at": "2026-12-22T10:00:00+00:00"}

    def test_report_uses_job_bearer_token_and_no_token_in_body(self):
        response = MagicMock()
        with patch.object(backup_watch.client.requests, "post", return_value=response) as post:
            backup_watch.post_report(self.config, self.entry, self.result)
        self.assertEqual(post.call_args.args[0],
                         f"https://vigil.example.com/api/v1/backups/{JOB_ID}/report")
        self.assertEqual(post.call_args.kwargs["headers"]["Authorization"], f"Bearer {TOKEN}")
        self.assertEqual(post.call_args.kwargs["json"], self.result)
        self.assertNotIn(TOKEN, repr(post.call_args.kwargs["json"]))
        response.raise_for_status.assert_called_once_with()

    def test_interval_gate_posts_at_most_once_per_expected_interval(self):
        watch = backup_watch.BackupWatch(self.config, [self.entry])
        with patch.object(backup_watch, "collect", return_value=self.result), \
                patch.object(backup_watch, "post_report") as post:
            watch.run_once(now=100.0)
            watch.run_once(now=100.0 + 899)
            self.assertEqual(post.call_count, 1)
            watch.run_once(now=100.0 + 900)
            self.assertEqual(post.call_count, 2)

    def test_failed_report_is_retried_on_the_next_cycle(self):
        watch = backup_watch.BackupWatch(self.config, [self.entry])
        with patch.object(backup_watch, "collect", return_value=self.result), \
                patch.object(backup_watch, "post_report", side_effect=[OSError("down"), None]) as post:
            watch.run_once(now=100.0)
            watch.run_once(now=100.0 + 1)
        self.assertEqual(post.call_count, 2)

    def test_no_snapshot_means_no_report(self):
        watch = backup_watch.BackupWatch(self.config, [self.entry])
        with patch.object(backup_watch, "collect", return_value=None), \
                patch.object(backup_watch, "post_report") as post:
            watch.run_once(now=100.0)
        post.assert_not_called()

    def test_failure_log_does_not_contain_the_job_token(self):
        watch = backup_watch.BackupWatch(self.config, [self.entry])
        with patch.object(backup_watch, "collect", return_value=self.result), \
                patch.object(backup_watch, "post_report", side_effect=OSError("down")), \
                self.assertLogs("vigil.backup_watch", level="WARNING") as logs:
            watch.run_once(now=100.0)
        self.assertNotIn(TOKEN, "\n".join(logs.output))

    def test_feature_is_advertised(self):
        from vigil_agent.features import FEATURES
        self.assertIn("backup_watch", FEATURES)


if __name__ == "__main__":
    unittest.main()
