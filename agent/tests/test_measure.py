"""`vigil-agent measure` (sprint M8): the numbers every later agent change is
judged by, so the measuring itself has to be right."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import psutil
from vigil_agent import measure

AGENT_DIR = Path(__file__).resolve().parents[1]


class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with mock.patch.object(measure, "_checkin_collection", lambda: sum(range(200_000))):
            cls.report = measure.measure(software=False, passes=3)

    def test_the_report_has_every_number_and_they_are_plausible(self):
        r = self.report
        self.assertFalse(r["frozen"])
        self.assertIsNone(r["installed_bytes"], "from source there is no install to weigh")
        self.assertGreater(r["idle_rss_bytes"], 5 * 1024 * 1024)
        self.assertLess(r["idle_rss_bytes"], 2 * 1024 ** 3)
        self.assertGreaterEqual(r["startup_seconds"], 0)
        for key in ("checkin_cold", "checkin_warm"):
            self.assertGreaterEqual(r[key]["wall_seconds"], 0)
            self.assertGreaterEqual(r[key]["cpu_seconds"], 0)
        self.assertEqual(r["checkin_warm"]["passes"], 3)
        self.assertNotIn("software_scan", r)
        json.dumps(r)

    def test_the_row_has_one_cell_per_column_of_the_docs_table(self):
        row = measure.markdown_row(self.report)
        self.assertEqual(row.count("|"), 12)  # 72.1 appended agent/children peaks to the row
        self.assertIn("| source |", row)
        docs = (AGENT_DIR.parent / "docs" / "agent-footprint.md").read_text()
        header = next(line for line in docs.splitlines() if line.startswith("| Platform"))
        self.assertEqual(header.count("|"), row.count("|"))

    def test_the_text_report_names_every_measure(self):
        text = measure.render({**self.report, "software_scan": {
            "wall_seconds": 2.5, "cpu_seconds": 1.0, "peak_rss_bytes": 80 * 1048576}})
        for label in ("Installed size", "Start-up", "Memory at rest", "First check-in",
                      "Each check-in after", "Software scan", "80.0 MB"):
            self.assertIn(label, text)


class MeasuringTests(unittest.TestCase):
    def test_cpu_time_counts_work_done_and_not_time_slept(self):
        process = psutil.Process()

        def spin():
            end = process.cpu_times().user + 0.2
            while process.cpu_times().user < end:
                sum(range(10_000))

        import time
        busy = measure._timed(process, spin)
        idle = measure._timed(process, lambda: time.sleep(0.2))
        self.assertGreaterEqual(busy["cpu_seconds"], 0.15)
        self.assertLess(idle["cpu_seconds"], 0.1)
        self.assertGreaterEqual(idle["wall_seconds"], 0.2)

    def test_a_collector_that_fails_is_recorded_not_raised(self):
        def boom():
            raise RuntimeError("no docker here")

        result = measure._timed(psutil.Process(), boom)
        self.assertEqual(result["error"], "RuntimeError: no docker here")

    def test_the_peak_sees_memory_that_was_freed_before_the_block_ended(self):
        process = psutil.Process()
        before = measure._rss(process)
        with measure._Peak(process) as peak:
            block = bytearray(80 * 1024 * 1024)
            block[::4096] = b"x" * len(block[::4096])  # touch every page
            import time
            time.sleep(0.15)
            del block
        self.assertGreater(peak.bytes - before, 60 * 1024 * 1024)

    def test_a_child_process_is_counted(self):
        process = psutil.Process()
        with measure._Peak(process) as peak:
            subprocess.run([sys.executable, "-c",
                            "b = bytearray(60*1024*1024); b[::4096] = b'x'*len(b[::4096]);"
                            "import time; time.sleep(0.3)"], check=True)
        self.assertGreater(peak.bytes - measure._rss(process), 40 * 1024 * 1024)


class PeakSplitTests(unittest.TestCase):
    """72.1: is the scan's peak the agent itself, or the package managers it
    runs? `_Peak` has to tell the two apart. Stubbed process tree — no real
    children are spawned."""

    MB = 1048576

    def _proc(self, rss, children=()):
        return SimpleNamespace(
            memory_info=lambda r=rss: SimpleNamespace(rss=r),
            children=lambda recursive=False, kids=children: list(kids),
        )

    def test_children_peak_is_the_sum_of_the_child_tree(self):
        proc = self._proc(40 * self.MB,
                          [self._proc(30 * self.MB), self._proc(20 * self.MB)])
        with measure._Peak(proc) as peak:
            pass
        self.assertGreater(peak.children_bytes, 0)
        self.assertEqual(peak.children_bytes, 50 * self.MB)

    def test_self_peak_excludes_the_children(self):
        proc = self._proc(40 * self.MB, [self._proc(50 * self.MB)])
        with measure._Peak(proc) as peak:
            pass
        self.assertEqual(peak.self_bytes, 40 * self.MB)
        self.assertEqual(peak.bytes, 90 * self.MB)

    def test_each_peak_is_the_highest_sample_of_its_own_part(self):
        # Child memory appears only in the second half of the block: the
        # children peak must see it, the self peak must not be moved by it.
        kids: list = []
        proc = self._proc(40 * self.MB, kids)
        with measure._Peak(proc) as peak:
            import time
            time.sleep(0.05)
            kids.append(self._proc(50 * self.MB))
            time.sleep(3 * measure.SAMPLE_SECONDS)
        self.assertEqual(peak.self_bytes, 40 * self.MB)
        self.assertEqual(peak.children_bytes, 50 * self.MB)
        self.assertEqual(peak.bytes, 90 * self.MB)

    def test_the_scan_report_carries_the_split(self):
        with mock.patch.object(measure, "_checkin_collection", lambda: None), \
                mock.patch("vigil_agent.software.collect", lambda: {"items": []}):
            report = measure.measure(software=True, passes=1)
        scan = report["software_scan"]
        self.assertGreater(scan["self_peak_rss_bytes"], 0)
        self.assertIn("children_peak_rss_bytes", scan)
        self.assertLessEqual(scan["self_peak_rss_bytes"], scan["peak_rss_bytes"])
        self.assertLessEqual(scan["children_peak_rss_bytes"], scan["peak_rss_bytes"])
        json.dumps(report)

    def test_the_row_appends_two_columns_and_leaves_the_old_ones_alone(self):
        with mock.patch.object(measure, "_checkin_collection", lambda: sum(range(20_000))):
            report = measure.measure(software=False, passes=1)
        scan = {"wall_seconds": 2.0, "cpu_seconds": 1.0, "peak_rss_bytes": 80 * self.MB}
        split = {**scan, "self_peak_rss_bytes": 30 * self.MB,
                 "children_peak_rss_bytes": 50 * self.MB}

        def cells(row):
            return [c.strip() for c in row.strip().strip("|").split("|")]

        old = cells(measure.markdown_row({**report, "software_scan": scan}))
        new = cells(measure.markdown_row({**report, "software_scan": split}))
        self.assertEqual(len(new), 11)        # the nine docs columns plus the two appended
        self.assertEqual(old[:9], new[:9])    # the docs table's existing columns, untouched
        self.assertEqual(old[-2:], ["-", "-"])
        self.assertEqual(new[-2:], ["30.0 MB", "50.0 MB"])  # appended, at the end

    def test_the_text_report_prints_agent_and_children_peaks(self):
        with mock.patch.object(measure, "_checkin_collection", lambda: sum(range(20_000))):
            report = measure.measure(software=False, passes=1)
        text = measure.render({**report, "software_scan": {
            "wall_seconds": 2.5, "cpu_seconds": 1.0,
            "peak_rss_bytes": 80 * self.MB, "self_peak_rss_bytes": 30 * self.MB,
            "children_peak_rss_bytes": 50 * self.MB}})
        self.assertIn("agent 30.0 MB", text)
        self.assertIn("children 50.0 MB", text)


class InstalledSizeTests(unittest.TestCase):
    def test_one_file_and_one_folder_builds(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "vigil-agent"
            exe.write_bytes(b"x" * 1000)
            with mock.patch.object(sys, "frozen", True, create=True), \
                    mock.patch.object(sys, "executable", str(exe)):
                self.assertEqual(measure.installed_bytes(), 1000)
                (Path(tmp) / "_internal").mkdir()
                (Path(tmp) / "_internal" / "lib.so").write_bytes(b"y" * 500)
                self.assertEqual(measure.installed_bytes(), 1500)


class CommandTests(unittest.TestCase):
    def test_measure_runs_with_no_config_and_no_network(self):
        env = {**os.environ, "VIGIL_CONFIG_PATH": "/nonexistent/agent.yml",
               # Any connection attempt would fail loudly rather than hang.
               "HTTP_PROXY": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9"}
        done = subprocess.run(
            [sys.executable, "vigil_agent_main.py", "measure", "--json", "--no-software"],
            cwd=AGENT_DIR, env=env, capture_output=True, text=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr)
        report = json.loads(done.stdout)
        self.assertGreater(report["idle_rss_bytes"], 0)
        self.assertGreater(report["checkin_warm"]["wall_seconds"], 0)


if __name__ == "__main__":
    unittest.main()
