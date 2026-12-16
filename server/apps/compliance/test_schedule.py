"""Dispatching a benchmark scan: by hand, and from the weekly schedule.

The three answers a scan needs — does a profile cover this OS, did the agent
advertise the feature, is a scan already running — are decided in one place so
"Scan now" and the beat job cannot drift into disagreeing about what is scannable.
"""
from datetime import timedelta

from django.test import TestCase, override_settings
from django.utils.timezone import now as utcnow

from apps.compliance.models import BenchmarkProfile, ComplianceScan, host_os
from apps.compliance.schedule import (
    ACTION,
    DEFAULT_SCHEDULE,
    FEATURES,
    dispatch_scan,
    due_hosts,
    run_weekly_scans,
    scan_refusal,
    scannable_hosts,
    schedule_summary,
    tag_schedule,
    window_open,
)
from apps.hosts.models import Host
from apps.tasks.models import Task


def _host(name, *, os="Linux 6.9.0", features=("cis_linux",), allowlist=("cis_scan",),
          tags=(), **over):
    """A host as a check-in would leave it: features and allowlist as reported.

    ``allowlist=None`` is meaningful — an agent too old to report one, which the
    server reads as "unknown", not as "refuses" (QA-08's reasoning).
    """
    return Host.objects.create(
        hostname=name, os=os, agent_token=f"tok-{name}",
        status=Host.Status.ONLINE, mode=over.pop("mode", Host.Mode.MANAGED),
        tags=list(tags), agent_features=list(features),
        agent_allowlist=None if allowlist is None else list(allowlist),
        **over)


class ScanNowTests(TestCase):
    def setUp(self):
        self.host = _host("web-01")

    def test_dispatching_queues_a_cis_scan_task_on_the_host(self):
        task = dispatch_scan(self.host)
        self.assertEqual(task.action, ACTION)
        self.assertEqual(task.state, Task.State.PENDING)
        self.assertEqual(task.risk_level, Task.RiskLevel.LOW)
        # The Linux profile's XCCDF idref is what the agent evaluates.
        self.assertEqual(
            task.params["profile"],
            "xccdf_org.ssgproject.content_profile_cis_level1_server")
        self.assertEqual(Task.objects.filter(host=self.host, action=ACTION).count(), 1)

    def test_the_requester_is_recorded_on_the_task(self):
        from django.contrib.auth import get_user_model

        user = get_user_model().objects.create_user("scanner", password="pw")
        task = dispatch_scan(self.host, user=user)
        self.assertEqual(task.requested_by_id, user.pk)

    def test_a_host_running_an_older_agent_is_refused_with_the_version_to_install(self):
        old = _host("old-01", features=())
        with self.assertRaises(ValueError) as ctx:
            dispatch_scan(old)
        self.assertIn("cis_linux", str(ctx.exception))
        self.assertIn("2027.1", str(ctx.exception))
        self.assertFalse(Task.objects.filter(host=old).exists())

    def test_a_windows_host_needs_the_windows_feature_not_the_linux_one(self):
        win = _host("win-01", os="Windows 11 Pro", features=("cis_macos",))
        with self.assertRaises(ValueError) as ctx:
            dispatch_scan(win)
        self.assertIn("cis_windows", str(ctx.exception))

        win.agent_features = ["cis_windows"]
        win.save(update_fields=["agent_features"])
        task = dispatch_scan(win)
        # The shipped content takes nothing from the task: choosing what runs on a
        # Windows host is the agent's own decision, not a parameter.
        self.assertEqual(task.params, {})

    def test_a_host_whose_agent_allowlist_refuses_the_action_is_refused(self):
        guarded = _host("locked-01", allowlist=("check_service",))
        with self.assertRaises(ValueError) as ctx:
            dispatch_scan(guarded)
        self.assertIn("allowlist", str(ctx.exception))

    def test_a_monitor_only_host_is_refused(self):
        monitor = _host("mon-01", mode=Host.Mode.MONITOR, allowlist=None, features=())
        with self.assertRaises(ValueError) as ctx:
            dispatch_scan(monitor)
        self.assertTrue(str(ctx.exception))

    def test_one_scan_in_flight_per_host(self):
        first = dispatch_scan(self.host)
        with self.assertRaises(ValueError) as ctx:
            dispatch_scan(self.host)
        self.assertIn("already running", str(ctx.exception))
        # …and a completed one does not block the next week's scan.
        first.state = Task.State.COMPLETED
        first.save(update_fields=["state"])
        self.assertIsNotNone(dispatch_scan(self.host))

    def test_an_unknown_operating_system_has_no_benchmark_to_scan_against(self):
        odd = _host("nas-01", os="FreeBSD 14")
        with self.assertRaises(ValueError) as ctx:
            dispatch_scan(odd)
        self.assertIn("operating system", str(ctx.exception))

    def test_the_refusal_reason_is_what_the_ui_would_show(self):
        self.assertIsNone(scan_refusal(self.host))
        old = _host("old-02", features=())
        self.assertEqual(scan_refusal(old),
                         "needs agent 2027.1 (the cis_linux feature) — update the agent")

    def test_the_feature_names_match_the_agent_build(self):
        """The server's copy of the three strings the agent advertises.

        The agent never gets imported here, so a rename on either side would only
        surface as a fleet that can never be scanned. Pinned against both files.
        """
        import re
        from pathlib import Path

        root = Path(__file__).resolve().parents[3]
        linux = (root / "agent/vigil_agent/actions/cis.py").read_text(encoding="utf-8")
        built = (root / "agent/vigil_agent/actions/cis_builtin.py").read_text(encoding="utf-8")
        advertised = set(re.findall(r'^(?:FEATURE|\w+_FEATURE) = "([a-z_]+)"$',
                                    linux, flags=re.MULTILINE))
        advertised |= set(re.findall(r'^(?:FEATURE|\w+_FEATURE) = "([a-z_]+)"$',
                                     built, flags=re.MULTILINE))
        self.assertEqual(advertised, set(FEATURES.values()))
        seeded = {p.feature for p in BenchmarkProfile.objects.all()}
        self.assertEqual(seeded, advertised)

    def test_the_linux_default_profile_matches_the_agents_own(self):
        import re
        from pathlib import Path

        root = Path(__file__).resolve().parents[3]
        src = (root / "agent/vigil_agent/actions/cis.py").read_text(encoding="utf-8")
        default = re.search(r'DEFAULT_PROFILE = "([^"]+)"', src).group(1)
        self.assertEqual(BenchmarkProfile.objects.get(os="linux").profile_id, default)


class ScheduleTests(TestCase):
    def test_the_default_is_weekly(self):
        self.assertEqual(tag_schedule("anything"), DEFAULT_SCHEDULE)
        self.assertEqual(len(DEFAULT_SCHEDULE["days"]), 1)

    @override_settings(VIGIL_COMPLIANCE_SCHEDULES={
        "build": {"days": ["sat"], "start_hour": 22, "end_hour": 23}})
    def test_a_tag_setting_overrides_only_the_keys_it_names(self):
        sched = tag_schedule("build")
        self.assertEqual(sched["days"], [5])           # "sat" is Python weekday 5
        self.assertEqual(sched["start_hour"], 22)
        self.assertEqual(sched["end_minute"], DEFAULT_SCHEDULE["end_minute"])

    @override_settings(VIGIL_COMPLIANCE_SCHEDULES={"build": {"days": ["caturday"]}})
    def test_a_malformed_entry_falls_back_rather_than_stopping_the_fleet(self):
        self.assertEqual(tag_schedule("build")["days"], DEFAULT_SCHEDULE["days"])

    @override_settings(VIGIL_COMPLIANCE_SCHEDULES={"night": {"days": 6}})
    def test_days_must_be_a_list(self):
        self.assertEqual(tag_schedule("night")["days"], DEFAULT_SCHEDULE["days"])

    def test_the_window_is_inclusive_at_both_ends_and_wraps_midnight(self):
        sunday_2am = {"days": [6], "start_hour": 2, "end_hour": 5,
                      "start_minute": 0, "end_minute": 0}
        self.assertTrue(window_open(sunday_2am, weekday=6, hour=2, minute=0))
        self.assertTrue(window_open(sunday_2am, weekday=6, hour=5, minute=59))
        self.assertFalse(window_open(sunday_2am, weekday=6, hour=6, minute=0))
        self.assertFalse(window_open(sunday_2am, weekday=0, hour=3))

        overnight = {"days": [4], "start_hour": 22, "end_hour": 6,
                     "start_minute": 0, "end_minute": 0}
        self.assertTrue(window_open(overnight, weekday=4, hour=23))
        # Friday night's window runs into Saturday; Friday 06:00 was Thursday night.
        self.assertTrue(window_open(overnight, weekday=5, hour=6))
        self.assertFalse(window_open(overnight, weekday=4, hour=6))
        self.assertFalse(window_open(overnight, weekday=4, hour=12))


class WeeklySweepTests(TestCase):
    def setUp(self):
        today = utcnow().replace(hour=3, minute=0, second=0, microsecond=0)
        # Every case below asks about a time inside the default weekly window;
        # `at` is that day and hour, `outside` is one hour after it closes.
        self.at = today + timedelta(days=(6 - today.weekday()) % 7)
        self.outside = self.at + timedelta(days=1, hours=1)
        self.host = _host("sweep-01")

    def test_the_default_window_is_open_on_its_day_and_closed_elsewhere(self):
        due = due_hosts(self.at)
        self.assertEqual([h.hostname for h in due], ["sweep-01"])
        one_day_off = self.at + timedelta(days=1, hours=1)
        self.assertEqual(due_hosts(one_day_off), [])

    def test_a_host_scanned_this_week_is_not_due_again(self):
        scan = ComplianceScan.objects.create(
            host=self.host, started_at=self.at - timedelta(days=1),
            finished_at=self.at - timedelta(hours=6), score=0.5)
        self.assertEqual(due_hosts(self.at), [])
        # …but a fortnight ago is overdue: the schedule is weekly, not "once".
        scan.finished_at = self.at - timedelta(days=13)
        scan.save(update_fields=["finished_at"])
        self.assertEqual([h.hostname for h in due_hosts(self.at)], ["sweep-01"])

    @override_settings(VIGIL_COMPLIANCE_SCHEDULE_ENABLED=False)
    def test_the_schedule_can_be_turned_off_entirely(self):
        self.assertEqual(run_weekly_scans(at=self.at), "disabled")
        self.assertFalse(Task.objects.filter(action=ACTION).exists())
        # …without disabling the manual path: a person may still press Scan now.
        self.assertIsNotNone(dispatch_scan(self.host))

    def test_one_unreachable_host_does_not_stop_the_fleet(self):
        # An agent too old to advertise the feature is a skip, not an error: 196
        # of a 200-host fleet still get their weekly benchmark.
        _host("stale-01", features=())
        summary = run_weekly_scans(at=self.at)
        self.assertIn("dispatched:1", summary)
        self.assertIn("skipped:1", summary)
        self.assertEqual(Task.objects.filter(action=ACTION).count(), 1)
        self.assertTrue(Task.objects.filter(host=self.host).exists())

    def test_a_tag_with_its_own_window_is_scanned_on_that_schedule(self):
        _host("build-01", tags=["build"])
        with override_settings(VIGIL_COMPLIANCE_SCHEDULES={
                "build": {"days": ["mon"], "start_hour": 2, "end_hour": 4}}):
            # Sunday: the fleet default is open, and a build box follows its own
            # tag instead — so it is not scanned here.
            self.assertEqual([h.hostname for h in due_hosts(self.at)], ["sweep-01"])
            monday = self.at + timedelta(days=1)  # Monday 03:00
            # …and on Monday the build tag's own window opens for it.
            self.assertEqual([h.hostname for h in due_hosts(monday)], ["build-01"])

    def test_a_host_is_scanned_once_even_wearing_two_tagged_windows(self):
        _host("both-01", tags=["build", "lab"])
        with override_settings(VIGIL_COMPLIANCE_SCHEDULES={
                "build": {"days": ["sun"], "start_hour": 2, "end_hour": 4},
                "lab": {"days": ["sun"], "start_hour": 3, "end_hour": 4}}):
            targets = [h.hostname for h in due_hosts(self.at)]
            self.assertEqual(targets.count("both-01"), 1)

    def test_monitor_and_pending_hosts_are_never_targets(self):
        _host("monitored", mode=Host.Mode.MONITOR, allowlist=None)
        Host.objects.create(hostname="pending", os="Linux 6.9", agent_token="tok-p",
                            status=Host.Status.PENDING)
        names = [h.hostname for h in scannable_hosts()]
        self.assertEqual(names, ["sweep-01"])

    def test_the_summary_says_what_the_next_pass_would_do(self):
        summary = schedule_summary(self.at)
        self.assertTrue(summary["enabled"])
        self.assertEqual(summary["due"], ["sweep-01"])
        self.assertIn("", summary["open_tags"])  # the default window, no tag

    def test_a_host_with_no_os_row_is_not_scanned_by_the_schedule(self):
        blank = _host("blank-01", os="", features=())
        self.assertNotIn("blank-01", [h.hostname for h in scannable_hosts()])
        # An empty OS is "we do not know", which is not the same as Linux.
        self.assertEqual(host_os(blank), "")
