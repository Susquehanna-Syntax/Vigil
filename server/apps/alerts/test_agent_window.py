"""The below-supported-window alert (issue #67, phase 67.2).

``check_agent_window`` is the window's *alert*. It sits next to
``check_outdated_agents`` and does something different from it on purpose:

* "Agent outdated" answers *is this host behind the agent this server ships?*
  — version drift, resolved by an update or by rolling the server forward.
* "Agent below supported window" answers *is this host outside what this
  server release still supports?* — one declared minimum per release
  (``VIGIL_AGENT_MIN_SUPPORTED``), two minor releases back from ``current``.

Neither refuses a task: below the window an agent keeps working, it is flagged
and alerted. The task gates (`_refuse_outdated_reboot`, the feature
negotiation) name their own required versions; those are capability facts and
this rule says nothing about them.

A host that never reported a version is *not* alerted: there is no upgrade to
be done on it that this message could name, so the UI carries that case as
"version unknown" instead of an alert nobody can act on.
"""
from unittest import mock

from django.conf import settings
from django.test import TestCase, override_settings

from apps.hosts.models import Host

from .models import Alert
from .tasks import AGENT_WINDOW_ALERT_PREFIX, check_agent_window


def _host(name, version, status=Host.Status.ONLINE):
    return Host.objects.create(
        hostname=name, agent_token=name.ljust(32, "w"),
        status=status, mode=Host.Mode.MONITOR, agent_version=version)


class AgentWindowAlertTests(TestCase):
    """End to end at the window the settings file declares (67.1)."""

    def _window_alerts(self, host):
        return Alert.objects.filter(
            host=host, message__startswith=AGENT_WINDOW_ALERT_PREFIX,
            state__in=[Alert.State.FIRING, Alert.State.ACKNOWLEDGED])

    def test_a_host_below_the_window_gets_one_firing_alert(self):
        host = _host("old-01", "2026.9.0")
        check_agent_window()
        alerts = self._window_alerts(host)
        self.assertEqual(alerts.count(), 1)
        alert = alerts.get()
        self.assertEqual(alert.state, Alert.State.FIRING)
        self.assertEqual(alert.severity, "warning")
        self.assertIsNone(alert.rule_id)
        self.assertIn("Agent below supported window: ", alert.message)

    def test_a_second_evaluation_does_not_duplicate_it(self):
        host = _host("old-02", "2026.9.0")
        check_agent_window()
        check_agent_window()
        check_agent_window()
        self.assertEqual(self._window_alerts(host).count(), 1)

    def test_upgrading_the_host_resolves_the_alert(self):
        host = _host("old-03", "2026.8.1")
        check_agent_window()
        host.agent_version = settings.VIGIL_AGENT_MIN_SUPPORTED   # the window's minimum: inclusive
        host.save(update_fields=["agent_version"])
        check_agent_window()
        self.assertFalse(self._window_alerts(host).exists())
        alert = Alert.objects.filter(
            host=host, message__startswith=AGENT_WINDOW_ALERT_PREFIX).get()
        self.assertEqual(alert.state, Alert.State.RESOLVED)
        self.assertIsNotNone(alert.resolved_at)

    def test_an_acknowledged_window_alert_is_resolved_too(self):
        """An ack is "I see this", not "leave it open forever"."""
        host = _host("old-04", "2026.9.0")
        check_agent_window()
        alert = self._window_alerts(host).get()
        alert.state = Alert.State.ACKNOWLEDGED
        alert.save(update_fields=["state"])
        host.agent_version = "2026.17.0"
        host.save(update_fields=["agent_version"])
        check_agent_window()
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.RESOLVED)

    def test_an_agent_ahead_of_the_window_raises_nothing(self):
        # The 2026.10.0-vs-2026.9.0 case: a lexical compare would flag it.
        host = _host("ahead", "2027.1.0")
        check_agent_window()
        self.assertFalse(self._window_alerts(host).exists())

    def test_a_host_at_the_minimum_raises_nothing(self):
        host = _host("boundary", settings.VIGIL_AGENT_MIN_SUPPORTED)
        check_agent_window()
        self.assertFalse(self._window_alerts(host).exists())

    def test_an_offline_host_below_the_window_is_still_flagged(self):
        """The window is about the software, not whether it answered last
        minute: an offline below-window host needs the upgrade just as much."""
        host = _host("dark", "2026.9.0", status=Host.Status.OFFLINE)
        check_agent_window()
        self.assertTrue(self._window_alerts(host).exists())

    def test_pending_and_rejected_hosts_are_not_alerted(self):
        for status in (Host.Status.PENDING, Host.Status.REJECTED):
            with self.subTest(status=status):
                host = _host(f"not-fleet-{status}", "2026.9.0", status=status)
                check_agent_window()
                self.assertFalse(self._window_alerts(host).exists())

    def test_a_host_with_no_reported_version_is_not_alerted(self):
        host = _host("silent", "")
        check_agent_window()
        self.assertFalse(Alert.objects.filter(host=host).exists())

    def test_the_window_being_undeclared_skips_the_check(self):
        # Empty means "no window declared"; nobody is flagged, and the run
        # says so instead of reporting a clean sweep it never made.
        _host("anything", "2024.1.0")
        with override_settings(VIGIL_AGENT_MIN_SUPPORTED=""):
            summary = check_agent_window()
        self.assertIn("skipping", summary)
        self.assertFalse(Alert.objects.exists())

    def test_one_run_names_the_fired_and_resolved_counts(self):
        _host("below-a", "2026.9.0")
        _host("below-b", "2026.14.9")
        summary = check_agent_window()
        self.assertIn("2 fired", summary)
        self.assertIn("0 resolved", summary)

    def test_the_alert_reaches_the_channels_and_so_does_its_resolution(self):
        host = _host("noisy", "2026.9.0")
        with mock.patch("apps.alerts.tasks.dispatch_alert_notification") as sent:
            check_agent_window()
            check_agent_window()      # still below: no second message
        self.assertEqual([c.kwargs["event"] for c in sent.call_args_list], ["firing"])
        self.assertEqual(sent.call_args.args[0].host, host)

        host.agent_version = "2026.17.0"
        host.save(update_fields=["agent_version"])
        with mock.patch("apps.alerts.tasks.dispatch_alert_notification") as sent:
            check_agent_window()
        self.assertEqual([c.kwargs["event"] for c in sent.call_args_list], ["resolved"])

    def test_it_never_touches_the_outdated_alert(self):
        """Two rules, two alert rows, no interference: the window's check
        resolves nothing that "Agent outdated" owns."""
        from django.conf import settings

        host = _host("drift", "2026.9.0")
        Alert.objects.create(
            host=host, rule=None, state=Alert.State.FIRING, severity="warning",
            message=f"Agent outdated: {host.hostname} is running v2026.9.0 "
                    f"(current: v{settings.VIGIL_AGENT_VERSION})",
        )
        check_agent_window()
        outdated = Alert.objects.get(message__startswith="Agent outdated:")
        self.assertEqual(outdated.state, Alert.State.FIRING)
        self.assertEqual(
            Alert.objects.filter(message__startswith=AGENT_WINDOW_ALERT_PREFIX).count(), 1)

    def test_a_hostile_version_string_is_unknown_not_an_error(self):
        """An unreadable version is an *unreadable* one, not a below-window one:
        the rule cannot name a build to upgrade to, so it says nothing — and one
        hostile host must not stop the sweep for the rest of the fleet either."""
        from apps.hosts.versions import agent_supported

        odd = _host("odd", "2026.²")
        _host("old", "2026.9.0")
        self.assertIn("1 fired", check_agent_window())
        self.assertFalse(Alert.objects.filter(host=odd).exists())
        # agent_supported() itself: unparseable is not supported, which the UI
        # reports as "version unknown"; the alert needs a version to name first.
        self.assertFalse(agent_supported("2026.²", "2026.15.0"))


class AgentWindowSchedulingTests(TestCase):
    def test_the_hourly_beat_runs_the_window_check(self):
        """The rule reports nothing unless something runs it."""
        from vigil.settings import CELERY_BEAT_SCHEDULE

        entries = [name for name, job in CELERY_BEAT_SCHEDULE.items()
                   if job["task"] == "alerts.check_agent_window"]
        self.assertEqual(entries, ["check-agent-window"])
        self.assertEqual(CELERY_BEAT_SCHEDULE[entries[0]]["schedule"], 3600.0)
