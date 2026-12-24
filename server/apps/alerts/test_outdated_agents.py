""""Outdated" means behind, not merely different.

The check used to be ``host.agent_version != current_version``. That reads
as "outdated" in one direction only if you assume the server is always the
newest thing in the fleet — and the moment it isn't, every host in the fleet
gets a warning telling the operator to upgrade an agent that is already
ahead of the server. Observed in production: rolling the server back to
2026.6.2 lit up hosts running 2026.7.0 as "outdated ... expected 2026.6.2".

Nothing about that is actionable. The server is the thing that is behind.
"""
from django.test import TestCase, override_settings

from apps.hosts.models import Host

from .models import Alert
from .tasks import _is_older, _version_key, check_outdated_agents


class VersionKeyTests(TestCase):
    def test_a_plain_calver_string_parses(self):
        self.assertEqual(_version_key("2026.7.1"), (2026, 7, 1))

    def test_a_leading_v_is_ignored(self):
        self.assertEqual(_version_key("v2026.7.1"), (2026, 7, 1))

    def test_a_trailing_letter_is_tolerated(self):
        """Vigil shipped 2026.1.8b; it must not read as unparseable."""
        self.assertEqual(_version_key("2026.1.8b"), (2026, 1, 8))

    def test_unparseable_input_is_none_not_a_guess(self):
        for junk in ("", "unknown", "dev", "..", "2026..1"):
            self.assertIsNone(_version_key(junk), junk)


class IsOlderTests(TestCase):
    def test_a_behind_agent_is_older(self):
        self.assertTrue(_is_older("2026.6.2", "2026.7.1"))

    def test_an_equal_agent_is_not_older(self):
        self.assertFalse(_is_older("2026.7.1", "2026.7.1"))

    def test_an_ahead_agent_is_not_older(self):
        """The production regression, stated directly."""
        self.assertFalse(_is_older("2026.7.0", "2026.6.2"))

    def test_comparison_is_numeric_not_lexicographic(self):
        """String order puts "2026.10.0" before "2026.9.0"; numbers do not."""
        self.assertFalse(_is_older("2026.10.0", "2026.9.0"))
        self.assertTrue(_is_older("2026.9.0", "2026.10.0"))

    def test_differing_lengths_compare_on_equal_footing(self):
        self.assertFalse(_is_older("2026.7", "2026.7.0"))
        self.assertFalse(_is_older("2026.7.0", "2026.7"))
        self.assertTrue(_is_older("2026.7", "2026.7.1"))

    def test_a_prerelease_is_behind_its_final_and_an_earlier_one(self):
        self.assertTrue(_is_older("2026.17.0-rc1", "2026.17.0"))
        self.assertTrue(_is_older("2026.17.0-rc1", "2026.17.0-rc2"))
        self.assertFalse(_is_older("2026.17.0-rc2", "2026.17.0-rc1"))
        self.assertFalse(_is_older("2026.17.0", "2026.17.0-rc1"))
        self.assertFalse(_is_older("2026.17.0-ex1", "2026.17.0-rc1"))
        self.assertTrue(_is_older("2026.16.0", "2026.17.0-rc1"))

    def test_an_unreadable_version_never_warns(self):
        self.assertFalse(_is_older("garbage", "2026.7.1"))
        self.assertFalse(_is_older("2026.7.1", "garbage"))


@override_settings(VIGIL_AGENT_VERSION="2026.6.2")
class CheckOutdatedAgentsTests(TestCase):
    """End to end, at the version pairing that caused the report."""

    def _host(self, name, version):
        return Host.objects.create(
            hostname=name, agent_token=name.ljust(32, "t"),
            status=Host.Status.ONLINE, mode=Host.Mode.MONITOR,
            agent_version=version,
        )

    def _outdated_alerts(self, host):
        return Alert.objects.filter(
            host=host, message__startswith="Agent outdated:",
            state__in=[Alert.State.FIRING, Alert.State.ACKNOWLEDGED])

    def test_an_agent_ahead_of_the_server_raises_nothing(self):
        host = self._host("ahead", "2026.7.0")
        check_outdated_agents()
        self.assertFalse(self._outdated_alerts(host).exists())

    def test_an_agent_behind_the_server_still_fires(self):
        host = self._host("behind", "2026.5.0")
        check_outdated_agents()
        self.assertTrue(self._outdated_alerts(host).exists())

    def test_a_matching_agent_raises_nothing(self):
        host = self._host("current", "2026.6.2")
        check_outdated_agents()
        self.assertFalse(self._outdated_alerts(host).exists())

    def test_a_stale_alert_is_resolved_once_the_server_rolls_back(self):
        """The cleanup the operator asked for: alerts raised while the
        server was ahead must clear themselves, not need hand-dismissing."""
        host = self._host("rolled", "2026.7.0")
        stale = Alert.objects.create(
            host=host, rule=None, state=Alert.State.FIRING, severity="warning",
            message=f"Agent outdated: {host.hostname} is running v2026.7.0 "
                    f"(current: v2026.7.1)",
        )
        check_outdated_agents()
        stale.refresh_from_db()
        self.assertEqual(stale.state, Alert.State.RESOLVED)
        self.assertIsNotNone(stale.resolved_at)

    def test_an_acknowledged_stale_alert_is_resolved_too(self):
        host = self._host("acked", "2026.7.0")
        stale = Alert.objects.create(
            host=host, rule=None, state=Alert.State.ACKNOWLEDGED,
            severity="warning",
            message=f"Agent outdated: {host.hostname} is running v2026.7.0",
        )
        check_outdated_agents()
        stale.refresh_from_db()
        self.assertEqual(stale.state, Alert.State.RESOLVED)

    def test_an_open_alert_names_the_versions_of_today(self):
        from unittest import mock

        host = self._host("behind3", "2026.5.0")
        check_outdated_agents()
        alert = self._outdated_alerts(host).get()
        self.assertIn("(current: v2026.6.2)", alert.message)
        with override_settings(VIGIL_AGENT_VERSION="2027.1.0"), \
                mock.patch("apps.alerts.tasks.dispatch_alert_notification") as sent:
            check_outdated_agents()
        # Still the one alert, and nobody is told about it a second time.
        self.assertEqual(self._outdated_alerts(host).get().pk, alert.pk)
        alert.refresh_from_db()
        self.assertIn("is running v2026.5.0 (current: v2027.1.0)", alert.message)
        sent.assert_not_called()

    def test_a_new_outdated_alert_is_sent_to_the_channels_and_so_is_its_resolution(self):
        from unittest import mock

        host = self._host("behind2", "2026.5.0")
        with mock.patch("apps.alerts.tasks.dispatch_alert_notification") as sent:
            check_outdated_agents()
            check_outdated_agents()  # still outdated: no second message
        self.assertEqual([c.kwargs["event"] for c in sent.call_args_list], ["firing"])
        self.assertEqual(sent.call_args.args[0].host, host)

        host.agent_version = "2026.6.2"
        host.save(update_fields=["agent_version"])
        with mock.patch("apps.alerts.tasks.dispatch_alert_notification") as sent:
            check_outdated_agents()
        self.assertEqual([c.kwargs["event"] for c in sent.call_args_list], ["resolved"])

    def test_a_host_with_no_reported_version_is_skipped(self):
        host = self._host("silent", "")
        check_outdated_agents()
        self.assertFalse(self._outdated_alerts(host).exists())


class HostileVersionStringTests(TestCase):
    """agent_version is whatever an agent sent. A Unicode digit ("²" passes
    str.isdigit() but int() refuses it) must read as unknown, not crash the
    hourly check or the fleet version report for every host."""

    def test_unicode_digits_are_unknown_not_an_error(self):
        from apps.alerts.tasks import _is_older, _version_key
        for hostile in ("2026.²", "²", "2026.١٧.0", "v2026.٣"):
            with self.subTest(hostile):
                self.assertIsNone(_version_key(hostile))
                self.assertFalse(_is_older(hostile, "2026.17.0"))
        self.assertEqual(_version_key("2026.1.8b"), (2026, 1, 8))

    @override_settings(VIGIL_AGENT_VERSION="2026.17.0")
    def test_one_hostile_host_does_not_stop_the_check_or_the_report(self):
        from django.contrib.auth import get_user_model
        from rest_framework.test import APIClient

        from apps.accounts.models import Role, UserProfile
        from apps.alerts.tasks import _check_outdated_agents
        from apps.hosts.models import Host

        Host.objects.create(hostname="odd", agent_token="o" * 32, status=Host.Status.ONLINE,
                            mode=Host.Mode.MANAGED, agent_version="2026.²")
        Host.objects.create(hostname="old", agent_token="q" * 32, status=Host.Status.ONLINE,
                            mode=Host.Mode.MANAGED, agent_version="2026.9.0")
        self.assertIn("1 fired", _check_outdated_agents())
        admin = get_user_model().objects.create_user("adm", password="x")
        UserProfile.objects.create(user=admin, role=Role.ADMIN)
        client = APIClient()
        client.force_authenticate(admin)
        resp = client.get("/api/v1/hosts/agent-versions/")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["outdated_hosts"], 1)


@override_settings(VIGIL_AGENT_VERSION="2027.1.0-rc1", VIGIL_AGENT_MIN_SUPPORTED="2026.16.0")
class RecheckAfterUpgradeTests(TestCase):
    """An upgraded agent stops looking outdated at its first check-in, not at
    the next hourly check."""

    def setUp(self):
        self.host = Host.objects.create(
            hostname="web-01", agent_token="r" * 32, status=Host.Status.ONLINE,
            mode=Host.Mode.MONITOR, agent_version="2026.15.0")

    def _open(self):
        return sorted(a.message.split(":")[0] for a in Alert.objects.filter(
            host=self.host, state__in=[Alert.State.FIRING, Alert.State.ACKNOWLEDGED]))

    def _checkin(self, version):
        from unittest import mock

        from rest_framework.test import APIClient

        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION="Bearer " + "r" * 32)
        with mock.patch("apps.alerts.tasks.recheck_agent_version.delay") as queued, \
                self.captureOnCommitCallbacks(execute=True):
            answer = client.post("/api/v1/checkin", {"vigil_version": version}, format="json")
        self.assertEqual(answer.status_code, 200, answer.content)
        return [call.args[0] for call in queued.call_args_list]

    def test_both_alerts_clear_after_the_check_in_that_brings_the_new_version(self):
        from .tasks import check_agent_window, recheck_agent_version

        check_outdated_agents()
        check_agent_window()
        self.assertEqual(self._open(), ["Agent below supported window", "Agent outdated"])
        self.assertEqual(self._checkin("2027.1.0-rc1"), [str(self.host.pk)])
        recheck_agent_version(str(self.host.pk))
        self.assertEqual(self._open(), [])

    def test_a_check_in_on_the_same_version_queues_nothing(self):
        self.assertEqual(self._checkin("2026.15.0"), [])

    def test_an_upgrade_that_is_still_behind_keeps_its_alert(self):
        from .tasks import recheck_agent_version

        check_outdated_agents()
        self._checkin("2026.17.0")
        recheck_agent_version(str(self.host.pk))
        self.assertEqual(self._open(), ["Agent outdated"])

    def test_an_agent_that_keeps_changing_its_version_pages_nobody(self):
        from unittest import mock

        from .tasks import recheck_agent_version

        check_outdated_agents()
        with mock.patch("apps.alerts.tasks.dispatch_alert_notification") as sent:
            for version in ("2027.1.0-rc1", "2026.15.0") * 3:
                self._checkin(version)
                recheck_agent_version(str(self.host.pk))
        self.assertEqual([call.kwargs["event"] for call in sent.call_args_list], ["resolved"])
        self.assertEqual(self._open(), [])

    def test_a_host_that_is_gone_or_waiting_for_approval_is_left_alone(self):
        from .tasks import recheck_agent_version

        check_outdated_agents()
        Host.objects.filter(pk=self.host.pk).update(
            status=Host.Status.PENDING, agent_version="2027.1.0-rc1")
        recheck_agent_version(str(self.host.pk))
        self.assertEqual(self._open(), ["Agent outdated"])
        self.assertEqual(recheck_agent_version("00000000-0000-0000-0000-000000000000"),
                         "nothing to check")
