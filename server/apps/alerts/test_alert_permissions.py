"""Acknowledging and silencing: the two verbs behind them (issue #93).

Seeing an alert was enough to acknowledge, un-acknowledge, silence or bulk-move
it. docs/rbac.md §3.2 keeps a Viewer at the `view` verbs and gives an Operator
only what the site's capability matrix grants, so each action now answers to
``can(user, <the alert's site>, "alerts", "ack"|"silence")``, and the bulk call
counts a refused id as skipped instead of failing the batch. An alert's site is
its host's (§4 group 2); a device alert has no host, so it asks unscoped.

The behaviour itself — who may do what with these four endpoints — is tested
here; the pre-existing tests in ``tests.py`` keep covering the state machine and
the acknowledgement lifecycle. The same actions on device alerts are covered by
``test_device_alerts.py``, whose Viewer case asserted the old rule until #93
settled which one applies.
"""

import uuid
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.alerts.device_alerts import evaluate
from apps.hosts.models import CheckResult, DeviceCheck, Host, UnmanagedDevice
from vigil.testsupport import requires_business

from .models import Alert, DeviceAlert


class AcknowledgeTests(TestCase):
    """``POST /api/v1/alerts/{id}/acknowledge/`` and its counterpart."""

    def setUp(self):
        self.client = APIClient()
        self.user = get_user_model().objects.create_user("ops", password="pw")
        UserProfile.objects.create(user=self.user, role=Role.VIEWER)
        # A request is authenticated as the object force_authenticate was given,
        # and Django caches the profile on it — so a test that re-roles this
        # user sets .profile.role as well as updating the stored row.
        self.client.force_authenticate(self.user)
        self.host = Host.objects.create(
            hostname="acked-host", agent_token="t" * 32,
            status=Host.Status.ONLINE, mode=Host.Mode.MONITOR,
        )

    def _alert(self, **kw):
        return Alert.objects.create(
            host=self.host, rule=None,
            state=kw.pop("state", Alert.State.FIRING), severity="warning",
            message="Disk usage is above 90%", **kw)

    def test_a_viewer_cannot_acknowledge(self):
        alert = self._alert()
        resp = self.client.post(f"/api/v1/alerts/{alert.id}/acknowledge/", {}, format="json")
        self.assertEqual(resp.status_code, 403, resp.content)
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.FIRING)

    def test_a_user_with_no_profile_row_cannot_acknowledge(self):
        """The rule at its plainest: not a Viewer either — nobody at all."""
        nobody = get_user_model().objects.create_user("no-role", password="pw")
        self.client.force_authenticate(nobody)
        alert = self._alert()
        resp = self.client.post(f"/api/v1/alerts/{alert.id}/acknowledge/", {}, format="json")
        self.assertEqual(resp.status_code, 403, resp.content)

    def test_a_viewer_cannot_unacknowledge(self):
        alert = self._alert(state=Alert.State.ACKNOWLEDGED,
                            acknowledged_at=now() - timedelta(minutes=5))
        resp = self.client.post(f"/api/v1/alerts/{alert.id}/unacknowledge/", {})
        self.assertEqual(resp.status_code, 403, resp.content)
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.ACKNOWLEDGED)

    def test_a_viewer_reads_the_list_he_cannot_act_on(self):
        """Read-only is still read: the refusal must not hide anything."""
        self._alert()
        resp = self.client.get("/api/v1/alerts/")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(len(resp.json()), 1)

    def test_an_operator_without_site_rows_keeps_the_alert_powers_he_always_had(self):
        """LEGACY_OPERATOR carries ack and silence, so an unscoped Operator is
        unchanged by the check. Only a Viewer's answer moved."""
        self.user.profile.role = Role.OPERATOR
        alert, other = self._alert(), self._alert()
        self.assertEqual(
            self.client.post(f"/api/v1/alerts/{alert.id}/acknowledge/", {},
                             format="json").status_code, 200)
        resp = self.client.post(f"/api/v1/alerts/{other.id}/silence/",
                                {"duration_seconds": 60}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)

    def test_an_admin_acts_as_before(self):
        self.user.profile.role = Role.ADMIN
        alert = self._alert()
        self.assertEqual(
            self.client.post(f"/api/v1/alerts/{alert.id}/acknowledge/", {}).status_code, 200)
        resp = self.client.post(f"/api/v1/alerts/{alert.id}/silence/",
                                {"duration_seconds": 60}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)


class SilenceTests(TestCase):
    """``POST /api/v1/alerts/{id}/silence/``, which needs its own verb."""

    def setUp(self):
        self.client = APIClient()
        self.viewer = get_user_model().objects.create_user("quiet", password="pw")
        UserProfile.objects.create(user=self.viewer, role=Role.VIEWER)
        self.client.force_authenticate(self.viewer)
        self.host = Host.objects.create(
            hostname="quiet-host", agent_token="q" * 32,
            status=Host.Status.ONLINE, mode=Host.Mode.MONITOR,
        )

    def _alert(self):
        return Alert.objects.create(host=self.host, state=Alert.State.FIRING,
                                    severity="critical", message="Disk usage is above 90%")

    def test_a_viewer_cannot_silence(self):
        alert = self._alert()
        resp = self.client.post(f"/api/v1/alerts/{alert.id}/silence/", {}, format="json")
        self.assertEqual(resp.status_code, 403, resp.content)
        alert.refresh_from_db()
        # Silencing is what a Viewer could do least of all: it stops the alerts
        # for everyone until they expire.
        self.assertEqual(alert.state, Alert.State.FIRING)




class BulkActionTests(TestCase):
    """``POST /api/v1/alerts/bulk/`` counts a refused id as skipped."""

    def setUp(self):
        self.client = APIClient()
        viewer = get_user_model().objects.create_user("batch", password="pw")
        UserProfile.objects.create(user=viewer, role=Role.VIEWER)
        self.client.force_authenticate(viewer)
        self.host = Host.objects.create(
            hostname="batch-host", agent_token="b" * 32,
            status=Host.Status.ONLINE, mode=Host.Mode.MONITOR,
        )

    def _alerts(self, count=2, **kw):
        return [Alert.objects.create(host=self.host, severity="warning",
                                     message="Disk usage is above 90%",
                                     **{"state": Alert.State.FIRING, **kw})
                for _ in range(count)]

    def test_acknowledge_skips_every_id_and_moves_none(self):
        alerts = self._alerts()
        resp = self.client.post("/api/v1/alerts/bulk/", {
            "ids": [str(a.id) for a in alerts], "action": "acknowledge"}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)
        # A batch of nothing is still the count of what she asked about, so the
        # console's "2 skipped" says which ids she has to ask someone about.
        self.assertEqual(resp.data, {"updated": 0, "skipped": 2})
        for alert in alerts:
            alert.refresh_from_db()
            self.assertEqual(alert.state, Alert.State.FIRING)

    def test_unacknowledge_skips_the_ids_it_may_not_touch(self):
        alerts = self._alerts(acknowledged_at=now() - timedelta(minutes=5),
                              state=Alert.State.ACKNOWLEDGED)
        resp = self.client.post("/api/v1/alerts/bulk/", {
            "ids": [str(a.id) for a in alerts], "action": "unacknowledge"}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(resp.data, {"updated": 0, "skipped": 2})
        for alert in alerts:
            alert.refresh_from_db()
            self.assertEqual(alert.state, Alert.State.ACKNOWLEDGED)


class DeviceAlertAcknowledgeTests(TestCase):
    """``POST /api/v1/alerts/devices/{id}/acknowledge/`` — the same verb."""

    def setUp(self):
        self.client = APIClient()
        viewer = get_user_model().objects.create_user("device-viewer", password="pw")
        UserProfile.objects.create(user=viewer, role=Role.VIEWER)
        self.client.force_authenticate(viewer)
        device = UnmanagedDevice.objects.create(name="core-switch", device_type="switch")
        check = DeviceCheck.objects.create(device=device, kind=DeviceCheck.Kind.ICMP,
                                           enabled=True, params={"host": "10.0.0.1"})
        for ago in (20, 10):
            CheckResult.objects.create(device_check=check, ok=False, detail="loss",
                                       time=now() - timedelta(seconds=ago))

    def _alert(self):
        evaluate(set(DeviceCheck.objects.values_list("id", flat=True)))
        return DeviceAlert.objects.get()

    def test_a_viewer_cannot_acknowledge_a_device_alert(self):
        alert = self._alert()
        resp = self.client.post(f"/api/v1/alerts/devices/{alert.id}/acknowledge/", {})
        self.assertEqual(resp.status_code, 403, resp.content)
        alert.refresh_from_db()
        self.assertEqual(alert.state, DeviceAlert.State.FIRING)


def _host(name, site=None):
    """A host, optionally a site's. `name` is unique per install, and the
    agent token is unique too, so both come from it."""
    from apps_business.sites.models import HostSiteAssignment

    host = Host.objects.create(hostname=name, agent_token=f"tok-{name}")
    if site is not None:
        HostSiteAssignment.objects.create(host=host, site=site)
    return host


@requires_business
class ViewerCannotActTests(TestCase):
    """docs/rbac.md §3.2: a Viewer holds every `view` verb and nothing else —
    so acknowledging, un-acknowledging and silencing answer 403 wherever the
    alert came from, while reading the list stays open."""

    def setUp(self):
        self.client = APIClient()
        dana = get_user_model().objects.create_user("dana", password="pw")
        UserProfile.objects.create(user=dana, role=Role.VIEWER)
        self.client.force_authenticate(dana)
        from apps_business.sites.models import Site

        self.lab = Site.objects.create(name="Lab", slug="lab")
        self.host = _host("lab-1", self.lab)

    def _alert(self, host=None):
        return Alert.objects.create(
            host=host or self.host, rule=None, state=Alert.State.FIRING,
            severity="warning", message="Disk usage is above 90%")

    def test_silencing_an_alert_is_refused(self):
        alert = self._alert()
        resp = self.client.post(f"/api/v1/alerts/{alert.id}/silence/", {}, format="json")
        self.assertEqual(resp.status_code, 403, resp.content)
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.FIRING)

    def test_nothing_moves_across_the_bulk_endpoint(self):
        alerts = [self._alert(_host(f"lab-node-{i}", self.lab)) for i in range(2)]
        resp = self.client.post("/api/v1/alerts/bulk/", {
            "ids": [str(a.id) for a in alerts], "action": "acknowledge"}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(resp.data, {"updated": 0, "skipped": 2})
        for alert in alerts:
            alert.refresh_from_db()
            self.assertEqual(alert.state, Alert.State.FIRING)

    def test_an_alert_of_a_device_is_refused_too(self):
        from apps.alerts.device_alerts import evaluate
        from apps.alerts.models import DeviceAlert
        from apps.hosts.models import CheckResult, DeviceCheck, UnmanagedDevice

        device = UnmanagedDevice.objects.create(name="core-switch", device_type="switch")
        check = DeviceCheck.objects.create(device=device, kind=DeviceCheck.Kind.ICMP,
                                           enabled=True, params={"host": "10.0.0.1"})
        for ago in (20, 10):
            CheckResult.objects.create(device_check=check, ok=False, detail="loss",
                                       time=now() - timedelta(seconds=ago))
        evaluate({check.id})
        alert = DeviceAlert.objects.get()
        resp = self.client.post(f"/api/v1/alerts/devices/{alert.id}/acknowledge/", {})
        self.assertEqual(resp.status_code, 403, resp.content)
        alert.refresh_from_db()
        self.assertEqual(alert.state, DeviceAlert.State.FIRING)

    def test_the_same_viewer_reads_every_list(self):
        """Refusing the verbs must not hide the page they are read from."""
        self._alert()
        for path in ("/api/v1/alerts/", "/api/v1/alerts/devices/"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)


@requires_business
class BulkSkipsRefusedAlertsTests(TestCase):
    """A bulk body mixing what she may act on with what she may not: refused
    ids count as skipped rather than failing the batch."""

    def setUp(self):
        from apps_business.sites.models import Site

        self.client = APIClient()
        self.west = Site.objects.create(name="West Campus", slug="west")
        self.lab = Site.objects.create(name="Lab", slug="lab")
        self.host = _host("west-1", self.west)

    def _alert(self, host=None):
        return Alert.objects.create(
            host=host or self.host, rule=None, state=Alert.State.FIRING,
            severity="warning", message="Disk usage is above 90%")

    def _as_operator_of(self, name, site, *verbs):
        from apps_business.sites.models import SiteCapability, UserSiteRole

        user = get_user_model().objects.create_user(name, password="pw")
        row = UserSiteRole.objects.create(user=user, site=site, role=Role.OPERATOR)
        for app, verb in verbs:
            SiteCapability.objects.create(user_site_role=row, app=app, verb=verb)
        self.client.force_authenticate(user)
        return user

    def test_an_id_her_matrix_denies_and_a_row_outside_her_sites_are_skipped(self):
        self._as_operator_of("dana-plain", self.west, ("alerts", "view"))
        alert = self._alert()
        resp = self.client.post("/api/v1/alerts/bulk/", {
            "ids": [str(alert.id), str(uuid.uuid4())], "action": "acknowledge"}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)
        # Her alert is skipped (no alerts:ack), and so is the id outside her
        # sites, as it always has been.
        self.assertEqual(resp.data, {"updated": 0, "skipped": 2})
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.FIRING)

    def test_the_alert_of_the_site_that_grants_ack_moves(self):
        from apps_business.sites.models import UserSiteRole

        dana = get_user_model().objects.create_user("dana-admin", password="pw")
        UserSiteRole.objects.create(user=dana, site=self.west, role=Role.ADMIN)
        self.client.force_authenticate(dana)
        own, elsewhere = self._alert(), self._alert(_host("lab-9", self.lab))
        resp = self.client.post("/api/v1/alerts/bulk/", {
            "ids": [str(own.id), str(elsewhere.id)], "action": "acknowledge"}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)
        own.refresh_from_db()
        elsewhere.refresh_from_db()
        self.assertEqual(own.state, Alert.State.ACKNOWLEDGED)
        self.assertEqual(elsewhere.state, Alert.State.FIRING)

    def test_both_verbs_of_her_own_site_are_granted_to_a_site_admin(self):
        from apps_business.sites.models import UserSiteRole

        dana = get_user_model().objects.create_user("dana-full", password="pw")
        UserSiteRole.objects.create(user=dana, site=self.west, role=Role.ADMIN)
        self.client.force_authenticate(dana)
        own = self._alert()
        self.assertEqual(
            self.client.post(f"/api/v1/alerts/{own.id}/unacknowledge/").status_code, 400)
        resp = self.client.post(f"/api/v1/alerts/{own.id}/silence/",
                                {"duration_seconds": 60}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)


@requires_business
class OperatorMatrixActionTests(TestCase):
    """The same two verbs asked in the site that owns the alert's host."""

    def setUp(self):
        from apps_business.sites.models import Site

        self.client = APIClient()
        self.west = Site.objects.create(name="West Campus", slug="west")
        self.host = _host("west-1", self.west)

    def _alert(self, host=None):
        return Alert.objects.create(
            host=host or self.host, rule=None, state=Alert.State.FIRING,
            severity="warning", message="Disk usage is above 90%")

    def _operator(self, name, *verbs):
        from apps_business.sites.models import SiteCapability, UserSiteRole

        user = get_user_model().objects.create_user(name, password="pw")
        row = UserSiteRole.objects.create(user=user, site=self.west, role=Role.OPERATOR)
        for app, verb in verbs:
            SiteCapability.objects.create(user_site_role=row, app=app, verb=verb)
        self.client.force_authenticate(user)
        return user

    def test_a_grant_of_alerts_ack_lets_her_acknowledge(self):
        self._operator("dana-ack", ("alerts", "view"), ("alerts", "ack"))
        alert = self._alert()
        resp = self.client.post(f"/api/v1/alerts/{alert.id}/acknowledge/", {}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.ACKNOWLEDGED)

    def test_a_matrix_without_the_verbs_refuses_both(self):
        self._operator("dana-plain", ("alerts", "view"))
        alert = self._alert()
        for verb in ("acknowledge", "silence"):
            with self.subTest(verb=verb):
                resp = self.client.post(f"/api/v1/alerts/{alert.id}/{verb}/", {}, format="json")
                self.assertEqual(resp.status_code, 403, resp.content)
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.FIRING)

    def test_a_grant_of_alerts_silence_silences_and_leaves_ack_denied(self):
        self._operator("dana-silence", ("alerts", "view"), ("alerts", "silence"))
        alert = self._alert()
        resp = self.client.post(f"/api/v1/alerts/{alert.id}/acknowledge/", {}, format="json")
        self.assertEqual(resp.status_code, 403, resp.content)
        resp = self.client.post(f"/api/v1/alerts/{alert.id}/silence/", {}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.ACKNOWLEDGED)

    def test_a_viewer_row_in_the_site_is_refused_and_reads_the_list(self):
        from apps_business.sites.models import UserSiteRole

        dana = get_user_model().objects.create_user("dana-viewer", password="pw")
        UserProfile.objects.create(user=dana, role=Role.VIEWER)
        UserSiteRole.objects.create(user=dana, site=self.west, role=Role.VIEWER)
        self.client.force_authenticate(dana)
        alert = self._alert()
        self.assertEqual(self.client.get("/api/v1/alerts/").status_code, 200)
        resp = self.client.post(f"/api/v1/alerts/{alert.id}/silence/", {}, format="json")
        self.assertEqual(resp.status_code, 403, resp.content)
