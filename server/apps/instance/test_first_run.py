from __future__ import annotations

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.alerts.models import NotificationChannel
from apps.hosts.models import Host
from apps.instance.models import SetupChecklist
from vigil.testsupport import requires_business

URL = "/api/v1/instance/first-run/"
DISMISS_URL = "/api/v1/instance/first-run/dismiss/"
REVIEWED_URL = "/api/v1/instance/first-run/reviewed/"
STEP_IDS = ["public_url", "first_host", "alert_channel", "review_rules"]


def _admin(username="first-run-admin"):
    user = get_user_model().objects.create_user(username, password="pw")
    UserProfile.objects.create(user=user, role=Role.ADMIN)
    return user


def _viewer(username="first-run-viewer"):
    user = get_user_model().objects.create_user(username, password="pw")
    UserProfile.objects.create(user=user, role=Role.VIEWER)
    return user


class FirstRunStatusTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.client.force_authenticate(_admin())

    def _steps(self, response=None):
        response = response or self.client.get(URL)
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual([step["id"] for step in body["steps"]], STEP_IDS)
        return {step["id"]: step for step in body["steps"]}, body

    @override_settings(VIGIL_PUBLIC_URL="")
    def test_nothing_done_and_public_url_detail_names_env_var(self):
        steps, body = self._steps()
        self.assertIs(body["dismissed"], False)
        self.assertIs(steps["public_url"]["done"], False)
        self.assertIn("VIGIL_PUBLIC_URL", steps["public_url"]["detail"])
        self.assertIn("restart", steps["public_url"]["detail"].lower())
        self.assertEqual(steps["public_url"]["href"], "VIGIL_PUBLIC_URL=http://testserver")
        self.assertIs(steps["first_host"]["done"], False)
        self.assertIs(steps["alert_channel"]["done"], False)
        self.assertIs(steps["review_rules"]["done"], False)

    @override_settings(VIGIL_PUBLIC_URL="https://monitor.example.test")
    def test_public_url_done_when_setting_is_set(self):
        steps, _ = self._steps()
        self.assertIs(steps["public_url"]["done"], True)
        self.assertIn("VIGIL_PUBLIC_URL", steps["public_url"]["detail"])

    @override_settings(VIGIL_PUBLIC_URL="")
    def test_first_host_done_when_an_online_host_exists(self):
        Host.objects.create(
            hostname="first-web",
            agent_token="first-run-online-token",
            status=Host.Status.ONLINE,
        )
        steps, _ = self._steps()
        self.assertIs(steps["first_host"]["done"], True)

    @override_settings(VIGIL_PUBLIC_URL="")
    def test_first_host_not_done_while_the_only_host_waits_for_approval(self):
        Host.objects.create(
            hostname="pending-web",
            agent_token="first-run-pending-token",
            status=Host.Status.PENDING,
        )
        steps, _ = self._steps()
        self.assertIs(steps["first_host"]["done"], False)

    @override_settings(VIGIL_PUBLIC_URL="")
    def test_first_host_stays_done_when_that_host_goes_offline(self):
        Host.objects.create(
            hostname="offline-web",
            agent_token="first-run-offline-token",
            status=Host.Status.OFFLINE,
        )
        steps, _ = self._steps()
        self.assertIs(steps["first_host"]["done"], True)

    @override_settings(VIGIL_PUBLIC_URL="https://monitor.example.test")
    def test_a_finished_checklist_does_not_come_back(self):
        from types import SimpleNamespace

        from apps.instance import first_run

        host = Host.objects.create(
            hostname="first-web", agent_token="first-run-online-token",
            status=Host.Status.ONLINE)
        NotificationChannel.objects.create(
            name="ops", kind="webhook", config={"url": "https://hooks.example.test/v"})
        self.client.post(REVIEWED_URL, {}, format="json")
        request = SimpleNamespace(
            user=_admin("first-run-admin-3"), is_secure=lambda: True,
            get_host=lambda: "monitor.example.test")
        self.assertIsNone(first_run.card_context(request))
        host.delete()
        self.assertIsNone(first_run.card_context(request))

    @override_settings(VIGIL_PUBLIC_URL="")
    def test_alert_channel_done_when_a_channel_exists(self):
        NotificationChannel.objects.create(
            name="ops webhook",
            kind="webhook",
            config={"url": "https://hooks.example.test/vigil"},
        )
        steps, _ = self._steps()
        self.assertIs(steps["alert_channel"]["done"], True)

    @override_settings(VIGIL_PUBLIC_URL="")
    def test_review_rules_done_after_reviewed_endpoint(self):
        steps, _ = self._steps()
        self.assertIs(steps["review_rules"]["done"], False)

        response = self.client.post(REVIEWED_URL, {}, format="json")
        self.assertEqual(response.status_code, 200)
        reviewed = SetupChecklist.objects.get(pk=1)
        self.assertIsNotNone(reviewed.reviewed_default_rules_at)

        steps, body = self._steps(response)
        self.assertIs(steps["review_rules"]["done"], True)
        self.assertIs(body["dismissed"], False)

    @override_settings(VIGIL_PUBLIC_URL="")
    def test_dismiss_persists_and_is_shared_instance_state(self):
        response = self.client.post(DISMISS_URL, {}, format="json")
        self.assertEqual(response.status_code, 200)
        self.assertIs(response.json()["dismissed"], True)
        self.assertIsNotNone(SetupChecklist.objects.get(pk=1).dismissed_at)

        _, body = self._steps()
        self.assertIs(body["dismissed"], True)
        self.assertEqual([step["id"] for step in body["steps"]], STEP_IDS)

        # One row for the install: another admin reads the same answer.
        other = APIClient()
        other.force_authenticate(_admin("first-run-admin-2"))
        self.assertIs(other.get(URL).json()["dismissed"], True)


@requires_business
class FirstRunSiteAdminTests(TestCase):
    """The checklist is one row for the whole install, so only an administrator
    of the whole install reads or answers it (docs/site-scoping.md)."""

    def setUp(self):
        from apps_business.sites.models import Site, UserSiteRole

        self.client = APIClient()
        self.site_admin = get_user_model().objects.create_user("west-admin", password="pw")
        UserProfile.objects.create(user=self.site_admin, role=Role.VIEWER)
        UserSiteRole.objects.create(user=self.site_admin,
                                    site=Site.objects.create(name="West", slug="west"),
                                    role=Role.ADMIN)
        self.client.force_authenticate(self.site_admin)

    def test_the_fixture_is_an_admin_of_one_site_only(self):
        # Guards the fixture: without this the 403s below would prove nothing.
        from apps.accounts.permissions import role_of
        from vigil.scoping import is_instance_admin

        self.assertEqual(role_of(self.site_admin), Role.ADMIN)
        self.assertFalse(is_instance_admin(self.site_admin))

    def test_get_is_forbidden(self):
        self.assertEqual(self.client.get(URL).status_code, 403)

    def test_dismiss_is_forbidden_and_leaves_the_row_alone(self):
        self.assertEqual(self.client.post(DISMISS_URL, {}, format="json").status_code, 403)
        self.assertFalse(SetupChecklist.objects.filter(dismissed_at__isnull=False).exists())

    def test_reviewed_is_forbidden_and_leaves_the_row_alone(self):
        self.assertEqual(self.client.post(REVIEWED_URL, {}, format="json").status_code, 403)
        self.assertFalse(
            SetupChecklist.objects.filter(reviewed_default_rules_at__isnull=False).exists())


class FirstRunPermissionTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.client.force_authenticate(_viewer())

    def test_viewer_get_is_forbidden(self):
        self.assertEqual(self.client.get(URL).status_code, 403)

    def test_viewer_dismiss_is_forbidden(self):
        self.assertEqual(self.client.post(DISMISS_URL, {}, format="json").status_code, 403)

    def test_viewer_reviewed_is_forbidden(self):
        self.assertEqual(self.client.post(REVIEWED_URL, {}, format="json").status_code, 403)
