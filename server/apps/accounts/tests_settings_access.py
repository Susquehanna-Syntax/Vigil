"""What /api/v1/accounts/settings-access/ tells the UI for each role (#84).

The answer is for drawing the settings page, so below administrator it says
what the endpoints behind each page actually allow, instead of "full" for
pages whose every call would be refused. Enforcement (settings_access and
settings_allows) is unchanged."""
from django.contrib.auth import get_user_model
from django.test import TestCase

from .models import Role, UserProfile
from .permissions import SETTINGS_ACCESS, settings_access, settings_visibility

BELOW_ADMIN = {"account": "full", "branding": "greyed", "license": "greyed"}


class SettingsAccessAnswerTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        User = get_user_model()
        cls.users = {}
        for name, role in (("ida", Role.ADMIN), ("ole", Role.OPERATOR), ("vic", Role.VIEWER)):
            user = User.objects.create_user(name, password="pw")
            UserProfile.objects.create(user=user, role=role)
            cls.users[role] = user
        cls.owner = User.objects.create_superuser("root", password="pw")

    def answers(self, user):
        self.client.force_login(user)
        resp = self.client.get("/api/v1/accounts/settings-access/")
        self.assertEqual(resp.status_code, 200)
        return resp.json()

    def test_a_viewer_is_shown_only_what_its_endpoints_allow(self):
        answers = self.answers(self.users[Role.VIEWER])
        self.assertEqual(sorted(answers), sorted(SETTINGS_ACCESS))
        for page in SETTINGS_ACCESS:
            with self.subTest(page=page):
                self.assertEqual(answers[page], BELOW_ADMIN.get(page, "hidden"))

    def test_an_operator_is_shown_the_same_as_a_viewer(self):
        self.assertEqual(self.answers(self.users[Role.OPERATOR]),
                         self.answers(self.users[Role.VIEWER]))

    def test_an_instance_admin_and_the_owner_see_every_page_in_full(self):
        for user in (self.users[Role.ADMIN], self.owner):
            with self.subTest(user=user.username):
                self.assertEqual(set(self.answers(user).values()), {"full"})

    def test_enforcement_is_unchanged_below_administrator(self):
        # The endpoints' own IsAdmin checks still refuse a viewer; settings_access
        # keeps answering "full" so it never adds a second, different gate.
        viewer = self.users[Role.VIEWER]
        for page in SETTINGS_ACCESS:
            with self.subTest(page=page):
                self.assertEqual(settings_access(viewer, page), "full")

    def test_an_unknown_page_is_an_error(self):
        with self.assertRaises(KeyError):
            settings_visibility(self.users[Role.VIEWER], "no-such-page")
