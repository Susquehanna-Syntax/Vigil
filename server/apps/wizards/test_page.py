"""The Wizards page: the list for everyone who may view wizards, the builder
controls only for whoever may write one (an install administrator with
wizards:manage)."""
from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile


def _user(username, role=Role.ADMIN):
    user = get_user_model().objects.create_user(username, password="pw")
    UserProfile.objects.create(user=user, role=role)
    return user


class WizardsPageRenderTests(TestCase):
    def _page(self, user):
        client = APIClient()
        client.force_login(user)
        return client.get("/").content.decode()

    def test_page_and_sidebar_render_for_an_administrator(self):
        html = self._page(_user("wiz-page-admin"))
        self.assertIn('id="page-wizards"', html)
        self.assertIn('data-page="wizards"', html)
        self.assertIn("js/vigil-wizards.js", html)
        self.assertIn("js/vigil-wizard-builder.js", html)
        self.assertIn('id="wizards-import-btn"', html)
        self.assertIn('id="wizards-new-btn"', html)

    def test_builder_controls_hidden_from_a_viewer_who_can_still_see_the_list(self):
        html = self._page(_user("wiz-page-viewer", Role.VIEWER))
        self.assertIn('id="page-wizards"', html)
        self.assertIn('id="wizards-cards"', html)
        self.assertNotIn('id="wizards-new-btn"', html)
        self.assertNotIn('id="wizards-import-btn"', html)
        self.assertNotIn('id="wizards-builder"', html)

    def test_manage_flag_is_the_one_whole_install_rule(self):
        from unittest import mock
        admin = _user("wiz-page-owner")
        with mock.patch("apps.wizards.views.can_manage_wizards", return_value=False):
            self.assertNotIn('id="wizards-new-btn"', self._page(admin))

    def test_the_runner_and_its_links_follow_the_run_permission(self):
        html = self._page(_user("wiz-page-op", Role.OPERATOR))
        self.assertIn('id="wizards-runner"', html)
        self.assertEqual(html.count('data-act="wizardsFor" data-a1='), 3)
        viewer = self._page(_user("wiz-page-eyes", Role.VIEWER))
        self.assertNotIn('id="wizards-runner"', viewer)
        self.assertNotIn('data-act="wizardsFor" data-a1=', viewer)
