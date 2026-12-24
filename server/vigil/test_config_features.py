"""VIGIL_CONFIG carries the feature list so scripts gate Business calls (issue #79).

Every authenticated page load once asked /api/v1/branding/, /api/v1/sites/ and
/api/v1/api-keys/ even on Community, where those routes do not exist — a 404
each, every load. The page already knows which features are on (the same
``enabled_features()`` the license endpoint reports), so base.html now ships
that list in ``window.VIGIL_CONFIG`` and the scripts read it through
``vigilHasFeature``. A Community render must name both new keys and must not
offer a Business feature the license did not grant.
"""
import re

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings

from apps.accounts.models import Role, UserProfile

CONFIG_RE = re.compile(r"window\.VIGIL_CONFIG = \{(.*?)\};", re.DOTALL)
FEATURES_RE = re.compile(r"features: \[([^\]]*)\]", re.DOTALL)


def _user(name):
    user = get_user_model().objects.create_user(name, password="x")
    UserProfile.objects.create(user=user, role=Role.ADMIN)
    return user


class VigilConfigFeaturesTests(TestCase):
    def setUp(self):
        self.client.force_login(_user("ada"))

    def _config_block(self):
        html = self.client.get("/").content.decode()
        match = CONFIG_RE.search(html)
        self.assertIsNotNone(match, "base.html no longer renders window.VIGIL_CONFIG")
        return match.group(1)

    def test_config_names_features_and_edition(self):
        config = self._config_block()
        self.assertIn("features:", config)
        self.assertIn("edition:", config)

    @override_settings(BUSINESS_INSTALLED=False)
    def test_community_offers_no_business_features(self):
        config = self._config_block()
        features = FEATURES_RE.search(config)
        self.assertIsNotNone(features, "features is not a JS array literal")
        self.assertNotIn("sites", features.group(1))
        self.assertIn("edition: 'free'", config)

    @override_settings(BUSINESS_INSTALLED=False)
    def test_free_features_are_still_listed(self):
        # The gate's contract is the whole list, not just its absences: a
        # Community install still carries its free capabilities.
        features = FEATURES_RE.search(self._config_block()).group(1)
        self.assertIn("dashboards", features)


ROUTES_RE = re.compile(r"businessRoutes: \[([^\]]*)\]", re.DOTALL)


class VigilConfigBusinessRoutesTests(TestCase):
    """Reads gate on the routes the install mounts, which a lapsed licence
    does not remove; only writes gate on the licensed features."""

    def setUp(self):
        self.client.force_login(_user("ada"))

    def _routes(self):
        html = self.client.get("/").content.decode()
        match = ROUTES_RE.search(html)
        self.assertIsNotNone(match, "VIGIL_CONFIG.businessRoutes is missing")
        return match.group(1)

    @override_settings(BUSINESS_INSTALLED=False, BUSINESS_API_KEYS=False,
                       BUSINESS_WEBHOOKS=False, BUSINESS_CLIENT_REPORTS=False)
    def test_community_mounts_no_business_routes(self):
        self.assertEqual(self._routes().strip(), "")

    @override_settings(BUSINESS_INSTALLED=True, BUSINESS_API_KEYS=True,
                       BUSINESS_WEBHOOKS=True, BUSINESS_CLIENT_REPORTS=True)
    def test_an_installed_package_keeps_its_routes_without_a_licence(self):
        routes = self._routes()
        for name in ("branding", "sites", "api_keys", "webhooks", "client_reports"):
            self.assertIn(f"'{name}'", routes)
        features = FEATURES_RE.search(self.client.get("/").content.decode()).group(1)
        self.assertNotIn("api_keys", features)  # no licence in the test settings
