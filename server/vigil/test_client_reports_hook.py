"""The AGPL core hook for the Business client-reports app (issue #105).

The report itself ships in the vigil-business package as
``apps_business.clientreports``; core only decides whether to install and
mount it, the same way it treats apikeys and webhooks. This release of
hook must stay quiet without the app and light up wherever it is present.
"""
from importlib.util import find_spec

from django.conf import settings
from django.test import SimpleTestCase
from django.urls import get_resolver
from django.urls.resolvers import URLResolver

from vigil import editions, licensing


def _all_route_strings():
    out = []

    def walk(resolver, prefix=""):
        for p in resolver.url_patterns:
            if isinstance(p, URLResolver):
                walk(p, prefix + str(p.pattern))
            else:
                out.append(prefix + str(p.pattern))

    walk(get_resolver())
    return out


class ClientReportsFeatureTests(SimpleTestCase):
    def test_client_reports_is_a_business_feature(self):
        self.assertIn("client_reports", licensing.BUSINESS_FEATURES)
        self.assertNotIn("client_reports", licensing.FREE_FEATURES)
        self.assertEqual(
            editions.FEATURE_TIERS["client_reports"], editions.BUSINESS)


class ClientReportsHookTests(SimpleTestCase):
    def test_the_hook_follows_whether_the_package_is_installed(self):
        # Off and unmounted where the installed vigil-business has no
        # clientreports app; on and mounted once it ships one. The test holds
        # on both sides of that release, so core does not break when the
        # Business package gains the app.
        present = find_spec("apps_business.clientreports") is not None
        expected = bool(settings.BUSINESS_INSTALLED) and present
        self.assertIs(settings.BUSINESS_CLIENT_REPORTS, expected)
        self.assertIs("apps_business.clientreports" in settings.INSTALLED_APPS, expected)
        mounted = [r for r in _all_route_strings()
                   if r.startswith("api/v1/client-reports/")]
        self.assertEqual(bool(mounted), expected)
