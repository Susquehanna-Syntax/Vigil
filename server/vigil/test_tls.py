"""VIGIL_TLS_MODE: one setting for HTTPS, and a redirect that cuts nobody off (#70)."""

from pathlib import Path

from django.core.exceptions import ImproperlyConfigured
from django.test import Client, RequestFactory, SimpleTestCase, TestCase, override_settings

from apps.relays.trust import link_token
from vigil import tls
from vigil.https_redirect import HEALTH_PATH, HttpsRedirectMiddleware

HTTPS_URL = "https://vigil.example.com"


class ModeTests(SimpleTestCase):
    def test_the_public_url_decides_when_no_mode_is_set(self):
        for url, mode in ((HTTPS_URL, "proxy"), ("HTTPS://V.example", "proxy"),
                          ("http://192.168.1.5:9200", "off"), ("", "off")):
            self.assertEqual(tls.read({"VIGIL_TLS_MODE": ""}, url).mode, mode, url)
        self.assertEqual(tls.read({"VIGIL_TLS_MODE": " Off "}, HTTPS_URL).mode, "off")

    def test_anything_else_is_refused(self):
        for mode in ("direct", "bogus", "true"):
            with self.assertRaisesMessage(ImproperlyConfigured, "off or proxy"):
                tls.read({"VIGIL_TLS_MODE": mode})
        with self.assertRaisesMessage(ImproperlyConfigured, "VIGIL_HSTS_SECONDS"):
            _ = tls.read({"VIGIL_HSTS_SECONDS": "a day"}).hsts_seconds

    def test_what_each_mode_turns_on(self):
        for mode, on, seconds in (("off", False, 0), ("proxy", True, 86400)):
            https = tls.read({"VIGIL_TLS_MODE": mode})
            self.assertEqual((https.trust_proxy, https.secure_cookies, https.redirect,
                              https.hsts_seconds), (on, on, on, seconds))
            self.assertFalse(https.hsts_include_subdomains or https.hsts_preload)

    def test_a_variable_set_on_its_own_wins_and_an_empty_one_does_not_count(self):
        https = tls.read({"VIGIL_HSTS_SECONDS": "0", "VIGIL_SECURE_COOKIES": "false",
                          "VIGIL_SSL_REDIRECT": ""}, HTTPS_URL)
        self.assertEqual((https.hsts_seconds, https.secure_cookies, https.redirect), (0, False, True))
        self.assertEqual(set(https.explicit), {"VIGIL_HSTS_SECONDS", "VIGIL_SECURE_COOKIES"})

    def test_the_mode_never_redirects_without_proxy_trust(self):
        """An older compose file still passes VIGIL_TRUST_PROXY=false: Vigil could not
        see that a request already came over HTTPS."""
        self.assertFalse(tls.read({"VIGIL_TRUST_PROXY": "false"}, HTTPS_URL).redirect)

    def test_contradictions_are_named(self):
        for env, name in (({"VIGIL_SSL_REDIRECT": "true"}, "VIGIL_SSL_REDIRECT"),
                          ({"VIGIL_TRUST_PROXY": "true"}, "VIGIL_TRUST_PROXY")):
            (warning,) = tls.read(env).warnings()
            self.assertTrue(warning.startswith(name))
        for env in ({}, {"VIGIL_TLS_MODE": "proxy"},
                    {"VIGIL_TLS_MODE": "proxy", "VIGIL_HSTS_SECONDS": "0"}):
            self.assertEqual(tls.read(env).warnings(), [])

    def test_compose_passes_every_variable_and_sets_none(self):
        compose = (Path(__file__).resolve().parents[2] / "docker-compose.yml").read_text()
        for name in ("VIGIL_TLS_MODE", *tls.KNOBS):
            self.assertIn(f"      {name}: ${{{name}:-}}\n", compose)


def _posture(**env):
    https = tls.read(env, HTTPS_URL)
    return override_settings(
        VIGIL_HTTPS=https, SECURE_SSL_REDIRECT=https.redirect,
        SECURE_HSTS_SECONDS=https.hsts_seconds, ALLOWED_HOSTS=["*"],
        SECURE_PROXY_SSL_HEADER=("HTTP_X_FORWARDED_PROTO", "https"), USE_X_FORWARDED_HOST=True)


class RedirectTests(TestCase):
    PAGE = "/no-such-page/"
    AGENT = "/api/v1/register"

    def _redirected(self, path, **headers):
        request = RequestFactory().get(path, **headers)
        return HttpsRedirectMiddleware(lambda _: None).process_request(request) is not None

    def test_a_browser_on_http_behind_the_proxy_is_redirected(self):
        with _posture():
            resp = Client().get(self.PAGE, HTTP_HOST="web:8000", HTTP_X_FORWARDED_PROTO="http",
                                HTTP_X_FORWARDED_HOST="vigil.example.com")
        self.assertEqual((resp.status_code, resp["Location"]),
                         (301, f"{HTTPS_URL}{self.PAGE}"))

    def test_the_mode_leaves_alone_what_it_could_break(self):
        with _posture():
            self.assertFalse(self._redirected(self.PAGE, HTTP_X_FORWARDED_PROTO="https"))
            # straight to the port, or a proxy that does not send the header
            self.assertFalse(self._redirected(self.PAGE))
            self.assertFalse(self._redirected(self.AGENT))
            self.assertFalse(self._redirected(self.AGENT, HTTP_X_FORWARDED_PROTO="http"))

    def test_a_redirect_asked_for_covers_everyone_from_outside(self):
        with _posture(VIGIL_SSL_REDIRECT="true"):
            self.assertTrue(self._redirected(self.PAGE))
            self.assertTrue(self._redirected(self.AGENT))

    def test_the_health_check_and_the_relay_link_are_never_redirected(self):
        with _posture(VIGIL_SSL_REDIRECT="true"):
            self.assertFalse(self._redirected(HEALTH_PATH))
            self.assertFalse(self._redirected(self.AGENT, HTTP_X_VIGIL_LINK=link_token()))
            self.assertTrue(self._redirected(self.AGENT, HTTP_X_VIGIL_LINK="guess"))

    def test_browsers_are_told_to_stay_on_https(self):
        with _posture():
            resp = Client().get(self.PAGE, HTTP_X_FORWARDED_PROTO="https")
        self.assertEqual(resp["Strict-Transport-Security"], "max-age=86400")
