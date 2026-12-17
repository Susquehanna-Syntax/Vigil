"""Settings → API & Webhooks is three files nothing compiles together.

The pane's HTML host, the script that fills it, and the nav handler that opens
it are joined by nothing but a string. A rename anywhere in that chain renders
a card that says "Loading…" forever with every gate in the repo still green —
which is exactly how the Jackil keys card nearly shipped, and why WiringTests
exists there. This is the same guard for the scoped-key and webhook cards.
"""

import re
from pathlib import Path

from django.test import SimpleTestCase

REPO = Path(__file__).resolve().parents[3]
JS = REPO / "server" / "static" / "js"
TEMPLATES = REPO / "server" / "templates"


def _read(path: Path) -> str:
    return path.read_text()


class ApiPaneWiringTests(SimpleTestCase):

    def test_pane_and_nav_exist(self):
        settings_html = _read(TEMPLATES / "pages" / "_settings.html")
        self.assertEqual(settings_html.count('data-pane="api"'), 2,
                         "the nav button and the pane both name the pane")
        self.assertEqual(settings_html.count('id="api-keys"'), 1)
        self.assertEqual(settings_html.count('id="webhooks"'), 1)

    def test_script_is_loaded_and_opened(self):
        base = _read(TEMPLATES / "base.html")
        self.assertIn("js/vigil-api-keys.js", base,
                      "the pane's script is never served, so both cards load forever")

        settings_js = _read(JS / "vigil-settings.js")
        # The guard and the call sit on consecutive lines, so `.` must cross a
        # newline — otherwise a moved call is exactly what goes unnoticed.
        self.assertRegex(settings_js,
                         r"dataset\.pane === 'api'[\s\S]*?loadApiPane\(\)",
                         "opening the pane never asks for its data")

        api_js = _read(JS / "vigil-api-keys.js")
        self.assertIn("async function loadApiPane(", api_js)

    def test_every_data_attribute_is_bound(self):
        api_js = _read(JS / "vigil-api-keys.js")
        for attribute in ("data-ak-create", "data-ak-revoke", "data-wh-create",
                          "data-wh-test", "data-wh-log", "data-wh-toggle",
                          "data-wh-rotate", "data-wh-delete"):
            self.assertIn(attribute, api_js)
            pattern = re.compile(r"delegateClick\(\s*['\"`][^'\"`]*" + attribute)
            self.assertIsNotNone(pattern.search(api_js),
                                 f"{attribute} appears in markup but no delegateClick binds it")

    def test_no_inline_handlers_or_side_borders(self):
        api_js = _read(JS / "vigil-api-keys.js")
        for bad in ('onclick="', 'onchange="', "onclick='", "onchange='"):
            self.assertNotIn(bad, api_js, f"{bad} in vigil-api-keys.js puts "
                                          "'unsafe-inline' back in the CSP")
        self.assertNotIn("border-left", api_js)
        self.assertNotIn("eval(", api_js)


# The Business-only endpoints the Community console must never see (issue #79).
BUSINESS_ENDPOINTS = ("/api/v1/branding/", "/api/v1/sites/", "/api/v1/api-keys/")
GATED_SCRIPTS = ("vigil-branding.js", "vigil-sites.js", "vigil-usersites.js",
                 "vigil-widgets.js", "vigil-api-keys.js")
_JS_FUNCTION = re.compile(r"^(?:async\s+)?function\s+\w+")


def _code_lines(text: str):
    """The file's lines minus comments — this check reads calls, not prose."""
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith(("//", "/*", "*")):
            continue
        yield line


class BusinessCallGatingTests(SimpleTestCase):
    """Every Business endpoint call sits behind vigilHasFeature( (issue #79).

    Deliberately weak — documented as such: a string check, not an AST. It
    splits each script at top-level ``function`` headers, requires every
    endpoint literal to be preceded by a ``vigilHasFeature(`` call inside the
    same block, and forbids endpoint literals at module scope, where they
    would run on page load. A URL assembled from variables or a call wrapped
    in another function are invisible to it; the ``vigilHasFeature`` call
    sites in these files remain the greppable truth.
    """

    def test_business_calls_are_gated(self):
        for name in GATED_SCRIPTS:
            lines = list(_code_lines(_read(JS / name)))
            starts = [i for i, line in enumerate(lines) if _JS_FUNCTION.match(line)]
            for n, start in enumerate(starts):
                end = starts[n + 1] if n + 1 < len(starts) else len(lines)
                block = "\n".join(lines[start:end])
                found = [i for i in (block.find("vigilHasRoute("), block.find("vigilHasFeature("))
                         if i != -1]
                gated = min(found) if found else -1
                for endpoint in BUSINESS_ENDPOINTS:
                    at = block.find(endpoint)
                    if at == -1:
                        continue
                    self.assertNotEqual(
                        gated, -1,
                        f"{name}: {endpoint} is called with no vigilHasRoute( gate")
                    self.assertLess(
                        gated, at,
                        f"{name}: {endpoint} is called before its vigilHasRoute( gate")
            in_function = set()
            for n, start in enumerate(starts):
                in_function.update(range(start, (starts[n + 1] if n + 1 < len(starts) else len(lines))))
            for i, line in enumerate(lines):
                if i in in_function:
                    continue
                for endpoint in BUSINESS_ENDPOINTS:
                    self.assertNotIn(
                        endpoint, line,
                        f"{name}: {endpoint} at module scope runs on page load")

    def test_the_helper_lives_where_scripts_load_it_first(self):
        # The helper belongs to the first place a Business script needs it;
        # vigil-branding.js is loaded before any pane opens.
        branding = _read(JS / "vigil-branding.js")
        self.assertIn("function vigilHasFeature(", branding)
        self.assertLess(branding.index("function vigilHasFeature("),
                        branding.index("async function loadBranding("))
        self.assertLess(branding.index("function vigilHasRoute("),
                        branding.index("async function loadBranding("))
        for name in GATED_SCRIPTS:
            self.assertIn("vigilHasRoute(", _read(JS / name))

    def test_reads_gate_on_the_route_not_the_licence(self):
        # A lapsed licence keeps the Business routes and their open reads:
        # branding still applies, sites still list, and a key minted under
        # the old licence must stay revocable. Gating those on the feature
        # list would take all three away.
        branding = _read(JS / "vigil-branding.js")
        load = branding[branding.index("async function loadBranding("):]
        self.assertIn("vigilHasRoute('branding')", load[:400])
        keys = _read(JS / "vigil-api-keys.js")
        self.assertIn("vigilHasRoute('api_keys')", keys)
        self.assertNotIn("vigilHasFeature('api_keys')", keys)
        self.assertIn("vigilHasRoute('webhooks')", keys)
        sites = _read(JS / "vigil-sites.js")
        self.assertIn("_sitesLicensed = vigilHasFeature('sites')", sites)
        self.assertNotIn("if (!vigilHasFeature('sites')) return", sites)
