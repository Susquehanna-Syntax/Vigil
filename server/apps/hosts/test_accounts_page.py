"""The fleet Accounts page is a standalone, escaped page like Credentials."""
from pathlib import Path

from django.test import SimpleTestCase

ROOT = Path(__file__).resolve().parents[2]


def _read(relative):
    return (ROOT / relative).read_text(encoding="utf-8")


class AccountsPageTests(SimpleTestCase):
    def test_page_is_in_sidebar_dashboard_and_script_load(self):
        base = _read("templates/base.html")
        self.assertIn('data-page="accounts"', base)
        self.assertIn("js/vigil-accounts.js", base)
        self.assertIn('{% include "pages/_accounts.html" %}', _read("templates/dashboard.html"))
        self.assertIn('"accounts"', _read("apps/hosts/test_sidebar_keyboard.py"))

    def test_page_has_its_own_search_filter_table_and_state_chips(self):
        page = _read("templates/pages/_accounts.html")
        for needle in ('id="page-accounts"', 'id="accounts-q"', 'id="accounts-admins"',
                       'id="accounts-rows"', "view-head", "table-roomy"):
            self.assertIn(needle, page)
        self.assertNotIn('id="detail-panel"', page)

    def test_script_uses_the_local_accounts_api_and_totp(self):
        script = _read("static/js/vigil-accounts.js")
        for needle in ("/api/v1/accounts/local/", "totpPrompt", "accountDisable",
                       "accountEnable", "accountDelete"):
            self.assertIn(needle, script)
