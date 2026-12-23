"""The sidebar's pages are reachable with the keyboard alone (issue #126).

Reproduced in Chrome on de8ea97: 30 Tab presses from page load never focused a
`[data-page]` element, and the accessibility tree gave every one of them an empty
name — they were `<div>`s with a click handler, nothing focusable and no text.
The fix is markup, so most of this reads `templates/base.html`; the two things a
script owns — which page is current, and what the theme button is called — are
asserted against `vigil-nav.js` and `vigil-utils.js`, where they live. Colour and
contrast stay with the axe suite; nothing here looks at CSS values.
"""
import re
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

ROOT = Path(settings.BASE_DIR).parent / "server"
BASE = ROOT / "templates/base.html"
NAV_JS = ROOT / "static/js/vigil-nav.js"
UTILS_JS = ROOT / "static/js/vigil-utils.js"

# The pages a signed-in person can reach from the rail, as data-page spells them.
PAGES = ["dashboard", "search", "alerts", "tasks", "playbooks", "reprovision",
         "inventory", "apps", "store", "policies", "baselines", "monitor", "reports", "clientreports", "topology",
         "compliance", "vulns", "firewall", "accounts", "access", "backups", "files", "remote", "logs", "wizards", "containers", "statuspages", "community", "about",
         "settings"]


def sidebar_html() -> str:
    """The rail's own markup, comments left in — the translate tags inside an
    attribute are part of what these tests read."""
    html = BASE.read_text(encoding="utf-8")
    return html[html.index('<nav class="sidebar">'):html.index("</nav>")]


def entry(page: str) -> str:
    """The opening tag of one page's entry."""
    match = re.search(rf'<(\w+)[^>]*data-page="{page}"[^>]*>', sidebar_html())
    assert match is not None, f"{page} has no sidebar entry at all"
    return match.group(0)


def entries() -> dict[str, str]:
    return {page: entry(page) for page in PAGES}


class SidebarPageEntriesAreControlsTests(SimpleTestCase):
    """The issue's own list: 20 page entries, none of them a control."""

    def test_every_page_is_wired_and_named(self):
        found = set(re.findall(r'data-page="([^"]+)"', sidebar_html()))
        self.assertEqual(set(PAGES) - found, set(), "a sidebar page disappeared")

    def test_a_page_entry_is_a_button_not_a_div_with_a_click_handler(self):
        for page, tag in entries().items():
            with self.subTest(page=page):
                self.assertTrue(tag.startswith("<button"), f"{page}: {tag[:40]}")
                self.assertIn('type="button"', tag,
                              f"{page}: a button inside a form would submit it")

    def test_a_page_entry_says_what_it_opens(self):
        for page, tag in entries().items():
            with self.subTest(page=page):
                name = re.search(r'aria-label="([^"]*)"', tag)
                self.assertIsNotNone(name, f"{page}: an empty accessible name")
                self.assertIn("{% translate", name.group(1),
                              f"{page}: {name.group(1)!r} is not translatable")

    def test_the_name_is_the_its_own_tip_says(self):
        # The tip is what a sighted user reads on hover, and it is the same words
        # a screen reader has to read out; one of them drifting is how this broke.
        for page, tag in entries().items():
            with self.subTest(page=page):
                tip = re.search(r'data-tip="([^"]*)"', tag)
                name = re.search(r'aria-label="([^"]*)"', tag)
                self.assertIsNotNone(tip, f"{page}: a page entry without a tip")
                self.assertEqual(name.group(1), tip.group(1))

    def test_the_icons_svg_is_not_mistaken_for_a_name(self):
        # An <svg> with no role and no text is exactly the empty name reported.
        for page, tag in entries().items():
            with self.subTest(page=page):
                self.assertNotIn("<svg", tag)


class SidebarQuickBarTests(SimpleTestCase):
    """About, Settings and Sign out sit at the bottom of the rail and had no
    names either; they are reached by Tab from here."""

    def test_the_quick_bar_entries_are_controls_with_names(self):
        quick = sidebar_html()[sidebar_html().index('class="sb-quick"'):]
        for tag in re.findall(r"<(?:div|a|button)\b[^>]*>", quick):
            if "sidebar-icon" not in tag:
                continue
            with self.subTest(tag=tag[:60]):
                self.assertTrue(tag.startswith(("<button", "<a")),
                                f"{tag[:40]} is neither a button nor a link")
                name = re.search(r'aria-label="([^"]*)"', tag)
                self.assertIsNotNone(name, f"{tag[:40]} has no accessible name")
                self.assertTrue(name.group(1).strip(), "an empty accessible name")
                self.assertIn("{% translate", name.group(1))

    def test_sign_out_is_still_a_link_that_navigates(self):
        # Tab already reached it, so it was only ever the empty name that failed;
        # an href keeps it a link rather than a button with a handler.
        html = sidebar_html()
        sign_out = re.search(r'<a\b[^>]*href="/logout/"[^>]*>', html).group(0)
        self.assertIn('aria-label="{% translate "Sign out" %}"', sign_out)

    def test_the_theme_button_is_named_by_its_own_words(self):
        nav = UTILS_JS.read_text()
        apply_icon = nav[nav.index("function _applyThemeIcon("):]
        apply_icon = apply_icon[:apply_icon.index("\n}")]
        self.assertIn("setAttribute('aria-label'", apply_icon)
        # …with the theme's name, which is what its data-tip already carries.
        self.assertRegex(apply_icon.replace(" ", ""), r"dataset\.tip=name")


class ActivePageTests(SimpleTestCase):
    def test_the_page_on_screen_is_the_current_one(self):
        html = sidebar_html()
        current = re.findall(r'<(?:div|button|a)\b[^>]*data-page="([^"]+)"[^>]*>', html)
        marked = re.findall(r'<(?:div|button|a)\b[^>]*aria-current="page"[^>]*>', html)
        self.assertEqual(len(marked), 1, f"the rail marks {len(marked)} pages current")
        # base.html is drawn with the Dashboard showing.
        self.assertIn('data-page="dashboard"', marked[0])
        self.assertTrue(current)

    def test_navigating_moves_that_marking_to_the_page_opened(self):
        nav = NAV_JS.read_text()
        navigate = nav[nav.index("function navigateTo("):]
        navigate = navigate[:navigate.index("\n}")]
        self.assertRegex(navigate.replace(" ", ""),
                         r"removeAttribute\('aria-current'\)")
        self.assertRegex(navigate.replace(" ", ""),
                         r"icon\.setAttribute\('aria-current','page'\)")


class SidebarButtonLookTests(SimpleTestCase):
    """The entries are buttons now; .sidebar-icon must clear a button's own
    border, fill, padding and font so the rail looks as it did."""

    def test_the_icon_rule_resets_button_defaults(self):
        css = (Path(settings.BASE_DIR) / "static/css/vigil/01-base.css").read_text()
        rule = css[css.index(".sidebar-icon {"):]
        rule = rule[:rule.index("}")]
        for decl in ("border: 0", "background: none", "padding: 0", "font: inherit"):
            self.assertIn(decl, rule)
