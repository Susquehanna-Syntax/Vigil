"""M12: the design language's five themes — Dark, Light, Paper, River and Ink.

Every page was screenshotted in each theme at 1440 and 420 wide; these pin
the token layer and the wiring so a later change cannot quietly undo it.
"""
import re
from pathlib import Path

from django.test import SimpleTestCase

from vigil.css_text import design_css

SERVER = Path(__file__).resolve().parents[2]
CSS_DIR = SERVER / "static" / "css"
CSS = "\n".join([(CSS_DIR / "tokens.css").read_text(), design_css()])
VIGIL_CSS = "\n".join(p.read_text(encoding="utf-8")
                      for p in sorted((CSS_DIR / "vigil").glob("*.css")))
JS = SERVER / "static" / "js"
TEMPLATES = SERVER / "templates"
PASTELS = ("rose", "lavender", "mint", "peach", "sky", "lemon", "coral")
LIGHT_SELECTOR = ':root[data-theme="light"] '
CLASSIC_SELECTOR = ':root[data-theme="classic"] '


def _block(selector):
    start = CSS.index(selector + " {")
    return CSS[start:CSS.index("}", start)]


def _light_prefixes(css):
    """Each selector list that carries a Paper-only rule, in file order."""
    prefixes = []
    for line in css.splitlines():
        stripped = line.strip()
        brace = stripped.find("{")
        if brace == -1 or LIGHT_SELECTOR not in stripped:
            continue
        part = _selector_parts(stripped[:brace])
        prefixes.extend(p[len(LIGHT_SELECTOR):] for p in part
                        if p.startswith(LIGHT_SELECTOR))
    return prefixes


def _token_names(block):
    """The custom properties a token block declares, e.g. ``["--bg", ...]``."""
    return re.findall(r"--[a-z0-9-]+\s*:", block)


def _selector_parts(selector_text):
    """Split a selector list on its commas, ignoring any inside :is()/:where()."""
    parts, depth, current = [], 0, ""
    for char in selector_text:
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        if char == "," and depth == 0:
            parts.append(current.strip())
            current = ""
            continue
        current += char
    parts.append(current.strip())
    return [p for p in parts if p]


class ThemeTokenTests(SimpleTestCase):
    def test_each_theme_sets_its_ground(self):
        self.assertIn("--bg: #1c1c21;", _block(":root"))
        self.assertIn("--bg: #ede8bb;", _block(':root[data-theme="light"]'))
        self.assertIn("--bg: #141c2b;", _block(':root[data-theme="river"]'))
        self.assertIn("--bg: #100f0f;", _block(':root[data-theme="ink"]'))

    def test_light_theme_is_white_on_cool_grey(self):
        classic = _block(':root[data-theme="classic"]')
        self.assertIn("--bg: #f4f5f7;", classic)
        self.assertIn("--s1: #ffffff;", classic)
        self.assertIn("--bg: #ede8bb;", _block(':root[data-theme="light"]'))

    def test_light_uses_papers_deep_inks(self):
        # The pastels' -ink partners must stay dark enough to read on white.
        classic, paper = _block(':root[data-theme="classic"]'), _block(':root[data-theme="light"]')
        for name in ("rose", "lavender", "mint", "peach", "sky", "lemon", "coral", "teal"):
            ink = re.search(rf"--{name}-ink: (#[0-9a-f]+)", paper).group(1)
            self.assertIn(f"--{name}-ink: {ink};", classic, name)

    def test_classic_block_sits_between_paper_and_ink(self):
        self.assertLess(CSS.index(':root[data-theme="light"] {'),
                        CSS.index(':root[data-theme="classic"] {')), "Light must follow Paper"
        self.assertLess(CSS.index(':root[data-theme="classic"] {'),
                        CSS.index(':root[data-theme="ink"] {')), "Light must precede Ink"

    def test_classic_block_sets_every_token_paper_sets(self):
        paper, classic = _block(':root[data-theme="light"]'), _block(':root[data-theme="classic"]')
        missing = sorted(set(_token_names(paper)) - set(_token_names(classic)))
        self.assertEqual(missing, [], f"Light is missing tokens Paper sets: {missing}")

    def test_light_carries_the_status_colour_it_advertises(self):
        # The palette page's "Skipped" chip; with the Dark grey it washed out.
        classic = _block(':root[data-theme="classic"]')
        self.assertIn("--teal-ink: #17605a;", classic)

    def test_classic_carries_the_light_surface_colours(self):
        classic = _block(':root[data-theme="classic"]')
        self.assertIn("--glass: rgba(244, 245, 247, 0.82);", classic)
        self.assertIn("--scrim: rgba(17, 24, 39, 0.36);", classic)
        self.assertIn("color-scheme: light;", classic)

    def test_paper_swaps_in_deeper_inks(self):
        root, paper = _block(":root"), _block(':root[data-theme="light"]')
        for p in PASTELS:
            self.assertIn(f"--{p}-ink: var(--{p});", root)
            self.assertRegex(paper, rf"--{p}-ink: #[0-9a-f]{{6}};")

    def test_chrome_tokens_replace_dark_literals(self):
        for token in ("--on-accent", "--glass", "--glass-edge", "--wash", "--grid-line", "--scrim"):
            self.assertIn(token + ":", _block(":root"))
        self.assertNotIn("rgba(28, 28, 33, 0.78);\n  backdrop-filter", CSS)
        self.assertNotRegex(CSS, r"color: #1c1c21")

    def test_pastel_text_reads_the_ink_token(self):
        # A pastel as text is illegible on Paper; as a fill it is fine.
        offenders = re.findall(r"(?:^|[^-])color: ?var\(--(?:%s)\)" % "|".join(PASTELS), CSS)
        self.assertEqual(offenders, [])

    def test_reduce_motion_is_switchable(self):
        self.assertIn("html.rm-sim *", CSS)


class ComponentStandardTests(SimpleTestCase):
    def test_filled_accent_buttons_use_on_accent_text(self):
        # var(--bg) was cream-on-pastel on Paper.
        for accent in ("mint", "rose", "sky", "lav", "peach", "lemon"):
            rule = CSS[CSS.index(f".btn-{accent} {{"):]
            rule = rule[:rule.index("}")]
            self.assertIn("color: var(--on-accent)", rule, accent)

    def test_pastel_tints_go_through_the_channel_tokens(self):
        literal = r"rgba\((?:242,160,184|186,168,232|126,221,181|240,184,136|130,196,238|226,212,120|240,144,128),"
        self.assertNotRegex(CSS.replace(" ", ""), literal)

    def test_tabs_scroll_instead_of_wrapping_on_phones(self):
        self.assertIn("overflow-x: auto", _block(".tab-bar"))
        self.assertIn("white-space: nowrap", _block(".tab"))

    def test_chart_js_is_never_handed_a_css_variable(self):
        # A canvas cannot resolve var(); the line silently drew in the default.
        src = (JS / "vigil-widgets.js").read_text()
        self.assertNotRegex(src, r"borderColor: 'var\(--")


class ThemeWiringTests(SimpleTestCase):
    def test_first_paint_knows_every_theme(self):
        base = (TEMPLATES / "base.html").read_text()
        self.assertIn(
            "t !== 'classic' && t !== 'light' && t !== 'river' && t !== 'ink'", base)
        self.assertIn("vigil-reduce-motion", base)

    def test_system_resolves_to_light_not_paper(self):
        """The OS-light choice is Light (`classic`), in both places that resolve it."""
        utils = (JS / "vigil-utils.js").read_text()
        system = utils[utils.index("function _systemTheme()"):]
        self.assertIn("? 'dark' : 'classic'", system)
        self.assertNotIn("? 'dark' : 'light'", system)
        base = (TEMPLATES / "base.html").read_text()
        paint = base[base.index("Apply the saved theme"):base.index("</script>", base.index("Apply the saved theme"))]
        self.assertIn("? 'dark' : 'classic'", paint)
        self.assertNotIn("? 'dark' : 'light'", paint)

    def test_paper_only_rules_also_cover_light(self):
        """A component rule written for Paper's ground applies to Light's too."""
        prefixes = _light_prefixes(VIGIL_CSS)
        self.assertTrue(prefixes, "no Paper-only rule found — the check is vacuous")
        for suffix in prefixes:
            self.assertIn(f"{CLASSIC_SELECTOR}{suffix}", VIGIL_CSS,
                          f"{LIGHT_SELECTOR}{suffix} is Paper-only; Light needs it too")

    def test_set_theme_accepts_five_and_tells_the_charts(self):
        utils = (JS / "vigil-utils.js").read_text()
        self.assertIn("const THEMES = ['dark', 'classic', 'light', 'river', 'ink'];", utils)
        self.assertIn("new CustomEvent('vigil:theme'", utils)
        self.assertIn("function tok(name)", utils)
        self.assertIn("document.addEventListener('vigil:theme'", (JS / "vigil-monitor.js").read_text())

    def test_charts_read_tokens_not_dark_greys(self):
        for name in ("vigil-monitor.js", "vigil-host-cards.js", "vigil-widgets.js"):
            src = (JS / name).read_text()
            for literal in ("'#32323a'", "'#232329'", "'#3a3a43'", "'#8b8ba3'"):
                self.assertNotIn(literal, src, f"{literal} in {name}")

    def test_settings_offers_five_cards_system_and_motion(self):
        html = (TEMPLATES / "pages" / "_settings.html").read_text()
        for theme in ("dark", "classic", "light", "river", "ink", "system"):
            self.assertIn(f'id="theme-{theme}"', html)
        self.assertIn('id="motion-reduce"', html)
        self.assertNotIn("{# The previews", html)

    def test_the_ui_kit_switches_every_theme(self):
        """The kit is where a shared component is checked; it needs the fifth.

        The button that predates Light said "Light" while applying Paper (the
        stored value `light`); it is renamed to match Settings, and `classic`
        joins it."""
        kit = (TEMPLATES / "ui_kit.html").read_text()
        for theme in ("dark", "classic", "light", "river", "ink"):
            self.assertIn(f'data-a1="{theme}"', kit, f"the ui-kit cannot show {theme}")
        self.assertIn('data-a1="classic">{% translate "Light" %}', kit)
        self.assertIn('data-a1="light">{% translate "Paper" %}', kit)

    def test_no_button_offers_paper_as_light(self):
        """The stored value `light` is Paper everywhere, in Settings and the kit."""
        for template in ("pages/_settings.html", "ui_kit.html"):
            html = (TEMPLATES / template).read_text()
            self.assertNotIn('data-a1="light">{% translate "Light" %}', html)

    def test_the_wiki_follows_the_apps_theme(self):
        wiki = (SERVER.parent / "wiki" / "vigil-wiki.html").read_text()
        for theme in ("classic", "light", "river", "ink"):
            self.assertIn(f':root[data-theme="{theme}"]', wiki)
        self.assertIn("localStorage.getItem('vigil-theme')", wiki)
        self.assertNotRegex(wiki, r"(?:^|[^-])color: ?var\(--(?:%s)\)" % "|".join(PASTELS))

    def test_contributors_have_the_standards(self):
        doc = (SERVER.parent / "docs" / "UI-STANDARDS.md").read_text()
        for must in ("-ink", "tok('--s3')", "vigil-modal.js", ".m-pop", "data-theme"):
            self.assertIn(must, doc)

    def test_the_public_status_page_keeps_its_own_palette(self):
        # It does not load the stylesheets, so an -ink token there would be undefined.
        self.assertNotIn("-ink)", (TEMPLATES / "status_public.html").read_text())
