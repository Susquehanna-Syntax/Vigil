"""The dashboard chrome fixes from issue #80: a toolbar that stays on one line,
a MANAGED badge that is never clipped to "MANAGE", a host name that takes one
line and carries the whole hostname in its tooltip, and a stat tile named by the
number it counts.

All of it is presentation, so none of it is checkable without a browser. What
is checkable is the contract the browser needs: that the rule fixing each
symptom exists in the cascade, where it has to win, and that the hostname
reaching innerHTML has been through the escaper. A dropped rule leaves the
clipped badge or the wrapped "+ New" back on screen with every other test green.

CSS is read off ``design_css()`` — the numbered parts joined in the order
``_stylesheets.html`` links them, which is the cascade a browser sees — so these
tests do not care which part holds a selector, only that it is there and in
front of the generic rule it has to beat.
"""

import re
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

from vigil.css_text import design_css

ROOT = Path(settings.BASE_DIR)
DASHBOARDS_JS = ROOT / "static/js/vigil-dashboards.js"
WIDGETS_JS = ROOT / "static/js/vigil-widgets.js"
HOST_CARD = ROOT / "templates/_host_card.html"

#: A host card's name row. Both selectors are scoped to it so the drawer and the
#: settings table keep the rules they have always had.
NAME_ROW = ".host-card-id-row .host-name"
BADGE_ROW = ".host-card-id-row .mode-badge"


def _rules() -> list[tuple[str, str]]:
    """Every rule of the shipped design as (selector, declarations), in cascade
    order.

    Comment text goes first: these tests search for a declaration, and the
    comment explaining why one is there quotes the words being searched for. A
    selector spanning several lines is folded to one so a test can name it.
    """
    text = re.sub(r"/\*.*?\*/", "", design_css(), flags=re.DOTALL)
    return [
        (" ".join(m.group(1).split()), m.group(2))
        for m in re.finditer(r"([^{}]+)\{([^{}]*)\}", text)
    ]


def _body(selector: str) -> str:
    """The declarations of every rule whose selector is exactly *selector*,
    later ones last — which is what a browser ends up applying."""
    return "".join(b for s, b in _rules() if s == selector)


class ToolbarTests(SimpleTestCase):
    def test_the_toolbar_buttons_never_wrap_their_label(self):
        self.assertIn(
            "white-space: nowrap",
            _body(".dash-toolbar .btn"),
            "the toolbar's buttons wrap '+ New' onto two lines at 1400px",
        )

    def test_the_nowrap_is_scoped_to_the_toolbar(self):
        """Not every .btn: this is a fix for one crowded row, not a global."""
        self.assertNotIn(
            "white-space",
            _body(".btn"),
            "the shared button rule now stops wrapping everywhere",
        )

    def test_the_board_picker_may_shrink_instead_of_pushing_the_row_over(self):
        """Its old 190px floor was the second reason the row overflowed."""
        self.assertIn("min-width: 0", _body(".dash-switch"))


class ModeBadgeTests(SimpleTestCase):
    def test_the_card_badge_neither_wraps_nor_shrinks(self):
        body = _body(BADGE_ROW)
        self.assertIn("white-space: nowrap", body)
        self.assertIn("flex: 0 0 auto", body)

    def test_the_card_rule_ships_after_the_generic_one_it_overrides(self):
        """.mode-badge is the whole-design rule; the card's own has to come last
        in the cascade for any declaration the two share."""
        selectors = [s for s, _ in _rules() if s in (".mode-badge", BADGE_ROW)]
        self.assertEqual(selectors[-1], BADGE_ROW, f"cascade order: {selectors}")

    def test_the_mode_value_is_untouched(self):
        """Shortening the label would be a wire-format change. The badge keeps
        the whole word and is simply never allowed to break it."""
        self.assertNotIn("text-overflow", _body(BADGE_ROW))
        for value in ("monitor", "managed", "full_control"):
            self.assertIn(f".mode-{value}", design_css())

    def test_the_drawer_badge_is_left_alone(self):
        """Only the card is cramped; the drawer keeps its room and its own rule."""
        self.assertTrue(
            _body(".detail-status-row .mode-badge"),
            "the drawer's badge lost the rule that pushes it right",
        )


class HostNameTests(SimpleTestCase):
    def test_the_card_name_is_one_line_with_an_ellipsis(self):
        body = _body(NAME_ROW)
        for needed in (
            "overflow: hidden",
            "text-overflow: ellipsis",
            "white-space: nowrap",
            "max-width: 100%",
        ):
            self.assertIn(needed, body, f"{needed} missing from the card's name rule")

    def test_the_name_may_give_up_width(self):
        """A flex item's automatic minimum size is its content, so without this
        a long name sets its own floor and the ellipsis can never engage."""
        self.assertIn("min-width: 0", _body(NAME_ROW))

    def test_the_js_card_escapes_the_hostname_in_both_places(self):
        js = WIDGETS_JS.read_text(encoding="utf-8")
        card = js[
            js.index("function _dashHostCard(") : js.index(
                "/* templates/_host_card.html"
            )
        ]
        self.assertIn(
            '<div class="host-name" title="${escAttr(h.hostname)}">'
            "${escHtml(h.hostname)}</div>",
            card,
        )

    def test_the_server_template_carries_the_same_tooltip(self):
        html = HOST_CARD.read_text(encoding="utf-8")
        self.assertIn('<div class="host-name" title="{{ host.hostname }}">', html)


class WidgetTitleTests(SimpleTestCase):
    def test_the_shell_escapes_the_title_with_eschtml(self):
        """The title is operator text from a stored setting, and the shell is
        built as a markup string. It has to leave through escHtml."""
        js = DASHBOARDS_JS.read_text(encoding="utf-8")
        shell = js[js.index("function _widgetShell(") : js.index("/* ── Shared grid")]
        # `[^)]*\)` would stop at the first ")", which is the one inside
        # _widgetTitle(widget); this scans to the last "}" on the line instead.
        self.assertRegex(
            shell,
            r'<span class="dash-widget-title">\$\{escHtml\(.*\)\}</span>',
            "the widget title reaches innerHTML without escHtml",
        )

    def test_the_widget_title_is_computed_in_one_place(self):
        """The grid shell and the settings modal's live retitre must agree, or a
        renamed tile changes its name again on the next paint."""
        js = DASHBOARDS_JS.read_text(encoding="utf-8")
        shell = js[js.index("function _widgetShell(") : js.index("/* ── Shared grid")]
        self.assertIn(
            '<span class="dash-widget-title">${escHtml(_widgetTitle(widget))}</span>',
            shell,
        )

    def test_the_title_falls_back_to_the_metric_then_the_kind_label(self):
        """Order matters: an operator-set title wins, then the metric the
        settings being drawn count, and only then the server's saved label.

        Only the returned expression — from its ``return`` to the closing brace,
        so the comment above the function cannot match a needle either.
        """
        js = DASHBOARDS_JS.read_text(encoding="utf-8")
        getter = js[
            js.index("function _widgetTitle(") : js.index("function _widgetShell(")
        ]
        expr = getter[getter.rindex("return") : getter.rindex("}")]
        order = [
            expr.index(needle)
            for needle in (
                "chosen.title",
                "_statTileTitle",
                "stat_label",
                "spec.label",
                "kind)",
            )
        ]
        self.assertEqual(order, sorted(order), f"unexpected title precedence: {order}")

    def test_a_saved_settings_change_retitles_the_card_the_same_way(self):
        """The settings modal writes the heading itself; it must not lose the stat."""
        js = WIDGETS_JS.read_text(encoding="utf-8")
        self.assertIn("heading.textContent = _widgetTitle(widget, next);", js)

    def test_the_stat_tile_fallback_names_every_choice_the_server_offers(self):
        from apps.dashboards.widgets import STAT_LABELS, WIDGET_REGISTRY

        js = DASHBOARDS_JS.read_text(encoding="utf-8")
        table = js[
            js.index("const _STAT_TITLE = {") : js.index("function _statTileTitle(")
        ]
        for stat in WIDGET_REGISTRY["stat_tile"]["settings"]["stat"]["options"]:
            self.assertIn(
                f"{stat}: t('{STAT_LABELS[stat]}')",
                table,
                f"{stat} counts a number the card cannot be titled by",
            )
