"""The bulk-approve toolbar is template markup and JS joined by a string.

`_runAct` calls `window[name](...)` with arguments pulled from `data-a1..a4`.
A handler that dereferences an element therefore has to be handed one, and the
markup is the only thing that hands it. Nothing compiles the two together, so a
`data-act` whose function needs `$el` but whose button omits it is a control
that throws on the first click with every Python gate still green. This is the
same guard test_api_pane_wiring applies to the API cards, for #99's controls.
"""

import re
from pathlib import Path

from django.test import SimpleTestCase

REPO = Path(__file__).resolve().parents[3]
JS = REPO / "server" / "static" / "js"
TEMPLATES = REPO / "server" / "templates"


def _tag(html: str, attribute: str) -> str:
    """The whole opening tag carrying `attribute`, so a fix can't slip the
    argument onto a neighbouring element."""
    match = re.search(r"<[a-z]+\b[^>]*" + re.escape(attribute) + r"[^>]*>", html)
    assert match, f"no element carries {attribute}"
    return match.group(0)


class BulkApproveWiringTests(SimpleTestCase):

    def setUp(self):
        self.html = (TEMPLATES / "pages" / "_settings.html").read_text()
        self.js = (JS / "vigil-host-cards.js").read_text()

    def test_approve_selected_is_handed_its_button(self):
        # Premise: the handler drives its own button, so it needs the element.
        self.assertRegex(
            self.js, r"function\s+approveSelectedHosts\s*\(\s*btn\b",
            "approveSelectedHosts no longer names its element parameter; "
            "update this test to match the real signature before trusting it")
        self.assertRegex(
            self.js, r"approveSelectedHosts[\s\S]{0,400}?\bbtn\.disabled",
            "approveSelectedHosts stopped touching btn; the argument it "
            "requires may have changed too")
        # Contract: the button that dispatches it must pass $el as arg #1.
        tag = _tag(self.html, 'data-act="approveSelectedHosts"')
        self.assertIn(
            'data-a1="$el"', tag,
            "approveSelectedHosts dereferences btn, but its button passes no "
            "arguments — the first click throws on btn.disabled")

    def test_select_all_is_handed_the_checked_state(self):
        self.assertRegex(
            self.js, r"function\s+selectAllEnrollPicks\s*\(\s*checked\b",
            "selectAllEnrollPicks no longer reads its checked argument")
        tag = _tag(self.html, 'data-change="selectAllEnrollPicks"')
        self.assertIn(
            'data-a1="$checked"', tag,
            "selectAllEnrollPicks needs the checkbox state; without $checked "
            "Select all toggles nothing")

    def test_row_checkbox_handler_takes_no_arguments(self):
        # syncEnrollBulkBar reads the DOM, so it must be dispatched with no
        # args. A stray data-a1 would feed it junk it does not expect.
        self.assertRegex(
            self.js, r"function\s+syncEnrollBulkBar\s*\(\s*\)",
            "syncEnrollBulkBar now takes parameters; recheck the wiring below")
        tag = _tag(self.html, 'data-change="syncEnrollBulkBar"')
        self.assertNotIn("data-a1=", tag,
                         "syncEnrollBulkBar takes no arguments")
