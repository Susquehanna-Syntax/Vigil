#!/usr/bin/env python3
"""End-to-end browser suite (sprint M2 phase 1).

Drives a real browser against a server started the way production starts
(DEBUG=false, so the real CSP header and the cached template loader are in
play), seeded by scripts/e2e/seed.py:

    E2E_BASE=http://127.0.0.1:8010 python scripts/e2e/run.py /tmp/e2e

Each flow is a function; a failure is recorded with a screenshot and the run
carries on, so one broken flow does not hide the rest. Every page also fails
the run on a CSP violation, an uncaught error or a 5xx. Exits non-zero when
anything failed. Screenshots land in the output directory (a CI artifact).

Needs ``playwright`` and ``playwright install chromium``.
"""
import base64
import hashlib
import hmac
import json
import os
import struct
import sys
import time
import traceback

from playwright.sync_api import sync_playwright

# localhost, not 127.0.0.1: WebAuthn refuses an IP address as the relying
# party, so the security-key flow needs a name.
BASE = os.environ.get("E2E_BASE", "http://localhost:8010")
OUT = sys.argv[1] if len(sys.argv) > 1 else "/tmp/e2e"
TOTP = "JBSWY3DPEHPK3PXP"          # matches seed.py
PASSWORD = "e2e-pass-123"
# path to axe.min.js; CI sets it (see the Fetch axe-core step)
AXE = os.environ.get("E2E_AXE", "")
AXE_SHA256 = "b511cd9dec01c76f4b2ad1723b66b6db37d4c2eb4ed199076e1829d9ee7b75e3"
AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]
BASELINE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "axe-baseline.json")
os.makedirs(OUT, exist_ok=True)

failures: list[str] = []
passed: list[str] = []
_last_code = {}


def totp_code(user: str) -> str:
    """A valid code this user has not just spent: the server refuses an
    immediate replay of the last code, so alternate inside the +-1 window."""
    for offset in (0, 1, -1):
        key = base64.b32decode(TOTP)
        counter = int(time.time()) // 30 + offset
        digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
        o = digest[-1] & 15
        code = "%06d" % ((struct.unpack(">I", digest[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)
        if _last_code.get(user) != code:
            _last_code[user] = code
            return code
    raise RuntimeError("no fresh TOTP code")


# Every page records CSP violations from inside the page: console text is
# lossy, the securitypolicyviolation event names the blocked directive.
INIT = """
window.__cspViolations = [];
document.addEventListener('securitypolicyviolation', e => {
  window.__cspViolations.push(`${e.violatedDirective} ${e.blockedURI || ''} ${(e.sample || '').slice(0, 80)}`);
});
"""


def _outside(response) -> bool:
    """The community catalog is fetched from GitHub; its 502 means GitHub did not
    answer the CI runner, which says nothing about Vigil."""
    return response.status == 502 and "/api/v1/tasks/community/" in response.url


class Session:
    def __init__(self, browser, user, viewport=(1440, 1000)):
        self.user = user
        self.ctx = browser.new_context(viewport={"width": viewport[0], "height": viewport[1]})
        self.ctx.add_init_script(INIT)
        self.page = self.ctx.new_page()
        self.problems: list[str] = []
        self.page.on("pageerror", lambda e: self.problems.append(f"pageerror: {e}"))
        self.page.on("response", lambda r: self.problems.append(f"{r.status} {r.request.method} {r.url}")
                     if r.status >= 500 and not _outside(r) else None)

    def login(self):
        pg = self.page
        pg.goto(BASE + "/login/", wait_until="networkidle")
        pg.fill("input[name=username]", self.user)
        pg.fill("input[name=password]", PASSWORD)
        pg.click("button[type=submit]")
        pg.wait_for_load_state("networkidle")
        # A code another process spent in this window is refused as a replay,
        # so one more valid code is tried before calling it a failure.
        for _ in range(2):
            if "verify" not in pg.url:
                break
            pg.fill("input[name=code]", totp_code(self.user))
            pg.locator("form button[type=submit]").last.click()
            pg.wait_for_load_state("networkidle")
        assert "/login" not in pg.url and "verify" not in pg.url, f"still at {pg.url}"
        pg.add_style_tag(content="*{transition:none!important;animation:none!important}")
        return self

    def api(self, url):
        """GET a JSON API as this session (same cookies, same CSP)."""
        return self.page.evaluate("u => fetch(u, {credentials: 'same-origin'}).then(r => r.json())", url)

    def answer_totp(self):
        self.page.wait_for_selector("#totp-modal.open", timeout=5000)
        self.page.fill("#totp-input", totp_code(self.user))
        self.page.click("#totp-ok")

    def go(self, page_name):
        self.page.click(f'.sidebar-icon[data-page="{page_name}"]')
        self.page.wait_for_load_state("networkidle")
        self.page.wait_for_timeout(600)

    def drain(self):
        found = self.page.evaluate("window.__cspViolations.splice(0)")
        problems, self.problems = self.problems, []
        return [f"CSP {v}" for v in found] + problems

    def shot(self, name):
        self.page.screenshot(path=f"{OUT}/{name}.png")


def flow(name):
    def wrap(fn):
        def run(*args):
            started = time.time()
            try:
                fn(*args)
            except Exception as exc:  # noqa: BLE001 - a failed flow is a finding, not a crash
                failures.append(f"{name}: {exc}")
                traceback.print_exc()
                for arg in args:
                    if isinstance(arg, Session):
                        arg.shot(f"FAIL-{name}")
                print(f"FAIL {name}")
            else:
                passed.append(name)
                print(f"ok   {name} ({time.time() - started:.1f}s)")
        return run
    return wrap


@flow("every page renders under the real CSP")
def every_page(s: Session):
    pages = s.page.eval_on_selector_all(".sidebar-icon[data-page]", "els => els.map(e => e.dataset.page)")
    assert len(pages) > 10, pages
    bad = {}
    for name in pages:
        s.go(name)
        s.shot(f"page-{name}")
        problems = s.drain()
        if problems:
            bad[name] = problems[:5]
    assert not bad, json.dumps(bad, indent=1)


def load_axe() -> str | None:
    if not AXE:
        return None
    with open(AXE, "rb") as f:
        raw = f.read()
    if hashlib.sha256(raw).hexdigest() != AXE_SHA256:
        raise RuntimeError("axe.min.js does not match the pinned hash")
    return raw.decode("utf-8")


def axe_findings(s: Session, source: str) -> tuple[list[tuple[str, str]], list[dict]]:
    # page.evaluate runs outside the content Security-Policy; a script tag would be blocked.
    s.page.evaluate(source)
    violations = s.page.evaluate(
        """tags => axe.run(document, {
             runOnly: {type: "tag", values: tags},
             resultTypes: ["violations"]
           }).then(r => r.violations)""",
        AXE_TAGS,
    )
    pairs: list[tuple[str, str]] = []
    cut: list[dict] = []
    for v in violations:
        nodes = []
        for node in v["nodes"]:
            target = " ".join(node["target"])
            pairs.append((v["id"], target))
            nodes.append({"target": target,
                          "failureSummary": node["failureSummary"][:300]})
        cut.append({"id": v["id"], "impact": v.get("impact"), "help": v.get("help"),
                    "helpUrl": v.get("helpUrl"), "nodes": nodes})
    return sorted(set(pairs)), cut


@flow("a dialog wears one colour band and Escape closes it")
def dialog_band(s: Session):
    band = "id => document.getElementById(id + '-modal').dataset.band || ''"
    s.page.evaluate("navigateTo('inventory')")
    s.page.evaluate("openEnrollWizard()")
    s.page.wait_for_selector("#enroll-modal.open")
    assert s.page.evaluate(band, "enroll") == "page"
    # Over another dialog it wears its own.
    s.page.evaluate("void confirmModal('x', {title: 'Over another', danger: true})")
    s.page.wait_for_selector("#confirm-modal.open")
    assert s.page.evaluate(band, "confirm") == "rose"
    s.page.keyboard.press("Escape")
    s.page.wait_for_selector("#confirm-modal:not(.open)", state="attached")
    # Escape once minimised this dialog: it clicked the first header button.
    s.page.keyboard.press("Escape")
    s.page.wait_for_selector("#enroll-modal:not(.open)", state="attached", timeout=3000)
    s.page.evaluate("void confirmModal('x', {title: 'Delete it?', danger: true})")
    s.page.wait_for_selector("#confirm-modal.open")
    assert s.page.evaluate(band, "confirm") == "rose"
    s.page.keyboard.press("Escape")
    s.page.wait_for_selector("#confirm-modal:not(.open)", state="attached")


@flow("dropdowns and dates open our own list and calendar")
def own_fields(s: Session):
    s.page.evaluate("""() => {
      const box = document.createElement('div');
      box.id = 'own-fields';
      box.style.cssText = 'position:fixed;top:20px;left:300px;z-index:999';
      const select = document.createElement('select');
      for (let i = 0; i < 1200; i += 1) select.add(new Option(`machine-${i}`, String(i)));
      const date = document.createElement('input');
      date.type = 'date';
      date.value = '2026-12-23';
      box.append(select, date);
      document.body.append(box);
    }""")
    s.page.click("#own-fields select")
    s.page.fill(".sq-search", "machine-1150")
    s.page.keyboard.press("Enter")
    assert s.page.input_value("#own-fields select") == "1150"
    s.page.click("#own-fields input")
    s.page.keyboard.press("Escape")
    assert s.page.locator(".sq-popup").count() == 0, "Escape closes the calendar"
    s.page.focus("#own-fields input")
    s.page.keyboard.press("Space")
    s.page.keyboard.press("ArrowRight")
    s.page.keyboard.press("Enter")
    assert s.page.input_value("#own-fields input") == "2026-12-24"
    s.page.evaluate("document.getElementById('own-fields').remove()")
    # The menu in the alerts' selection bar opens, and closes on a click elsewhere.
    s.go("alerts")
    s.page.evaluate("document.getElementById('alerts-bulk-bar').hidden = false")
    s.page.click('#alerts-bulk-bar [data-act="toggleAckMenu"]')
    assert s.page.locator("#ack-menu-bulk").is_visible()
    s.page.click("#page-alerts .page-title")
    assert s.page.locator("#ack-menu-bulk").is_hidden()
    problems = s.drain()
    assert not problems, problems


@flow("every page fits a phone")
def pages_phone(s: Session):
    size = s.page.viewport_size
    s.page.set_viewport_size({"width": 390, "height": 780})
    try:
        too_wide = {}
        for name in s.page.eval_on_selector_all(".sidebar-icon[data-page]", "els => els.map(e => e.dataset.page)"):
            s.go(name)
            # A label only a screen reader sees, far right in a wide table: it
            # must scroll with the table and not stretch the page (issue #82).
            wide = s.page.evaluate("""() => {
              const added = [...document.querySelectorAll('.page.active .table-wrap')].map((box) => {
                const row = document.createElement('div');
                row.style.width = '900px';
                const label = document.createElement('span');
                label.className = 'sr-only';
                label.style.marginLeft = '880px';
                row.append(label);
                box.append(row);
                return row;
              });
              const width = document.documentElement.scrollWidth;
              added.forEach((row) => row.remove());
              return width;
            }""")
            if wide > 390:
                too_wide[name] = wide
        assert not too_wide, too_wide
    finally:
        s.page.set_viewport_size(size)


@flow("a host's page fits a phone")
def host_page_phone(s: Session):
    size = s.page.viewport_size
    s.page.set_viewport_size({"width": 390, "height": 780})
    try:
        hosts = s.api("/api/v1/hosts/")
        hosts = hosts.get("results", hosts) if isinstance(hosts, dict) else hosts
        s.page.evaluate("id => openHostPage(id)", hosts[0]["id"])
        s.page.wait_for_selector("#page-host.active")
        s.page.wait_for_load_state("networkidle")
        wide = s.page.evaluate("document.documentElement.scrollWidth")
        assert wide <= 390, f"the page is {wide}px wide"
    finally:
        s.page.set_viewport_size(size)


@flow("every page passes axe (WCAG 2.1 AA), apart from the baseline")
def axe_pages(s: Session):
    source = load_axe()
    if source is None:
        if os.environ.get("CI"):
            raise AssertionError("E2E_AXE is not set: CI must fetch axe-core")
        print("skip axe: E2E_AXE not set")
        return
    found: list[str] = []
    report: dict[str, list] = {}
    pages = s.page.eval_on_selector_all(".sidebar-icon[data-page]", "els => els.map(e => e.dataset.page)")
    assert len(pages) > 10, pages
    for name in pages:
        s.go(name)
        for theme in ("dark", "light"):
            s.page.evaluate("t => setTheme(t)", theme)
            s.page.wait_for_timeout(300)
            pairs, violations = axe_findings(s, source)
            report[f"{name} {theme}"] = violations
            found.extend(f"{name} {theme} {rule_id} {target}" for rule_id, target in pairs)
    with open(f"{OUT}/axe-report.json", "w") as f:
        json.dump(report, f, indent=1)
    found = sorted(set(found))
    with open(f"{OUT}/axe-found.json", "w") as f:
        json.dump(found, f, indent=1)
    baseline = []
    if os.path.exists(BASELINE):
        with open(BASELINE) as f:
            baseline = json.load(f)
    new = sorted(set(found) - set(baseline))
    gone = sorted(set(baseline) - set(found))
    print(f"axe: {len(found)} findings, {len(new)} new, {len(gone)} fixed")
    for key in gone:
        print(f"axe fixed (remove from the baseline): {key}")
    assert not new, "\n".join(new[:40])
    errors = s.drain()
    assert errors == [], errors


@flow("tabs switch from the keyboard")
def keyboard_tabs(s: Session):
    s.go("alerts")
    bar = '.tab-bar[data-tab-group="alerts"]'
    # Where the keyboard is, and what it did. One tab holds the bar's place in the
    # tab order; it is the selected one, it is the one under the focus, and its
    # panel is the one on screen.
    state = """sel => {
      const tabs = [...document.querySelectorAll(sel + ' .tab')];
      const on = tabs.findIndex(t => t.classList.contains('active'));
      const tab = tabs[on];
      return {count: tabs.length, on,
              selected: tab ? tab.getAttribute('aria-selected') : null,
              held: tabs.filter(t => t.getAttribute('tabindex') === '0').length,
              focused: document.activeElement === tab,
              panel: !!(tab && document.getElementById(tab.dataset.tab)
                        && document.getElementById(tab.dataset.tab).classList.contains('active'))};
    }"""

    assert s.page.locator(bar + " .tab").count() >= 3, s.page.locator(bar + " .tab").count()
    # A real browser has no keyboard position until the user gives it one. Focusing
    # a tab from a script is what Tab does, and a bar leaves only its selected tab
    # in the tab order, so that is where the keys start.
    s.page.evaluate(
        "sel => document.querySelector(sel).querySelector('.tab[aria-selected=\"true\"]').focus()", bar)
    s.page.keyboard.press("ArrowRight")
    s.page.wait_for_timeout(200)
    after = s.page.evaluate(state, bar)
    assert after["on"] == 1, after
    assert after["selected"] == "true", after
    assert after["focused"], after
    assert after["panel"], after
    assert after["held"] == 1, after

    s.page.keyboard.press("Home")
    s.page.wait_for_timeout(200)
    first = s.page.evaluate(state, bar)
    assert first["on"] == 0, first
    assert first["selected"] == "true", first
    assert first["focused"], first
    assert first["panel"], first
    assert first["held"] == 1, first
    s.shot("keyboard-tabs")
    problems = s.drain()
    assert not problems, problems


@flow("approve a pending host with a TOTP code")
def approve_host(s: Session):
    pending = [h for h in s.api("/api/v1/hosts/") if h["hostname"] == "e2e-pending-1"]
    s.page.goto(BASE + "/#settings", wait_until="networkidle")
    s.go("settings")
    s.page.click('.settings-nav-item[data-pane="agents"]')
    card = s.page.locator(".enroll-card", has_text="e2e-pending-1")
    card.locator('[data-act="approveHost"]').click()
    s.answer_totp()
    s.page.wait_for_load_state("networkidle")
    s.page.wait_for_timeout(1500)
    host = next(h for h in s.api("/api/v1/hosts/") if h["hostname"] == "e2e-pending-1")
    assert host["status"] != "pending", host["status"]
    del pending
    s.shot("approved")


@flow("deploy a task to a host with a TOTP code")
def deploy_task(s: Session):
    before = len(s.api("/api/v1/tasks/runs/").get("results", []))
    s.go("tasks")
    card = s.page.locator("[data-def-deploy]").first
    card.click()
    s.page.wait_for_selector("#deploy-modal.open")
    s.page.wait_for_selector("#deploy-host-rows .deploy-host-row")
    s.page.locator(".deploy-host-row", has_text="e2e-west-1").locator("input[type=checkbox]").check()
    s.shot("deploy-modal")
    next_step = s.page.locator("#deploy-modal").get_by_role("button", name="Next", exact=True)
    while next_step.is_visible():
        next_step.click()
    s.page.click("#deploy-submit-btn")
    s.answer_totp()
    s.page.wait_for_load_state("networkidle")
    s.page.wait_for_timeout(1500)
    runs = s.api("/api/v1/tasks/runs/").get("results", [])
    assert len(runs) == before + 1, f"{before} runs before, {len(runs)} after"
    assert runs[0]["host_count"] == 1, runs[0]
    s.shot("deployed")
    problems = s.drain()
    assert not problems, problems


def virtual_authenticator(session):
    """A software security key in this browser context (Chrome DevTools
    WebAuthn domain): it answers every ceremony with user presence and
    verification, the way a tapped key does."""
    cdp = session.ctx.new_cdp_session(session.page)
    cdp.send("WebAuthn.enable")
    found = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "transport": "usb", "hasResidentKey": True,
        "hasUserVerification": True, "isUserVerified": True}})
    return cdp, found["authenticatorId"]


@flow("add a security key, sign in with it instead of a code, then with it alone")
def security_key(s: Session, browser):
    cdp, auth = virtual_authenticator(s)
    s.go("settings")
    s.page.click('.settings-nav-item[data-pane="identity"]')
    s.page.click("#security-keys-add-btn")
    s.answer_totp()                                   # adding a factor costs the one you have
    s.page.wait_for_selector("#prompt-modal.open")
    s.page.fill("#prompt-input", "e2e virtual key")
    s.page.click("#prompt-ok")
    s.page.wait_for_timeout(2500)
    keys = cdp.send("WebAuthn.getCredentials", {"authenticatorId": auth})["credentials"]
    assert keys, "the ceremony left no credential on the authenticator"
    s.shot("security-key-added")
    assert "e2e virtual key" in s.page.inner_text("body"), "the new key is not listed"

    # A fresh browser holding the same key signs in with a tap, no code.
    fresh = Session(browser, s.user)
    fresh_cdp, fresh_auth = virtual_authenticator(fresh)
    for cred in keys:
        fresh_cdp.send("WebAuthn.addCredential", {"authenticatorId": fresh_auth, "credential": cred})
    pg = fresh.page
    pg.goto(BASE + "/login/", wait_until="networkidle")
    pg.fill("input[name=username]", s.user)
    pg.fill("input[name=password]", PASSWORD)
    pg.click("button[type=submit]")
    pg.wait_for_selector("#login-key-btn")
    # The button is in the HTML, its handler in vigil-login-verify.js: a click
    # before that script has run does nothing, which a loaded machine shows.
    pg.wait_for_load_state("networkidle")
    pg.click("#login-key-btn")
    deadline = time.time() + 15
    while "/login" in pg.url and time.time() < deadline:
        pg.wait_for_timeout(250)
    assert "/login" not in pg.url, f"the key did not sign in: {pg.url}"
    pg.wait_for_load_state("networkidle")
    fresh.shot("signed-in-with-key")
    assert fresh.api("/api/v1/hosts/") is not None
    problems = fresh.drain() + s.drain()
    assert not problems, problems
    # The copy as it stands after that sign-in: one taken before it would have
    # a lower sign count than the server has seen, and be refused as a clone.
    keys = fresh_cdp.send("WebAuthn.getCredentials", {"authenticatorId": fresh_auth})["credentials"]
    fresh.ctx.close()

    # And a third browser with the same passkey signs in with nothing else:
    # no username, no password, no code (login_mfa.passkey_view).
    bare = Session(browser, s.user)
    bare_cdp, bare_auth = virtual_authenticator(bare)
    for cred in keys:
        bare_cdp.send("WebAuthn.addCredential", {"authenticatorId": bare_auth, "credential": cred})
    pg = bare.page
    pg.goto(BASE + "/login/?next=/hosts/", wait_until="networkidle")
    pg.click("#login-key-btn")
    deadline = time.time() + 15
    while "/login" in pg.url and time.time() < deadline:
        pg.wait_for_timeout(250)
    assert "/login" not in pg.url, f"the passkey did not sign in: {pg.url}"
    assert pg.url.rstrip("/").endswith("/hosts"), f"next was not followed: {pg.url}"
    pg.wait_for_load_state("networkidle")
    bare.shot("signed-in-with-passkey-alone")
    assert bare.api("/api/v1/hosts/") is not None
    problems = bare.drain()
    assert not problems, problems
    bare.ctx.close()


@flow("roll a playbook out in waves with a TOTP code")
def rollout_playbook(s: Session):
    before = len(s.api("/api/v1/rollouts/"))
    s.go("playbooks")
    s.page.click('.sub-tab[data-subtab="rollout-panel"]')
    s.page.click('[data-act="openRolloutStart"]')
    s.page.click("[data-rollout-pick]")
    s.page.locator(".picker-row", has_text="e2e baseline").first.locator("[data-pick-sel]").click()
    s.page.wait_for_function(
        "() => document.querySelector('[data-rollout-pick]')?.textContent.includes('e2e baseline')")
    s.shot("rollout-start")
    for _ in range(3):
        s.page.click("[data-steps-next]")
    s.answer_totp()
    s.page.wait_for_load_state("networkidle")
    s.page.wait_for_timeout(1500)
    rollouts = s.api("/api/v1/rollouts/")
    assert len(rollouts) == before + 1, f"{before} rollouts before, {len(rollouts)} after"
    newest = rollouts[0]
    assert newest["state"] in ("running", "validating"), newest["state"]
    s.shot("rollout-started")
    problems = s.drain()
    assert not problems, problems


@flow("a site admin sees only their own site")
def site_view(s: Session):
    s.go("inventory")
    s.shot("site-admin-inventory")
    names = {h["hostname"] for h in s.api("/api/v1/hosts/")}
    assert "e2e-west-1" in names, names
    assert "e2e-lab-1" not in names, names
    assert s.page.locator("#site-switch").is_hidden(), "one site: no switcher"
    access = s.api("/api/v1/accounts/settings-access/")
    assert access["email"] == "hidden" and access["users"] == "greyed", access
    s.go("settings")
    assert s.page.locator('.settings-nav-item[data-pane="email"]').is_hidden()
    s.shot("site-admin-settings")
    problems = s.drain()
    assert not problems, problems


def main():
    with sync_playwright() as p:
        browser = p.chromium.launch()
        admin = Session(browser, "e2e-admin").login()
        every_page(admin)
        dialog_band(admin)
        own_fields(admin)
        pages_phone(admin)
        host_page_phone(admin)
        axe_pages(admin)
        keyboard_tabs(admin)
        approve_host(admin)
        deploy_task(admin)
        rollout_playbook(admin)
        security_key(admin, browser)
        try:
            dana = Session(browser, "e2e-dana").login()
        except AssertionError:
            print("skip site flows: no site admin seeded (no Business)")
        else:
            site_view(dana)
        browser.close()
    print(f"\n{len(passed)} passed, {len(failures)} failed")
    for f in failures:
        print("  -", f.splitlines()[0][:300])
    json.dump({"passed": passed, "failed": failures}, open(f"{OUT}/results.json", "w"), indent=1)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
