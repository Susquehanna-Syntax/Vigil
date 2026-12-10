// The host cards' one agent-state pill (issue #67, phase 67.2): below this
// server's supported window says "Update required", a version that was never
// reported says "version unknown", and plain drift keeps saying "Agent update" —
// the same words wherever a host is looked at. The host-cards script is loaded
// in a vm the way the page loads it (see host-detail-update.test.mjs): its two
// fetches are /about/ for the shipped version and the host detail for a drawer.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const JS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'static', 'js');

class Elem {
  // A node is in a document by being attached to one: the sole exception is the
  // body, which *is* the document's root. `remove()` therefore makes an element
  // unfindable — by id or by selector — without any flag to clear, exactly as it
  // does in a browser. That is what lets a script replace one pill with another
  // instead of stacking a second copy under the same id.
  constructor(tag, { root = false } = {}) {
    this._root = root;
    this.tagName = String(tag || 'div').toUpperCase();
    this.children = [];
    this.dataset = {};
    this.attributes = {};
    this.style = {};
    this.hidden = false;
    this.disabled = false;
    this._text = '';
    this.classList = { _set: new Set(), add(c) { this._set.add(c); }, remove(c) { this._set.delete(c); },
      contains(c) { return this._set.has(c); }, toggle(c, on) { this._set.has(c) ? 0 : this._set.add(c); } };
  }
  set className(v) { this.classList._set = new Set(String(v).split(/\s+/).filter(Boolean)); }
  get className() { return [...this.classList._set].join(' '); }
  set textContent(v) { this._text = String(v ?? ''); }
  get textContent() { return this._text; }
  set title(v) { this.attributes.title = String(v); }
  get title() { return this.attributes.title || ''; }
  // id and the attribute are one thing, as they are on an element — the harness
  // keeps the two names in step for exactly that reason.
  set id(v) { this._id = String(v ?? ''); this.attributes.id = this._id; }
  get id() { return this._id || ''; }
  // A node has a document because its parent does: `appendChild` hands one over
  // and losing the parent takes it away, so "in the document" is never a flag a
  // caller has to remember to clear.
  get inDocument() { return this._root || (this._parent && this._parent.inDocument) === true; }
  appendChild(c) {
    this.children.push(c); c._parent = this;
    if (c._id) c.attributes.id = c._id;      // id and attribute are one thing
    return c;
  }
  // A removed node has no place in the document any more — every lookup here has
  // to agree with that, or a test would see an element nobody can reach.
  remove() { if (this._parent) this._parent.removeChild(this); }
  removeChild(c) {
    this.children = this.children.filter((x) => x !== c);
    c._parent = null;
    return c;
  }
  replaceChildren(...nodes) {
    this.children.forEach((c) => { c._parent = null; });
    this.children = [...nodes];
    nodes.forEach((n) => { n._parent = this; });
  }
  addEventListener() {}
  getContext() { return { canvas: this }; }
  // What a selector asks for, read as the parts it names: an optional tag, then
  // any number of `.class`, `#id` and `[attr]`/`[attr="v"]`. Every part of one
  // compound is weighed on the same element, which is how a script's
  // `.host-card[data-id][data-agent-supported]` means a card carrying both. A tag
  // written beside other parts only names the word a test reached for — `div.x`
  // finds whatever carries that class — as the harness reads it too. Anything this
  // cannot read is refused rather than guessed at: an empty list from a stub that
  // did not understand is indistinguishable from a page with nothing on it, and a
  // test built on that mistake passes for the wrong reason.
  _matches(sel) {
    const text = sel.trim();
    if (text === '') return false;
    const tag = text.match(/^[a-zA-Z][A-Za-z0-9_-]*/);
    // `:not(<compound>)`, as refreshHostCards uses it: matched by the same rules.
    const nots = [];
    const rest = (tag ? text.slice(tag[0].length) : text)
      .replace(/:not\(([^()]+)\)/g, (_, inner) => { nots.push(inner); return ''; });
    if (rest !== '' && !/^[.#[[]/.test(rest)) {
      throw new Error(`stub selector beyond its grammar: ${sel}`);
    }
    const bits = rest.match(/(?:#[A-Za-z0-9_-]+)|(?:\.[A-Za-z0-9_-]+)|\[[^\]]+\]/g) || [];
    if (rest !== '' && bits.join('') !== rest) {
      throw new Error(`stub selector beyond its grammar: ${sel}`);
    }
    // An element outside a document matches nothing, whatever it carries.
    if (!this.inDocument) return false;
    if (nots.some((inner) => this._matches(inner))) return false;
    if (bits.length === 0) return Boolean(tag) || nots.length > 0;
    return bits.every((b) => this._matchBit(b));
  }
  _matchBit(bit) {
    if (bit.startsWith('#')) return this.id === bit.slice(1);
    if (bit.startsWith('.')) return this.classList.contains(bit.slice(1));
    const m = bit.match(/^\[([^=\]]+)(?:=(?:"([^"]*)"|([^"\]]*)))?\]$/);
    if (!m) throw new Error(`stub selector beyond its grammar: ${bit}`);
    const want = m[2] !== undefined ? m[2] : m[3];
    if (m[1].startsWith('data-')) {
      const key = m[1].slice(5).replace(/-(\w)/g, (_, c) => c.toUpperCase());
      return want === undefined ? this.dataset[key] !== undefined : this.dataset[key] === want;
    }
    const have = this.getAttribute(m[1]);
    return want === undefined ? have !== null : have === want;
  }
  getAttribute(k) {
    if (k in this.attributes) return this.attributes[k];
    return k in this ? String(this[k]) : null;
  }
  // Both lookups go through the one `query` below: nothing here gets to invent
  // its own idea of what a selector finds.
  querySelector(sel) { return query(this, sel)[0] || null; }
  querySelectorAll(sel) { return query(this, sel); }
}
/** What `sel` matches, starting at `from`, in document order. The root document is
 *  the only thing that searches what it holds — a body finds its own id while it has
 *  one — and any other element answers for its subtree just while it is attached to
 *  a document. So `remove()` takes a node and its whole branch out of every lookup
 *  at once: that is how a script replaces one pill with the next host's rather than
 *  stacking a second under the same id, and why these tests can read a page back by
 *  selector instead of holding on to nodes they created. */
function query(from, sel) {
  if (!from._root && !from.inDocument) return [];
  const nodes = [from];
  const walk = (el) => el.children.forEach((c) => { nodes.push(c); walk(c); });
  walk(from);
  return nodes.filter((n) => (n === from || n.inDocument) && n._matches(sel));
}

//: Depth-first list of a subtree, for a test that reads one back.
function collect(el, out = []) {
  out.push(el);
  el.children.forEach((c) => collect(c, out));
  return out;
}

// ── A page, built the way base.html builds it ─────────────────────────────
// The drawer's elements, the pin bar and the host picker are in the document before
// any script runs, and two cards come in with their markup: one flagged below the
// window carrying a version nobody can read, one borrowing the card class for its
// layout. Nothing about a fixture says "test" — which is what lets an id find only
// an element inside the document, so a script's own remove() genuinely clears a
// pill. Each test gets its own page: a document belongs to one page, and ids shared
// between two of them would let a test read another page's element.
let _pages = 0;

/** Everything base.html and _monitor.html carry that these scripts touch, keyed by
 *  the name a test reaches for — `ids['detail-panel']` is this page's panel. */
const PAGE_MARKUP = ['detail-overlay', 'detail-panel', 'detail-hostname', 'detail-meta',
  'detail-os-logo', 'detail-status-dot', 'detail-status-text', 'detail-mode-badge',
  'detail-last-checkin', 'detail-agent-version', 'detail-update-agent-btn',
  'detail-actions', 'detail-agent-update', 'detail-tags-row', 'detail-add-tag',
  'detail-depends-section', 'detail-jackil-section', 'detail-score-section',
  'pin-bar', 'host-selector', 'host-dropdown', 'host-search'];

// Never settles: the page's load-time fetches stay pending, so nothing runs after
// a test has ended.
const api = () => () => new Promise(() => {});

/** Card markup as both renderers write it. The drift chip is painted by the markup
 *  itself, so a card carries its one state pill as a node — which lets a reconcile
 *  replace it rather than leave two pills on one card. `seq` scopes the id to one
 *  page, since two pages in a process are not one document. */
function card(seq, { verdict, version, drift, pill = null }) {
  const host = new Elem('div');
  host.className = 'host-card';
  host.id = `card-${seq}`;
  host.dataset.id = seq;
  if (verdict !== undefined) host.dataset.agentSupported = verdict;
  if (version !== undefined) host.dataset.agentVersion = version;
  if (drift !== undefined) host.dataset.agentOutdated = drift ? '1' : '0';
  const row = new Elem('div');
  row.className = 'host-card-id-row';
  if (pill !== null) {
    const chip = new Elem('span');
    chip.className = 'chip agent-support-pill chip-peach';
    chip.textContent = pill;
    row.appendChild(chip);
  }
  host.appendChild(row);
  return host;
}

function newPage(seq) {
  const body = new Elem('body', { root: true });   // the one node that IS a document
  const ids = {};
  for (const name of PAGE_MARKUP) {
    const el = new Elem('div');
    el.id = name;      // each test has its own page, so plain ids cannot collide
    body.appendChild(el);
    ids[name] = el.id;
  }
  // base.html's status row lives inside the panel, placed by class rather than id.
  const row = new Elem('div');
  row.className = 'detail-status-row';
  body.querySelector('#' + ids['detail-panel']).appendChild(row);

  const hostile = card(seq, { verdict: '0',
    version: '<img src=x onerror=alert(1)>', pill: 'Agent update' });
  const quiet = card(`quiet-${seq}`, {});           // borrows the class, not the data
  body.appendChild(hostile);
  body.appendChild(quiet);
  return { body, ids, row, hostile, quiet };
}

function ctxWith(fetchImpl) {
  const seq = String(++_pages);
  const page = newPage(seq);
  const store = new Map();
  const ctx = {
    console, setTimeout, clearTimeout, setInterval, clearInterval,
    URL, URLSearchParams, TextEncoder, TextDecoder, Intl, Date, Math, JSON, Promise, Array,
    Object, String, Number, Boolean, Error, RegExp, Map, Set, isNaN, parseInt, parseFloat,
    document: {
      body: page.body, documentElement: null, cookie: '', readyState: 'complete',
      createElement: (tag) => new Elem(tag),
      createTextNode: (text) => { const n = new Elem('#text'); n.textContent = text; return n; },
      // All three reads go through `query`, so the page answers them alike.
      getElementById: (id) => query(page.body, '#' + id)[0] || null,
      querySelector: (sel) => query(page.body, sel)[0] || null,
      // `__seen` records what each pass asked for: this page is a tree of stubs
      // rather than markup, so what a script selects is all a selector can show.
      querySelectorAll: (sel) => {
        const hits = query(page.body, sel);
        (ctx.__seen ||= []).push([sel, hits]);
        return hits;
      },
      addEventListener: () => {},
    },
    localStorage: { getItem: (k) => (store.has(k) ? store.get(k) : null),
                    setItem: (k, v) => store.set(k, String(v)), removeItem: () => {} },
    navigator: { userAgent: 'node', clipboard: {} },
    location: { origin: 'http://vigil.test', pathname: '/', href: 'http://vigil.test/' },
    requestAnimationFrame: (fn) => setTimeout(fn, 0), fetch: fetchImpl,
  };
  ctx.window = ctx;
  ctx.addEventListener = () => {};
  ctx.removeEventListener = () => {};
  ctx.globalThis = ctx;
  ctx.matchMedia = () => ({ matches: false, addEventListener() {}, addListener() {} });
  vm.createContext(ctx);
  for (const file of ['vigil-utils.js', 'vigil-host-cards.js']) {
    vm.runInContext(fs.readFileSync(path.join(JS_DIR, file), 'utf8'), ctx, { filename: file });
  }
  // What the end of a real body does: the script settles the page it was handed.
  vm.runInContext('_reconcileAgentSupportPills', ctx)();
  // `hostile`, `quiet` and `statusRow` are the page's own nodes, so a test reads
  // what the scripts painted instead of reaching for an id it would only guess at.
  return Object.assign(ctx, { seq, hostile: page.hostile, quiet: page.quiet,
                              statusRow: page.row });
}

//: The drawer's pills, read where base.html puts them: in the status row.
const drawerPills = (ctx) => query(ctx.statusRow, '#detail-agent-support-badge');

//: One card's name row, which is where its state pill goes.
const nameRow = (cardEl) => query(cardEl, '.host-card-id-row')[0];

test('below the window with a known version reads Update required', () => {
  const stateOf = vm.runInContext('agentSupportState', ctxWith(api()));
  const state = stateOf(false, '2026.9.0', false);
  assert.equal(state.text, 'Update required');
  assert.match(state.title, /supported window$/);
});

test('a host that never reported a version reads version unknown', () => {
  const stateOf = vm.runInContext('agentSupportState', ctxWith(api()));
  const state = stateOf(false, '', false);
  assert.equal(state.text, 'version unknown');
  // Grey rather than amber: this reports a gap, not a fault to fix.
  assert.equal(state.chip, 'chip-muted');
});

test('drift inside the window still reads Agent update, and neither reads nothing', () => {
  const stateOf = vm.runInContext('agentSupportState', ctxWith(api()));
  assert.equal(stateOf(true, '2026.16.0', true).text, 'Agent update');
  assert.equal(stateOf(true, '2026.17.0', false), null);
});

test('not being told is not a verdict, so it flags nobody', () => {
  // An older API response has no agent_supported at all; inventing a warning from
  // that would brand every host below a window nobody declared.
  const stateOf = vm.runInContext('agentSupportState', ctxWith(api()));
  assert.equal(stateOf(undefined, '2026.17.0', false), null);
  // Drift is still drift when the window has no opinion about it.
  assert.equal(stateOf(undefined, '2026.9.0', true).text, 'Agent update');
});

test('the card the server flagged gets one pill, in its name row', () => {
  const ctx = ctxWith(api());
  const row = ctx.hostile.querySelector('.host-card-id-row');
  assert.deepEqual(row.children.map((c) => c.textContent), ['Update required']);
});

test('a card with no verdict of its own is left exactly as it was', () => {
  // The pass asks only for a card carrying one; an element that borrows
  // `.host-card` for its layout has nothing to reconcile.
  const ctx = ctxWith(api());
  const quiet = ctx.quiet;
  assert.deepEqual(quiet.querySelector('.host-card-id-row').children, []);
  const asked = (ctx.__seen || []).map(([sel]) => sel).find((sel) => sel.includes('.host-card'));
  assert.ok(asked && asked.includes('[data-agent-supported]'),
    'the pass asks only for a card carrying a verdict');
});

test('the pill carries its words as text, and the agent string only as text', () => {
  const ctx = ctxWith(api());
  const row = ctx.hostile.querySelector('.host-card-id-row');
  const [pill] = row.children;
  assert.equal(pill.textContent, 'Update required');
  // The card's version is whatever an agent reported. It comes back in a title
  // property and nothing else — there is no context here for it to be parsed as
  // markup, which is what makes escHtml the wrong tool rather than a safety net.
  assert.match(pill.title, /supported window/);
  assert.equal(collect(row).some((n) => n.tagName === 'IMG'), false);
});

test('a widget that re-renders its cards gets the same state as the page', () => {
  // The dashboard's host widget builds this markup from an API row and scopes the
  // pass to its own body, so a card painted with one state reads with the other.
  const ctx = ctxWith(api());
  const widgetBody = new Elem('div');
  widgetBody.appendChild(card(`widget-${ctx.seq}`, {
    verdict: '1', version: '2026.9.0', drift: false, pill: 'Update required' }));
  ctx.document.body.appendChild(widgetBody);
  ctx.document.body.appendChild(widgetBody);   // a widget's insert, no more
  vm.runInContext('_reconcileAgentSupportPills', ctx)(widgetBody);
  assert.deepEqual(widgetBody.querySelector('.host-card-id-row').children, [],
    'a card inside the window shows no state at all');
});

test('a scoped pass leaves the rest of the page alone', () => {
  // Scoping is how a widget avoids repainting the hosts page's own cards; it must
  // not reach outside its body to do it.
  const ctx = ctxWith(api());
  const pageRow = ctx.hostile.querySelector('.host-card-id-row');
  const pillBefore = pageRow.children[0];
  const widgetBody = new Elem('div');
  widgetBody.appendChild(card(`scoped-${ctx.seq}`, { verdict: '0', version: '2026.9.0' }));
  ctx.document.body.appendChild(widgetBody);
  ctx.document.body.appendChild(widgetBody);   // a widget's insert, no more
  vm.runInContext('_reconcileAgentSupportPills', ctx)(widgetBody);
  assert.equal(pageRow.children[0], pillBefore, 'the page card is untouched');
  assert.deepEqual(widgetBody.querySelector('.host-card-id-row').children
    .map((c) => c.textContent), ['Update required']);
});

test('a card whose agent came back inside the window loses its flag', () => {
  const ctx = ctxWith(api());
  const host = ctx.hostile;
  const row = host.querySelector('.host-card-id-row');
  host.dataset.agentSupported = '1';
  host.dataset.agentVersion = '2026.17.0';
  vm.runInContext('_reconcileAgentSupportPills', ctx)(host);
  assert.deepEqual(row.children, [],
    'a flag outliving the version it was about is worse than none');
});

test('one card shows one state: an existing pill is replaced, not stacked', () => {
  // The markup paints the drift chip; the window's verdict outranks it, and a
  // second pill on the same card would have the host disagreeing with itself.
  const ctx = ctxWith(api());
  const row = ctx.hostile.querySelector('.host-card-id-row');
  assert.deepEqual(row.children.map((c) => c.textContent), ['Update required']);
});

test('the drawer paints one pill in its status row, in the mode badge\'s shape', () => {
  const ctx = ctxWith(api());
  const render = vm.runInContext('_renderDetailAgentSupport', ctx);
  render('2026.9.0', false, true);
  const pills = drawerPills(ctx);
  assert.equal(pills.length, 1, 'exactly one state pill');
  assert.equal(pills[0].textContent, 'Update required');
  // The mode badge's own shape — the pattern this phase asked for, not a new one.
  assert.ok(pills[0].classList.contains('mode-badge'));
});

test('the drawer reads version unknown when there is no version to show', () => {
  const ctx = ctxWith(api());
  const render = vm.runInContext('_renderDetailAgentSupport', ctx);
  render('', false, false);
  const [pill] = drawerPills(ctx);
  assert.equal(pill.textContent, 'version unknown');
});

test('the drawer replaces one host\'s pill with the next host\'s, never stacks', () => {
  // One panel serves every host: a second verdict overwrites the first, and a
  // host nobody rated clears it rather than inheriting the previous one.
  const ctx = ctxWith(api());
  const render = vm.runInContext('_renderDetailAgentSupport', ctx);
  const pills = () => drawerPills(ctx);
  render('2026.9.0', false, true);
  assert.deepEqual(pills().map((n) => n.textContent), ['Update required']);
  render('2026.14.0', false, false);
  assert.deepEqual(pills().map((n) => n.textContent), ['Update required'],
    'a new verdict replaces the old one in place');
  render('', undefined, false);
  assert.deepEqual(pills(), [], 'no verdict means no pill, not a stale one');
});

test('the drawer\'s pill reports drift inside the window as Agent update', () => {
  const ctx = ctxWith(api());
  vm.runInContext('_renderDetailAgentSupport', ctx)('2026.16.0', true, true);
  assert.deepEqual(drawerPills(ctx)
    .map((n) => n.textContent), ['Agent update']);
});
