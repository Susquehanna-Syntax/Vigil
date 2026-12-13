// The host detail drawer's lost-mode banner (phase lock.1b).
// Whether the machine is locked, and which accounts stayed enabled, come from
// agent output, so skipped user names have to arrive as text and a host that
// is neither locked nor pending a wipe has to show nothing at all.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const JS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'static', 'js');

class Elem {
  constructor(tag) {
    this.tagName = String(tag || 'div').toUpperCase();
    this.children = [];
    this.style = {};
    this.attributes = {};
    this.className = '';
    this.hidden = false;
    this._text = '';
    this._html = '';
    this.classList = { _set: new Set(), add(c) { this._set.add(c); }, remove(c) { this._set.delete(c); },
      toggle(c, on) { (on ?? !this._set.has(c)) ? this._set.add(c) : this._set.delete(c); },
      contains(c) { return this._set.has(c); } };
  }
  // textContent -> innerHTML escapes exactly what a browser's serialiser does
  // for text: & < > (and no quotes).
  set textContent(v) { this._text = String(v ?? ''); this._html = this._text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
  get textContent() { return this._text; }
  set innerHTML(v) { this._html = String(v); }
  get innerHTML() { return this._html; }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  getAttribute(k) { return this.attributes[k] ?? null; }
  removeAttribute(k) { delete this.attributes[k]; }
  appendChild(c) { this.children.push(c); return c; }
  replaceChildren() { this.children = []; }
  addEventListener() {}
  querySelector() { return null; }
  querySelectorAll() { return []; }
  closest() { return null; }
}

// vigil-host-cards.js renders its pinned-hosts bar while it loads, so the stub
// document has to answer for that render too; the element a test cares about is
// installed afterwards.
function sandbox() {
  const store = new Map();
  const ctx = {
    console,
    setTimeout, clearTimeout, setInterval, clearInterval,
    URL, URLSearchParams, TextEncoder, TextDecoder, Intl,
    document: {
      documentElement: new Elem('html'),
      body: new Elem('body'),
      createElement: (tag) => new Elem(tag),
      getElementById: () => new Elem('div'),
      querySelector: () => null,
      querySelectorAll: () => [],
      addEventListener: () => {},
      cookie: '',
      readyState: 'complete',
    },
    localStorage: {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => store.set(k, String(v)),
      removeItem: (k) => store.delete(k),
    },
    navigator: { userAgent: 'node', clipboard: {} },
    location: { origin: 'http://vigil.test', pathname: '/', href: 'http://vigil.test/' },
    requestAnimationFrame: (fn) => setTimeout(fn, 0),
    fetch: async () => { throw new Error('no network in unit tests'); },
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
  return ctx;
}

function collect(el, out = []) {
  out.push(el);
  el.children.forEach((c) => collect(c, out));
  return out;
}

test('a locked host gets the banner and its skipped accounts as text', () => {
  const ctx = sandbox();
  const el = new Elem('div');
  el.hidden = true;
  ctx.document.getElementById = (id) => (id === 'detail-lost-mode' ? el : null);
  const render = vm.runInContext('_renderDetailLostMode', ctx);
  const payload = '<img src=x onerror=alert(1)>';
  render({ locked: true, locked_at: new Date().toISOString(), skipped_users: [payload] });
  const nodes = collect(el);
  assert.equal(nodes.some((n) => n.tagName === 'IMG'), false);
  assert.ok(nodes.some((n) => n.textContent === payload));
  assert.equal(el.hidden, false);
  assert.ok(el.classList.contains('detail-lost-mode--locked'));
  assert.match(nodes.map((n) => n.textContent).join(' '), /locked/i);
});

test('a pending wipe shows on a host that is not locked', () => {
  const ctx = sandbox();
  const el = new Elem('div');
  el.hidden = true;
  ctx.document.getElementById = (id) => (id === 'detail-lost-mode' ? el : null);
  const render = vm.runInContext('_renderDetailLostMode', ctx);
  render({ locked: false, locked_at: null, skipped_users: [], wipe_pending: true });
  assert.equal(el.hidden, false);
  assert.ok(el.classList.contains('detail-lost-mode--pending'));
  assert.match(el.children[0].textContent, /second admin/);
});

test('a healthy host shows nothing and clears the previous host\'s banner', () => {
  const ctx = sandbox();
  const el = new Elem('div');
  ctx.document.getElementById = (id) => (id === 'detail-lost-mode' ? el : null);
  const render = vm.runInContext('_renderDetailLostMode', ctx);
  render({ locked: true, locked_at: new Date().toISOString(), skipped_users: [] });
  assert.equal(el.hidden, false);
  render({ locked: false, wipe_pending: false });
  assert.equal(el.hidden, true);
  assert.equal(el.children.length, 0);
  render(null);
  assert.equal(el.hidden, true);
});
