// Pins are server-side now (GitHub #81): the toggle PUTs/DELETEs
// /api/v1/hosts/<id>/pin/, the host list's `pinned` flag fills the bar, and
// the old per-browser store is imported once — the key survives a hard
// failure so the next load retries. The static check keeps vigil-host-cards.js
// from reading or writing that key anywhere outside the import path.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const JS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'static', 'js');
const SRC = fs.readFileSync(path.join(JS_DIR, 'vigil-host-cards.js'), 'utf8');
const PIN_KEY = 'vigil-pinned-hosts';

class Elem {
  constructor(tag) {
    this.tagName = String(tag || 'div').toUpperCase();
    this.children = [];
    this.style = {};
    this.attributes = {};
    this.dataset = {};
    this.className = '';
    this.hidden = false;
    this.value = '';
    this._text = '';
    this._html = '';
    this.classList = { _set: new Set(), add(c) { this._set.add(c); }, remove(c) { this._set.delete(c); },
      toggle(c, on) { (on ?? !this._set.has(c)) ? this._set.add(c) : this._set.delete(c); },
      contains(c) { return this._set.has(c); } };
  }
  set textContent(v) { this._text = String(v ?? ''); this._html = this._text; }
  get textContent() { return this._text; }
  set innerHTML(v) { this._html = String(v); }
  get innerHTML() { return this._html; }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  getAttribute(k) { return this.attributes[k] ?? null; }
  removeAttribute(k) { delete this.attributes[k]; }
  appendChild(c) { this.children.push(c); return c; }
  insertBefore(c) { this.children.push(c); return c; }
  remove() {}
  replaceChildren() { this.children = []; }
  addEventListener() {}
  querySelector() { return null; }
  querySelectorAll() { return []; }
  closest() { return null; }
}

// A page shaped like the Monitor tab: a pin bar to render into, a CSRF input,
// a fetch that routes the hosts list and the per-host pin calls, and a toast
// spy standing in for the feedback helper.
function sandbox({ pins = null, list = [], onPin = null } = {}) {
  const store = new Map();
  if (pins !== null) store.set(PIN_KEY, JSON.stringify(pins));
  const calls = [];
  const toasts = [];
  const ok204 = { ok: true, status: 204, json: async () => ({}) };
  const ctx = {
    console,
    setTimeout, clearTimeout, setInterval, clearInterval,
    URL, URLSearchParams, TextEncoder, TextDecoder, Intl,
    document: {
      documentElement: new Elem('html'),
      body: new Elem('body'),
      createElement: (tag) => new Elem(tag),
      createTextNode: (text) => { const n = new Elem('#text'); n.textContent = String(text); return n; },
      getElementById: () => new Elem('div'),
      querySelector: () => { const el = new Elem('input'); el.value = 'csrf-123'; return el; },
      querySelectorAll: () => [],
      addEventListener: () => {},
      cookie: 'csrftoken=csrf-123',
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
    fetch: async (url, opts) => {
      calls.push([url, opts]);
      if (opts && opts.method === 'PUT' && url.endsWith('/pin/')) {
        return onPin ? onPin(url, opts) : ok204;
      }
      return { ok: true, status: 200, json: async () => list };
    },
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
  ctx.$ = (expr) => vm.runInContext(expr, ctx);
  // The module calls the global by name, so this swap is in place before the
  // load-time bootstrap's first microtask runs.
  ctx.showToast = (message, type) => toasts.push([message, type]);
  return { ctx, calls, toasts, store };
}

test('the toggle PUTs a pin and DELETEs it again, with CSRF', async () => {
  const { ctx, calls } = sandbox();
  await ctx.$('_pinsReady');
  calls.length = 0;

  await ctx.$('togglePin("h1", "web-01", "online", null)');
  assert.equal(ctx.$('isPinned("h1")'), true);
  assert.equal(calls.length, 1);
  assert.equal(calls[0][0], '/api/v1/hosts/h1/pin/');
  assert.equal(calls[0][1].method, 'PUT');
  assert.equal(calls[0][1].credentials, 'same-origin');
  assert.equal(calls[0][1].headers['X-CSRFToken'], 'csrf-123');

  await ctx.$('togglePin("h1", "web-01", "online", null)');
  assert.equal(ctx.$('isPinned("h1")'), false);
  assert.equal(calls[1][1].method, 'DELETE');
});

test('a refused toggle toasts and leaves the bar untouched', async () => {
  const { ctx, toasts } = sandbox({
    onPin: () => ({ ok: false, status: 403, json: async () => ({ error: 'Not permitted' }) }),
  });
  await ctx.$('_pinsReady');
  await ctx.$('togglePin("h1", "web-01", "online", null)');
  assert.equal(ctx.$('isPinned("h1")'), false);
  assert.deepEqual(toasts[toasts.length - 1], ['Failed: Not permitted', 'error']);
});

test('old local pins are imported once: PUT what still exists, drop the key', async () => {
  const { ctx, calls, store } = sandbox({
    pins: [{ id: 'h1', hostname: 'web-01', status: 'online' },
           { id: 'h2', hostname: 'gone-01', status: 'offline' }],
    onPin: (url) => (url.includes('h2')
      ? { ok: false, status: 404, json: async () => ({ error: 'Not found' }) }
      : { ok: true, status: 204, json: async () => ({}) }),
  });
  await ctx.$('_pinsReady');
  const puts = calls.filter(([, o]) => o && o.method === 'PUT');
  assert.deepEqual(puts.map(([u]) => u),
    ['/api/v1/hosts/h1/pin/', '/api/v1/hosts/h2/pin/']);
  assert.equal(store.has(PIN_KEY), false);
  assert.equal(ctx.$('_pins.get("h1").hostname'), 'web-01');
  assert.equal(ctx.$('_pins.has("h2")'), false);
});

test('a hard failure keeps the key so the next load retries', async () => {
  const { ctx, store } = sandbox({
    pins: [{ id: 'h1', hostname: 'web-01', status: 'online' }],
    onPin: () => ({ ok: false, status: 500, json: async () => ({}) }),
  });
  await ctx.$('_pinsReady');
  assert.equal(store.has(PIN_KEY), true);
});

test('the list payload fills the bar through its pinned flag', async () => {
  const { ctx } = sandbox({
    list: [{ id: 'h1', hostname: 'web-01', status: 'online', pinned: true },
           { id: 'h2', hostname: 'web-02', status: 'online', pinned: false }],
  });
  await ctx.$('_pinsReady');
  assert.equal(ctx.$('isPinned("h1")'), true);
  assert.equal(ctx.$('isPinned("h2")'), false);
});

test('the old store key is touched only by the import path', () => {
  // No writes at all any more, and no reads outside importLocalPins.
  assert.equal(SRC.includes('localStorage.setItem'), false);
  assert.equal(SRC.includes('savePins'), false);
  assert.equal(SRC.split("'vigil-pinned-hosts'").length - 1, 1); // just the const

  const importFn = /async function importLocalPins\(\) \{[\s\S]*?\n\}/.exec(SRC);
  assert.ok(importFn, 'importLocalPins must exist');
  const start = importFn.index;
  const end = start + importFn[0].length;
  const decl = SRC.indexOf(`const ${'PIN_KEY'}`);
  assert.ok(decl >= 0 && (decl < start || decl >= end), 'the const must sit outside the import');
  for (let at = SRC.indexOf('PIN_KEY'); at !== -1; at = SRC.indexOf('PIN_KEY', at + 1)) {
    const insideImport = at >= start && at < end;
    const insideDecl = at >= decl && at < decl + `const PIN_KEY`.length;
    assert.ok(insideImport || insideDecl, 'PIN_KEY read or written outside the import path');
  }
});

test('getPins still answers for the scripts that read the bar', async () => {
  // vigil-monitor.js auto-selects the first pin and vigil-containers.js lists
  // them: both call getPins, so it has to survive the move to the server.
  for (const file of ['vigil-monitor.js', 'vigil-containers.js', 'vigil-container-resources.js']) {
    const src = fs.readFileSync(path.join(JS_DIR, file), 'utf8');
    if (src.includes('getPins(')) assert.ok(SRC.includes('function getPins('), `${file} calls getPins`);
  }
  const { ctx } = sandbox({
    list: [{ id: 'h1', hostname: 'web-01', status: 'online', pinned: true }],
  });
  await ctx.$('_pinsReady');
  assert.deepEqual(JSON.parse(ctx.$('JSON.stringify(getPins())')),
    [{ id: 'h1', hostname: 'web-01', status: 'online' }]);
});
