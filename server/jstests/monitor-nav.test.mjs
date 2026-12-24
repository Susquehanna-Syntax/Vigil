// Entering Monitor auto-selects a host: the only host when the page carries
// data-autoselect-host, else the operator's first pinned host. Both read the
// pins through the accessor vigil-host-cards.js exposes for the server-side
// pin store (GitHub #81). The static check keeps every caller off the helper
// that store no longer has, which is a plain ReferenceError once a caller runs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const JS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'static', 'js');
const SRC = {
  monitor: fs.readFileSync(path.join(JS_DIR, 'vigil-monitor.js'), 'utf8'),
  containers: fs.readFileSync(path.join(JS_DIR, 'vigil-containers.js'), 'utf8'),
};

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
    this.id = '';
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
  setAttribute(k, v) { this.attributes[k] = String(v); if (k === 'id' || k === 'value') this[k] = String(v); }
  getAttribute(k) { return this.attributes[k] ?? null; }
  removeAttribute(k) { delete this.attributes[k]; }
  appendChild(c) { this.children.push(c); return c; }
  insertBefore(c) { this.children.push(c); return c; }
  remove() {}
  replaceChildren(...nodes) { this.children = [...nodes]; }
  addEventListener() {}
  querySelector() { return null; }
  querySelectorAll() { return []; }
  closest() { return null; }
}

// A Monitor-shaped page: a stable element per id (so getElementById returns
// the same node every time), a csrf input, a fetch that answers the host list,
// and no real timers so the auto-refresh interval cannot hold the process open.
function sandbox() {
  const byId = new Map();
  const getId = (id) => {
    if (!byId.has(id)) { const el = new Elem('div'); el.id = id; byId.set(id, el); }
    return byId.get(id);
  };
  const csrf = new Elem('input'); csrf.value = 'csrf-123';
  const ctx = {
    console,
    setTimeout, clearTimeout,
    setInterval: () => 0, clearInterval: () => {},
    URL, URLSearchParams, TextEncoder, TextDecoder, Intl,
    getComputedStyle: () => ({ getPropertyValue: () => '' }),
    document: {
      documentElement: new Elem('html'),
      body: new Elem('body'),
      createElement: (tag) => new Elem(tag),
      createTextNode: (text) => { const n = new Elem('#text'); n.textContent = String(text); return n; },
      getElementById: (id) => getId(id),
      querySelector: (sel) => (String(sel).includes('csrfmiddlewaretoken') ? csrf : null),
      querySelectorAll: () => [],
      addEventListener: () => {},
      cookie: 'csrftoken=csrf-123',
      readyState: 'complete',
      visibilityState: 'visible',
    },
    localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    navigator: { userAgent: 'node', clipboard: {} },
    location: { origin: 'http://vigil.test', pathname: '/', href: 'http://vigil.test/' },
    requestAnimationFrame: () => 0,
    fetch: async () => ({ ok: true, status: 200, json: async () => [] }),
    Chart: { defaults: { font: {}, plugins: { legend: {} }, elements: { point: {}, line: {} }, animation: {} }, instances: {} },
    // Stands in for vigil-nav.js; the wrapper chains onto whatever it finds here.
    navigateTo: (pageName) => { ctx.__navigated = pageName; },
  };
  ctx.window = ctx;
  ctx.addEventListener = () => {};
  ctx.removeEventListener = () => {};
  ctx.globalThis = ctx;
  ctx.matchMedia = () => ({ matches: false, addEventListener() {}, addListener() {} });
  vm.createContext(ctx);
  for (const file of ['vigil-utils.js', 'vigil-host-cards.js', 'vigil-monitor.js']) {
    vm.runInContext(fs.readFileSync(path.join(JS_DIR, file), 'utf8'), ctx, { filename: file });
  }
  ctx.$ = (expr) => vm.runInContext(expr, ctx);
  return { ctx, getId };
}

test('entering Monitor opens the only host the page marks for autoselect', async () => {
  const { ctx, getId } = sandbox();
  await ctx.$('_pinsReady');
  getId('page-monitor').dataset.autoselectHost = 'solo-1';
  assert.equal(ctx.$('monitorHostId'), null);
  ctx.$('navigateTo("monitor")');
  assert.equal(ctx.__navigated, 'monitor');
  assert.equal(ctx.$('monitorHostId'), 'solo-1');
});

test('entering Monitor with several hosts opens the first pinned host', async () => {
  const { ctx } = sandbox();
  await ctx.$('_pinsReady');
  // No data-autoselect-host (more than one host); one pin is enough to open.
  ctx.$('_pins.set("pin-a", { id: "pin-a", hostname: "web-01", status: "online" })');
  ctx.$('_pins.set("pin-b", { id: "pin-b", hostname: "web-02", status: "online" })');
  ctx.$('navigateTo("monitor")');
  assert.equal(ctx.$('monitorHostId'), 'pin-a');
});

test('entering Monitor with no pin and no autoselect leaves no host open', async () => {
  const { ctx } = sandbox();
  await ctx.$('_pinsReady');
  ctx.$('navigateTo("monitor")');
  assert.equal(ctx.$('monitorHostId'), null);
});
