// The drawer's Wake control: it appears exactly when the host is offline, and
// asking to wake it posts to the wake endpoint and reports what came back.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const JS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'static', 'js');

function jsonw(body, ok = true, status = 200) {
  return { ok, status, json: async () => body };
}

class StubEl {
  constructor(tag) {
    this.tagName = String(tag || 'div').toUpperCase();
    this.children = [];
    this.dataset = {};
    this.style = {};
    this.attributes = {};
    this.hidden = false;
    this.disabled = false;
    this.value = '';
    this._text = '';
    this._html = '';
    this.classList = { _set: new Set(), add(c) { this._set.add(c); }, remove(c) { this._set.delete(c); },
      toggle(c, on) { (on ?? !this._set.has(c)) ? this._set.add(c) : this._set.delete(c); },
      contains(c) { return this._set.has(c); } };
  }
  set textContent(v) { this._text = String(v ?? ''); }
  get textContent() { return this._text; }
  set innerHTML(v) { this._html = String(v); }
  get innerHTML() { return this._html; }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  getAttribute(k) { return this.attributes[k] ?? null; }
  removeAttribute(k) { delete this.attributes[k]; }
  appendChild(c) { this.children.push(c); return c; }
  replaceChildren() { this.children.length = 0; }
  remove() {}
  addEventListener() {}
  querySelector() { return null; }
  querySelectorAll() { return []; }
  closest() { return null; }
}

// vigil-host-cards.js touches the drawer elements at load; the pin bar renders
// as it loads. Keep a live element map so the actions block can be inspected.
function drawer() {
  const elements = new Map();
  const pinBar = new StubEl('div');
  pinBar.querySelectorAll = () => ({ forEach: () => {} });
  elements.set('pin-bar', pinBar);
  const actions = new StubEl('div');
  elements.set('detail-actions', actions);
  elements.set('detail-wake-btn', new StubEl('button'));

  const store = new Map();
  const ctx = {
    console,
    setTimeout, clearTimeout, setInterval, clearInterval,
    URL, URLSearchParams, TextEncoder, TextDecoder, Intl,
    document: {
      documentElement: new StubEl('html'),
      body: new StubEl('body'),
      createElement: (tag) => new StubEl(tag),
      getElementById: (id) => elements.get(id) || null,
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
  ctx.$ = (expr) => vm.runInContext(expr, ctx);
  const toasts = [];
  ctx.showToast = (message, type) => toasts.push([message, type]);
  return { c: ctx, actions, toasts };
}

test('the drawer offers Wake for an offline host', () => {
  const { c, actions } = drawer();
  c.$('_renderDetailActions({id: "h1", hostname: "box", mode: "managed", status: "offline"})');
  assert.match(actions.innerHTML, /id="detail-wake-btn"/);
});

test('a host that is up is not offered Wake', () => {
  const { c, actions } = drawer();
  c.$('_renderDetailActions({id: "h1", hostname: "box", mode: "managed", status: "online"})');
  assert.doesNotMatch(actions.innerHTML, /detail-wake-btn/);
});

function actionsFor(host) {
  const { c, actions } = drawer();
  c.host = { id: 'h1', hostname: 'box', mode: 'managed', status: 'online', ...host };
  c.$('_renderDetailActions(host)');
  return actions.innerHTML;
}

test('a host links to the pages that hold the rest of it, and no button does nothing', () => {
  const html = actionsFor();
  for (const part of ['openConnectMenu', 'openDeployForHost', 'data-a1="monitor" data-a2="h1"',
    'data-a1="containers" data-a2="h1"', 'detail-copy-link', 'detail-rebuild-btn']) assert.ok(html.includes(part), part);
  assert.doesNotMatch(html, /disabled/);
});

test('a monitored host is offered nothing that runs on it', () => {
  assert.doesNotMatch(actionsFor({ mode: 'monitor' }), /openDeployForHost|detail-rebuild-btn/);
});

test('a hostname in the actions is text', () => {
  assert.doesNotMatch(actionsFor({ hostname: '"><img src=x>' }), /<img/);
});

test('asking to wake posts to the wake endpoint and names the peers it went through', async () => {
  const { c, toasts } = drawer();
  const calls = [];
  c.fetch = async (url, opts) => {
    if (opts?.method === 'POST') calls.push([url, opts.method]);   // not the page's own reads
    return jsonw({ status: 'sent', reason: null, message: null,
      via: [{ host_id: 'p1', hostname: 'peer1' }, { host_id: 'p2', hostname: 'peer2' }],
      watch_minutes: 10 });
  };
  await c.$('wakeHost("h1")');
  assert.deepEqual(calls, [['/api/v1/hosts/h1/wake/', 'POST']]);
  assert.match(toasts[toasts.length - 1][0], /peer1, peer2/);
  assert.equal(toasts[toasts.length - 1][1], 'success');
});

test('a host no peer can reach is reported with the server message, not silence', async () => {
  const { c, toasts } = drawer();
  c.fetch = async () => jsonw({ status: 'no_peer', reason: 'no_wol_agent',
    message: 'No online agent advertises wol_sender — a peer needs agent 2027.1 to send the packet.',
    via: [], watch_minutes: null });
  await c.$('wakeHost("h1")');
  assert.equal(toasts[toasts.length - 1][1], 'error');
  assert.match(toasts[toasts.length - 1][0], /advertises wol_sender/);
});

test('the Wake button is disabled while the request is in flight', async () => {
  const { c, toasts } = drawer();
  const btn = c.document.getElementById('detail-wake-btn');
  let resolveResp;
  c.fetch = () => new Promise((resolve) => { resolveResp = resolve; });
  const pending = c.$('wakeHost("h1")');
  assert.equal(btn.disabled, true);
  resolveResp(jsonw({ status: 'sent', via: [{ host_id: 'p1', hostname: 'peer1' }], watch_minutes: 10 }));
  await pending;
  assert.equal(btn.disabled, false);
  assert.equal(toasts.length, 1);
});
