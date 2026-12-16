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
  remove() {}
  addEventListener() {}
  querySelector() { return null; }
  querySelectorAll() { return []; }
  closest() { return null; }
}

// vigil-host-cards.js renders its pinned-hosts bar while it loads, so the stub
// document has to answer for that render too; the element a test cares about is
// installed afterwards. `ids` is for the tests whose subject captures elements
// while the scripts load (the drawer's panel) or looks the same element up
// twice (a modal's inputs) — every id in it resolves to a stable element.
function sandbox(ids) {
  const store = new Map();
  const byId = ids || new Map();
  const lookup = (id) => {
    if (byId.has(id)) return byId.get(id);
    if (ids) { const made = new Elem('div'); byId.set(id, made); return made; }
    return new Elem('div');
  };
  const ctx = {
    console,
    setTimeout, clearTimeout, setInterval, clearInterval,
    URL, URLSearchParams, TextEncoder, TextDecoder, Intl,
    document: {
      documentElement: new Elem('html'),
      body: new Elem('body'),
      createElement: (tag) => new Elem(tag),
      getElementById: (id) => (ids ? lookup(id) : new Elem('div')),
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

/* ── lock.1c: the drawer's lost-device controls ─────────────────────────── */

function deviceSandbox() {
  const ctx = sandbox();
  const device = new Elem('div');
  const section = new Elem('div');
  ctx.document.getElementById = (id) => (
    id === 'detail-lost-device' ? device
      : id === 'detail-lost-device-section' ? section : new Elem('div'));
  ctx.VIGIL_CONFIG = { username: 'op' };
  return { ctx, device, section };
}

function capableHost(overrides) {
  return Object.assign({
    id: 'h1', hostname: 'lap1', mode: 'managed', os: 'Windows 11 Pro',
    agent_features: ['device_lock', 'device_wipe_windows'],
    agent_allow_device_lock: true, agent_allow_device_wipe: true,
    lost_device_permissions: { drive: true, wipe: true, approve: false },
  }, overrides);
}

function buttons(el) {
  return collect(el).filter((n) => n.tagName === 'BUTTON');
}

function hasButton(el, kind) {
  return buttons(el).some((b) => String(b.className).includes('detail-lost-btn--' + kind));
}

function texts(el) {
  return collect(el).map((n) => n.textContent).join(' ');
}

test('a capable unlocked host offers Lock (and wipe on Windows), not Unlock', () => {
  const { ctx, device, section } = deviceSandbox();
  const render = vm.runInContext('_renderDetailLostDevice', ctx);
  render({ locked: false, wipe_pending: false }, capableHost());
  assert.equal(section.hidden, false);
  assert.ok(hasButton(device, 'lock'));
  assert.equal(hasButton(device, 'unlock'), false);
  assert.ok(hasButton(device, 'wipe'));
});

test('a locked host offers Unlock, not Lock', () => {
  const { ctx, device } = deviceSandbox();
  const render = vm.runInContext('_renderDetailLostMode', ctx);
  const renderDevice = vm.runInContext('_renderDetailLostDevice', ctx);
  const lost = { locked: true, locked_at: new Date().toISOString(), skipped_users: [] };
  render(lost);
  renderDevice(lost, capableHost());
  assert.ok(hasButton(device, 'unlock'));
  assert.equal(hasButton(device, 'lock'), false);
});

test('an agent without device_lock gets the needs-agent sentence and no buttons', () => {
  const { ctx, device, section } = deviceSandbox();
  const render = vm.runInContext('_renderDetailLostDevice', ctx);
  render({ locked: false, wipe_pending: false }, capableHost({ agent_features: [] }));
  assert.equal(section.hidden, false);
  assert.match(texts(device), /needs agent 2027\.1/);
  assert.equal(buttons(device).length, 0);
});

test('a host without the opt-in names allow_device_lock in agent.yml and no button', () => {
  const { ctx, device } = deviceSandbox();
  const render = vm.runInContext('_renderDetailLostDevice', ctx);
  render({ locked: false, wipe_pending: false }, capableHost({ agent_allow_device_lock: false }));
  assert.match(texts(device), /allow_device_lock/);
  assert.match(texts(device), /agent\.yml/);
  assert.equal(buttons(device).length, 0);
});

test('a monitor-mode host cannot drive its agent, so the section hides', () => {
  const { ctx, device, section } = deviceSandbox();
  const render = vm.runInContext('_renderDetailLostDevice', ctx);
  render({ locked: false, wipe_pending: false }, capableHost({ mode: 'monitor' }));
  assert.equal(section.hidden, true);
  assert.equal(buttons(device).length, 0);
});

test('the wipe button never renders for a non-Windows host, which gets the plain sentence', () => {
  const { ctx, device } = deviceSandbox();
  const render = vm.runInContext('_renderDetailLostDevice', ctx);
  render({ locked: false, wipe_pending: false }, capableHost({ os: 'Ubuntu 24.04 LTS' }));
  assert.equal(hasButton(device, 'wipe'), false);
  assert.ok(hasButton(device, 'lock'));
  assert.match(texts(device), /Remote wipe needs Windows\. macOS and Linux devices can be locked, not wiped\./);
  render({ locked: false, wipe_pending: false }, capableHost({ agent_allow_device_wipe: false }));
  assert.equal(hasButton(device, 'wipe'), false);
  assert.match(texts(device), /allow_device_wipe/);
});

test('opening a different host clears the previous host\'s controls', () => {
  const { ctx, device, section } = deviceSandbox();
  const render = vm.runInContext('_renderDetailLostDevice', ctx);
  render({ locked: false, wipe_pending: false }, capableHost());
  assert.ok(hasButton(device, 'lock'));
  render(null, null);
  assert.equal(section.hidden, true);
  assert.equal(device.children.length, 0);
});

function bannerWith(lost, me, perms = { drive: true, wipe: true, approve: true }) {
  const ctx = sandbox();
  const el = new Elem('div');
  ctx.document.getElementById = (id) => (id === 'detail-lost-mode' ? el : null);
  ctx.VIGIL_CONFIG = { username: me };
  vm.runInContext('_renderDetailLostMode', ctx)(lost, perms);
  return { ctx, el };
}

test('a user the server will not let approve sees no Approve button', () => {
  const { el } = bannerWith({
    locked: false, wipe_pending: true,
    wipe_request: { id: 7, requester: 'alice', expires_at: new Date().toISOString() },
  }, 'viewer-vic', { drive: false, wipe: false, approve: false });
  assert.equal(hasButton(el, 'approve'), false);
  assert.match(texts(el), /alice/);
});

test('a user who may not drive the agent gets no lost-device section', () => {
  const { ctx, device, section } = deviceSandbox();
  vm.runInContext('_renderDetailLostDevice', ctx)(
    { locked: false, wipe_pending: false },
    capableHost({ lost_device_permissions: { drive: false, wipe: false, approve: false } }));
  assert.equal(section.hidden, true);
  assert.equal(buttons(device).length, 0);
});

test('an operator may lock but is not offered a wipe', () => {
  const { ctx, device } = deviceSandbox();
  vm.runInContext('_renderDetailLostDevice', ctx)(
    { locked: false, wipe_pending: false },
    capableHost({ lost_device_permissions: { drive: true, wipe: false, approve: false } }));
  assert.ok(hasButton(device, 'lock'));
  assert.equal(hasButton(device, 'wipe'), false);
});

test('a pending wipe hides the request-wipe button', () => {
  const { ctx, device } = deviceSandbox();
  vm.runInContext('_renderDetailLostDevice', ctx)(
    { locked: false, wipe_pending: true }, capableHost());
  assert.ok(hasButton(device, 'lock'));
  assert.equal(hasButton(device, 'wipe'), false);
});

test('a pending wipe names the requester and expiry and offers Approve to others', () => {
  const { el } = bannerWith({
    locked: false, wipe_pending: true,
    wipe_request: { id: 7, requester: 'alice', expires_at: new Date().toISOString() },
  }, 'bob');
  assert.ok(hasButton(el, 'approve'));
  assert.match(texts(el), /alice/);
  assert.match(texts(el), /second admin/);
});

test('wipe-requester text is never markup', () => {
  const payload = '<img src=x onerror=alert(1)>';
  const { el } = bannerWith({
    locked: false, wipe_pending: true,
    wipe_request: { id: 7, requester: payload, expires_at: new Date().toISOString() },
  }, 'bob');
  assert.equal(collect(el).some((n) => n.tagName === 'IMG'), false);
  assert.ok(collect(el).some((n) => n.textContent.includes(payload)));
});

test('the admin who asked sees waiting-for-another-admin and no Approve button', () => {
  const { el } = bannerWith({
    locked: false, wipe_pending: true,
    wipe_request: { id: 7, requester: 'alice', expires_at: new Date().toISOString() },
  }, 'alice');
  assert.equal(hasButton(el, 'approve'), false);
  assert.match(texts(el), /waiting for another admin/i);
});

/* ── the actions behind the buttons ──────────────────────────────────────── */

function flowSandbox(response) {
  const ids = new Map();
  const panel = new Elem('div');
  panel.dataset = { hostId: 'h9', hostname: 'lap9' };
  ids.set('detail-panel', panel);
  ids.set('detail-lost-mode', new Elem('div'));
  const ctx = sandbox(ids);
  ctx.VIGIL_CONFIG = { username: 'op' };
  ctx._csrfToken = () => 'tok';
  const toasts = [];
  const calls = [];
  ctx.showToast = (m, kind) => { toasts.push([String(m), kind]); };
  const prompts = [];
  ctx.totpPrompt = async (reason) => { prompts.push(String(reason)); return '123456'; };
  ctx.fetch = async (url, opts) => {
    // The page also reads the host list on load; only the actions are under test.
    if (opts && String(opts.method) === 'POST') {
      calls.push({ url, opts });
      return response(url, opts);
    }
    return { ok: true, status: 200, json: async () => ({}) };
  };
  return { ctx, ids, toasts, calls, prompts };
}

const settle = () => new Promise((r) => setTimeout(r, 10));

test('a failed action shows the server\'s error text', async () => {
  const { ctx, toasts, calls } = flowSandbox(() => ({
    status: 400, ok: false,
    json: async () => ({ error: 'needs agent 2027.1 — this host\'s agent does not advertise device_lock' }),
  }));
  await vm.runInContext('lostDeviceUnlock()', ctx);
  assert.match(calls[0].url, /\/api\/v1\/hosts\/h9\/unlock\/$/);
  assert.equal(JSON.parse(calls[0].opts.body).totp, '123456');
  assert.ok(toasts.some(([m, k]) => k === 'error' && m.includes('needs agent 2027.1')));
});

test('a 409 from lock says a task is already queued', async () => {
  const { ctx, toasts } = flowSandbox(() => ({
    status: 409, ok: false, json: async () => ({ status: 'already_queued', task_id: 't1' }),
  }));
  await vm.runInContext('lostDeviceUnlock()', ctx);
  assert.ok(toasts.some(([m]) => /already queued/i.test(m)));
  assert.equal(toasts.some(([, k]) => k === 'error'), false);
});

test('a second admin approves the pending wipe with a code over the approval id', async () => {
  const { ctx, calls, toasts } = flowSandbox(() => ({
    status: 201, ok: true, json: async () => ({ status: 'queued', task_id: 't2' }),
  }));
  await vm.runInContext('lostDeviceWipeApprove(7)', ctx);
  assert.match(calls[0].url, /\/api\/v1\/hosts\/h9\/wipe\/approve\/7\/$/);
  assert.equal(JSON.parse(calls[0].opts.body).totp, '123456');
  assert.ok(toasts.some(([, k]) => k === 'success'));
});

test('the lock modal posts the typed message with the code', async () => {
  const { ctx, ids, toasts, calls, prompts } = flowSandbox(() => ({
    status: 201, ok: true, json: async () => ({ status: 'queued', task_id: 't3' }),
  }));
  vm.runInContext('openLostLockModal()', ctx);
  ids.get('lost-lock-message').value = 'Call +1 555 0100 — this laptop is lost.';
  ids.get('lost-lock-go').onclick();
  await settle();
  assert.equal(prompts.length, 1);
  assert.match(calls[0].url, /\/api\/v1\/hosts\/h9\/lock\/$/);
  const body = JSON.parse(calls[0].opts.body);
  assert.equal(body.message, 'Call +1 555 0100 — this laptop is lost.');
  assert.equal(body.totp, '123456');
  assert.ok(toasts.some(([, k]) => k === 'success'));
});

test('cancelling the code prompt sends nothing', async () => {
  const { ctx, ids, calls } = flowSandbox(() => ({
    status: 201, ok: true, json: async () => ({}),
  }));
  ctx.totpPrompt = async () => null;
  vm.runInContext('openLostLockModal()', ctx);
  ids.get('lost-lock-message').value = 'Call +1 555 0100 — this laptop is lost.';
  ids.get('lost-lock-go').onclick();
  await settle();
  assert.equal(calls.length, 0);
});

test('the lock modal refuses to post without a message', async () => {
  const { ctx, ids, toasts, calls, prompts } = flowSandbox(() => ({
    status: 201, ok: true, json: async () => ({}),
  }));
  vm.runInContext('openLostLockModal()', ctx);
  ids.get('lost-lock-go').onclick();
  await settle();
  assert.equal(calls.length, 0);
  assert.equal(prompts.length, 0);
  assert.ok(toasts.some(([, k]) => k === 'error'));
});

test('the wipe modal refuses a mistyped hostname before any request goes out', async () => {
  const { ctx, ids, toasts, calls, prompts } = flowSandbox(() => ({
    status: 201, ok: true, json: async () => ({ status: 'pending_approval' }),
  }));
  vm.runInContext('openLostWipeModal()', ctx);
  ids.get('lost-wipe-hostname').value = 'lap10';
  ids.get('lost-wipe-go').onclick();
  await settle();
  assert.equal(calls.length, 0);
  assert.equal(prompts.length, 0);
  assert.ok(toasts.some(([m, k]) => k === 'error' && /hostname/i.test(m)));
  ids.get('lost-wipe-hostname').value = 'lap9';
  ids.get('lost-wipe-go').onclick();
  await settle();
  assert.match(calls[0].url, /\/api\/v1\/hosts\/h9\/wipe\/request\/$/);
  const body = JSON.parse(calls[0].opts.body);
  assert.equal(body.confirm_hostname, 'lap9');
  assert.equal(body.totp, '123456');
});
