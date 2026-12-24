// The host drawer's Security section (103.1). Everything here arrives from an
// agent over the wire, so names must be text and the two silences must read
// differently: a host that never reported a posture shows "not reported", and
// a null inside a reported posture shows "unknown" — neither may render as a
// pass or a fail.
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
  set textContent(v) { this._text = String(v ?? ''); this._html = this._text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
  get textContent() { return this._text; }
  set innerHTML(v) { this._html = String(v); }
  get innerHTML() { return this._html; }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  getAttribute(k) { return this.attributes[k] ?? null; }
  removeAttribute(k) { delete this.attributes[k]; }
  appendChild(c) { this.children.push(c); return c; }
  replaceChildren(...c) { this.children = c; }
  addEventListener() {}
  querySelector() { return null; }
  querySelectorAll() { return []; }
  closest() { return null; }
}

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

function render(host) {
  const ctx = sandbox();
  const el = new Elem('div');
  ctx.document.getElementById = (id) => (id === 'detail-security-body' ? el : null);
  vm.runInContext('_renderDetailSecurity', ctx)(host);
  return { el, texts: collect(el).map((n) => n.textContent).join('\n') };
}

const POSTURE = {
  security_posture: {
    av: {
      products: [{ name: 'Microsoft Defender Antivirus', enabled: true }],
      defender: { signature_age_days: 2, signature_updated_at: '2026-12-13T04:00:00+00:00' },
    },
    encryption: {
      volumes: [
        { mount: 'C:', method: 'XTS-AES-256', protected: true },
        { mount: 'D:', method: 'BitLocker', protected: false },
        { mount: '/home', method: 'LUKS', protected: null },
      ],
    },
    local_admins: { group: 'Administrators', members: ['CORP\\svc-backup'], count: 1 },
  },
  security_posture_at: '2026-12-14T06:00:00+00:00',
};

test('a host that never reported shows not reported, never a state', () => {
  const { texts } = render({ hostname: 'x' });
  assert.match(texts, /not reported/);
  assert.doesNotMatch(texts, /protected|on\b|off\b|unknown/i);
});

test('an enabled product shows on with its name and signature age', () => {
  const { texts } = render(POSTURE);
  assert.match(texts, /on/i);
  assert.match(texts, /Microsoft Defender Antivirus/);
  assert.match(texts, /2/);
});

test('a null flag is unknown, not off', () => {
  const { texts } = render({ security_posture: {
    av: { products: [{ name: 'Mystery AV', enabled: null }] } } });
  assert.match(texts, /unknown/i);
  assert.doesNotMatch(texts, /\bon\b/i);
});

test('each volume gets its own line with its own state', () => {
  const { texts } = render(POSTURE);
  assert.match(texts, /C:.*XTS-AES-256.*· protected/s);
  assert.match(texts, /D:.*not protected/s);
  assert.match(texts, /\/home.*LUKS.*unknown/s);
});

test('admin names hide behind a disclosure and count shows', () => {
  const { el, texts } = render(POSTURE);
  const nodes = collect(el);
  assert.ok(nodes.some((n) => n.tagName === 'DETAILS'));
  assert.match(texts, /CORP\\svc-backup/);
  assert.match(texts, /1/);
});

test('an agent-supplied name is text, never an element', () => {
  const payload = '<img src=x onerror=alert(1)>';
  const { el, texts } = render({ security_posture: {
    av: { products: [{ name: payload, enabled: true }] },
    local_admins: { group: 'Administrators', members: [payload], count: 1 } } });
  assert.equal(collect(el).some((n) => n.tagName === 'IMG'), false);
  assert.ok(texts.includes(payload));
});

test('more admins than names shows the real number', () => {
  const { texts } = render({ security_posture: {
    local_admins: { group: 'Administrators', members: ['a', 'b'], count: 80 } } });
  assert.match(texts, /^80$/m);
});

test('opening another host never shows the last one, and a failure says so', async () => {
  const ctx = sandbox();
  const el = new Elem('div');
  ctx.document.getElementById = (id) => (id === 'detail-security-body' ? el : null);
  vm.runInContext('_renderDetailSecurity', ctx)(POSTURE);
  const shown = () => collect(el).map((n) => n.textContent).join('\n');
  const load = vm.runInContext('(id) => { panel.dataset = { hostId: id }; return _loadDetailSecurity(id); }', ctx);
  const pending = load('b');
  assert.doesNotMatch(shown(), /protected|svc-backup/);
  await pending;
  assert.match(shown(), /Could not load/);
  assert.doesNotMatch(shown(), /not reported/);
});

test('switching to a posture-less host clears the previous one', () => {
  const ctx = sandbox();
  const el = new Elem('div');
  ctx.document.getElementById = (id) => (id === 'detail-security-body' ? el : null);
  const renderFn = vm.runInContext('_renderDetailSecurity', ctx);
  renderFn(POSTURE);
  renderFn({});
  const texts = collect(el).map((n) => n.textContent).join('\n');
  assert.match(texts, /not reported/);
  assert.doesNotMatch(texts, /protected|XTS|svc-backup/);
});

/* ── Disk health (102.1) ── */

function disks(storage_health) {
  const ctx = sandbox();
  const el = new Elem('div');
  Object.defineProperty(Elem.prototype, 'lastElementChild', {
    configurable: true, get() { return this.children.at(-1); } });
  ctx.document.getElementById = (id) => (id === 'detail-storage-body' ? el : null);
  vm.runInContext('_renderDetailStorage', ctx)({ storage_health });
  return el.children.map((row) => [...row.children.map((c) => c.textContent), row.children[1].style.color || '']);
}

const DISK = { device: '/dev/sda', model: '', passed: true, reallocated: 0, pending: 0, uncorrectable: 0, temperature: null };

test('each disk and array says how it is, and unknown is not healthy', () => {
  assert.deepEqual(disks({
    devices: [
      { ...DISK, model: '<b>WD', temperature: 38 },
      { ...DISK, pending: 3 },
      { ...DISK, passed: false, reallocated: 1 },
      { ...DISK, passed: null, reallocated: null, pending: null, uncorrectable: null },
    ],
    arrays: ['active', 'recovering', 'degraded', 'inactive'].map((state) => ({ name: 'md0', level: 'raid1', state })),
  }), [
    ['/dev/sda (<b>WD): ', 'healthy · 38 °C', 'var(--mint-ink)'],
    ['/dev/sda: ', '3 sectors unreadable', 'var(--lemon-ink)'],
    ['/dev/sda: ', 'failing, 1 sector replaced', 'var(--rose-ink)'],
    ['/dev/sda: ', 'unknown', ''],
    ['md0 (raid1): ', 'running', 'var(--mint-ink)'],
    ['md0 (raid1): ', 'rebuilding', 'var(--lemon-ink)'],
    ['md0 (raid1): ', 'degraded', 'var(--rose-ink)'],
    ['md0 (raid1): ', 'not running', 'var(--lemon-ink)'],
  ]);
});

test('why there is no disk to show', () => {
  const none = { devices: [], arrays: [] };
  assert.deepEqual(disks(null).map((row) => row[1]), ['not reported']);
  assert.deepEqual(disks(none).map((row) => row[1]), ['none found']);
  assert.match(disks({ ...none, smartctl_missing: true })[0][1], /install smartmontools/);
  assert.match(disks({ ...none, scan_failed: true })[0][1], /failed/);
});
