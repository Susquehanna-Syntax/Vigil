// The drawer's Lifecycle card: what it shows of the inventory's serial, and
// what it sends when a box is emptied or a save is refused.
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

const RECORDED = {
  host: 'h3',
  serial: 'SN-4471',
  state: 'deployed',
  purchase_date: '2023-04-02',
  warranty_end: '2027-04-02',
  warranty_provider: 'dell',
  assigned_user: 'robin',
  notes: 'Lease ends with the rack.',
  warranty_checked_at: null,
  warranty_status: '',
  updated_at: '2026-12-01T09:00:00Z',
};

const ELEMENT_IDS = {
  state: 'detail-lifecycle-state',
  purchase_date: 'detail-lifecycle-purchase',
  warranty_end: 'detail-lifecycle-warranty',
  warranty_provider: 'detail-lifecycle-provider',
  assigned_user: 'detail-lifecycle-owner',
  notes: 'detail-lifecycle-notes',
};

function drawer(lifecycle = RECORDED) {
  const elements = new Map();
  const el = (tag, type = '') => {
    const e = new StubElement(tag);
    e.type = type;
    return e;
  };
  const serial = el('div');
  elements.set('detail-lifecycle-serial', serial);
  // base.html ships the field block hidden; it opens when the record arrives.
  const fields = el('div');
  fields.hidden = true;
  elements.set('detail-lifecycle-fields', fields);
  const save = el('button');
  elements.set('detail-lifecycle-save', save);
  elements.set('detail-lifecycle-updated', el('span'));
  elements.set('pin-bar', Object.assign(el('div'), {
    querySelectorAll: () => ({ forEach: () => {} }),
  }));
  for (const [key, id] of Object.entries(ELEMENT_IDS)) {
    const tag = key === 'state' || key === 'warranty_provider' ? 'select'
      : key === 'notes' ? 'textarea' : 'input';
    const type = key.endsWith('_date') || key === 'warranty_end' ? 'date' : tag === 'input' ? 'text' : '';
    elements.set(id, el(tag, type));
  }

  const documentElement = new StubElement('html');
  const byId = (id) => elements.get(id) || null;
  const store = new Map();
  const ctx = {
    console,
    setTimeout, clearTimeout, setInterval, clearInterval,
    URL, URLSearchParams, TextEncoder, TextDecoder, Intl,
    document: {
      documentElement,
      body: new StubElement('body'),
      createElement: (tag) => new StubElement(tag),
      getElementById: byId,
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
  ctx.fetch = async (url, opts) => {
    if (url === '/api/v1/hosts/h3/lifecycle/') return jsonw(lifecycle);
    throw new Error(`unexpected ${url}`);
  };
  const toasts = [];
  ctx.showToast = (message, type) => toasts.push([message, type]);
  const value = (key) => elements.get(ELEMENT_IDS[key]).value;
  return { c: ctx, elements, serial, save, toasts, value };
}

class StubElement {
  constructor(tag) {
    this.tagName = String(tag || 'div').toUpperCase();
    this.children = [];
    this.dataset = {};
    this.style = {};
    this.attributes = {};
    this.hidden = false;
    this.disabled = false;
    this.value = '';
    this.type = '';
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
  insertBefore(c) { this.children.unshift(c); return c; }
  remove() {}
  addEventListener() {}
  querySelector() { return null; }
  querySelectorAll() { return []; }
  closest() { return null; }
}

test('the card names the serial as the inventory\'s, and says when there is none', async () => {
  const { c, serial } = drawer();
  await c.$('_loadDetailLifecycle("h3")');
  assert.match(serial.innerHTML, /Serial \(from inventory\)/);
  assert.match(serial.innerHTML, /SN-4471/);

  const bare = drawer({ ...RECORDED, serial: '' });
  await bare.c.$('_loadDetailLifecycle("h3")');
  assert.equal(bare.serial.textContent, 'no serial in inventory');
});

test('the fields hold what the endpoint said, and the card opens for editing', async () => {
  const { c, elements, save } = drawer();
  await c.$('_loadDetailLifecycle("h3")');
  assert.equal(c.$('_lifecycleField("detail-lifecycle-state").value'), 'deployed');
  assert.equal(c.$('_lifecycleField("detail-lifecycle-purchase").value'), '2023-04-02');
  assert.equal(c.$('_lifecycleField("detail-lifecycle-warranty").value'), '2027-04-02');
  assert.equal(c.$('_lifecycleField("detail-lifecycle-owner").value'), 'robin');
  assert.equal(c.$('_lifecycleField("detail-lifecycle-notes").value'), 'Lease ends with the rack.');
  assert.equal(elements.get('detail-lifecycle-fields').hidden, false);
  assert.equal(save.disabled, false);
});

test('a record that will not load leaves the card closed, with the reason on the serial line', async () => {
  const { c, serial, elements, save } = drawer();
  c.fetch = async () => jsonw({ error: 'No such host.' }, false, 404);
  await c.$('_loadDetailLifecycle("h3")');
  assert.equal(serial.textContent, 'Could not load the lifecycle record');
  assert.equal(elements.get('detail-lifecycle-fields').hidden, true);
  assert.equal(save.disabled, true);
});

test('an emptied date box is sent as null, not as an empty date', async () => {
  const { c, elements, value } = drawer();
  await c.$('_loadDetailLifecycle("h3")');

  let sent = null;
  c.fetch = async (url, opts) => {
    assert.equal(url, '/api/v1/hosts/h3/lifecycle/');
    assert.equal(opts.method, 'PUT');
    sent = JSON.parse(opts.body);
    return jsonw({ ...RECORDED, ...sent, serial: RECORDED.serial });
  };
  elements.get('detail-lifecycle-warranty').value = '';
  elements.get('detail-lifecycle-owner').value = 'dana';
  await c.$('saveDetailLifecycle()');
  assert.equal(sent.warranty_end, null);
  assert.equal(sent.assigned_user, 'dana');
  assert.equal(value('warranty_end'), '');
  assert.equal(value('assigned_user'), 'dana');
});

test('a refused save keeps what was typed, so it can be put right', async () => {
  const { c, value, toasts, save } = drawer();
  await c.$('_loadDetailLifecycle("h3")');

  c.fetch = async () => jsonw({ error: 'Not a date.' }, false, 400);
  c.$('_lifecycleField("detail-lifecycle-notes").value = "Three paragraphs."');
  await c.$('saveDetailLifecycle()');
  assert.equal(value('notes'), 'Three paragraphs.');
  assert.equal(save.disabled, false);
  assert.deepEqual(toasts[toasts.length - 1], ['Could not save: Not a date.', 'error']);
});

test('a save that answers after the drawer moved on leaves the new host alone', async () => {
  const { c, value, save } = drawer();
  await c.$('_loadDetailLifecycle("h3")');

  let answer;
  c.fetch = () => new Promise((resolve) => { answer = resolve; });
  const saving = c.$('saveDetailLifecycle()');
  c.fetch = async () => jsonw({ ...RECORDED, host: 'h4', assigned_user: 'the other owner' });
  await c.$('_loadDetailLifecycle("h4")');
  answer(jsonw(RECORDED));
  await saving;
  assert.equal(value('assigned_user'), 'the other owner');
  assert.equal(c.$('_detailLifecycleState.hostId'), 'h4');
  assert.equal(save.disabled, false);
});
