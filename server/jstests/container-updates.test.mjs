// The Containers page's auto-update surfaces: the policy badge on a row, the
// "needs agent 2027.1" warning when the host cannot run the action, and the
// Updates tab's history. Data arrives as JSON, so the shapes below are the
// wire shapes of /hosts/{id}/containers/ and /stacks/update-runs/?host=.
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
    this.attributes = {};
    this.className = '';
    this.hidden = false;
    this._text = '';
    this._html = '';
    this.children = [];
    this.dataset = {};
    this.style = {};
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
  appendChild(c) { this.children.push(c); return c; }
  append(...nodes) { this.children.push(...nodes); }
  insertBefore(c) { this.children.push(c); return c; }
  get deepHtml() { return this._html + this.children.map((c) => c.deepHtml).join(''); }
  addEventListener() {}
  querySelector() { return null; }
  querySelectorAll() { return []; }
  closest() { return null; }
}

function page(urlMap) {
  const store = new Map();
  const byId = (id) => {
    if (!store.has(id)) store.set(id, new Elem('div'));
    return store.get(id);
  };
  const ctx = {
    console,
    setTimeout, clearTimeout,
    URL, URLSearchParams,
    document: {
      documentElement: new Elem('html'),
      body: new Elem('body'),
      createElement: (tag) => new Elem(tag),
      getElementById: byId,
      querySelector: () => null,
      querySelectorAll: () => [],
      addEventListener: () => {},
      cookie: '',
      readyState: 'complete',
    },
    sessionStorage: { getItem: () => null, setItem: () => {} },
    fetch: async (url) => ({
      ok: urlMap[url] !== undefined,
      json: async () => urlMap[url],
    }),
    t: (s) => s,
    tn: (one, many, n) => `${n} ${n === 1 ? one : many}`,
    escHtml: (x) => String(x ?? ''),
    escAttr: (x) => String(x ?? ''),
    formatBytes: (n) => `${n}B`,
    delegateClick: () => {},
    showLoadFailure: () => {},
    loadingHtml: () => 'loading',
    pollingInterval: () => 0, apiJson: async () => ({}), showToast: () => {},
    navigateTo: () => {}, window: { addEventListener() {} },
  };
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(JS_DIR, 'vigil-containers.js'), 'utf8'), ctx);
  vm.runInContext(fs.readFileSync(path.join(JS_DIR, 'vigil-container-resources.js'), 'utf8'), ctx);
  return { ctx, byId };
}

const CONTAINERS = [
  { name: 'web', state: 'running', image: 'nginx:latest', stack: 'shop',
    update_policy: { name: 'nightly', mode: 'auto', needs_agent: true } },
  { name: 'db', state: 'running', image: 'postgres:17', stack: 'shop' },
];
const RUNS = { runs: [
  { id: 'r1', policy: 'nightly', policy_id: 'p1', host: 'h1', container: 'web',
    state: 'rolled_back', old_image_digest: 'sha256:aaaaaaaaaaaa0000', new_image_digest: '',
    log: 'pulled nginx:latest\nhealthcheck never passed',
    started_at: '2026-12-15T02:10:00Z', finished_at: '2026-12-15T02:18:00Z' },
] };

function loadHost() {
  const { ctx, byId } = page({
    '/api/v1/hosts/h1/containers/': CONTAINERS,
    '/api/v1/hosts/h1/stacks/': [],
    '/api/v1/stacks/update-runs/?host=h1': RUNS,
  });
  vm.runInContext("containersHostId = 'h1'; ctrState.raw = null; ctrState.q = ''; "
    + 'renderDockerContainers("h1")', ctx);
  return { ctx, byId };
}

test('a covered container wears its policy badge and the needs-agent words', async () => {
  const { ctx, byId } = loadHost();
  // renderDockerContainers is async; pump until the host's rows land.
  for (let i = 0; i < 50 && !byId('docker-stacks').deepHtml.includes('web'); i++) {
    await new Promise((r) => setTimeout(r, 1));
  }
  const html = byId('docker-stacks').deepHtml;
  assert.ok(html.includes('nightly'), 'policy name on the badge');
  assert.ok(html.includes('needs agent 2027.1'), 'old-agent hosts say so');
  assert.ok(html.includes('auto-update policy'), 'the banner warns the sweep cannot run');
  assert.ok(!html.split('ctr-name').find((s) => s.startsWith('>db'))?.includes('nightly'),
    'an uncovered container shows no badge');
});

test('the Updates tab lists runs with digests, state and the last log line', async () => {
  const { ctx, byId } = loadHost();
  for (let i = 0; i < 50 && !byId('ctr-updates').innerHTML.includes('web'); i++) {
    await new Promise((r) => setTimeout(r, 1));
  }
  const html = byId('ctr-updates').innerHTML;
  assert.ok(html.includes('rolled back'), 'state word, not the raw enum');
  assert.ok(html.includes('aaaaaaaaaaaa'), 'old digest, shortened');
  assert.ok(html.includes('healthcheck never passed'), 'last log line');
  assert.equal(byId('ctr-n-updates').textContent, '1');
});

test('the filter narrows history without refetching', async () => {
  const { ctx, byId } = loadHost();
  for (let i = 0; i < 50 && !byId('ctr-updates').innerHTML.includes('web'); i++) {
    await new Promise((r) => setTimeout(r, 1));
  }
  vm.runInContext("ctrState.q = 'nope'; _renderUpdateHistory();", ctx);
  assert.ok(byId('ctr-updates').innerHTML.includes('No updates match this filter.'));
  vm.runInContext("ctrState.q = 'web'; _renderUpdateHistory();", ctx);
  assert.ok(byId('ctr-updates').innerHTML.includes('rolled back'));
});
