// The alert-rules pane's pure rendering: what a rule row says about which
// hosts a rule applies to (issue #96 scope), the rule editor's Exceptions
// section, and that rule text is escaped.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const w = load('vigil-utils.js', 'vigil-alerts.js');

const json = (body, ok = true, status = 200) => ({ ok, status, json: async () => body });
const RULE = {
  id: 'r1', name: 'Disk nearly full', category: 'disk', metric: 'disk_used',
  operator: 'gt', threshold: 90, severity: 'critical', duration_seconds: 0, enabled: true,
  target_tags: [], target_hosts: [], target_site_id: null,
};
const DRAFT = { name: 'Disk nearly full', category: 'disk', metric: 'disk_used', operator: 'gt', threshold: 90, severity: 'critical' };
const HOST_ROW = { id: 'o1', rule: 'r1', host: 'h1', hostname: 'web-1', tag: null, threshold: 98, duration_seconds: null, enabled: null };
const TAG_ROW = { id: 'o2', rule: 'r1', host: null, hostname: null, tag: 'db', threshold: null, duration_seconds: 300, enabled: false };

test('a rule with no scope covers every host', () => {
  assert.equal(w._ruleCovers({ target_tags: [], target_hosts: [], target_site_id: null }), 'Every host');
  assert.equal(w._ruleCovers({}), 'Every host');
});

test('tag, site and host scope each read out, and combine', () => {
  assert.equal(w._ruleCovers({ target_tags: ['db', 'edge'], target_hosts: [], target_site_id: null }),
    'tags: db, edge');
  assert.equal(w._ruleCovers({ target_tags: [], target_hosts: ['a', 'b'], target_site_id: 's1' }),
    'one site, 2 hosts');
  assert.equal(w._ruleCovers({ target_tags: ['db'], target_hosts: ['a'], target_site_id: null }),
    '1 host, tags: db');
});

test('a rule row names the condition and escapes the rule text', () => {
  const html = w._ruleRowHtml({
    id: 'r1', name: '<b>&co', metric: 'disk_used', operator: 'gt', threshold: 90,
    severity: 'critical', duration_seconds: 0, enabled: true,
    target_tags: [], target_hosts: [], target_site_id: null,
  });
  assert.ok(html.includes('&lt;b&gt;&amp;co'), 'rule name is escaped');
  assert.ok(html.includes('disk_used gt 90'), 'condition reads out');
  assert.ok(html.includes('data-act="editAlertRule" data-a1="r1"'), 'edit is wired through the CSP-safe dispatcher');
  assert.ok(!html.includes('<script'), 'no raw markup from rule data');
});

/* ── Exceptions (issue #96 phase 3): rows and payloads are pure, so they are
   asserted here; the wiring around them runs against the stub modal below. ── */

test('an exception row names its target and what it changes', () => {
  const host = w._exceptionRowHtml(HOST_ROW);
  assert.ok(host.includes('web-1'), 'the host is named');
  assert.ok(host.includes('threshold 98'), 'what differs reads out');
  assert.equal(host.includes('sustained for'), false, 'a null duration is not shown');
  assert.equal(host.includes('no alerts'), false, 'a null enabled is not shown');
  const tag = w._exceptionRowHtml(TAG_ROW);
  assert.ok(tag.includes('Tag: db'), 'a tag row says Tag:');
  assert.ok(tag.includes('sustained for 300 s'));
  assert.ok(w._exceptionRowHtml({ ...HOST_ROW, threshold: null, enabled: true }).includes('alerts on'));
  assert.ok(tag.includes('no alerts'));
  assert.ok(tag.includes('data-act="removeRuleException" data-a1="r1" data-a2="o2"'),
    'remove is wired through the CSP-safe dispatcher');
});

test('an exception row shows a hostname containing <b> as text', () => {
  const html = w._exceptionRowHtml({ ...HOST_ROW, hostname: '<b>big</b>' });
  assert.ok(html.includes('&lt;b&gt;big&lt;/b&gt;'));
  assert.equal(html.includes('<b>big'), false);
});

const fields = (over) => ({ kind: 'host', host: 'h1', tag: '', threshold: '', duration: '', neverAlert: false, ...over });

test('the add row posts only the filled fields', () => {
  assert.deepEqual({ ...w._exceptionAddBody(fields({ threshold: '98' })) }, { host: 'h1', threshold: 98 });
  assert.deepEqual({ ...w._exceptionAddBody(fields({ duration: '300', neverAlert: true })) },
    { host: 'h1', duration_seconds: 300, enabled: false });
  assert.deepEqual({ ...w._exceptionAddBody(fields({ kind: 'tag', host: '', tag: '  db ', threshold: '97.5' })) },
    { tag: 'db', threshold: 97.5 });
});

test('"Never alert" posts enabled false', () => {
  assert.deepEqual({ ...w._exceptionAddBody(fields({ neverAlert: true })) }, { host: 'h1', enabled: false });
});

test('add needs a target and at least one value', () => {
  assert.equal(w._exceptionAddBody(fields({})), null, 'a target alone is not an exception');
  assert.equal(w._exceptionAddBody(fields({ host: '', threshold: '98' })), null, 'a value with no target');
  assert.equal(w._exceptionAddBody(fields({ kind: 'tag', host: '', tag: '   ' })), null, 'a blank tag');
});

/* ── The editor's wiring, on a stub modal: mountModal is replaced with one
   whose querySelector memoizes one element per selector, so a test can read
   the body markup, fill the fields and press the buttons. ── */

function formFlow(rows = []) {
  const c = load('vigil-utils.js', 'vigil-alerts.js');
  const els = new Map();
  const elOf = (sel) => {
    if (!els.has(sel)) {
      const e = new c.StubElement('div');
      e.id = sel.replace(/^[#.]/, '');
      els.set(sel, e);
    }
    return els.get(sel);
  };
  const body = { html: '' };
  const opened = { n: 0 };
  const toasts = [];
  const calls = [];
  const modal = {
    querySelector: elOf,
    querySelectorAll: () => [],
  };
  c.mountModal = () => ({ modal, open: () => { opened.n += 1; }, close: () => {}, setBody: (html) => { body.html = html; } });
  c.sitePickFill = () => {};
  c.pageDialog = () => {};
  c.showToast = (message, type) => toasts.push([message, type]);
  c.fetch = async (url, opts) => {
    const method = (opts && opts.method) || 'GET';
    calls.push({ url, method, body: opts && opts.body ? JSON.parse(opts.body) : null });
    if (method === 'GET' && url.endsWith('/overrides/')) return json(rows);
    if (method === 'GET') return json([]);
    return json({ ...HOST_ROW, id: 'o9' }, true, 201);
  };
  const settle = async () => { for (let i = 0; i < 50; i++) await new Promise((r) => setTimeout(r, 0)); };
  // `els.get` is the modal's own lookup, so a test reading a field touches
  // the very element the form wired, created on demand or not.
  return { c, els: { get: (sel) => elOf(sel) }, body, opened, toasts, calls, settle };
}

test('the Exceptions section opens with a saved rule, not a new one or a draft', async () => {
  const f = formFlow([HOST_ROW, TAG_ROW]);
  await f.c.openRuleForm(RULE);
  assert.ok(f.body.html.includes('Exceptions'), 'the section is titled');
  assert.ok(f.body.html.includes('id="arf-exception-list"'));
  assert.ok(f.body.html.includes('Never alert'));
  assert.ok(f.body.html.includes('beats a tag'), 'the help line says who wins');
  assert.ok(f.body.html.indexOf('arf-tags') < f.body.html.indexOf('arf-exception-list'), 'below Applies to');
  assert.ok(f.body.html.indexOf('arf-exception-list') < f.body.html.indexOf('arf-save'), 'above the save row');

  const fresh = formFlow();
  await fresh.c.openRuleForm(null);
  assert.equal(fresh.body.html.includes('Exceptions'), false, 'a new rule has nothing to attach to yet');
  const draft = formFlow();
  await draft.c.openRuleForm(DRAFT);
  assert.equal(draft.body.html.includes('Exceptions'), false, 'a draft has no id either');
});

test('opening a saved rule loads its exceptions into the section', async () => {
  const f = formFlow([HOST_ROW, TAG_ROW]);
  const opening = f.c.openRuleForm(RULE);
  assert.match(f.els.get('#arf-exception-list').innerHTML, /class="state-loading"/, 'the shared loading helper is up first');
  await opening;
  await f.settle();
  assert.deepEqual(f.calls.filter((k) => k.url.includes('overrides')).map((k) => [k.method, k.url]),
    [['GET', '/api/v1/alerts/rules/r1/overrides/']]);
  const html = f.els.get('#arf-exception-list').innerHTML;
  assert.ok(html.includes('web-1') && html.includes('threshold 98'), 'the host row lists');
  assert.ok(html.includes('Tag: db') && html.includes('no alerts'), 'and the tag row');
});

test('a failed load leaves the form open and working, with the server\'s text in a toast', async () => {
  const f = formFlow();
  f.c.fetch = async (url, opts) => {
    f.calls.push({ url, method: (opts && opts.method) || 'GET' });
    return json({ error: 'Only admins of this site may change its rules.' }, false, 403);
  };
  // Replaced before the open, so it is this fetch the first load runs on.
  await f.c.openRuleForm(RULE);
  await f.settle();
  assert.equal(f.opened.n, 1, 'the form still opens');
  assert.equal(typeof f.els.get('#arf-save').onclick, 'function', 'and can still be saved');
  assert.match(f.els.get('#arf-exception-list').innerHTML, /Could not load exceptions/);
  assert.deepEqual(f.toasts[f.toasts.length - 1], ['Only admins of this site may change its rules.', 'error']);
});

test('adding posts only the filled fields, then reloads, button held down in between', async () => {
  const f = formFlow([HOST_ROW]);
  await f.c.openRuleForm(RULE);
  await f.settle();
  let respond = null;
  const gate = f.calls.length;
  f.c.fetch = (url, opts) => {
    const method = (opts && opts.method) || 'GET';
    f.calls.push({ url, method, body: opts && opts.body ? JSON.parse(opts.body) : null });
    if (method === 'POST') return new Promise((r) => { respond = r; });
    return Promise.resolve(json([HOST_ROW]));
  };
  f.els.get('#arf-exception-kind').value = 'host';
  f.els.get('#arf-exception-host').value = 'h9';
  f.els.get('#arf-exception-threshold').value = '98';
  f.els.get('#arf-exception-nonalarm').checked = true;
  const adding = f.els.get('#arf-exception-add').onclick();
  assert.deepEqual(f.calls.slice(gate).slice(0, 1),
    [{ url: '/api/v1/alerts/rules/r1/overrides/', method: 'POST', body: { host: 'h9', threshold: 98, enabled: false } }]);
  assert.equal(f.els.get('#arf-exception-add').disabled, true, 'no second add while one is out');
  respond(json({ ...HOST_ROW, id: 'o9' }, true, 201));
  await adding;
  assert.deepEqual(f.calls.slice(gate + 1).map((k) => [k.method, k.url]),
    [['GET', '/api/v1/alerts/rules/r1/overrides/']], 'the list reloads after the add');
  assert.equal(f.els.get('#arf-exception-threshold').value, '', 'a second click cannot send it again');
  assert.equal(f.els.get('#arf-exception-nonalarm').checked, false);
  assert.equal(f.els.get('#arf-exception-add').disabled, false);
});

test('adding with no target, or no value, sends nothing and says so', async () => {
  const f = formFlow([HOST_ROW]);
  await f.c.openRuleForm(RULE);
  await f.settle();
  const gate = f.calls.length;
  f.els.get('#arf-exception-kind').value = 'host';
  f.els.get('#arf-exception-host').value = '';
  f.els.get('#arf-exception-threshold').value = '98';
  await f.els.get('#arf-exception-add').onclick();
  f.els.get('#arf-exception-host').value = 'h9';
  f.els.get('#arf-exception-threshold').value = '';
  await f.els.get('#arf-exception-add').onclick();
  assert.deepEqual(f.calls.slice(gate), [], 'neither half reaches the server');
  assert.equal(f.toasts.length, 2);
  assert.equal(f.toasts[0][1], 'error');
  assert.equal(f.toasts[1][1], 'error');
  assert.equal(f.els.get('#arf-exception-add').disabled, false);
});

test('a refused add toasts the server\'s own words', async () => {
  const f = formFlow([HOST_ROW]);
  await f.c.openRuleForm(RULE);
  await f.settle();
  f.c.fetch = async (url, opts) => {
    f.calls.push({ url, method: (opts && opts.method) || 'GET' });
    return json({ error: 'This rule already has an override for that host.' }, false, 400);
  };
  f.els.get('#arf-exception-host').value = 'h9';
  f.els.get('#arf-exception-threshold').value = '98';
  await f.els.get('#arf-exception-add').onclick();
  assert.deepEqual(f.toasts[f.toasts.length - 1], ['This rule already has an override for that host.', 'error']);
  assert.equal(f.els.get('#arf-exception-add').disabled, false, 'the button is usable again');
});

test('remove sends the DELETE and reloads the list', async () => {
  const f = formFlow([HOST_ROW, TAG_ROW]);
  await f.c.openRuleForm(RULE);
  await f.settle();
  const list = new f.c.StubElement('div');
  list.id = 'arf-exception-list';
  f.c.document.body.appendChild(list);
  try {
    const gate = f.calls.length;
    const button = new f.c.StubElement('button');
    await f.c.removeRuleException('r1', 'o2', button);
    assert.deepEqual(f.calls.slice(gate).map((k) => [k.method, k.url]), [
      ['DELETE', '/api/v1/alerts/rules/r1/overrides/o2/'],
      ['GET', '/api/v1/alerts/rules/r1/overrides/'],
    ]);
    assert.ok(list.innerHTML.includes('web-1'), 'the reloaded rows are drawn');
  } finally {
    list.remove();
  }
});
