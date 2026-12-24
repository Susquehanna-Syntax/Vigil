// The upgrade wizard's pure parts: the stepper, the status chips, the wave
// dialog's validation, the progress table (which must update rows in place so
// a five-second poll does not flicker the page) and the markdown report.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const w = load('vigil-utils.js', 'vigil-stepper.js', 'vigil-upgrade-wizard.js');

/* ── status chips ─────────────────────────────────────────────────────── */

test('each check status gets its own chip, n/a muted like the others differ', () => {
  assert.match(w._uwChip('ok'), /uw-chip--ok/);
  assert.match(w._uwChip('action'), /uw-chip--action/);
  assert.match(w._uwChip('blocker'), /uw-chip--blocker/);
  assert.match(w._uwChip('n/a'), /uw-chip--na/);
  assert.match(w._uwChip('n/a'), /n\/a/);
  // An unknown status must still render something readable, not crash.
  assert.match(w._uwChip('weird'), /uw-chip/);
});

/* ── stepper ──────────────────────────────────────────────────────────── */

const _stepper = () => {
  const root = w.document.createElement('div');
  for (const step of ['server', 'containers', 'agents', 'done']) {
    const btn = w.document.createElement('button');
    btn.className = 'uw-step-btn';
    btn.dataset.step = step;
    const panel = w.document.createElement('div');
    panel.className = 'uw-step-panel';
    panel.dataset.step = step;
    root.append(btn, panel);
  }
  return root;
};

test('a step shows its button and panel and hides the other three', () => {
  const root = _stepper();
  w._uwShowStep(root, 2);
  const shown = root.querySelectorAll('.active');
  assert.equal(shown.length, 2);
  assert.equal(root.querySelector('.uw-step-btn[data-step="agents"]').classList.contains('active'), true);
  assert.equal(root.querySelector('.uw-step-panel[data-step="agents"]').classList.contains('active'), true);
  assert.equal(root.querySelector('.uw-step-btn[data-step="done"]').classList.contains('active'), false);
  assert.equal(root.querySelector('.uw-step-panel[data-step="server"]').classList.contains('active'), false);
});

test('next and previous move one step and stop at both ends', () => {
  const root = _stepper();
  w._uwShowStep(root, 0);
  w._uwStepperNavigate(root, 1);
  assert.equal(root.querySelector('.uw-step-btn.active').dataset.step, 'containers');
  w._uwStepperNavigate(root, 1);
  w._uwStepperNavigate(root, 1);
  assert.equal(root.querySelector('.uw-step-btn.active').dataset.step, 'done');
  w._uwStepperNavigate(root, 1);
  assert.equal(root.querySelector('.uw-step-btn.active').dataset.step, 'done', 'no past the last step');
  w._uwStepperNavigate(root, -1);
  assert.equal(root.querySelector('.uw-step-btn.active').dataset.step, 'agents');
});

/* ── wave dialog validation ───────────────────────────────────────────── */

test('the dialog opens prefilled with the runner defaults', () => {
  // The harness runs the page's scripts in their own realm, so an object they
  // return shares no prototype with a literal here — the spread copies it
  // before the strict comparison reads the two as one shape.
  assert.deepEqual({ ...w._uwWaveDefaults() }, { batchSize: '10', waitMinutes: '5', maxFailures: '2', canaryTag: '' });
});

test('sane settings produce no errors; the canary tag is optional', () => {
  assert.deepEqual({ ...w._uwWaveErrors({ batchSize: '10', waitMinutes: '5', maxFailures: '2', canaryTag: '' }) }, {});
  assert.deepEqual({ ...w._uwWaveErrors({ batchSize: '1', waitMinutes: '0', maxFailures: '0', canaryTag: 'edge' }) }, {});
});

test('each bad field gets its own error, and a nameless canary tag is one', () => {
  const errors = w._uwWaveErrors({ batchSize: '0', waitMinutes: '-1', maxFailures: 'two', canaryTag: 'two words' });
  assert.ok(errors.batchSize);
  assert.ok(errors.waitMinutes);
  assert.ok(errors.maxFailures);
  assert.ok(errors.canaryTag);
  // Non-whole numbers are not batch sizes either.
  assert.ok(w._uwWaveErrors({ batchSize: '1.5', waitMinutes: '5', maxFailures: '2', canaryTag: '' }).batchSize);
});

test('minutes travel to the API as seconds', () => {
  // The payload is a JSON body on the wire, and its nested host_ids array is
  // built in the harness's realm — so compare what fetch would actually send.
  assert.deepEqual(
    JSON.parse(JSON.stringify(
      w._uwWavePayload({ batchSize: '3', waitMinutes: '5', maxFailures: '1', canaryTag: 'edge', hostIds: ['a', 'b'] }))),
    { batch_size: 3, wait_seconds: 300, max_failures: 1, canary_tag: 'edge', host_ids: ['a', 'b'] });
});

/* ── progress rows ────────────────────────────────────────────────────── */

const _rows = (...specs) => specs.map(([hostId, name, state, error]) => (
  { host_id: hostId, name, state, error: error || '' }));

test('rows appear, and a poll updates them in place rather than rebuilding', () => {
  const box = w.document.createElement('div');
  w._uwUpdateProgress(box, _rows(['h1', 'edge-01', 'sent', ''], ['h2', 'edge-02', 'queued', '']));
  const row1 = box.querySelector('[data-host="h1"]');
  const row2 = box.querySelector('[data-host="h2"]');
  assert.equal(row1.querySelector('.uw-row-state').deepText, 'sent');

  w._uwUpdateProgress(box, _rows(['h1', 'edge-01', 'failed', 'bad signature'], ['h2', 'edge-02', 'queued', '']));
  assert.equal(box.querySelector('[data-host="h1"]'), row1, 'the row is the same node');
  assert.equal(box.querySelector('[data-host="h2"]'), row2);
  assert.equal(row1.querySelector('.uw-row-state').deepText, 'failed');
  assert.equal(row1.querySelector('.uw-row-error').deepText, 'bad signature');
});

test('new hosts appear, gone hosts leave, survivors keep their nodes', () => {
  const box = w.document.createElement('div');
  w._uwUpdateProgress(box, _rows(['h1', 'a', 'sent', ''], ['h2', 'b', 'sent', '']));
  const row2 = box.querySelector('[data-host="h2"]');
  w._uwUpdateProgress(box, _rows(['h2', 'b', 'upgraded', ''], ['h3', 'c', 'sent', '']));
  assert.equal(box.querySelectorAll('[data-host]').length, 2);
  assert.equal(box.querySelector('[data-host="h2"]'), row2);
  assert.equal(box.querySelector('[data-host="h1"]'), null);
  assert.ok(box.querySelector('[data-host="h3"]'));
});

test('agent-supplied text lands as text, never as markup', () => {
  const box = w.document.createElement('div');
  const evil = '<img src=x onerror=alert(1)>';
  w._uwUpdateProgress(box, _rows(['h1', evil, 'failed', evil]));
  const row = box.querySelector('[data-host="h1"]');
  assert.equal(row.querySelector('.uw-row-name').deepText, evil);
  assert.equal(row.querySelector('.uw-row-error').deepText, evil);
  assert.equal(row.querySelector('img'), null);
});

/* ── markdown report ──────────────────────────────────────────────────── */

test('the download is a markdown report grouped by area', () => {
  const md = w._uwReportMarkdown({
    target: '2027.1.0', blockers: 1, actions: 1,
    checks: [
      { id: 'containers', area: 'containers', title: 'Pinned images', status: 'blocker', detail: '2 pinned', fix_text: 'docker pull x', count: 2 },
      { id: 'tls_mode', area: 'server', title: 'TLS mode', status: 'action', detail: 'needs 2027.1 TLS', fix_text: '', count: 1 },
    ],
  });
  assert.ok(md.startsWith('# 2027.1 upgrade report'));
  assert.ok(md.indexOf('## server') < md.indexOf('## containers'), 'areas in the wizard\'s order');
  assert.ok(md.includes('### TLS mode'));
  assert.ok(md.includes('**status:** action'));
  assert.ok(md.includes('**2 items**'));
  assert.ok(md.includes('```docker\n'), 'fix text is fenced, and only when there is one');
  assert.ok(md.includes('docker pull x'));
});

/* ── what a check's button does ───────────────────────────────────────── */

test('an agent check opens the upgrade dialog for its hosts; other fixes are applied', () => {
  const opened = [];
  const applied = [];
  w._uwOpenWaveDialog = (/** @type {string[]} */ ids) => opened.push([...ids]);
  w._uwApplyFix = (/** @type {any} */ c) => applied.push(c.fix_id);
  const click = (/** @type {any} */ check) =>
    w._uwCheckCard({ status: 'action', title: 'x', ...check }).querySelector('button').click();
  click({ fix_id: 'upgrade_agents', items: [{ host_id: 'a' }, { host_id: 'b' }] });
  click({ fix_id: 'keep_utc_times', items: [{ schedule: 's' }] });
  assert.deepEqual(opened, [['a', 'b']]);
  assert.deepEqual(applied, ['keep_utc_times']);
});

test('/settings/upgrade/ shows the Settings page, not only its pane', () => {
  const page = load('vigil-utils.js', 'vigil-stepper.js', 'vigil-upgrade-wizard.js');
  const seen = [];
  page.navigateTo = (/** @type {string} */ name) => seen.push(name);
  page.document.querySelector = () => ({ click: () => seen.push('pane') });
  page._uwOpenFromAddress();
  assert.deepEqual(seen, [], 'any other page stays where it is');
  page.document.body.dataset.openPane = 'upgrade';
  page._uwOpenFromAddress();
  assert.deepEqual(seen, ['settings', 'pane']);
});

test('a check about machines names them, and a long list is cut', () => {
  const host = (/** @type {number} */ n) => ({ host_id: `id-${n}`, name: `pc-${n}`, agent_version: '2026.17.0' });
  assert.equal(w._uwMachinesText({ items: [host(1), { host_id: 'x', name: 'old', agent_version: '' }] }), 'pc-1 (2026.17.0), old');
  assert.equal(w._uwMachinesText({ items: [{ path: '/app/media' }] }), '');
  const many = Array.from({ length: 12 }, (_, i) => host(i));
  assert.match(w._uwMachinesText({ items: many, count: 300 }), /pc-9 \(2026\.17\.0\) and 290 more$/);
});
