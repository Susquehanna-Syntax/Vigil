// logs.5: the pure helpers behind the Logs page's AI analysis panel — the
// request body, the escaped findings markup, and what the draft buttons
// point at. The panel renders whatever these answer, so the CSP-relevant
// escaping and the editor wiring are testable without a browser.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const w = load('vigil-utils.js', 'vigil-logs.js');

const ID_A = 'aaaaaaaa-1111-2222-3333-444444444444';
const ID_B = 'bbbbbbbb-1111-2222-3333-444444444444';
// Values the page script builds live in the script's own realm, so compare
// them as plain data.
const plain = (v) => JSON.parse(JSON.stringify(v));

test('the analyse body carries ids, one provider, and the question only when typed', () => {
  const body = w._logsAnalyseBody([ID_A, ID_B], 7, '  why did nginx die?  ');
  assert.deepEqual(body.ids, [ID_A, ID_B]);
  assert.equal(body.provider_id, 7);
  assert.equal(body.question, 'why did nginx die?');
  assert.equal('question' in w._logsAnalyseBody([ID_A], 7, '   '), false);
  assert.equal('question' in w._logsAnalyseBody([ID_A], 7), false);
});

test('a long question is cut before it goes out', () => {
  const body = w._logsAnalyseBody([ID_A], 1, 'x'.repeat(5000));
  assert.equal(body.question.length, 1000);
});

test('findings render escaped: markup in model prose is inert', () => {
  const html = w._logsFindingsHtml([
    { title: '<script>alert(1)</script>', severity: 'error',
      evidence: [ID_A], explanation: 'a "quoted" & <b>bold</b> claim' },
  ]);
  assert.equal(html.includes('<script>'), false);
  assert.ok(html.includes('&lt;script&gt;'));
  assert.ok(html.includes('&amp;'));
});

test('every finding links its cited lines to the row opener', () => {
  const html = w._logsFindingsHtml([
    { title: 'fd exhaustion', severity: 'warn',
      evidence: [ID_A, ID_B], explanation: 'EMFILE after the reload' },
  ]);
  for (const id of [ID_A, ID_B]) {
    assert.ok(html.includes(`data-act="openLogLine"`));
    assert.ok(html.includes(`data-a1="${id}"`));
  }
});

test('a finding with no evidence still renders, minus the links', () => {
  const html = w._logsFindingsHtml([{ title: 'overall drift', evidence: [], explanation: 'e' }]);
  assert.ok(html.includes('overall drift'));
  assert.equal(html.includes('openLogLine'), false);
});

test('no findings is an empty string, not "undefined"', () => {
  assert.equal(w._logsFindingsHtml([]), '');
  assert.equal(w._logsFindingsHtml(null), '');
});

test('draft buttons name the editors they open', () => {
  const both = w._logsDraftEditors({ task_yaml: 'name: x\n', alert_rule: { name: 'r' } });
  assert.deepEqual(plain(both.map((e) => e.action)), ['logsOpenTaskDraft', 'logsOpenRuleDraft']);
  assert.ok(both.every((e) => e.label.length > 0));

  const taskOnly = w._logsDraftEditors({ task_yaml: 'name: x\n' });
  assert.deepEqual(plain(taskOnly.map((e) => e.action)), ['logsOpenTaskDraft']);
  assert.deepEqual(plain(w._logsDraftEditors({ alert_rule: { name: 'r' } }).map((e) => e.action)),
    ['logsOpenRuleDraft']);
  assert.deepEqual(plain(w._logsDraftEditors({})), []);
  assert.deepEqual(plain(w._logsDraftEditors(null)), []);
});

test('draft buttons render escaped and keyed to their run', () => {
  const html = w._logsDraftButtonsHtml('p-7', {
    task_yaml: 'name: <b>x</b>\n', alert_rule: { name: 'r' },
  });
  assert.ok(html.includes('data-act="logsOpenTaskDraft"'));
  assert.ok(html.includes('data-act="logsOpenRuleDraft"'));
  assert.ok(html.includes('data-a1="p-7"'));
  assert.equal(html.includes('<b>'), false);
});
