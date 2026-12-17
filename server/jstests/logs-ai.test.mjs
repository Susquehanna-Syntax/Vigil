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
  const body = w._logsAnalyseBody({ ids: [ID_A, ID_B] }, 7, '  why did nginx die?  ');
  assert.deepEqual(body.ids, [ID_A, ID_B]);
  assert.equal(body.provider_id, 7);
  assert.equal(body.question, 'why did nginx die?');
  assert.equal('question' in w._logsAnalyseBody({ ids: [ID_A] }, 7, '   '), false);
  assert.equal('question' in w._logsAnalyseBody({ ids: [ID_A] }, 7), false);
});

test('a long question is cut before it goes out', () => {
  const body = w._logsAnalyseBody({ ids: [ID_A] }, 1, 'x'.repeat(5000));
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
    assert.ok(html.includes(`data-act="openCitedLine"`));
    assert.ok(html.includes(`data-a1="${id}"`));
  }
});

test('a finding with no evidence still renders, minus the links', () => {
  const html = w._logsFindingsHtml([{ title: 'overall drift', evidence: [], explanation: 'e' }]);
  assert.ok(html.includes('overall drift'));
  assert.equal(html.includes('openCitedLine'), false);
});

test('no findings is an empty string, not "undefined"', () => {
  assert.equal(w._logsFindingsHtml([]), '');
  assert.equal(w._logsFindingsHtml(null), '');
});

test('a draft button shows only for a draft that survived', () => {
  const both = w._logsDraftButtonsHtml('7', { task_yaml: 'name: x\n', alert_rule: { name: 'r' } });
  assert.ok(both.includes('logsOpenTaskDraft') && both.includes('logsOpenRuleDraft'));
  const task = w._logsDraftButtonsHtml('7', { task_yaml: 'name: x\n', alert_rule: null });
  assert.ok(task.includes('logsOpenTaskDraft') && !task.includes('logsOpenRuleDraft'));
  assert.equal(w._logsDraftButtonsHtml('7', {}), '');
  assert.equal(w._logsDraftButtonsHtml('7', null), '');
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

test('a whole search is asked about with the filters and the time it meant', () => {
  const now = Date.parse('2026-12-17T10:00:00Z');
  const filter = plain(w._logsAnalyseFilter(
    { range: '1h', host: 'h-1', source: ['journald', 'file'], severity: '4', q: 'timed out', tag: '' }, now));
  assert.equal(filter.since, '2026-12-17T09:00:00.000Z');
  assert.deepEqual(filter.source, ['journald', 'file']);
  assert.equal(filter.q, 'timed out');
  assert.equal('tag' in filter, false);
});

test('a draft rule opens as a new rule even if the answer carried an id', () => {
  let opened = null;
  w.openRuleForm = (rule) => { opened = rule; };
  w.$('logsState').analysis = { 7: { analysis: { alert_rule: { id: 'live-rule', name: 'r' } } } };
  w.logsOpenRuleDraft('7');
  assert.equal(opened.name, 'r');
  assert.equal(opened.id, undefined);
});

test('a refused draft says why, as text', () => {
  const html = w._logsAnalysisBodyHtml('7', {
    analysis: { summary: '<i>s</i>' }, rejected: { task: 'bad <b>step</b>', rule: null }, dropped_lines: 3 });
  assert.ok(html.includes('bad &lt;b&gt;step'));
  assert.equal(/<i>|<b>/.test(html), false);
  assert.ok(html.includes('3 older lines'));
});

test('many cited lines are counted rather than all drawn', () => {
  const html = w._logsFindingsHtml([{ title: 't', evidence: Array.from({ length: 40 }, (_, n) => `id-${n}`) }]);
  assert.equal(html.split('openCitedLine').length - 1, 12);
  assert.ok(html.includes('and 28 more lines'));
});
