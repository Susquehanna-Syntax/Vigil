// The Logs page's Reviews tab: schedules in words and back, what is saved, and
// that nothing a model or a person wrote reaches the page as markup.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const w = load('vigil-utils.js', 'vigil-nav.js', 'vigil-logs.js', 'vigil-logs-reviews.js');
const plain = (v) => JSON.parse(JSON.stringify(v));
const cron = (text) => {
  const [a, b, c, d, e] = text.split(' ');
  return { cron_minute: a, cron_hour: b, cron_dom: c, cron_month: d, cron_dow: e };
};

test('a schedule survives the editor unchanged', () => {
  for (const [text, every] of [['0 2 * * *', 'day'], ['5 * * * *', 'hour'], ['30 14 * * 5', 'week'],
    ['0 2 * * 1-5', 'custom'], ['*/15 * * * *', 'custom'], ['0 2 1 * *', 'custom'], ['0 1,13 * * *', 'custom']]) {
    const fields = w._reviewWhenFields(cron(text));
    assert.equal(fields.every, every, text);
    assert.deepEqual(plain(w._reviewCron(fields)), cron(text));
  }
});

test('a schedule reads as words', () => {
  assert.equal(w._reviewWhenText(cron('0 2 * * *')), 'Every day at 02:00');
  assert.equal(w._reviewWhenText(cron('5 * * * *')), 'Every hour at :05');
  assert.equal(w._reviewWhenText(cron('30 14 * * 5')), 'Friday at 14:30');
  assert.equal(w._reviewWhenText(cron('0 2 * * 7')), 'Sunday at 02:00');
});

test('a half-written cron is sent as empty fields, which the server refuses', () => {
  assert.equal(w._reviewCron({ every: 'custom', time: '', dow: '1', cron: '0 2 *' }).cron_minute, '');
});

test('saving leaves open filters out and keeps those it does not show', () => {
  const f = { name: ' n ', enabled: true, provider: '3', focus: '', bar: 'high', max: '500', every: 'day',
    time: '03:15', dow: '1', cron: '', host: 'h1', site: '', tag: '', severity: '4', q: '' };
  const body = plain(w._reviewBody(f, { source: ['journald'], q: 'gone' }));
  assert.deepEqual(body.scope, { source: ['journald'], host: ['h1'], severity: '4' });
  assert.deepEqual([body.name, body.provider_id, body.cron_minute, body.cron_hour], ['n', 3, '15', '3']);
});

test('rows and runs escape what people and models wrote', () => {
  const evil = '<img src=x onerror=1>';
  const row = w._reviewRowHtml({ id: 'a', name: evil, provider_name: evil, last_error: evil, enabled: true,
    min_finding_severity: 'low', ...cron('0 2 * * *') });
  const run = w._reviewRunHtml({ id: evil, review_name: evil, provider: evil, created_at: '2026-12-17T07:00:00Z',
    result: { alert_id: 'x', analysis: { summary: evil, findings: [{ title: evil, severity: 'error', evidence: [evil] }] } } }, true);
  assert.equal((row + run).includes('<img'), false);
  assert.ok(run.includes('1 finding'));
});

test('a run opens to its answer only when asked', () => {
  const run = { id: 'r', review_name: 'n', provider: 'm', created_at: '', result: { analysis: { summary: 'all quiet' } } };
  assert.equal(w._reviewRunHtml(run, false).includes('all quiet'), false);
  assert.ok(w._reviewRunHtml(run, true).includes('all quiet'));
});

test('a draft in a review opens from the run on screen', () => {
  const opened = [];
  w.openTaskModal = (arg) => opened.push(arg);
  w.$('logsState').reviewRuns = [{ id: 'r1', result: { analysis: { task_yaml: 'name: x' } } }];
  w.logsOpenTaskDraft('r1');
  assert.deepEqual(plain(opened), [{ yaml: 'name: x' }]);
});
