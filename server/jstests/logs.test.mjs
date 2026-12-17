// The Logs page's pure helpers: the filter state as a query string, cursor
// paging, the severity chip, range selection, the row markup and the rule
// form's field errors. The page renders whatever these answer, so the
// decisions are testable without a browser.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { load } from './harness.mjs';

const w = load('vigil-utils.js', 'vigil-logs.js');

const NOW = Date.parse('2026-12-16T12:00:00Z');
// Values the page script builds live in the script's own realm, so compare
// them as plain data.
const plain = (v) => JSON.parse(JSON.stringify(v));

test('a relative time range becomes a since bound and no until', () => {
  const r = w._logsRangeBounds('1h', NOW);
  assert.equal(r.since, '2026-12-16T11:00:00.000Z');
  assert.equal(r.until, null);
  assert.equal(w._logsRangeBounds('7d', NOW).since, '2026-12-09T12:00:00.000Z');
  assert.equal(w._logsRangeBounds('15m', NOW).since, '2026-12-16T11:45:00.000Z');
});

test('a custom range keeps the two bounds the user typed', () => {
  const r = w._logsRangeBounds('custom', NOW, { since: '2026-12-15T00:00:00Z', until: '2026-12-15T06:00:00Z' });
  assert.equal(r.since, '2026-12-15T00:00:00Z');
  assert.equal(r.until, '2026-12-15T06:00:00Z');
});

test('filter state turns into one query string, repeats for several sources', () => {
  const q = w._logsQuery({
    range: '24h', host: 'h-1', source: ['journald', 'syslog'], stream: 'sshd',
    severity: 3, q: 'denied', tag: '', site: '',
  }, NOW);
  const params = new URLSearchParams(q);
  assert.equal(params.get('since'), '2026-12-15T12:00:00.000Z');
  assert.equal(params.get('host'), 'h-1');
  assert.deepEqual(params.getAll('source'), ['journald', 'syslog']);
  assert.equal(params.get('stream'), 'sshd');
  assert.equal(params.get('severity'), '3');
  assert.equal(params.get('q'), 'denied');
  assert.equal(params.has('tag'), false, 'empty filters are left out');
  assert.equal(params.has('site'), false);
  assert.equal(params.has('until'), false);
});

test('a blank severity is not sent, but 0 is', () => {
  assert.equal(new URLSearchParams(w._logsQuery({ range: '1h', severity: '' }, NOW)).has('severity'), false);
  assert.equal(new URLSearchParams(w._logsQuery({ range: '1h', severity: 0 }, NOW)).get('severity'), '0');
});

test('the next page carries the cursor and the same filters', () => {
  const url = w._logsPageUrl({ range: '1h', q: 'x' }, 'abc+/=', 100, NOW);
  const params = new URLSearchParams(url.slice(url.indexOf('?') + 1));
  assert.equal(params.get('cursor'), 'abc+/=');
  assert.equal(params.get('q'), 'x');
  assert.equal(params.get('limit'), '100');
  assert.ok(url.startsWith('/api/v1/logs/?'));
});

test('a first page has no cursor', () => {
  const url = w._logsPageUrl({ range: '1h' }, null, 100, NOW);
  assert.equal(new URLSearchParams(url.slice(url.indexOf('?') + 1)).has('cursor'), false);
});

test('paging appends new rows once and stops when next is null', () => {
  const first = { entries: [{ id: 'a' }, { id: 'b' }], next: 'c1' };
  const second = { entries: [{ id: 'b' }, { id: 'c' }], next: null };
  let rows = w._logsAppendPage([], first);
  rows = w._logsAppendPage(rows, second);
  assert.deepEqual(rows.map((r) => r.id), ['a', 'b', 'c']);
  assert.equal(w._logsNextCursor(first), 'c1');
  assert.equal(w._logsNextCursor(second), null);
});

test('severity maps to a chip: errors rose, warnings lemon, debug muted', () => {
  assert.equal(w._logsSevChip(0).cls, 'chip-rose');
  assert.equal(w._logsSevChip(2).cls, 'chip-rose');
  assert.equal(w._logsSevChip(3).cls, 'chip-rose');
  assert.equal(w._logsSevChip(4).cls, 'chip-lemon');
  assert.equal(w._logsSevChip(6).cls, 'chip');
  assert.equal(w._logsSevChip(7).cls, 'chip-muted');
  assert.equal(w._logsSevChip(3).label, 'err');
  assert.equal(w._logsSevChip(99).label, 'info', 'an unknown level reads as info');
});

test('a shift-click selects everything between the anchor and the target, either way', () => {
  const order = ['a', 'b', 'c', 'd', 'e'];
  assert.deepEqual(plain(w._logsSelectRange(order, 'b', 'd')), ['b', 'c', 'd']);
  assert.deepEqual(plain(w._logsSelectRange(order, 'd', 'b')), ['b', 'c', 'd']);
  assert.deepEqual(plain(w._logsSelectRange(order, 'x', 'b')), ['b'], 'an unknown anchor selects the target alone');
});

test('a row escapes a message that contains markup', () => {
  const html = w._logsRowHtml({
    id: 'r1', ts: '2026-12-16T11:00:00Z', host: 'h-1', hostname: 'web-01', source: 'journald',
    stream: 'sshd', severity: 3, message: '<img src=x onerror=alert(1)>',
  });
  assert.equal(html.includes('<img'), false);
  assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));
});

test('a line with no host reads as the install, not as a blank', () => {
  assert.equal(w._logsHostLabel({ host: null, hostname: null, source: 'vigil' }), 'Vigil');
  assert.equal(w._logsHostLabel({ host: 'h', hostname: 'web-01', source: 'journald' }), 'web-01');
});

test('a 400 body maps each field message to its field, and a list becomes its first message', () => {
  const errors = w._logsFieldErrors({ scope: ['This scope needs a host.'], target_tags: 'Bad.', name: [] });
  assert.equal(errors.scope, 'This scope needs a host.');
  assert.equal(errors.target_tags, 'Bad.');
  assert.equal(errors.name, undefined);
  assert.deepEqual(plain(w._logsFieldErrors({ detail: 'nope' })), { _form: 'nope' });
});

test('the rule form posts its streams and patterns as lists, dropping blanks', () => {
  const body = plain(w._logsRuleBody({
    name: ' nginx ', enabled: true, scope: 'tags', tags: 'prod, web,,', host: '', site: '',
    sources: ['journald'], streams: 'nginx*\n\n', min_severity: 4,
    exclude_patterns: 'health\n', max_lines_per_minute: 300,
  }));
  assert.equal(body.name, 'nginx');
  assert.deepEqual(body.target_tags, ['prod', 'web']);
  assert.equal(body.target_host, null);
  assert.deepEqual(body.streams, ['nginx*']);
  assert.deepEqual(body.exclude_patterns, ['health']);
  assert.equal(body.max_lines_per_minute, 300);
  assert.equal('site_id' in body, false, 'the site comes from the writer, only for a site rule');
});

test('a site rule sends its site id', () => {
  assert.equal(w._logsRuleBody({ name: 'x', scope: 'site', site: 's-1', sources: [] }).site_id, 's-1');
});

test('the AI button shows only when a provider is enabled and configured', () => {
  assert.equal(w._logsAiAvailable([]), false);
  assert.equal(w._logsAiAvailable([{ enabled: true, configured: false }]), false);
  assert.equal(w._logsAiAvailable([{ enabled: false, configured: true }]), false);
  assert.equal(w._logsAiAvailable([{ enabled: true, configured: true }]), true);
});

test('the export link carries the same filters as the search', () => {
  const url = w._logsExportUrl({ range: '1h', source: ['syslog'] }, NOW);
  assert.ok(url.startsWith('/api/v1/logs/export/?'));
  assert.equal(new URLSearchParams(url.slice(url.indexOf('?') + 1)).get('source'), 'syslog');
});

test('the context link names the line by its id', () => {
  assert.equal(w._logsContextUrl('e-42'), '/api/v1/logs/e-42/context/');
});

test('the next page asks for the search on screen, not for what was typed since', async () => {
  const asked = [];
  w.apiJson = async (url) => { asked.push(url); return { entries: [], next: null }; };
  vm.runInContext("logsState.query = { range: '1h', q: 'searched' }; logsState.queryAt = Date.parse('2026-12-16T12:00:00Z');"
    + "logsState.next = 'CUR'; logsState.loading = false;", w);
  await w.loadMoreLogs();
  const params = new URLSearchParams(asked[0].split('?')[1]);
  assert.equal(params.get('q'), 'searched');
  assert.equal(params.get('cursor'), 'CUR');
  assert.equal(params.get('since'), '2026-12-16T11:00:00.000Z');
});
