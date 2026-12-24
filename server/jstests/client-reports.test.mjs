import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-table.js', 'vigil-steps.js', 'vigil-target.js', 'vigil-client-reports.js');
const report = (more) => ({ id: 'r1', name: 'Monthly report', site: 'Bakery', recipients: ['a@x.test', 'b@x.test'],
  day_of_month: 3, enabled: true, issues: [], sections: ['uptime', 'backups'], charts: [], ...more });

const row = (more) => page.clientReportColumns().map((c) => c.html(report(more))).join('|');
const failed = { id: 'i', month: '2026-11', sent_at: null, error: 'The mail server refused it' };

test('a row says what the report covers, who gets it and how the last month went', () => {
  assert.match(row(), /data-client-report="r1">Monthly report<[^]*Bakery\|a@x\.test, b@x\.test\|Day 3 of every month\|[^]*nothing sent yet/);
  assert.match(row({ site: null, enabled: false }), /Every machine\|[^]*\|Only by hand/);
  assert.match(row({ issues: [failed] }), /2026-11[^]*not sent[^]*refused it/);
});

test('the search looks at the name, the site and the addresses', () => {
  const reports = [report(), report({ id: 'r2', name: 'Other', site: null, recipients: ['c@y.test'] })];
  const found = (text) => page.clientReportsFound(reports, text).map((r) => r.id).join();
  assert.deepEqual(['', 'bakery', 'Y.test', 'nothing'].map(found), ['r1,r2', 'r1', 'r2', '']);
});

test('the page of a report lists the months as they were sent', () => {
  assert.match(page.clientReportHtml(report({ issues: [failed] })), /issues\/i\.html"[^>]*>2026-11<[^]*not sent[^]*refused it/);
  assert.match(page.clientReportHtml(report()), /Nothing sent yet\./);
});

test('names, addresses and errors are text', () => {
  const bad = { id: '"><s>', name: '<b>', site: '<i>', recipients: ['<u>'], sections: [], charts: [], issues: [{ id: '"><s>', month: '<script>', sent_at: null, error: '<em>' }] };
  assert.doesNotMatch(row(bad) + page.clientReportHtml(report(bad)), /<b>|<i>|<u>|<s>|<script>|<em>/);
});

test('the last full month is the one before this, across a new year too', () => {
  assert.equal(page.lastFullMonth(new Date(2027, 0, 1)), '2026-12');
  assert.equal(page.lastFullMonth(new Date(2027, 9, 31)), '2027-09');
});

const plain = (x) => JSON.parse(JSON.stringify(x));
const chart = { report: 'p1', index: 2, kind: 'duration', title: 'Duration', report_name: 'Patching' };

test('the wizard sends one address per line, its parts, and its charts', () => {
  const places = [{ key: 's1', name: 'Bakery' }, { key: '', name: 'Every machine' }];
  const v = page.clientReportValues(null, places);
  assert.equal(v.sections.length, 6, 'a new report has every part');
  Object.assign(v, { name: ' N ', recipients: 'a@x.test\nb@x.test, a@x.test\n', charts: [chart], sections: ['updates'], day_of_month: '5' });
  assert.deepEqual(plain(page.clientReportBody(v, true)), { name: 'N', intro: '', day_of_month: 5, enabled: true, sections: ['updates'], site_id: 's1',
    charts: [{ report: 'p1', index: 2, kind: 'duration', title: 'Duration' }], recipients: ['a@x.test', 'b@x.test'] });
  assert.equal(page.clientReportBody({ ...v, site_id: '' }, true).site_id, null, 'every machine');
  assert.ok(!('site_id' in page.clientReportBody(v, false)), 'the site is chosen once');
  assert.equal(page.clientReportValues(report(), places).recipients, 'a@x.test\nb@x.test');
});

test('what is in it is one line', () => {
  assert.equal(page.clientReportContents(report({ charts: [chart, chart] })), 'Availability, Backups, 2 charts');
});
