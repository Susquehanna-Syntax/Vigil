import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-table.js', 'vigil-steps.js', 'vigil-local-admin.js', 'vigil-client-reports.js');
const report = (more) => ({ id: 'r1', name: 'Monthly report', site: 'Bakery', recipients: ['a@x.test', 'b@x.test'],
  day_of_month: 3, enabled: true, issues: [], ...more });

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
  const bad = { id: '"><s>', name: '<b>', site: '<i>', recipients: ['<u>'], issues: [{ id: '"><s>', month: '<script>', sent_at: null, error: '<em>' }] };
  assert.doesNotMatch(row(bad) + page.clientReportHtml(report(bad)), /<b>|<i>|<u>|<s>|<script>|<em>/);
});

test('the last full month is the one before this, across a new year too', () => {
  assert.equal(page.lastFullMonth(new Date(2027, 0, 1)), '2026-12');
  assert.equal(page.lastFullMonth(new Date(2027, 9, 31)), '2027-09');
});

test('the form sends a list of addresses, and no site means every host', () => {
  const values = page.clientReportValues(new Map([['name', 'N'], ['site_id', ''], ['recipients', 'a@x.test, b@x.test;\nc@x.test']]));
  assert.deepEqual([...values.recipients], ['a@x.test', 'b@x.test', 'c@x.test']);
  assert.equal(values.site_id, null);
  assert.equal(values.enabled, false);
  assert.equal('site_id' in page.clientReportValues(new Map([['recipients', '']])), false);
});
