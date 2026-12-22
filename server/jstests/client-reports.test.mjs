import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-local-admin.js', 'vigil-client-reports.js');
const report = (more) => ({ id: 'r1', name: 'Monthly report', site: 'Bakery', recipients: ['a@x.test', 'b@x.test'],
  day_of_month: 3, enabled: true, issues: [], ...more });

test('a row says what the report covers, who gets it and how the last month went', () => {
  const html = page.clientReportsHtml([report()]);
  assert.match(html, /Monthly report<[^]*Bakery<[^]*a@x\.test, b@x\.test<[^]*day 3 of the month<[^]*nothing sent yet/);
  assert.match(page.clientReportsHtml([report({ site: null, enabled: false })]), /Every host<[^]*off</);
  const failed = { id: 'i', month: '2026-11', sent_at: null, error: 'The mail server refused it' };
  assert.match(page.clientReportsHtml([report({ issues: [failed] })]), /2026-11[^]*not sent[^]*refused it/);
});

test('names, addresses and errors are text', () => {
  const html = page.clientReportsHtml([report({ id: '"><s>', name: '<b>', site: '<i>', recipients: ['<u>'],
    issues: [{ id: 'i', month: '<script>', sent_at: null, error: '<em>' }] })]);
  assert.doesNotMatch(html, /<b>|<i>|<u>|<s>|<script>|<em>/);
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
