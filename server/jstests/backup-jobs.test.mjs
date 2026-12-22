import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-local-admin.js', 'vigil-backup-jobs.js');
const job = (more) => ({ id: 'j1', name: 'nightly', hostname: 'nas-1', kind: 'borg', state: 'ok', last_message: '', ...more });

test('a row says how the job is doing, and why it failed', () => {
  const html = page.backupJobsHtml([job(), job({ state: 'failed', last_message: 'disk full' })]);
  assert.match(html, /nas-1<[^]*Borg<[^]*OK<[^]*never</);
  assert.match(html, /disk full/);
  assert.doesNotMatch(page.backupJobsHtml([job({ last_message: 'all good' })]), /all good/);
});

test('names and messages are text', () => {
  const html = page.backupJobsHtml([job({ id: '"><s>', name: '<b>', hostname: '<i>', kind: '<u>', state: 'failed', last_message: '<script>' })]);
  assert.doesNotMatch(html, /<b>|<i>|<u>|<s>|<script>/);
});

test('the command reports to the address the server gave', () => {
  assert.equal(page.backupReportCommand('https://v/x/report', 'vbj_a'),
    `curl -fsS -X POST -H 'Authorization: Bearer vbj_a' -H 'Content-Type: application/json' -d '{"status":"success"}' 'https://v/x/report'`);
});
