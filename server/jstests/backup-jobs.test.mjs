// Backups another tool makes: the command it runs, and the request the fields become.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-local-admin.js', 'vigil-steps.js', 'vigil-backup-jobs.js', 'vigil-backups.js');

test('the command reports to the address the server gave', () => {
  assert.equal(page.backupReportCommand('https://v/x/report', 'vbj_a'),
    `curl -fsS -X POST -H 'Authorization: Bearer vbj_a' -H 'Content-Type: application/json' -d '{"status":"success"}' 'https://v/x/report'`);
});

test('the fields become a request', () => {
  assert.deepEqual(JSON.parse(JSON.stringify(page.watchBody({ name: ' n ', tool: 'borg', covers: 'x', expected: '360', grace: '15' }))),
    { name: 'n', kind: 'borg', covers: 'x', goes_to: '', expected_interval_minutes: 360, grace_minutes: 15 });
});

test('a time that is not in the list stays as it is', () => {
  assert.match(page.watchFieldsHtml({ expected: 77, grace: 60 }), /value="77" selected/);
});
