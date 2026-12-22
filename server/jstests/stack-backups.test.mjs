// The stack editor's Backups tab: the request it builds from the form, and that
// what comes from a compose file or a host is escaped where it is shown.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const w = load('vigil-utils.js', 'vigil-code-editor.js', 'vigil-stacks.js', 'vigil-stack-backups.js');
const plain = (value) => JSON.parse(JSON.stringify(value));

const FORM = {
  volumes: ['data'], cron: ' 0 3 * * * ', retention: '7', stop_services: true, enabled: true,
  use_instance_target: true, 'pre_hook-service': 'db', 'pre_hook-argv': 'pg_dump\n\n -f \n/x y\n',
  'post_hook-service': '', 'post_hook-argv': 'ignored',
  s3_url: ' https://s3.example ', s3_bucket: 'own', s3_region: '', s3_access_key: 'AK', s3_secret: '',
};

test('the form becomes a policy', () => {
  assert.deepEqual(plain(w._sbakBody(FORM)), {
    volumes: ['data'], cron: '0 3 * * *', retention: 7, stop_services: true, enabled: true,
    use_instance_target: true, pre_hook: { service: 'db', argv: ['pg_dump', '-f', '/x y'] }, post_hook: null,
  });
});

test('its own storage goes along, a secret only when one was typed', () => {
  const own = w._sbakBody({ ...FORM, use_instance_target: false });
  assert.equal(own.s3_url, 'https://s3.example');
  assert.ok(!('s3_secret' in own));
  assert.equal(w._sbakBody({ ...FORM, use_instance_target: false, s3_secret: ' s ' }).s3_secret, ' s ');
});

const BAD = '<img src=x>';
const JOB = { id: '"q"', volume: BAD, state: 'success', created_at: '2026-12-09T03:00:00Z', error: BAD, warning: BAD };

test('everything shown is escaped', () => {
  const policy = {
    id: '"q"', volumes: [BAD], cron: BAD, retention: 3, use_instance_target: false, s3_bucket: BAD,
    s3_url: '"><i>', pre_hook: { service: BAD, argv: [BAD] }, enabled: true, last_run: JOB,
  };
  const shown = [w._sbakPolicyHtml(policy), w._sbakBackupHtml(JOB, true),
    w._sbakRestoreHtml({ ...JOB, target: BAD, requested_by: BAD }),
    w._sbakFormHtml(policy, { volumes: [BAD], services: [BAD] })].join('');
  assert.ok(!shown.includes('<img'));
  assert.ok(!shown.includes('"><i>'));
  assert.ok(!shown.includes('""q""'));
  assert.match(shown, /&lt;img src=x&gt;/);
});

test('only a finished backup can be fetched, and restored only where the host allows it', () => {
  assert.match(w._sbakBackupHtml(JOB, true), /data-sbak-restore/);
  assert.doesNotMatch(w._sbakBackupHtml(JOB, false), /data-sbak-restore/);
  assert.match(w._sbakBackupHtml(JOB, false), /data-sbak-download/);
  for (const state of ['pending', 'running', 'failed', 'pruned']) {
    assert.doesNotMatch(w._sbakBackupHtml({ ...JOB, state }, true), /<button/);
  }
});
