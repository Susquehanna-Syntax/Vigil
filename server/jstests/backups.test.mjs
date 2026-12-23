// The Backups page: what the list says about each backup, the schedule in words, the
// request the dialog sends, and that text from machines and tools stays text.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-local-admin.js', 'vigil-steps.js', 'vigil-backup-jobs.js', 'vigil-backups.js');
const plain = (value) => JSON.parse(JSON.stringify(value));
const plan = (more) => ({ id: 'p1', name: 'Shares', hostname: 'nas-1', stack: null, stack_name: '', folders: ['/srv/shares'], volumes: [], cron: '0 3 * * *',
  retention: 14, store: 's1', store_name: 'Offsite', state: 'ok', last_good_at: null, can_back_up: true, ...more });
const job = (more) => ({ id: 'j1', name: 'Accounting', hostname: 'srv-2', kind: 'veeam', covers: 'D:\\Data', goes_to: 'the NAS',
  expected_interval_minutes: 1440, state: 'late', last_success_at: null, ...more });

test('one list says what is copied and where it goes, and what needs someone comes first', () => {
  const rows = plain(page.backupRows({ plans: [plan()], jobs: [job()] }));
  assert.deepEqual(rows.map((r) => [r.name, r.by, r.what, r.where, r.when]), [
    ['Accounting', 'Made by Veeam', 'D:\\Data', 'the NAS', 'Every day'],
    ['Shares', 'Made by Vigil', '/srv/shares', 'Offsite', 'Every day at 03:00']]);
  assert.match(page.backupListHtml(page.backupRows({ plans: [], jobs: [job({ covers: '' })] }), 1), /Not filled in/);
});

test('volumes of a stack are named, and none means all of them', () => {
  assert.equal(page.planSource(plan({ stack: 's', stack_name: 'shop', volumes: ['db'] })), 'Docker volumes db of shop');
  assert.equal(page.planSource(plan({ stack: 's', stack_name: 'shop' })), 'All Docker volumes of shop');
  assert.equal(page.storeName(plan({ store: null })), "Vigil's own backup storage");
});

test('a schedule goes to cron and back', () => {
  for (const [parts, cron, words] of [
    [{ every: 'day', time: '03:05' }, '5 3 * * *', 'Every day at 03:05'],
    [{ every: 'week', time: '22:00', weekday: '1' }, '0 22 * * 1', 'Every Monday at 22:00'],
    [{ every: 'hours' }, '0 */6 * * *', 'Every 6 hours'],
    [{ every: 'own', cron: ' 0 3 * * 1-5 ' }, '0 3 * * 1-5', 'Own schedule: 0 3 * * 1-5']]) {
    assert.equal(page.cronFrom(parts), cron);
    assert.equal(page.cronText(cron), words);
    assert.equal(page.cronFrom(page.cronParts(cron)), cron);
  }
});

const VALUES = { kind: 'folders', name: ' Shares ', host: { id: 'h1' }, folders: ' /srv/a \n\n/etc\n', store: 'vigil', retention: '7', enabled: true,
  every: 'day', time: '03:00', pre_service: '', post_service: '' };

test('the dialog becomes a request', () => {
  assert.deepEqual(plain(page.planBody(VALUES)), { name: 'Shares', cron: '0 3 * * *', retention: 7, store: null, enabled: true,
    folders: ['/srv/a', '/etc'], host: 'h1' });
  const volumes = plain(page.planBody({ ...VALUES, kind: 'volumes', stack: { id: 's9' }, volumes: ['db'], store: 'p', stop_services: true,
    pre_service: 'db', pre_argv: 'pg_dump\n\n -f \n/x' }));
  assert.deepEqual([volumes.stack, volumes.volumes, volumes.store, volumes.stop_services, volumes.pre_hook, volumes.post_hook, 'host' in volumes],
    ['s9', ['db'], 'p', true, { service: 'db', argv: ['pg_dump', '-f', '/x'] }, null, false]);
  assert.ok(!('host' in plain(page.planBody({ ...VALUES, id: 'p1' }))));
});

test('only a finished copy can be fetched, and restored only where the machine allows it', () => {
  const file = (state) => ({ id: 'b1', volume: '/etc', state, created_at: '2026-12-09T03:00:00Z', error: '', warning: '' });
  assert.match(page.backupFilesHtml([file('success')], [], true), /data-file-restore/);
  assert.doesNotMatch(page.backupFilesHtml([file('success')], [], false), /data-file-restore/);
  assert.match(page.backupFilesHtml([file('success')], [], false), /data-file-download/);
  for (const state of ['pending', 'running', 'failed', 'pruned']) {
    assert.doesNotMatch(page.backupFilesHtml([file(state)], [], true), /<button/);
  }
});

test('everything shown is text', () => {
  const bad = '<img src=x>', id = '"><i>';
  const p = plan({ id, name: bad, hostname: bad, folders: [bad], cron: bad, store_name: bad, state: bad });
  const file = { id, volume: bad, state: 'success', created_at: '', error: bad, warning: bad, target: bad, requested_by: bad };
  const j = job({ id, name: bad, hostname: bad, kind: bad, covers: bad, goes_to: bad, last_message: bad });
  const html = [page.backupListHtml(page.backupRows({ plans: [p], jobs: [j] }), 2), page.backupPageHtml({ plan: p, backups: [file], restores: [file], can_restore: true }),
    page.watchedBackupHtml(j), page.watchFieldsHtml(j),
    page.backupStoresHtml({ stores: [{ id, name: bad, s3_url: bad, s3_bucket: bad, plans: 1 }], vigilStorage: true, canManage: true })].join('');
  assert.doesNotMatch(html, /<img|"><i>/);
});

test('a stack is picked by name, with its machine beside it', () => {
  assert.deepEqual(JSON.parse(JSON.stringify(page.stackChoices({ count: 1, results: [{ id: 's1', name: 'web', hostname: 'docker-1' }] }))),
    [{ key: 's1', name: 'web', meta: 'docker-1' }]);
});
