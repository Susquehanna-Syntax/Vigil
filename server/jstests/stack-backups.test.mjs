// The stack editor's Backups tab shows the stack's plans and copies, as text.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-local-admin.js', 'vigil-code-editor.js', 'vigil-stacks.js', 'vigil-steps.js', 'vigil-backup-jobs.js',
  'vigil-backups.js', 'vigil-stack-backups.js');
const BAD = '<img src=x>';
const plan = { id: '"><i>', name: BAD, stack: 's', stack_name: BAD, volumes: [BAD], cron: BAD, store: 'x', store_name: BAD, state: 'ok' };

test('it says what the machine still has to allow, and everything is text', () => {
  const html = page.sbakHtml({ policies: [plan], backups: [], restores: [], can_back_up: false, can_restore: true });
  assert.match(html, /allow_volume_backup: true/);
  assert.doesNotMatch(html, /allow_volume_restore|<img|"><i>/);
  assert.match(page.sbakHtml({ policies: [], backups: [], restores: [], can_back_up: true, can_restore: true }), /not backed up yet/);
});
