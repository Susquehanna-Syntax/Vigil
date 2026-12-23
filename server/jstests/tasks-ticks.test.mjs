// The Tasks page: names that open things, ticked tasks and ticked history rows.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-cards.js', 'vigil-table.js', 'vigil-tasks.js', 'vigil-runhistory.js');

const cells = (columns, row) => columns.map((c) => c.html(row)).join('|');
const row = (more) => ({ id: 't1', run: 'r1', definition: 'd1', host: 'h1', host_hostname: 'web-1', action: '_script', step_label: 'Restart nginx',
  requested_by_username: 'dana', created_at: new Date().toISOString(), state: 'completed', ...more });
const evil = '<img src=x onerror=alert(1)>"><b>';

test('a task card has a box to tick and a name that opens it', () => {
  const html = page.defCardHtml({ id: 'd1', name: 'Restart nginx' }, { ticked: true });
  assert.match(html, /data-def-tick="d1"[^>]*checked/);
  assert.match(html, /name-link[^>]*data-def-edit="d1">Restart nginx</);
  assert.match(html, /data-def-deploy="d1"[^]*data-def-archive="d1"[^>]*hidden/);
  const archived = page.defCardHtml({ id: 'd1', name: 'x', archived_at: '2026-01-01' }, {});
  assert.match(archived, /data-def-restore/);
  assert.doesNotMatch(archived, /data-def-deploy|checked/);
  assert.doesNotMatch(page.defCardHtml({ id: evil, name: evil, description: evil }, {}), /<img|"><b>/);
});

test('the name of a history row opens it', () => {
  assert.match(cells(page.taskHistoryColumns(), row()), /name-link[^>]*data-task-row="t1">Restart nginx<[^]*_script[^]*web-1\|dana[^]*ok">Completed/);
  assert.doesNotMatch(cells(page.taskHistoryColumns(), row({ id: evil, step_label: evil, action: evil, host_hostname: evil, requested_by_username: evil, state: evil })), /<img|"><b>/);
  assert.match(cells(page.runHistoryColumns(), { id: 'r1', name_snapshot: 'Patch night', source: 'playbook', state: 'partial', host_count: 3, step_count: 2, created_at: new Date().toISOString() }),
    /data-run-open="r1">Patch night<[^]*Playbook[^]*bad">Failed on some/);
});

test('ticked rows run again only when they are of one task', () => {
  const calls = [];
  page.openDeployModal = (id, more) => calls.push([id, [...more.hostIds]]);
  page.showToast = (text) => calls.push(text);
  page.rerunTasks([row(), row({ id: 't2', host: 'h2' }), row({ id: 't3' })]);
  page.rerunTasks([row(), row({ definition: 'd2' })]);
  page.rerunTasks([row({ definition: null })]);
  assert.deepEqual(JSON.parse(JSON.stringify(calls[0])), ['d1', ['h1', 'h2']]);
  assert.match(calls[1], /one task/);
  assert.match(calls[2], /playbook/);
});

test('CSV keeps quotes and lines, and a machine cannot put a formula in it', () => {
  assert.equal(page.csvText([['a', 'b'], ['say "hi"\nyou', '=1+1'], [null, 0]]), '"a","b"\r\n"say ""hi""\nyou","\'=1+1"\r\n"","0"');
  for (const lead of ['=', '+', '-', '@', '\t', '\r']) assert.equal(page.csvText([[`${lead}cmd`]]), `"'${lead}cmd"`);
});
