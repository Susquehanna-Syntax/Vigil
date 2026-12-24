import assert from 'node:assert/strict';
import { test } from 'node:test';
import vm from 'node:vm';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-table.js', 'vigil-steps.js', 'vigil-target.js', 'vigil-pickers.js', 'vigil-statuspages.js');
const state = vm.runInContext('statusPages', page);
state.from = { hosts: [{ id: 'h1', hostname: 'web-01', up: true }, { id: 'h2', hostname: 'db-01', up: false }], sites: [], tags: [] };
state.devices = [{ id: 'd1', name: 'Printer', state: null }];
const sample = (more) => ({ id: 'p1', title: 'Our servers', url: '/status/x/', enabled: true, chosen_only: true, is_primary: true,
  host_ids: ['h1'], host_labels: { h1: 'Website' }, device_ids: ['d1'], device_labels: {}, ...more });
/** The page as it is while somebody looks at it. */
const open = (more) => { const p = sample(more); return { ...p, all: page.statusShowsAll(p), live: p.enabled }; };
const plain = (value) => JSON.parse(JSON.stringify(value));

test('the list says what a page shows', () => {
  assert.equal(page.statusShowsText(sample()), '1 machine, 1 device');
  assert.equal(page.statusShowsText(sample({ chosen_only: false, host_ids: [], device_ids: [] })), 'Every machine');
  assert.equal(page.statusShowsText(sample({ host_ids: [], device_ids: [] })), 'Nothing yet');
});

test('only the chosen machines have a row, not the whole fleet', () => {
  assert.deepEqual(plain(page.statusRows(open()).map((r) => [r.name, r.label, r.state])), [['Printer', '', 'none'], ['web-01', 'Website', 'up']]);
  const all = open({ chosen_only: false, host_ids: [], device_ids: [], host_labels: { h2: 'Database' } });
  assert.deepEqual(plain(page.statusRows(all).map((r) => r.name)), ['db-01']);
});

test('saving a page of chosen machines never turns it into one of every machine', () => {
  const body = page.statusBody(open({ host_ids: [], host_labels: { h1: 'Left over' } }));
  assert.deepEqual(plain([body.chosen_only, body.host_ids, body.host_labels]), [true, [], {}]);
  assert.equal(page.statusBody(open({ chosen_only: false, host_ids: [] })).chosen_only, false);
});

test('an empty page cannot go public, and a title is needed', () => {
  assert.match(page.statusMissing(open({ host_ids: [], device_ids: [] })), /at least one/);
  assert.equal(page.statusMissing(open({ host_ids: [], device_ids: [], enabled: false })), '');
  assert.match(page.statusMissing(open({ title: ' ' })), /title/);
  assert.equal(page.statusMissing(open()), '');
});

test('the free page does not send the badge, a paid setting', () => {
  assert.equal('hide_badge' in page.statusBody(open()), false);
  assert.equal(page.statusBody(open({ is_primary: false, hide_badge: true })).hide_badge, true);
});

test('titles and names are text', () => {
  state.from.hosts.push({ id: '"><s>', hostname: '<b>', up: true });
  const p = open({ title: '<i>', host_ids: ['"><s>'], host_labels: { '"><s>': '"><u>' } });
  assert.doesNotMatch(page.statusPageHtml(p) + page.statusColumns().map((c) => c.html(p)).join(''), /<b><|<i>|<u>|<s>/);
});
