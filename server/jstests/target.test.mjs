import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-steps.js', 'vigil-target.js');
const from = { sites: [{ id: 's1', name: 'Bakery' }], 
  hosts: Array.from({ length: 1500 }, (_, i) => ({ id: `h${i}`, hostname: `pc-${i}`, tags: i < 3 ? ['Web'] : [], site_id: i < 2 ? 's1' : null })) };
const v = (more) => ({ target: 'all', target_site: null, target_tags: [], target_hosts: [], ...more });

test('it counts the machines the server would take in', () => {
  const count = (more) => page.targetHosts(v(more), from).length;
  assert.equal(count({}), 1500);
  assert.equal(count({ target: 'site', target_site: 's1' }), 2);
  assert.equal(count({ target: 'site' }), 0, 'no site is not the machines without one');
  assert.equal(count({ target: 'tags', target_tags: ['web'] }), 3, 'upper and lower case are the same');
  assert.equal(count({ target: 'hosts', target_hosts: ['h7', 'gone'] }), 1);
});

test('it says what is missing before it can go on', () => {
  assert.equal(page.targetMissing(v({})), '');
  for (const target of ['site', 'tags', 'hosts']) assert.notEqual(page.targetMissing(v({ target })), '', target);
  assert.match(page.targetHtml(v({ target: 'tags', target_tags: ['web'] }), from), /Tagged web \(3 machines\)/);
  assert.doesNotMatch(page.targetHtml(v({}), { ...from, sites: [] }), /value="site"/);
});

test('1,500 machines are searched, not scrolled', () => {
  const items = page.machineChoices(from);
  const html = page.manyHtml(items, new Set(['h0']), 'none');
  assert.equal(html.match(/type="checkbox"/g).length, 60);
  assert.match(html, /1440 more/);
  assert.deepEqual(page.manyFound(items, 'web BAKERY').map((h) => h.id), ['h0', 'h1']);
});

test('names from machines never become markup', () => {
  const evil = { sites: [{ id: '"><b>', name: '<i>' }], hosts: [{ id: '"><b>', hostname: '<script>', tags: ['<i>'], site_id: null }] };
  const html = ['site', 'tags', 'hosts'].map((target) => page.targetHtml(v({ target, target_site: '"><b>', target_tags: ['"><u>'] }), evil)).join('')
    + page.manyHtml(page.machineChoices(evil), new Set(), 'none');
  assert.doesNotMatch(html, /<script>|<i>|<u>|"><b>/);
});
