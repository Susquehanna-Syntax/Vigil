// The shared table: order, and never acting on a row that is not shown.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-table.js');
const plain = (v) => JSON.parse(JSON.stringify(v));
const name = { key: 'name', label: 'Name', html: (r) => r.n, sort: (r) => r.n };

test('text sorts the way people read it, numbers as numbers', () => {
  const rows = [{ n: 'web-10', v: 9 }, { n: 'web-2', v: 10 }];
  assert.deepEqual(plain(page.sortRows(rows, name, false).map((r) => r.n)), ['web-2', 'web-10']);
  assert.deepEqual(plain(page.sortRows(rows, { sort: (r) => r.v }, true).map((r) => r.v)), [10, 9]);
  assert.deepEqual(plain(rows.map((r) => r.n)), ['web-10', 'web-2'], 'the rows given are not changed');
});

test('the heading in use says which way it sorts', () => {
  assert.match(page.tableHeadHtml(name, 'name', true), /aria-sort="descending"/);
  assert.doesNotMatch(page.tableHeadHtml(name, 'other', true), /aria-sort/);
  assert.doesNotMatch(page.tableHeadHtml({ key: 'x', label: 'X', html: () => '' }, 'x', false), /<button/);
});

test('an action gets the ticked rows, and not one that has left the list', () => {
  /** @type {Record<string, Function>} */ const on = {};
  const place = { innerHTML: '', querySelector: () => null, addEventListener: (type, fn) => { on[type] = fn; } };
  let got = null;
  const table = page.listTable(place, { columns: [name], rowKey: (r) => r.n, empty: 'None', sortBy: 'name', canPick: (r) => r.n !== 'c',
    actions: [{ key: 'go', label: 'Go', kind: '', run: (rows) => { got = plain(rows.map((r) => r.n)); } }] });
  const press = (dataset) => on.click({ target: { closest: () => ({ dataset }) } });
  table.show([{ n: 'a' }, { n: 'b' }, { n: 'c' }]);
  on.change({ target: { dataset: { tickAll: '' }, checked: true } });
  press({ tableAct: 'go' });
  assert.deepEqual(got, ['a', 'b']);
  table.show([{ n: 'b' }, { n: 'c' }]);
  press({ tableAct: 'go' });
  assert.deepEqual(got, ['b']);
});
