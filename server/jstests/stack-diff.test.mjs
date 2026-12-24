// The stack editor's Changes and Deployment tabs: comparing files and
// variables, and reading what compose said.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const w = load('vigil-utils.js', 'vigil-code-editor.js', 'vigil-stacks.js', 'vigil-stack-review.js');
const same = (x) => JSON.parse(JSON.stringify(x));
const diff = (a, b) => same(w.sideBySide(a, b)).map(r => [r.left && `${r.left.n}${r.left.text}`, r.right && `${r.right.n}${r.right.text}`, r.same]);

test('a changed line faces the one that replaced it', () => {
  assert.deepEqual(diff('a\nb\nc', 'a\nx\nc'), [['1a', '1a', true], ['2b', '2x', false], ['3c', '3c', true]]);
});

test('added and removed lines face nothing, and the numbers stay right', () => {
  assert.deepEqual(diff('a\nb\nc\nd', 'a\nc\nd\ne'),
    [['1a', '1a', true], ['2b', null, false], ['3c', '2c', true], ['4d', '3d', true], [null, '4e', false]]);
});

test('both sides always add up to the two files, however large', () => {
  const lines = (n, f) => Array.from({ length: n }, (_, i) => f(i)).join('\n');
  for (const [a, b] of [['', 'a'], ['a\n\nb', 'b\n\na'], [lines(3000, i => `a${i}`), lines(3000, i => `b${i % 7}`)]]) {
    const rows = same(w.sideBySide(a, b));
    assert.equal(rows.filter(r => r.left).map(r => r.left.text).join('\n'), a);
    assert.equal(rows.filter(r => r.right).map(r => r.right.text).join('\n'), b);
    for (const side of ['left', 'right']) rows.filter(r => r[side]).forEach((r, i) => assert.equal(r[side].n, i + 1));
  }
});

test('variables are compared by name, and a value is never in the answer', () => {
  const rev = { env_keys: ['KEEP', 'OLD', 'GONE', 'EDITED', 'SHOWN'], env_changed: ['OLD'] };
  const rows = [
    { key: 'KEEP', value: '', stored: true }, { key: 'OLD', value: '', stored: true },
    { key: 'EDITED', value: 'secret', stored: true }, { key: 'NEW', value: 'secret' },
    { key: 'SHOWN', value: 'v', original: 'v', stored: true, revealed: true }, { key: ' ', value: '' }];
  const changes = same(w.envChanges(rows, rev));
  assert.deepEqual(changes, [['OLD', 'changed'], ['EDITED', 'changed'], ['NEW', 'added'], ['GONE', 'removed']]);
  assert.doesNotMatch(JSON.stringify(changes), /secret/);
});

test('emptying a value that was shown is a change', () => {
  const row = { key: 'A', value: '', original: 'v', stored: true, revealed: true };
  assert.deepEqual(same(w.envChanges([row], { env_keys: ['A'], env_changed: [] })), [['A', 'changed']]);
});

test('compose output becomes one line per thing, with its last word', () => {
  const out = ' Network media_default  Creating\n Network media_default  Created\n ✔ Container media-web-1  Started 0.4s\n'
    + ' Container media-db-1  Error response\nsome other text\n Volume "media_data"  Created';
  assert.deepEqual(same(w.composeResults(out)), [
    { kind: 'Network', name: 'media_default', state: 'Created' },
    { kind: 'Container', name: 'media-web-1', state: 'Started' },
    { kind: 'Container', name: 'media-db-1', state: 'Error response' },
    { kind: 'Volume', name: 'media_data', state: 'Created' }]);
});
