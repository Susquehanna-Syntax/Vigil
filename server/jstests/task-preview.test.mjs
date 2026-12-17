// The task editor's preview shows a task's own words: names and parameters
// are whatever its author typed, so they arrive in the page as text.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const w = load('vigil-utils.js', 'vigil-pickers.js');

test('step parameters are shown as text in the preview', async () => {
  const preview = w.document.createElement('div');
  w.document.getElementById = (id) => (id === 'te-preview' ? preview : null);
  w.apiJson = async () => ({ parsed_spec: { name: 'n', actions: [
    { type: 'run_command', params: { command: '<b data-act="x">hi</b>', '<i>': 1 } }] } });
  await w._teValidate('name: n');
  assert.equal(/<b |<i>/.test(preview.innerHTML), false);
  assert.ok(preview.innerHTML.includes('command=&lt;b'));
});
