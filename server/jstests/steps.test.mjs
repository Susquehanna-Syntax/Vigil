// The dialog that asks one thing at a time: what it shows, and that text stays text.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-steps.js');

test('every step is named, the current one marked, and Back is only there when there is one', () => {
  const first = page.stepsHtml('New', ['What', 'Where'], 0, '<p>body</p>', 'Next');
  assert.match(first, /aria-current="step"[^>]*>\s*<span>Step 1<\/span>What/);
  assert.doesNotMatch(first, /data-steps-back/);
  assert.match(page.stepsHtml('New', ['What', 'Where'], 1, '', 'Create'), /data-steps-back[^]*Create</);
});

test('titles, choices and labels are text', () => {
  const bad = '<img src=x>';
  const html = page.stepsHtml(bad, [bad], 0, '', bad) + page.stepField(bad, '', bad)
    + page.choiceTiles('k', '', [{ value: '"><i>', title: bad, text: bad }]);
  assert.doesNotMatch(html, /<img|"><i>/);
});
