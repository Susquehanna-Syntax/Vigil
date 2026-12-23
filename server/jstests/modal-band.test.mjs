// The colour band on a dialog's header (SQSY design language): which pastel a
// dialog wears, and that only one dialog in a stack wears one.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const tone = (...args) => load('vigil-utils.js', 'vigil-modal.js').bandTone(...args);

test('a dialog takes the colour of the page it opened on', () => {
  assert.equal(tone(undefined, false, undefined, false), 'page');
});

test('a destructive confirm is rose, whatever opened it', () => {
  assert.equal(tone(undefined, true, undefined, false), 'rose');
  assert.equal(tone(undefined, true, 'mint', false), 'rose');
});

test('a trigger lends its colour, and the dialog can name its own', () => {
  assert.equal(tone(undefined, false, 'peach', false), 'peach');
  assert.equal(tone('lemon', true, 'peach', false), 'lemon');
});

test('a dialog opened over another takes its colour, unless it has a reason for its own', () => {
  assert.equal(tone(undefined, false, 'teal'), 'teal');
  assert.equal(tone(undefined, true, 'teal'), 'rose');
});

test('a colour that is not a pastel falls back to the page', () => {
  assert.equal(tone('hotpink', false, undefined, false), 'page');
});
