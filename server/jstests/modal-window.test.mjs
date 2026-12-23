// A dialog that was moved becomes a window. Once closed it must open as an
// ordinary dialog again, above its own overlay.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

test('a closed window forgets where it was, and how high it sat', () => {
  const w = load('vigil-utils.js', 'vigil-modal.js');
  const el = w.document.createElement('div');
  el.className = 'modal floating';
  Object.assign(el.style, { left: '40px', top: '60px', zIndex: '150' });
  w.document.querySelectorAll = (sel) => (sel.includes('.floating') ? [el] : []);
  w._windowCleanup();
  assert.equal(el.classList.contains('floating'), false);
  assert.deepEqual([el.style.left, el.style.top, el.style.zIndex], ['', '', '']);
});
