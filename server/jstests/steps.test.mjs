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

/* A dialog that is already in the page. */
function dialog(...parts) {
  const make = (tag, set = {}) => Object.assign(new page.StubElement(tag), set);
  const modal = make('div'), save = make('button', { id: 'save' });
  const fields = parts.map(([name, needed]) => {
    const part = make('section');
    part.dataset.formStep = name;
    const field = make('input', { value: '' });
    if (needed) field.dataset.needed = needed;
    part.appendChild(field);
    modal.appendChild(part);
    return field;
  });
  modal.appendChild(save);
  const shown = () => modal.children.filter((el) => el.dataset.formStep && !el.hidden).map((el) => el.dataset.formStep).join();
  const press = (text) => modal.querySelectorAll('button').find((el) => el.textContent === text).onclick();
  const error = () => modal.querySelectorAll('.steps-error')[0].textContent;
  return { modal, save, fields, shown, press, error };
}

test('a dialog in the page shows one part, and goes on only when it is filled in', () => {
  const d = dialog(['Who', 'Name'], ['What'], ['Check']);
  page.pageDialog(d.modal, { finish: '#save' });
  assert.equal(d.shown(), 'Who');
  assert.equal(d.save.hidden, true);
  d.press('Next');
  assert.deepEqual([d.shown(), d.error()], ['Who', 'Fill in “Name”.']);
  d.fields[0].value = 'dana';
  d.press('Next');
  d.press('Next');
  assert.deepEqual([d.shown(), d.save.hidden, d.error()], ['Check', false, '']);
  d.press('Back');
  assert.equal(d.shown(), 'What');
});

test('something that exists can be saved from every part, and a part can say what is wrong itself', () => {
  const d = dialog(['Machines'], ['Preview'], ['Off']);
  d.modal.children[2].dataset.stepOff = '';
  const seen = [];
  const pages = page.pageDialog(d.modal, { finish: '#save', anytime: true, moved: (part) => seen.push(part.dataset.formStep),
    missing: (part) => (part.dataset.formStep === 'Machines' && !d.fields[0].value ? 'Pick one' : '') });
  assert.equal(d.save.hidden, false);
  d.press('Next');
  assert.equal(d.error(), 'Pick one');
  d.fields[0].value = 'x';
  d.press('Next');
  assert.equal(d.shown().split(',')[0], 'Preview');
  pages.reveal(d.fields[0]);
  assert.equal(seen.at(-1), 'Machines');
  // Opened again, it starts over and has one row of steps, not two.
  page.pageDialog(d.modal, { finish: '#save' });
  assert.equal(d.modal.querySelectorAll('.steps-path').length, 1);
});
