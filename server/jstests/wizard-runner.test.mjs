// Running a wizard: which questions the answers lead to, what is sent, what is
// plainly wrong, how answers read on the review, where the server's messages
// go, and that nothing a person typed becomes markup.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const w = load('vigil-utils.js', 'vigil-stepper.js', 'vigil-steps.js', 'vigil-target.js', 'vigil-wizard-builder.js', 'vigil-wizard-runner.js');
const plain = (v) => JSON.parse(JSON.stringify(v));

const STEPS = [
  { id: 'one', title: 'One', fields: [
    { id: 'kind', type: 'choice', label: 'Kind', options: ['a', 'b'], labels: { a: 'First' }, default: 'a' },
    { id: 'why', type: 'text', label: 'Why', show_if: { field: 'kind', equals: 'b' } }] },
  { id: 'two', title: 'Two', show_if: { field: 'why', not_empty: true }, fields: [{ id: 'n', type: 'number', label: 'N' }] },
  { id: 'three', title: 'Three', fields: [{ id: 'ok', type: 'bool', label: 'OK' }] },
];
const ids = (plan) => plan.steps.map((s) => [s.id, ...s.fields.map((f) => f.id)].join(' '));

test('only the questions the answers call for are asked and sent', () => {
  const start = w.wrInitial(STEPS);
  assert.deepEqual(plain(start), { kind: 'a', ok: false });
  assert.deepEqual(plain(ids(w.wrPlan(STEPS, start))), ['one kind', 'three ok']);
  const more = w.wrPlan(STEPS, { kind: 'b', why: 'x', n: 4, ok: true });
  assert.deepEqual(plain(ids(more)), ['one kind why', 'two n', 'three ok']);
  // An answer to a question no longer asked neither counts nor travels.
  const back = w.wrPlan(STEPS, { kind: 'a', why: 'x', n: 4, ok: true });
  assert.deepEqual(plain(back.answers), { kind: 'a', ok: true });
});

test('an answer that was emptied is sent as none, so its default does not return', () => {
  assert.deepEqual(plain(w.wrPlan(STEPS, { kind: '', ok: false }).answers), { kind: null, ok: false });
});

test('conditions read answers as the server does', () => {
  assert.equal(w.wrActive({ field: 'x', not_empty: true }, { x: [] }), false);
  assert.equal(w.wrActive({ field: 'x', not_empty: true }, { x: false }), false);
  assert.equal(w.wrActive({ field: 'x', not_empty: false }, {}), true);
  assert.equal(w.wrActive({ field: 'x', in: ['a'] }, { x: 'a' }), true);
  assert.equal(w.wrActive({ field: 'x', equals: 1 }, { x: '1' }), false);
});

test('a missing or out of range answer is named before the server is asked', () => {
  assert.match(w.wrProblem({ type: 'text' }, ''), /answer/);
  assert.equal(w.wrProblem({ type: 'text', required: false }, ''), '');
  assert.equal(w.wrProblem({ type: 'bool' }, false), '');
  assert.equal(w.wrProblem({ type: 'number' }, 0), '');
  assert.match(w.wrProblem({ type: 'number', max: 5 }, 6), /5/);
  assert.match(w.wrProblem({ type: 'duration', min: 3600 }, 60), /1 hour/);
  assert.match(w.wrProblem({ type: 'schedule' }, { minute: '0;x' }), /digits/);
});

test('answers read as words on the review', () => {
  const text = (field, v, names = {}) => w.wrAnswerText(field, v, names);
  assert.equal(text(STEPS[0].fields[0], 'a'), 'First');
  assert.equal(text({ type: 'duration' }, 5400), '90 minutes');
  assert.equal(text({ type: 'duration' }, 172800), '2 days');
  assert.equal(text({ type: 'hosts' }, ['1', '2'], { 1: 'web' }), 'web, 2');
  assert.equal(text({ type: 'schedule' }, { minute: '5', hour: '3', weekday: '1' }), 'Every Monday at 03:05');
  assert.equal(text({ type: 'schedule' }, { minute: '0', hour: '3', day: '9' }), 'Day 9 of every month at 03:00');
  assert.equal(text({ type: 'schedule' }, { minute: '*/5' }), '*/5 * * * *');
});

test('the server messages go to the questions they name', () => {
  const split = w.wrSplitErrors(['answers.kind: required', 'name is required']);
  assert.deepEqual(plain(split), { fields: { kind: 'required' }, other: ['name is required'] });
});

test('nothing typed by a person is drawn as markup', () => {
  const evil = '<img src=x onerror=1>"\'';
  const state = w.$('wrState');
  Object.assign(state, { wizard: { target: 'task', name: evil, steps: [] }, answers: { t: evil }, errors: { t: evil } });
  const field = { id: 't', type: 'text', label: evil, help: evil };
  for (const html of [w.wrFieldHtml(field), w.wrStepHtml({ title: evil, help: evil, fields: [field] }),
    w.wrFieldHtml({ id: 'c', type: 'choice', label: evil, options: [evil], labels: { [evil]: evil } }),
    w.wrFieldHtml({ id: 'm', type: 'multi_choice', label: evil, options: [evil] }),
    w.wrReviewHtml({ steps: [{ title: evil, fields: [field] }] })]) {
    assert.ok(!html.includes('<img'), html);
  }
  state.review = { errors: [evil], yaml: '' };
  assert.ok(!w.wrReviewHtml({ steps: [] }).includes('<img'));
});

test('an option can show other words than its value', () => {
  const typed = 'a = First\nb\n\n c = x = y ';
  assert.deepEqual(plain(w.wbParseOptions(typed)), ['a', 'b', 'c']);
  assert.deepEqual(plain(w.wbParseLabels(typed)), { a: 'First', c: 'x = y' });
  assert.equal(w.wbParseLabels('a\nb'), undefined);
  assert.equal(w.wbOptionsText(['a', 'b'], { a: 'First' }), 'a = First\nb');
});

test('the shared stepper marks the step shown', () => {
  const root = w.document.createElement('div');
  for (let i = 0; i < 2; i += 1) {
    const button = w.document.createElement('button');
    button.className = 'uw-step-btn';
    root.append(button);
  }
  w.stepperShow(root, 0);
  w.stepperMove(root, 5);
  assert.deepEqual([...root.querySelectorAll('.uw-step-btn')].map((b) => b.getAttribute('aria-selected')), ['false', 'true']);
});

test('which machines starts with nothing chosen, never with every machine', () => {
  const steps = [{ id: 's', title: 'S', fields: [{ id: 'who', type: 'machines', label: 'Who' }] }];
  const { who } = plain(w.wrInitial(steps));
  assert.equal(who.target, 'tags');
  assert.ok(w.wrProblem(steps[0].fields[0], who));
  assert.equal(w.wrProblem(steps[0].fields[0], { ...who, target_tags: ['web'] }), '');
  assert.equal(w.wrProblem(steps[0].fields[0], { ...who, target: 'all' }), '');
});
