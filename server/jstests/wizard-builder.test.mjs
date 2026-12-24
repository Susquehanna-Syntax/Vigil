// The Wizards builder's pure helpers: step and field edits, reordering and the
// conditions that must keep pointing backwards, renames that follow the
// template, the placeholder list, the server's error paths mapped back to the
// step or field they name, the dirty check and the starter templates. The page
// renders whatever these answer, so the decisions are testable without a browser.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const w = load('vigil-utils.js', 'vigil-wizard-builder.js');

// Values the page builds live in the script's own realm, so compare them as
// plain data.
const plain = (v) => JSON.parse(JSON.stringify(v));

const text = (id, extra = {}) => ({ id, type: 'text', label: id, ...extra });
const steps3 = () => [
  { id: 'one', title: 'One', fields: [text('name_x'), { id: 'kind', type: 'choice', options: ['a', 'b'] }] },
  { id: 'two', title: 'Two', fields: [{ id: 'svc', type: 'text', show_if: { field: 'kind', equals: 'a' } }] },
  { id: 'three', title: 'Three', fields: [text('last', { show_if: { field: 'svc', not_empty: true } })] },
];

/* ── Identifiers ─────────────────────────────────────────────────────── */

test('a new field id is free, valid, and never one already taken', () => {
  assert.equal(w.wbFreeId('field', new Set()), 'field');
  assert.equal(w.wbFreeId('field', new Set(['field'])), 'field_2');
  assert.equal(w.wbFreeId('field', new Set(['field', 'field_2'])), 'field_3');
  assert.equal(w.wbFreeId('Hello World!', new Set()), 'hello_world');
  assert.equal(w.wbFreeId('9lives', new Set()), 'f_9lives');
  assert.match(w.wbFreeId('x'.repeat(80), new Set()), /^[a-z][a-z0-9_]{0,39}$/);
});

test('slugs are lowercase words joined by single hyphens, free against the taken ones', () => {
  assert.equal(w.wbSlugify('  Restart a Service!! '), 'restart-a-service');
  assert.equal(w.wbSlugify('***'), 'wizard');
  assert.equal(w.wbFreeSlug('restart', ['restart']), 'restart-2');
  assert.equal(w.wbFreeSlug('restart', ['restart', 'restart-2']), 'restart-3');
});

/* ── Adding, removing and moving ─────────────────────────────────────── */

test('a new step holds one field and takes a free step id', () => {
  const steps = w.wbAddStep(steps3()).steps;
  assert.equal(steps.length, 4);
  const added = steps[3];
  assert.equal(added.fields.length, 1);
  assert.equal(added.fields[0].type, 'text');
  assert.ok(!['one', 'two', 'three'].includes(added.id));
});

test('steps stop at twenty and fields at thirty per step', () => {
  const many = Array.from({ length: 20 }, (_, i) => ({ id: `s${i}`, title: 'T', fields: [text(`f${i}`)] }));
  const refused = w.wbAddStep(many);
  assert.equal(refused.steps.length, 20);
  assert.match(refused.problem, /20/);
  const full = [{ id: 's', title: 'T', fields: Array.from({ length: 30 }, (_, i) => text(`g${i}`)) }];
  assert.match(w.wbAddField(full, 0, 'text').problem, /30/);
});

test('a new field gets a free id and the type default options', () => {
  const r = w.wbAddField(steps3(), 0, 'choice');
  const field = r.steps[0].fields[r.index];
  assert.equal(field.type, 'choice');
  assert.deepEqual(plain(field.options), ['Option 1']);
  assert.equal(field.required, true);
  assert.notEqual(field.id, 'kind');
});

test('removing a step or field hands focus to a neighbour', () => {
  assert.equal(w.wbSelectionAfterRemove(3, 2), 1);
  assert.equal(w.wbSelectionAfterRemove(3, 0), 0);
  assert.equal(w.wbSelectionAfterRemove(1, 0), -1);
});

test('moving within bounds swaps neighbours and leaves the list alone otherwise', () => {
  assert.deepEqual(w.wbMoveItem(['a', 'b', 'c'], 1, 0), ['b', 'a', 'c']);
  assert.deepEqual(w.wbMoveItem(['a', 'b', 'c'], 0, -1), ['a', 'b', 'c']);
  assert.deepEqual(w.wbMoveItem(['a', 'b', 'c'], 2, 3), ['a', 'b', 'c']);
});

test('moving a field that a later condition reads is allowed when it stays before that condition', () => {
  // "kind" moves to the front of step one: still before everything that reads it.
  const r = w.wbMoveField(steps3(), 0, 1, 0);
  assert.equal(r.problem, null);
  assert.deepEqual(r.steps[0].fields.map((f) => f.id), ['kind', 'name_x']);
});

test('moving a step so a condition would point forwards is refused with a reason', () => {
  // Step two's field reads "kind" from step one; moving step one after step two breaks that.
  const r = w.wbMoveStep(steps3(), 0, 1);
  assert.match(r.problem, /kind/);
  assert.deepEqual(r.steps.map((s) => s.id), ['one', 'two', 'three'], 'the refused move changes nothing');
});

test('moving a field above the field its own condition names is refused', () => {
  const steps = [{ id: 's', title: 'T', fields: [
    text('a'), text('b', { show_if: { field: 'a', not_empty: true } }),
  ] }];
  const r = w.wbMoveField(steps, 0, 0, 1);
  assert.match(r.problem, /\ba\b/);
  assert.deepEqual(r.steps[0].fields.map((f) => f.id), ['a', 'b']);
});

/* ── Conditions ──────────────────────────────────────────────────────── */

test('a condition may name only fields asked before it', () => {
  assert.deepEqual(plain(w.wbFieldIdsBefore(steps3(), 1, null)), ['name_x', 'kind']);
  assert.deepEqual(plain(w.wbFieldIdsBefore(steps3(), 0, 1)), ['name_x']);
  assert.deepEqual(plain(w.wbFieldIdsBefore(steps3(), 0, 0)), []);
  assert.deepEqual(plain(w.wbFieldIdsBefore(steps3(), 1, 0)), ['name_x', 'kind']);
});

test('the order check finds no problem in a valid wizard and names the first bad condition', () => {
  assert.deepEqual(plain(w.wbOrderProblems(steps3())), []);
  const bad = steps3();
  bad[0].fields[0].show_if = { field: 'last', equals: 'x' };
  const problems = w.wbOrderProblems(bad);
  assert.equal(problems.length, 1);
  assert.equal(problems[0].stepIndex, 0);
  assert.equal(problems[0].fieldIndex, 0);
});

test('a condition is built from the operator, field and typed value', () => {
  assert.deepEqual(plain(w.wbConditionFor('equals', 'kind', 'a', 'choice')), { field: 'kind', equals: 'a' });
  assert.deepEqual(plain(w.wbConditionFor('equals', 'flag', 'true', 'bool')), { field: 'flag', equals: true });
  assert.deepEqual(plain(w.wbConditionFor('equals', 'n', '4', 'number')), { field: 'n', equals: 4 });
  assert.deepEqual(plain(w.wbConditionFor('in', 'kind', 'a, b ,', 'choice')), { field: 'kind', in: ['a', 'b'] });
  assert.deepEqual(plain(w.wbConditionFor('not_empty', 'kind', '', 'choice')), { field: 'kind', not_empty: true });
});

test('a condition is set on a field or a step and cleared with null', () => {
  const set = w.wbSetCondition(steps3(), 1, 0, { field: 'name_x', not_empty: true });
  assert.deepEqual(plain(set[1].fields[0].show_if), { field: 'name_x', not_empty: true });
  const cleared = w.wbSetCondition(set, 1, 0, null);
  assert.equal('show_if' in cleared[1].fields[0], false);
  const stepCond = w.wbSetCondition(steps3(), 2, null, { field: 'kind', equals: 'b' });
  assert.deepEqual(plain(stepCond[2].show_if), { field: 'kind', equals: 'b' });
});

test('removing a field also drops the conditions that read it, and the usages name them first', () => {
  const uses = w.wbUsages(steps3(), '', 'kind');
  assert.deepEqual(plain(uses.map((u) => u.kind)), ['condition']);
  assert.equal(uses[0].stepIndex, 1);
  const { steps: after, problem } = w.wbRemoveField(steps3(), 0, 1);
  assert.equal(problem, null);
  assert.deepEqual(after[0].fields.map((f) => f.id), ['name_x']);
  assert.equal('show_if' in after[1].fields[0], false, 'the condition that read kind is gone');
});

test('the last field of a step cannot be removed, because a step needs one', () => {
  const r = w.wbRemoveField(steps3(), 1, 0);
  assert.match(r.problem, /at least one field/);
  assert.equal(r.steps[1].fields.length, 1);
});

/* ── Renames and the template ────────────────────────────────────────── */

test('renaming a field updates every condition that names it', () => {
  const r = w.wbRenameField(steps3(), 'kind', 'category');
  assert.equal(r.error, undefined);
  assert.equal(r.steps[0].fields[1].id, 'category');
  assert.deepEqual(plain(r.steps[1].fields[0].show_if), { field: 'category', equals: 'a' });
});

test('a rename to a taken or invalid id is refused and changes nothing', () => {
  assert.match(w.wbRenameField(steps3(), 'kind', 'svc').error, /already/);
  assert.match(w.wbRenameField(steps3(), 'kind', 'Bad Id').error, /lowercase/);
});

test('a rename rewrites placeholders, $if fields and $each sources in the template only where they name the field', () => {
  const template = [
    'name: "{{ answers.kind }}"',
    'other: "{{ answers.kinder }}"',
    'list:',
    '  $each: answers.kind',
    '  $as: x',
    'when:',
    '  $if:',
    '    field: kind',
    '    equals: a',
    '',
  ].join('\n');
  const out = w.wbRenameInTemplate(template, 'kind', 'category');
  assert.match(out, /name: "\{\{ answers\.category \}\}"/);
  assert.match(out, /other: "\{\{ answers\.kinder \}\}"/, 'a longer id is left alone');
  assert.match(out, /\$each: answers\.category/);
  assert.match(out, /field: category/);
});

test('the template refers to a field by its placeholders and directives', () => {
  assert.equal(w.wbTemplateUses('a: "{{ answers.svc.name }}"', 'svc'), true);
  assert.equal(w.wbTemplateUses('a: 1', 'svc'), false);
  assert.equal(w.wbTemplateUses('a: "{{ answers.svcx }}"', 'svc'), false);
});

test('usages name conditions and the template, so a delete can say what still needs the field', () => {
  const steps = steps3();
  const uses = w.wbUsages(steps, 'x: "{{ answers.kind }}"', 'kind');
  assert.deepEqual(plain(uses.map((u) => u.kind)), ['condition', 'template']);
  assert.equal(uses[0].stepIndex, 1);
});

test('placeholders come from the fields, with the picker attributes', () => {
  const steps = [{ id: 's', title: 'T', fields: [
    { id: 'box', type: 'host' }, { id: 'where', type: 'site' }, { id: 'pick', type: 'text' },
  ] }];
  const inserts = plain(w.wbPlaceholders(steps).map((p) => p.insert));
  assert.deepEqual(inserts, [
    '{{ answers.box }}', '{{ answers.box.id }}', '{{ answers.box.name }}', '{{ answers.box.hostname }}',
    '{{ answers.where }}', '{{ answers.where.id }}', '{{ answers.where.name }}',
    '{{ answers.pick }}',
  ]);
});

test('an insert lands at the cursor and moves the cursor after it', () => {
  assert.deepEqual(plain(w.wbInsertAt('abcdef', 2, 4, 'XY')), { text: 'abXYef', caret: 4 });
  assert.deepEqual(plain(w.wbInsertAt('', 0, 0, 'Q')), { text: 'Q', caret: 1 });
});

/* ── Server errors ───────────────────────────────────────────────────── */

test('a step or field path maps to that step or field, with the key it names', () => {
  const steps = steps3();
  const out = w.wbMapServerErrors({ errors: [
    'steps[0].fields[1].regex: must compile as a regular expression',
    'steps[2].show_if: must be an object',
    'steps[1].title: is longer than 200 characters',
  ] }, steps);
  assert.deepEqual(plain(out[0]), { where: 'field', stepIndex: 0, fieldIndex: 1, key: 'regex',
    message: 'must compile as a regular expression' });
  assert.deepEqual(plain(out[1]), { where: 'step', stepIndex: 2, fieldIndex: null, key: 'show_if',
    message: 'must be an object' });
  assert.equal(out[2].where, 'step');
  assert.equal(out[2].key, 'title');
});

test('template, name and slug errors go to their inputs, and a slug clash to the slug', () => {
  const out = w.wbMapServerErrors({ errors: ['template.actions[0]: bad action', 'name: required'] }, steps3());
  assert.deepEqual(plain(out.map((e) => e.where)), ['input', 'input']);
  assert.equal(out[0].input, 'template');
  assert.equal(out[1].input, 'name');
  const clash = w.wbMapServerErrors({ error: "a wizard with slug 'x' already exists" }, steps3());
  assert.equal(clash[0].where, 'input');
  assert.equal(clash[0].input, 'slug');
});

test('a path the builder cannot place is never dropped: it lands in the general area', () => {
  const out = w.wbMapServerErrors({ errors: ['steps[9].title: out of range', 'steps: must be a list', 'something odd'] }, steps3());
  assert.deepEqual(plain(out.map((e) => e.where)), ['general', 'general', 'general']);
  assert.equal(out[2].message, 'something odd');
});

/* ── Dirty check, payloads, drafts ───────────────────────────────────── */

test('the dirty check compares the saved shape, not the order keys were touched in', () => {
  const row = { id: 3, name: 'N', slug: 'n', description: '', icon: '', target: 'task',
    enabled: true, steps: steps3(), template: 't' };
  const draft = w.wbDraftFromRow(row);
  const saved = w.wbSnapshot(draft);
  assert.equal(w.wbIsDirty(draft, saved), false);
  draft.steps[0].title = 'Changed';
  assert.equal(w.wbIsDirty(draft, saved), true);
  assert.equal(row.steps[0].title, 'One', 'the row is not edited in place');
});

test('a payload holds exactly the authoring fields', () => {
  const payload = plain(w.wbPayload(w.wbDraftFromRow({ id: 1, name: 'N', slug: 'n', description: 'd',
    icon: 'i', target: 'app_rule', enabled: false, steps: [], template: 't', builtin: true })));
  assert.deepEqual(Object.keys(payload).sort(),
    ['description', 'enabled', 'icon', 'name', 'slug', 'steps', 'target', 'template']);
});

test('a duplicate is a copy with a new name and a free slug', () => {
  const row = { id: 1, name: 'Restart', slug: 'restart', description: '', icon: '', target: 'task',
    enabled: true, steps: steps3(), template: 't' };
  const copy = plain(w.wbDuplicateDraft(row, ['Restart'], ['restart']));
  assert.equal(copy.name, 'Restart (copy)');
  assert.equal(copy.slug, 'restart-copy');
  assert.equal(copy.template, 't');
});

test('the answers the try pane sends follow each field type', () => {
  const steps = [{ id: 's', title: 'T', fields: [
    { id: 'n', type: 'number' }, { id: 'b', type: 'bool' }, { id: 'm', type: 'multi_choice', options: ['x'] },
    { id: 'blank', type: 'text' }, { id: 't', type: 'text' },
  ] }];
  const answers = plain(w.wbSampleAnswers(steps, { n: '7', b: 'true', m: 'x, y', blank: '', t: 'hello' }));
  assert.deepEqual(answers, { n: 7, b: true, m: ['x', 'y'], t: 'hello' });
});

/* ── Starters ────────────────────────────────────────────────────────── */

test('each target has a starter whose template only names fields it declares', () => {
  for (const target of ['task', 'automation', 'update_policy', 'app_rule']) {
    const { steps, template } = w.wbStarter(target);
    const ids = new Set(steps.flatMap((s) => s.fields.map((f) => f.id)));
    const named = [...template.matchAll(/answers\.([a-z][a-z0-9_]*)/g)].map((m) => m[1]);
    assert.ok(named.length > 0, target);
    for (const id of named) assert.ok(ids.has(id), `${target} names ${id}`);
    assert.equal(w.wbNewDraft(target).target, target);
  }
});

test('a new wizard starts with one step, a starter template, and an unused name', () => {
  const draft = plain(w.wbNewDraft('task', ['New wizard']));
  assert.equal(draft.name, 'New wizard 2');
  assert.equal(draft.target, 'task');
  assert.equal(draft.steps.length, 1);
  assert.ok(draft.template.includes('{{ answers.'));
});

test('unknown target falls back to the task starter', () => {
  assert.deepEqual(plain(w.wbStarter('nope')), plain(w.wbStarter('task')));
});

test('the options text round-trips through one option per line', () => {
  assert.deepEqual(plain(w.wbParseOptions(' a \n\nb\n')), ['a', 'b']);
  assert.equal(w.wbOptionsText(['a', 'b']), 'a\nb');
});

test('changing a field type keeps the common keys and drops the old type config', () => {
  const field = { id: 'x', type: 'choice', label: 'L', options: ['a'], default: 'a', required: false };
  const changed = plain(w.wbChangeFieldType(field, 'host'));
  assert.deepEqual(changed, { id: 'x', type: 'host', label: 'L', required: false });
});

test('a condition value typed by a person is escaped in the markup it is drawn into', () => {
  const hostile = '"><img src=x onerror=alert(1)>';
  const html = w.wbConditionHtml('field', { field: 'a', equals: hostile }, ['a', 'b'], '');
  assert.equal(html.includes('<img'), false, 'no markup comes through');
  assert.ok(html.includes('&quot;&gt;&lt;img'), 'the value is escaped as text');
});

test('a field id typed by a person is escaped where the references list shows it', () => {
  const html = w.wbConditionHtml('step', { field: 'x', not_empty: true }, ['"><b>x</b>'], '');
  assert.equal(html.includes('<b>'), false);
});

test('removing a step also drops the conditions that read its fields', () => {
  const r = w.wbRemoveStep(steps3(), 1);
  assert.equal(r.steps.length, 2);
  assert.equal('show_if' in r.steps[1].fields[0], false);
  assert.equal(w.wbOrderProblems(r.steps).length, 0);
});

test("a task's own field: key is neither a use of an answer nor renamed", () => {
  const own = 'params:\n  field: svc\n';
  assert.equal(w.wbTemplateUses(own, 'svc'), false);
  assert.equal(w.wbRenameInTemplate(own, 'svc', 'unit'), own);
  for (const form of ['$if: {field: svc, equals: a}', '$if: {equals: a, field: "svc"}',
    '$if:\n  field: svc\n  equals: a', '$if:\n  equals: a\n  field: svc']) {
    assert.equal(w.wbTemplateUses(form, 'svc'), true, form);
    assert.equal(w.wbRenameInTemplate(form, 'svc', 'unit'), form.replace('svc', 'unit'));
  }
});

test('"is not answered" keeps its meaning through the editor', () => {
  const c = { field: 'svc', not_empty: false };
  assert.equal(w.wbConditionOp(c), 'empty');
  assert.deepEqual(plain(w.wbConditionFor('empty', 'svc', '', 'text')), c);
  assert.equal(w.wbConditionOp({ field: 'svc', not_empty: true }), 'not_empty');
});

test('a typed schedule becomes the five cron fields', () => {
  const steps = [{ id: 's', title: 'S', fields: [{ id: 'at', type: 'schedule' }] }];
  assert.deepEqual(plain(w.wbSampleAnswers(steps, { at: '0 3 * * 1' })),
    { at: { minute: '0', hour: '3', day: '*', month: '*', weekday: '1' } });
  assert.deepEqual(plain(w.wbSampleAnswers(steps, { at: 'soon' })), { at: 'soon' });
});
