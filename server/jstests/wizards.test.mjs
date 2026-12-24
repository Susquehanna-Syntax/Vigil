// The Wizards page: what the cards say, what the search finds, and which questions
// a wizard made from the builder can ask.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { load } from './harness.mjs';

const w = load('vigil-utils.js', 'vigil-nav.js', 'vigil-table.js', 'vigil-steps.js', 'vigil-target.js', 'vigil-sitepick.js', 'vigil-baselines.js', 'vigil-builder-steps.js',
  'vigil-builder.js', 'vigil-wizard-builder.js', 'vigil-wizards.js');
w.riskBadgeHtml = (risk) => risk;
const builder = vm.runInContext('builder', w);
const plain = (v) => JSON.parse(JSON.stringify(v));
const row = (more) => ({ id: 1, name: 'Reboot', description: 'Restart machines', target: 'plan', template: 'when: event\n', can_run: true, builtin: true, enabled: true, ...more });

test('a card says what the wizard makes and offers only what this person may do', () => {
  const shipped = w.wizardCardHtml(row(), true);
  assert.match(shipped, /1 playbook and 1 automation/);
  assert.match(shipped, /wizardRun/);
  assert.match(shipped, /wizardDuplicate/);
  assert.doesNotMatch(shipped, /wizardEdit|wizardDelete|Yours/);
  const own = w.wizardCardHtml(row({ builtin: false }), true);
  assert.match(own, /wizardEdit/);
  assert.match(own, /Yours/);
  const viewer = w.wizardCardHtml(row({ can_run: false }), false);
  assert.doesNotMatch(viewer, /data-act/);
  assert.ok(!w.wizardCardHtml(row({ name: '<img src=x>', description: '<img src=x>' }), true).includes('<img'));
});

test('the search and the page somebody came from narrow the cards', () => {
  const rows = [row(), row({ name: 'Patch window', target: 'update_policy' }), row({ name: 'New app', target: 'task', description: '' })];
  const names = (typed, target) => plain(w.wizardsFound(rows, typed, target)).map((r) => r.name);
  assert.deepEqual(names('', ''), ['Reboot', 'Patch window', 'New app']);
  assert.deepEqual(names('restart REBOOT', ''), ['Reboot']);
  assert.deepEqual(names('', 'automation'), ['Reboot']);
  assert.deepEqual(names('', 'task'), ['New app']);
});

test('a wizard from the builder can ask for each field, the machines and when', () => {
  builder.cards = [{ action: 'restart_service', label: 'Restart a service', form: [
    { name: 'service_name', label: 'Service name', required: true }, { name: 'timeout', label: 'Timeout', required: false }] }];
  builder.from = { hosts: [], sites: [], tags: [] };
  const plan = w.builderPlan({ steps: [{ kind: 'action', action: 'restart_service', params: {} }] });
  const asks = plain(w.wizardQuestions(plan));
  assert.deepEqual(asks.map((q) => [q.key, q.on, q.must]), [
    ['0.service_name', true, true], ['0.timeout', false, false], ['machines', true, false], ['when', false, false]]);
  const clock = w.builderPlan({ ...plan, when: 'event', event: { trigger: 'schedule' } });
  assert.deepEqual(plain(w.wizardQuestions(clock)).map((q) => q.key).slice(2), ['machines', 'clock']);
  const there = w.builderPlan({ ...plan, when: 'event', event: { trigger: 'event', event: 'alert_sent', same_host: true } });
  assert.deepEqual(plain(w.wizardQuestions(there)).map((q) => q.key).slice(2), []);
});

test('a plan that leaves parts out still opens, and an unusual schedule is not misread', () => {
  const plan = w.builderPlan({ schedule: { minute: '0', hour: '3', dow: '*', dom: '15', month: '*' }, event: { trigger: 'schedule' } });
  assert.equal(plan.event.same_host, false);
  assert.equal(w.builderScheduleText(plan), '0 3 15 * *');
  assert.match(w.builderWhenHtml({ ...plan, when: 'event' }), /written by hand/);
});
