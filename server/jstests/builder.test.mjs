import assert from 'node:assert/strict';
import { test } from 'node:test';
import vm from 'node:vm';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-table.js', 'vigil-steps.js', 'vigil-target.js', 'vigil-sitepick.js',
  'vigil-baselines.js', 'vigil-builder-steps.js', 'vigil-builder.js');
const builder = vm.runInContext('builder', page);
// vigil-tasks.js, which owns this one, starts timers.
page.riskBadgeHtml = (risk) => `<span>${risk} risk</span>`;

const field = (name, more = {}) => ({ name, label: name, required: true, kind: 'text', choices: [], hint: '', example: '', ...more });
const cards = [
  { action: 'restart_service', label: 'Restart service', group: 'Services', risk: 'standard', form: [field('service_name', { example: 'nginx' })], outputs: [] },
  { action: 'reboot', label: 'Reboot', group: 'Power', risk: 'high', form: [field('delay_seconds', { required: false, kind: 'number' })], outputs: [] },
];
const task = { id: 't1', name: 'Clean "up"', description: 'Old files', risk_level: 'low',
  parsed_spec: { inputs: [{ id: 'days', label: 'Days', required: true, type: 'text' }, { id: 'how', type: 'select', choices: [{ value: 'a' }, { value: 'b' }] }] } };
const hosts = [{ id: 'h1', hostname: 'web-1', tags: ['web'] }, { id: 'h2', hostname: 'db-1', tags: ['db'] }];

function start(more = {}) {
  Object.assign(builder, { cards, tasks: [task], from: { hosts, sites: [], tags: ['web', 'db'] }, events: { alert_sent: 'An alert is sent' }, groups: [], providers: [], drafts: [],
    past: [], at: 0, typed: '', result: null, note: '', plan: page.builderPlan(more) });
  builder.last = JSON.stringify(builder.plan);
  return builder.plan;
}
const restart = (more = {}) => ({ kind: 'action', action: 'restart_service', params: { service_name: 'nginx' }, run: 'worked', ...more });

test('a backup is picked by its name, and one that is gone stays to be seen', () => {
  const html = page.builderFieldHtml(field('backup', { kind: 'name', choices: ['Finance_share'] }), 'Old one');
  assert.match(html, /<option value="Finance_share"[^>]*>Finance_share</);
  assert.match(html, /<option value="Old one" selected[^>]*>Old one</);
});

test('tasks are found by any word, and a click makes a step', () => {
  const plan = start();
  assert.equal(page.builderFound('service restart').map((c) => c.key).join(), 'action:restart_service');
  assert.equal(page.builderFound('old files').map((c) => c.key).join(), 'task:t1');
  page.builderAdd('task:t1');
  page.builderAdd('action:reboot');
  assert.equal(plan.steps.map(page.builderStepName).join(), 'Clean "up",Reboot');
  assert.match(page.builderCardsHtml('reboot'), /high risk[\s\S]*1 added/);
  assert.match(page.builderCardsHtml('clean'), /data-builder-add="task:t1"[\s\S]*Clean "up"/);
  assert.match(page.builderCardsHtml('nothing like it'), /No task matches/);
});

test('each step shows the fields of its action or its task', () => {
  start({ steps: [{ kind: 'task', definition_id: 't1', inputs: {}, run: 'worked' }, { kind: 'action', action: 'reboot', params: {}, run: 'failed' }] });
  const html = page.builderOrderHtml();
  assert.match(html, /data-field="days"[\s\S]*<details[\s\S]*data-field="how"[\s\S]*<option value="b">/);
  assert.match(html, /2\. Reboot[\s\S]*high risk[\s\S]*value="failed" selected[\s\S]*inputmode="numeric"/);
  assert.equal((html.match(/data-run/g) || []).length, 1, 'the first step has nothing before it');
});

test('steps move, copy and go', () => {
  const plan = start({ steps: [restart(), { kind: 'action', action: 'reboot', params: {}, run: 'worked' }] });
  const names = () => plan.steps.map(page.builderStepName).join();
  page.builderStepTool('down', 0);
  assert.equal(names(), 'Reboot,Restart service');
  page.builderStepTool('up', 1);
  page.builderStepTool('copy', 0);
  plan.steps[1].params.service_name = 'sshd';
  assert.equal(plan.steps[0].params.service_name, 'nginx', 'a copy is its own');
  page.builderStepTool('remove', 0);
  assert.equal(names(), 'Restart service,Reboot');
});

test('what is typed goes into the plan', () => {
  const plan = start({ steps: [restart()] });
  const typed = { value: 'caddy', dataset: { field: 'service_name' }, closest: () => ({ dataset: { step: '0' } }) };
  assert.equal(page.builderReadField(typed), true);
  assert.equal(plan.steps[0].params.service_name, 'caddy');
  page.builderSet('time', '03:05');
  page.builderSet('starts', 'alert_sent');
  assert.equal(`${plan.schedule.hour}:${plan.schedule.minute}`, '3:5');
  assert.equal(JSON.stringify(plan.event), JSON.stringify({ trigger: 'event', event: 'alert_sent', min_severity: '', match_text: '', same_host: true }));
  page.builderSet('starts', 'schedule');
  assert.equal(plan.event.trigger, 'schedule');
});

test('every choice of when has its own words and options', () => {
  const said = (more) => page.builderSentence(start({ steps: [restart()], ...more }));
  assert.match(said({ when: 'now' }), /Runs once, right away: Restart service\. On: Every machine \(2 machines\)/);
  assert.match(said({ when: 'always', checks: [{ kind: 'firewall_enabled', os: 'any', params: {} }] }), /every new one.*drifts gets it again/);
  assert.match(said({ when: 'event' }), /Every day, 02:00/);
  assert.match(said({ when: 'event', event: { trigger: 'event', event: 'alert_sent', same_host: true } }), /machine it happens on.*An alert is sent/);
  assert.match(said({ when: 'later' }), /Keeps a playbook/);
  const plan = start({ when: 'waves' });
  builder.groups = [{ tag: 'office', enabled_waves: 3 }];
  plan.wave_groups = ['office'];
  assert.match(page.builderWhenHtml(plan), /Every wave[\s\S]*data-builder-group="office" aria-pressed="true">office · 3 waves/);
  assert.match(page.builderWhenHtml(start({ when: 'event', event: { trigger: 'event', event: 'alert_sent', match_text: '', min_severity: '', same_host: true } })), /How serious/);
});

test('the last step says what is missing, and what will be asked', () => {
  start({ steps: [restart(), restart()], when: 'now' });
  const result = (more) => page.builderResultHtml({ problems: [], hosts: 2, outside_waves: 0, risky_steps: [], needs_code: false, ...more });
  assert.match(result({}), /Ready[\s\S]*It reaches 2 machines now/);
  assert.match(result({ problems: [{ step: 1, text: 'Fill in <x>' }] }), /Missing[\s\S]*2\. Restart service: Fill in &lt;x&gt;/);
  assert.match(result({ outside_waves: 1, risky_steps: [0], needs_code: true }), /1 machine you chose is in none[\s\S]*High risk[\s\S]*two-factor/);
});

test('drafts are listed by name, and an unnamed one can be opened too', () => {
  assert.equal(page.builderDraftsHtml([]), '');
  assert.match(page.builderDraftsHtml([{ id: 'd1', name: '' }, { id: 'd2', name: '<b>' }]), /A draft without a name[\s\S]*&lt;b&gt;/);
});
