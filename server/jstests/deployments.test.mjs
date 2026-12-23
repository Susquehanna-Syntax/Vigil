// Deployments: what waves, rollouts and automations send, and the cards they are shown on.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-cards.js', 'vigil-table.js', 'vigil-steps.js', 'vigil-target.js',
  'vigil-pickers.js', 'vigil-baselines.js', 'vigil-automations.js', 'vigil-waves.js', 'vigil-rollout.js');
const plain = (x) => JSON.parse(JSON.stringify(x));
const EVIL = '<img src=x>"><b>';

test('a card is opened by its name, and the rest is under three dots', () => {
  const html = page.thingCard({ name: 'Nightly', open: 'data-open="1"', actions: [
    { attrs: 'data-run="1"', label: 'Run' }, { attrs: 'data-del="1"', label: 'Delete', menu: true, danger: true }] });
  assert.match(html, /name-link[^>]*data-open="1">Nightly</);
  assert.match(html, /data-del="1" data-danger hidden>Delete</);
  assert.match(html, /data-more-dots[^]*More actions for Nightly/);
  assert.doesNotMatch(page.moreActions('x', [{ attrs: '', label: 'Run' }]), /data-more-dots/);
  assert.doesNotMatch(page.thingCard({ name: EVIL, open: '', actions: [{ attrs: '', label: EVIL, menu: true }] }), /<img|"><b>/);
});

test('a new wave goes last, and an old one keeps its site', () => {
  const v = page.waveValues(null);
  assert.deepEqual([v.order, v.validation_hours, v.enabled], [1, 24, true]);
  Object.assign(v, { name: ' Spares ', tags: ['spare'], site_id: 's1' });
  assert.deepEqual(plain(page.waveBody(v, true)), { name: 'Spares', order: 1, validation_hours: 24, tags: ['spare'], group_tags: [], enabled: true, site_id: 's1' });
  assert.ok(!('site_id' in page.waveBody(v, false)));
  assert.match(page.waveSentence(v), /every machine tagged spare\. Then it waits 24 hours/);
});

test('a rollout walks the waves that are on, all of them or those of a group', () => {
  const waves = [{ name: 'a', enabled: true, group_tags: ['pc'] }, { name: 'b', enabled: false, group_tags: ['pc'] }, { name: 'c', enabled: true, group_tags: [] }];
  const names = (v) => page.rolloutWaves(v, waves).map((w) => w.name).join();
  assert.equal(names({ which: 'every', groups: [] }), 'a,c');
  assert.equal(names({ which: 'groups', groups: ['pc'] }), 'a');
  const v = { kind: 'playbook', id: 'p1', threshold: '20', min: '3', declared: [], inputs: {}, which: 'groups', groups: ['pc', 'srv'] };
  assert.deepEqual(plain(page.rolloutBody(v)), { playbook_id: 'p1', failure_threshold_pct: 20, min_results_before_halt: 3, wave_group_tags: ['pc', 'srv'] });
  assert.equal(page.rolloutBody({ ...v, groups: ['pc'] }).wave_group_tag, 'pc');
  assert.ok(!('wave_group_tag' in page.rolloutBody({ ...v, which: 'every' })));
});

test('an automation is sent as the server names it', () => {
  const v = page.automationValues(null);
  Object.assign(v, { name: 'Disk', event: 'alert_fired', event_rule: 'r1', task_definition: 't1' });
  const event = page.automationBody(v);
  assert.deepEqual([event.trigger, event.event_rule, event.target, event.dispatch_mode, 'cron' in event], ['event', 'r1', 'event_host', 'direct', false]);
  Object.assign(v, { trigger: 'schedule', time: '05:07', dow: '1', where: 'waves' });
  const timed = page.automationBody(v);
  assert.deepEqual(plain(timed.cron), { minute: '7', hour: '5', dom: '*', month: '*', dow: '1' });
  assert.deepEqual([timed.event, timed.event_rule, timed.target, timed.dispatch_mode], ['', null, 'all', 'rollout']);
});

test('an automation for one machine, and one with a cron of its own, come back as they were', () => {
  const v = page.automationValues({ name: 'x', trigger: 'schedule', target: 'host', target_host: 'h1', cron: { minute: '*/15', hour: '*', dom: '*', month: '*', dow: '*' } });
  assert.deepEqual([v.target, plain(v.target_hosts), v.clock, v.where], ['hosts', ['h1'], 'cron', 'chosen']);
  assert.deepEqual([page.automationBody(v).cron.minute, page.automationBody(v).target], ['*/15', 'hosts']);
});
