import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-table.js', 'vigil-steps.js', 'vigil-target.js', 'vigil-sitepick.js', 'vigil-baselines.js');

const rule = (kind, params, more = {}) => ({ id: 'r1', kind, params, os: 'any', ...more });
const baseline = (more = {}) => ({ id: 'b1', name: 'Office', description: '', enabled: true, target: 'tags', target_site: null, target_tags: ['office'], target_hosts: [],
  mode: 'audit', max_tries: 3, playbook: null, playbook_name: '',
  cron_minute: '5', cron_hour: '2', cron_dow: '*', rules: [rule('firewall_enabled', {})], hosts: 200, good: 199, ...more });
const host = (state, more = {}) => ({ host_id: 'h1', hostname: 'web-1', state: 'drift', needs_agent: false, checked_at: null,
  results: [{ rule_id: 'r1', state, observed: { enabled: false } }], ...more });

test('the list says what a baseline gives, to whom, and how many have it', () => {
  assert.equal(page.baselineWhat(baseline({ playbook_name: 'Harden SSH' })), 'Harden SSH · 1 check · Tagged office');
  assert.match(page.baselineBarHtml(baseline()), /199 of 200[\s\S]*max="200" value="199"/);
  assert.match(page.baselineBarHtml(baseline({ hosts: 0 })), /No machine matches/);
  assert.match(page.baselineModeChip(baseline({ mode: 'enforce' })), /Fixed by itself/);
  assert.match(page.baselineModeChip(baseline({ mode: 'enforce', rules: [] })), /Runs once on each/);
  assert.match(page.baselineModeChip(baseline({ mode: 'enforce', enabled: false })), /Off/);
  assert.match(page.baselineWhenText(baseline({ cron_hour: '*/6' })), /5 \*\/6 \* \* \*/);
});

test('rules read as sentences', () => {
  const text = (kind, params) => page.baselineRuleText(rule(kind, params));
  assert.equal(text('service', { name: 'sshd', state: 'running', enabled: true }), 'sshd is running, starts with the system');
  assert.equal(text('service', { name: 'sshd', enabled: false }), 'sshd, does not start with the system');
  assert.equal(text('package', { name: 'curl', present: false }), 'curl is not installed');
});

test('a machine that is off says what was found, and why it is left alone', () => {
  const why = (h, b = baseline()) => page.baselineWhyHtml(b, h);
  assert.match(why(host('drift')), /The firewall is on[\s\S]*Found: enabled: false/);
  assert.match(why(host('drift', { results: [{ rule_id: 'r1', state: 'drift', observed: { path: '/x', present: false } }] })), /Found: It is not there/);
  assert.match(why(host('error')), /Could not check/);
  assert.match(why(host('good', { state: 'unknown', needs_agent: true, results: [] })), /too old/);
  const state = (b, more) => page.baselineHostColumns(b)[1].html(host('drift', more));
  const fixes = baseline({ mode: 'enforce', playbook: null });
  assert.match(state(fixes, { can_fix: false }), /Drifted[\s\S]*allow_baseline_enforce/);
  for (const [b, more] of [[fixes, { can_fix: true }], [{ ...fixes, playbook: 'p1' }, { can_fix: false }], [baseline(), { can_fix: false }]]) {
    assert.doesNotMatch(state(b, more), /allow_baseline_enforce/);
  }
});

test('what the agent changed is listed with what was there before', () => {
  const change = { hostname: 'web-1', kind: 'sysctl', params: { key: 'k', value: '0' }, before: { value: '1' }, error: '', created_at: '2027-01-04T10:00:00Z' };
  assert.match(page.baselineChangesHtml([change]), /k is 0[\s\S]*Fixed[\s\S]*Before: value: 1/);
  assert.match(page.baselineChangesHtml([{ ...change, error: 'disk <full>' }]), /Not fixed[\s\S]*disk &lt;full&gt;/);
  assert.match(page.baselineRuleFieldsHtml(rule('firewall_enabled', {})), /does not fix it/);
});

test('the editor sends what was chosen, and nothing can drift without a check', () => {
  const plain = (x) => JSON.parse(JSON.stringify(x));
  const v = page.baselineValues(baseline({ mode: 'enforce', playbook: 'p1', playbook_name: 'Harden SSH' }));
  v.time = '23:07';
  const body = plain(page.baselineBody(v));
  assert.deepEqual([body.cron_hour, body.cron_minute, body.mode, body.playbook], ['23', '7', 'enforce', 'p1']);
  assert.deepEqual(body.rules, [{ kind: 'firewall_enabled', os: 'any', params: {} }]);
  assert.ok(!('site_id' in body), 'an untouched site is left as it is');
  assert.equal(plain(page.baselineBody({ ...v, rules: [] })).mode, 'audit');
  // A schedule the time field cannot show is kept.
  assert.equal(plain(page.baselineBody(page.baselineValues(baseline({ cron_hour: '*/6' })))).cron_hour, undefined);
  assert.match(page.baselineSentence(v), /runs Harden SSH once on each of these: Tagged office\..*up to 3 times/);
});

test('an unfinished check or an empty baseline is named', () => {
  assert.match(page.baselineRulesMissing({ playbook: null, rules: [] }), /Choose a playbook/);
  assert.match(page.baselineRulesMissing({ playbook: null, rules: [{ kind: 'line_in_file', params: { path: '/x' } }] }), /The whole line/);
  assert.equal(page.baselineRulesMissing({ playbook: 'p1', rules: [] }), '');
});

test('a service rule that leaves a question open keeps it open in the editor', () => {
  const fields = page.baselineRuleFieldsHtml(rule('service', { name: 'sshd', state: 'running' }));
  assert.match(fields, /data-param="enabled"><option value="" selected>/);
  assert.match(page.baselineRuleFieldsHtml(rule('service', { name: 'x', enabled: false })), /<option value="false" selected>/);
});

test('what a host or a rule says is text, not markup', () => {
  const bad = '<img src=x onerror=alert(1)>';
  const b = baseline({ name: bad, description: bad, target_tags: [bad], rules: [rule('file_absent', { path: bad })] });
  const h = host('drift', { hostname: bad, results: [{ rule_id: 'r1', state: 'drift', observed: { x: bad } }] });
  const out = page.baselinePageHtml(b, []) + page.baselineRuleHtml(rule('file_content', { path: bad, text: `</textarea>${bad}` }))
    + page.baselineHostColumns(b).map((c) => c.html(h)).join('');
  assert.doesNotMatch(out, /<img/);
});
