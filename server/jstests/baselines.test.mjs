import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-sitepick.js', 'vigil-baselines.js');

const rule = (kind, params, more = {}) => ({ id: 'r1', kind, params, os: 'any', ...more });
const baseline = (more = {}) => ({ id: 'b1', name: 'Office', description: '', enabled: true, target_tags: ['office'],
  cron_minute: '5', cron_hour: '2', cron_dow: '*', rules: [rule('firewall_enabled', {})], checked: 200, compliant: 199, ...more });
const host = (state, more = {}) => ({ host_id: 'h1', hostname: 'web-1', needs_agent: false, checked_at: null,
  results: [{ rule_id: 'r1', state, observed: { enabled: false } }], ...more });

test('a card says who it covers, when, and never rounds up to 100%', () => {
  const html = page.baselinesHtml([baseline()]);
  assert.match(html, /99% in place/);
  assert.match(html, /Hosts tagged office · 1 rule · Every day at 02:05/);
  assert.match(page.baselinesHtml([baseline({ checked: 0, compliant: 0 })]), /Not checked yet/);
  assert.match(page.baselineWhenText(baseline({ cron_hour: '*/6' })), /5 \*\/6 \* \* \*/);
});

test('rules read as sentences', () => {
  const text = (kind, params) => page.baselineRuleText(rule(kind, params));
  assert.equal(text('service', { name: 'sshd', state: 'running', enabled: true }), 'sshd is running, starts with the system');
  assert.equal(text('service', { name: 'sshd', enabled: false }), 'sshd, does not start with the system');
  assert.equal(text('package', { name: 'curl', present: false }), 'curl is not installed');
});

test('an open host lists what is off and what was found', () => {
  const rows = (h, open = ['h1']) => page.baselineHostsHtml(baseline(), [h], new Set(open));
  assert.match(rows(host('drift')), /1 rule off[\s\S]*The firewall is on[\s\S]*Found: enabled: false/);
  assert.doesNotMatch(rows(host('drift'), []), /Found/);
  assert.match(rows(host('drift', { results: [{ rule_id: 'r1', state: 'drift', observed: { path: '/x', present: false } }] })), /Found: It is not there/);
  assert.match(rows(host('error')), /Could not check/);
  assert.match(rows(host('compliant')), /All in place/);
  assert.match(rows(host('n/a')), /No rule applies/);
  assert.match(rows(host('drift', { needs_agent: true, results: [] })), /Needs agent/);
});

test('a baseline that fixes says which hosts do not let it, and what it changed', () => {
  const b = baseline({ mode: 'enforce' });
  const row = (more) => page.baselineHostsHtml(b, [host('drift', more)], new Set());
  assert.match(row({ can_fix: false }), /allow_baseline_enforce/);
  assert.doesNotMatch(row({ can_fix: true }), /allow_baseline_enforce/);
  assert.doesNotMatch(page.baselineHostsHtml(baseline(), [host('drift', { can_fix: false })], new Set()), /allow_baseline_enforce/);
  const change = { hostname: 'web-1', kind: 'sysctl', params: { key: 'k', value: '0' }, before: { value: '1' }, error: '', created_at: '2027-01-04T10:00:00Z' };
  assert.match(page.baselineChangesHtml([change]), /k is 0[\s\S]*Fixed[\s\S]*Before: value: 1/);
  assert.match(page.baselineChangesHtml([{ ...change, error: 'disk <full>' }]), /Not fixed[\s\S]*disk &lt;full&gt;/);
  assert.match(page.baselineRuleFieldsHtml(rule('firewall_enabled', {})), /does not fix it/);
});

test('a service rule that leaves a question open keeps it open in the editor', () => {
  const fields = page.baselineRuleFieldsHtml(rule('service', { name: 'sshd', state: 'running' }));
  assert.match(fields, /data-param="enabled"><option value="" selected>/);
  assert.match(page.baselineRuleFieldsHtml(rule('service', { name: 'x', enabled: false })), /<option value="false" selected>/);
});

test('what a host or a rule says is text, not markup', () => {
  const bad = '<img src=x onerror=alert(1)>';
  const b = baseline({ name: bad, description: bad, target_tags: [bad], rules: [rule('file_absent', { path: bad })] });
  const out = page.baselinesHtml([b]) + page.baselineRuleHtml(rule('file_content', { path: bad, text: `</textarea>${bad}` }))
    + page.baselineHostsHtml(b, [host('drift', { hostname: bad, results: [{ rule_id: 'r1', state: 'drift', observed: { x: bad } }] })], new Set(['h1']));
  assert.doesNotMatch(out, /<img/);
});
