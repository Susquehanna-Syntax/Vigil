// The rules of the Logs page: what the dialog sends, the ready-made ones, and the list.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-steps.js', 'vigil-target.js', 'vigil-local-admin.js', 'vigil-logs.js', 'vigil-logs-rules.js');
const plain = (v) => JSON.parse(JSON.stringify(v));
const from = { hosts: [{ id: 'h1', hostname: 'web-1', tags: ['web'], site_id: 's1' }], sites: [], tags: ['web'] };
const rule = (more) => ({ id: 'r1', name: 'Web', enabled: true, site_id: null, target: 'tags', target_site: null, target_tags: ['web'], target_hosts: [],
  sources: ['journald'], streams: ['nginx*'], min_severity: 4, exclude_patterns: ['a\\.b', 'GET .* 200'], max_lines_per_minute: 300, ...more });

test('opening a rule and saving it untouched sends the same rule', () => {
  const { id, site_id, ...same } = rule();
  assert.deepEqual(plain(page.logRuleBody(page.logRuleValues(rule()))), same);
});

test('only the machines that were chosen are sent', () => {
  const body = page.logRuleBody({ ...page.logRuleValues(rule()), target: 'all', target_site: 's1' });
  assert.deepEqual(plain([body.target, body.target_site, body.target_tags, body.target_hosts]), ['all', null, [], []]);
});

test('typed text is taken literally, and a pattern goes between slashes', () => {
  assert.equal(page.logSkipPattern('/healthz?x=1'), '/healthz\\?x=1');
  assert.equal(page.logSkipPattern('/GET .* 200/'), 'GET .* 200');
  for (const pattern of ['a\\.b', 'GET .* 200', '\\d+', '/x/', 'plain', '\\/x']) {
    assert.equal(page.logSkipPattern(page.logSkipLine(pattern)), pattern);
  }
});

test('every ready-made rule can be saved as it is, and goes from the list once it is', () => {
  const kinds = page.logKinds().map((k) => k.value);
  for (const s of page.logSuggestions()) {
    const body = page.logRuleBody(page.logRuleValues({ ...s.rule, name: s.name }));
    assert.ok(body.name && body.sources.every((one) => kinds.includes(one)), s.key);
    assert.equal(page._logRuleMissing(page.logRuleValues({ ...s.rule, name: s.name }), from, true), '');
  }
  const [first] = page.logSuggestions();
  assert.match(page.logSuggestionsHtml([]), /data-a1="errors"/);
  assert.doesNotMatch(page.logSuggestionsHtml([{ name: first.name }]), /data-a1="errors"/);
});

test('a site admin makes rules for a site, and has to say which one of several', () => {
  const two = { ...from, sites: [{ id: 's1', name: 'A' }, { id: 's2', name: 'B' }] };
  const v = page.logRuleValues({ name: 'x' });
  assert.match(page._logRuleMissing(v, two, false), /choose A site/);
  assert.equal(page._logRuleMissing({ ...v, target: 'site', target_site: 's2' }, two, false), '');
  assert.equal(page.logRuleSite(v, { ...two, sites: two.sites.slice(0, 1) }), 's1');
});

test('the list says what a rule collects, escapes it, and offers only what may be changed', () => {
  const html = page.logRulesHtml([rule({ name: '<i>', streams: ['<b>'] })], from, true);
  assert.match(html, /Warnings and worse/);
  assert.match(html, /Tagged web \(1 machine\)/);
  assert.doesNotMatch(html, /<i>|<b>(?!&)/);
  assert.match(html, /deleteLogRule/);
  assert.doesNotMatch(page.logRulesHtml([rule()], from, false), /openLogRule|deleteLogRule/);
  assert.match(page.logRulesHtml([rule({ site_id: 's1' })], from, false), /openLogRule/);
});
