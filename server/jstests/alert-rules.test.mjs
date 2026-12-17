// The alert-rules pane's pure rendering: what a rule row says about which
// hosts a rule applies to (issue #96 scope), and that rule text is escaped.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const w = load('vigil-utils.js', 'vigil-alerts.js');

test('a rule with no scope covers every host', () => {
  assert.equal(w._ruleCovers({ target_tags: [], target_hosts: [], target_site_id: null }), 'Every host');
  assert.equal(w._ruleCovers({}), 'Every host');
});

test('tag, site and host scope each read out, and combine', () => {
  assert.equal(w._ruleCovers({ target_tags: ['db', 'edge'], target_hosts: [], target_site_id: null }),
    'tags: db, edge');
  assert.equal(w._ruleCovers({ target_tags: [], target_hosts: ['a', 'b'], target_site_id: 's1' }),
    'one site, 2 hosts');
  assert.equal(w._ruleCovers({ target_tags: ['db'], target_hosts: ['a'], target_site_id: null }),
    '1 host, tags: db');
});

test('a rule row names the condition and escapes the rule text', () => {
  const html = w._ruleRowHtml({
    id: 'r1', name: '<b>&co', metric: 'disk_used', operator: 'gt', threshold: 90,
    severity: 'critical', duration_seconds: 0, enabled: true,
    target_tags: [], target_hosts: [], target_site_id: null,
  });
  assert.ok(html.includes('&lt;b&gt;&amp;co'), 'rule name is escaped');
  assert.ok(html.includes('disk_used gt 90'), 'condition reads out');
  assert.ok(html.includes('data-act="editAlertRule" data-a1="r1"'), 'edit is wired through the CSP-safe dispatcher');
  assert.ok(!html.includes('<script'), 'no raw markup from rule data');
});
