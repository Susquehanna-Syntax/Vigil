// The Compliance page: what it says about a score, a rule and an exception.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-table.js', 'vigil-steps.js', 'vigil-target.js', 'vigil-cards.js', 'vigil-baselines.js', 'vigil-compliance.js');

const plain = (x) => JSON.parse(JSON.stringify(x));
const cells = (columns, row) => columns.map((c) => c.html(row)).join('|');
const days = (n) => new Date(Date.now() + n * 86400000).toISOString();
const RULE = 'xccdf_org.ssgproject.content_rule_sshd_disable_root_login';
const host = (more) => ({ host_id: 'h1', hostname: 'web-1', os: 'linux', score: 0.6667, counts: { fail: 3 }, failed: 3, excepted_count: 0, scanned_at: days(-1), refusal: null, ...more });
const rule = (more) => ({ rule_id: RULE, title: 'No root over SSH', severity: 'high', failed: 2, excepted: 1, passed: 7, unchecked: 0, ...more });
const exception = (more) => ({ id: 'e1', rule_id: RULE, host: 'h1', hostname: 'web-1', tags: [], reason: 'Jump host', expires_at: days(200), active: true, created_by: 'dana', ...more });

test('a score is a percentage, and a machine without one is not a bad one', () => {
  assert.deepEqual([0.6667, 1, 0, null].map((s) => page.complianceScore(s)), ['66.7%', '100%', '0%', '—']);
  assert.match(cells(page.complianceHostColumns(), host()), /data-compl-host="h1">web-1<[^]*warn">66\.7%/);
  const never = cells(page.complianceHostColumns(), host({ score: null, scanned_at: null, refusal: 'needs agent 2027.1' }));
  assert.match(never, /not scanned[^]*needs agent 2027\.1[^]*never/);
  const score = page.complianceHostColumns().find((c) => c.key === 'score');
  assert.ok(score.sort(host({ score: null })) > score.sort(host({ score: 1 })), 'machines without a score come last');
});

test('a rule has its title and its short name, and says on how many machines it fails', () => {
  assert.equal(page.complianceRuleName(RULE), 'sshd_disable_root_login');
  assert.equal(page.complianceRuleName('WIN-L1-0012'), 'WIN-L1-0012');
  assert.match(cells(page.complianceRuleColumns(), rule()), /No root over SSH<[^]*sshd_disable_root_login[^]*bad">High[^]*2 machines\|1 machine\|7 machines\|—/);
  assert.match(cells(page.complianceRuleColumns({ hosts: false }), rule({ result: 'fail', excepted: true, exception_expires_at: '2027-03-01' })), /Excused until/);
});

test('what a rule found is in words, and only failures count as failing', () => {
  const word = (row) => cells([page.complianceHostStateColumns().at(-1)], row).replace(/<[^>]+>/g, '');
  const states = ['pass', 'fail', 'notchecked', 'notapplicable', 'error'];
  assert.deepEqual(states.map((result) => word({ result })), ['Passes', 'Fails', 'Has to be checked by hand', 'Not for this machine', 'Could not be checked']);
  assert.deepEqual(states.filter((result) => page.complianceFails({ result })), ['fail']);
  assert.deepEqual(['compliant', 'drift', 'n/a', '', null].map((state) => word({ state })), ['Passes', 'Fails', 'Not for this machine', 'Not checked yet', 'Not checked yet']);
});

const own = (more) => ({ id: 'o1', kind: 'service', params: { name: 'sshd', state: 'stopped' }, os: 'linux', baseline: 'b1', baseline_name: 'No SSH', enabled: true, hosts: 5, passed: 2, failed: 1, ...more });

test('a rule of your own reads as a sentence, and says where it does not hold', () => {
  assert.match(cells(page.complianceOwnColumns(), own()), /data-compl-own="o1">sshd is stopped<[^]*No SSH<[^]*1 machine\|2 machines\|2 machines/);
  assert.match(cells(page.complianceOwnHostColumns(), own({ state: 'drift', observed: { state: 'running' } })), /bad">Fails<[^]*state: running/);
  const one = { host_id: 'h1', hostname: 'web-1', refusal: null, scan: null, rules: [] };
  assert.match(page.complianceHostHtml(one, [own()]), /Your own rules[^]*id="compl-one-own"/);
  assert.doesNotMatch(page.complianceHostHtml(one), /compl-one-own/);
});

test('an exception says when it ends, and warns in its last two weeks', () => {
  assert.match(page.complianceUntilHtml(exception({ expires_at: days(5) })), /warn">5 days left/);
  assert.doesNotMatch(page.complianceUntilHtml(exception()), /warn/);
  assert.match(page.complianceUntilHtml(exception({ active: false })), /ended/);
  assert.match(cells(page.complianceExceptionColumns(), exception({ host: null, hostname: '', tags: ['build', 'lab'] })), /Tagged build or lab/);
});

test('the search takes every word', () => {
  const rows = [host(), host({ hostname: 'db-1', os: 'windows' })];
  const found = (text) => page.complianceFound(rows, text, (h) => `${h.hostname} ${h.os}`).map((h) => h.hostname).join();
  assert.deepEqual(['', 'WEB', 'db win', 'db linux'].map(found), ['web-1,db-1', 'web-1', 'db-1', '']);
});

test('the page of a machine says why it cannot be scanned', () => {
  const one = { host_id: 'h1', hostname: 'web-1', refusal: 'needs agent 2027.1', scan: null, rules: [] };
  assert.match(page.complianceHostHtml(one), /Not scanned yet[^]*cannot be scanned now: needs agent 2027\.1/);
  const scan = { score: 0.5, counts: { pass: 4, fail: 4, notchecked: 2, notapplicable: 1 }, excepted_count: 1, omitted_rules: 0, finished_at: days(-1) };
  assert.match(page.complianceHostHtml({ ...one, refusal: null, scan }), /50%[^]*Passed<[^]*>4<[^]*>3</);
});

test('an exception covers machines or tags, never both', () => {
  const v = page.complianceExceptionValues({ rules: [RULE], hosts: ['h1', 'h2'] });
  Object.assign(v, { reason: ' Jump host ', until: '2027-06-01', tags: ['build'] });
  assert.deepEqual(plain(page.complianceExceptionBody(v, RULE)), { rule_id: RULE, reason: 'Jump host', expires_at: '2027-06-01', hosts: ['h1', 'h2'] });
  assert.match(page.complianceExceptionSentence(v), /sshd_disable_root_login will not count on 2 machines until/);
  v.target = 'tags';
  assert.deepEqual(plain(page.complianceExceptionBody(v, RULE).tags), ['build']);
  assert.ok(!('hosts' in page.complianceExceptionBody(v, RULE)));
});

test('names from agents and reasons from people are text', () => {
  const evil = '<img src=x onerror=alert(1)>"><b>';
  const html = cells(page.complianceHostColumns(), host({ host_id: evil, hostname: evil, refusal: evil }))
    + cells(page.complianceRuleColumns(), rule({ rule_id: evil, title: evil, severity: evil }))
    + cells(page.complianceExceptionColumns(), exception({ rule_id: evil, hostname: evil, reason: evil, created_by: evil }))
    + page.complianceRuleHtml({ rule_id: evil, title: evil, severity: evil, hosts: [] })
    + cells(page.complianceOwnColumns(), own({ id: evil, params: { name: evil }, baseline_name: evil }))
    + cells(page.complianceOwnHostColumns(), own({ state: evil, observed: { found: evil } }))
    + page.complianceHostHtml({ host_id: evil, hostname: evil, refusal: evil, scan: null, rules: [] });
  assert.doesNotMatch(html, /<img|"><b>/);
});
