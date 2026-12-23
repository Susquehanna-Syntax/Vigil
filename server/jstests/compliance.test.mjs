// The Compliance page (cis.2d): what the fleet's benchmark scores mean, which
// rules are excused, and when that stops being true. These five helpers make
// every one of those decisions — a score is stored as a fraction, an exception
// as an instant, a rule id as 60 characters of XCCDF — and the page renders
// whatever they answer, so the reading is testable without a browser.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const w = load('vigil-utils.js', 'vigil-nav.js', 'vigil-compliance.js');

const EXC = (over) => ({
  id: 'e1', rule_id: 'xccdf_org.ssgproject.content_rule_sshd_disable_root_login',
  os: 'any', host: 'h1', hostname: 'web-01', tags: [], reason: 'Jump host bans root SSH',
  expires_at: null, active: true, created_by: 'dana', ...over,
});

test('a fraction score reads as a percentage, and a missing one says nothing', () => {
  assert.equal(w._complPct(0.6667), '66.7');
  assert.equal(w._complPct(1), '100');
  assert.equal(w._complPct(0.5), '50');
  assert.equal(w._complPct(0), '0');
  // A scan that assessed nothing has no score, which is not the same as zero.
  assert.equal(w._complPct(null), '—');
});

test('the score tiers go rose to mint as the score climbs', () => {
  assert.equal(w._complScoreColor(1), 'compl-c-mint');
  assert.equal(w._complScoreColor(0.95), 'compl-c-mint');
  assert.equal(w._complScoreColor(0.9), 'compl-c-sky');
  assert.equal(w._complScoreColor(0.8), 'compl-c-lemon');
  assert.equal(w._complScoreColor(0.6), 'compl-c-peach');
  assert.equal(w._complScoreColor(0.2), 'compl-c-rose');
});

test('a rule id reads as its name, with the prefix kept out of the table', () => {
  assert.equal(w._complRuleName('xccdf_org.ssgproject.content_rule_sshd_disable_root_login'),
    'sshd_disable_root_login');
  // A Windows/macOS rule id has no XCCDF prefix at all — show it whole rather
  // than guess at a boundary that is not there.
  assert.equal(w._complRuleName('WIN-L1-0012'), 'WIN-L1-0012');
  assert.equal(w._complRuleName(''), '');
});

test('an exception counts down in days, and a past one is negative', () => {
  const in3 = new Date(Date.now() + 3 * 86400000).toISOString();
  assert.equal(w._complDaysLeft(in3), 3);
  const gone = new Date(Date.now() - 2 * 86400000).toISOString();
  assert.ok(w._complDaysLeft(gone) <= -1, 'an expired grant reads as overdue');
  // No expiry and an unreadable one both say "unknown" rather than "forever":
  // an exception always has a date, so a row without one is a bug worth seeing.
  assert.equal(w._complDaysLeft(null), null);
  assert.equal(w._complDaysLeft('not a date'), null);
});

test('an exception expiring this fortnight is warned about, not just dated', () => {
  const soon = new Date(Date.now() + 5 * 86400000).toISOString();
  assert.ok(w._excRowHtml(EXC({ expires_at: soon })).includes('chip-lemon'));
  const later = new Date(Date.now() + 200 * 86400000).toISOString();
  const row = w._excRowHtml(EXC({ expires_at: later }));
  assert.ok(!row.includes('chip-lemon'), 'a grant with months left is not a warning');
  assert.ok(row.includes(later.slice(0, 10)), 'and it prints the day it ends');
  assert.ok(w._excRowHtml(EXC({ expires_at: later, active: false })).includes('expired'));
});

test('an exception row shows its host or its tags, never both', () => {
  assert.ok(w._excRowHtml(EXC({ hostname: 'web-01' })).includes('web-01'));
  const tagged = w._excRowHtml(EXC({ hostname: '', host: null, tags: ['build', 'linux'] }));
  assert.ok(tagged.includes('>build<') && tagged.includes('>linux<'));
});

test('agent-reported text reaches the row as text, not markup', () => {
  // rule ids and reasons are agent output or free text; a row that interpolated
  // either raw is the XSS this page has to not be.
  const evil = '<img src=x onerror=alert(1)>';
  const row = w._excRowHtml(EXC({ rule_id: evil, reason: evil }));
  assert.ok(!row.includes('<img'), 'the tag itself never survives');
  assert.ok(row.includes('&lt;img'), 'and it shows up escaped, so it is still readable');
});

test('only someone who may grant one is offered Revoke', () => {
  w.$('complState.mayGrant = true');
  assert.ok(w._excRowHtml(EXC({})).includes('revokeComplianceException'));
  w.$('complState.mayGrant = false');
  assert.ok(!w._excRowHtml(EXC({})).includes('revokeComplianceException'),
    'a Viewer reads the exception and cannot withdraw it');
  w.$('complState.mayGrant = true');
});

test('re-rendering the host picker keeps one click handler, so a pick fires once', () => {
  const list = w.document.createElement('div');
  const hosts = [{ id: 'h1', hostname: 'web-01', status: 'online' }];
  let picks = 0;
  // The search box re-renders on every keystroke.
  for (const q of ['', 'w', 'we', 'web']) w._renderPickList(list, hosts, q, () => { picks += 1; });
  const row = { dataset: { complHost: 'h1' } };
  list.dispatchEvent({ type: 'click', target: { closest: () => row } });
  assert.equal(picks, 1);
});
