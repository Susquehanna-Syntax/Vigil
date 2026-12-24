import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-steps.js', 'vigil-target.js', 'vigil-local-admin.js', 'vigil-local-admin-edit.js');
const pw = (id, state, more = {}) => ({ id, state, account: 'vigiladmin', created_at: '2027-01-01T00:00:00Z', problem: '', ...more });
const row = (more) => ({ host: 'h1', hostname: 'web-1', account: 'vigiladmin', policy: 'servers', policy_id: 1, refusal: '', passwords: [], ...more });
const policy = (more) => ({ id: 1, name: 'servers', enabled: true, windows_account: 'Administrator', linux_account: 'vigiladmin', rotate_days: 30,
  same_everywhere: false, change_after_reveal: true, create_if_missing: false, proven_at: 'x', target: 'tags', target_tags: ['srv'], target_hosts: [], target_site: null, length: 24, ...more });
const list = (more, p) => page.localAdminRowsHtml([row(more)], p || policy());

test('a machine shows every password that may be in use, and keeps the replaced ones apart', () => {
  const html = list({ passwords: [pw(3, 'unconfirmed', { problem: 'there is no such account' }), pw(2, 'current', { set_at: '2027-01-01T00:00:00Z', revealed_at: '2027-01-01T00:00:00Z', revealed_by: 'sam' }), pw(1, 'previous')] });
  assert.match(html, /did not confirm it/);
  assert.match(html, /there is no such account/);
  assert.match(html, / by sam/);
  assert.equal(html.match(/data-la-reveal/g).length, 2);
  assert.doesNotMatch(html, /data-la-id="1"/);
  assert.equal(html.match(/data-la-earlier/g).length, 1);
  assert.equal(html.match(/web-1/g).length, 1, 'the name is said once');
  assert.doesNotMatch(list({ passwords: [pw(2, 'current')] }), /data-la-earlier/);
});

test('Change now is offered for one machine only when it can work', () => {
  assert.match(list({}), /data-la-rotate/);
  assert.doesNotMatch(list({ passwords: [pw(1, 'pending')] }), /data-la-rotate/);
  assert.doesNotMatch(list({ policy: null }), /data-la-rotate/);
  assert.doesNotMatch(list({}, policy({ same_everywhere: true })), /data-la-rotate/);
  const refused = list({ refusal: 'needs agent 2027.1' });
  assert.match(refused, /Needs agent 2027\.1/);
  assert.doesNotMatch(refused, /data-la-rotate/);
});

test('a thousand machines are drawn a screenful at a time', () => {
  const html = page.localAdminRowsHtml(Array.from({ length: 1200 }, (_, i) => row({ hostname: `pc-${i}` })), policy());
  assert.equal(html.match(/<b>pc-/g).length, 100);
  assert.match(html, /1100 more/);
});

test('the state of an account says what its machines need', () => {
  const state = (p, ...rows) => page.localAdminState(policy(p), rows).text;
  const good = row({ passwords: [pw(1, 'current')] }), bad = row({ passwords: [pw(1, 'unconfirmed')] });
  assert.equal(state({}, good, good), 'All set');
  assert.equal(state({}, good, row({})), '1 of 2 set');
  assert.equal(state({}, good, bad), '1 machine did not confirm');
  assert.equal(state({ proven_at: null }, bad, row({})), 'The first machine failed');
  assert.equal(state({ proven_at: null }, row({})), 'Trying one machine first');
  assert.equal(state({ enabled: false }, good), 'Off');
  assert.equal(state({}), 'No machine yet');
  assert.equal(state({ proven_at: null }, row({ refusal: 'too old' })), 'No machine allows it yet');
});

test('only an install admin is offered changes to an account', () => {
  assert.match(page.localAdminPolicyPageHtml(policy(), [], true, 'x'), /data-la-delete/);
  assert.doesNotMatch(page.localAdminPolicyPageHtml(policy(), [], false, 'x'), /data-la-(all|edit|delete)/);
});

test('the dialog sends what was chosen and nothing left over', () => {
  const v = page.localAdminValues(undefined, policy({ name: '' }));
  assert.equal(v.windows_account + v.linux_account, '', 'nothing is chosen for you');
  Object.assign(v, { name: ' Admins ', linux_account: 'ops ', word: 'same', missing: 'create', look: 'keep', target: 'hosts', target_hosts: ['h1'], target_tags: ['old'], rotate_days: '7' });
  const body = page.localAdminBody(v);
  assert.deepEqual([body.name, body.linux_account, body.same_everywhere, body.create_if_missing, body.change_after_reveal, body.rotate_days],
    ['Admins', 'ops', true, true, false, 7]);
  assert.equal(JSON.stringify([body.target_hosts, body.target_tags, body.target_site]), '[["h1"],[],null]');
});

test('the account box offers a new one first, then those of its own system', () => {
  const known = [{ name: 'Administrator', system: 'windows', hosts: 3 }, { name: 'ops', system: 'linux', hosts: 1 }];
  assert.deepEqual([...page.localAdminChoices(known, 'windows').map((c) => c.name)], ['Create an account', 'Leave these machines alone', 'Administrator']);
});

test('nothing a server or host sends becomes markup', () => {
  const evil = policy({ id: '"><b>', name: '<i>', windows_account: '<u>', linux_account: '<img src=x>', target_tags: ['<p>'] });
  const rows = [row({ policy: '<img src=x>', host: '"><b>', hostname: '<p>', account: '"><u>', refusal: '<i>', passwords: [pw('"><u>', 'unconfirmed', { account: '<script>', problem: '<script>', revealed_at: 'x', revealed_by: '<i>' })] }), row({ refusal: '<i>' })];
  const html = page.localAdminRowsHtml(rows, evil) + page.localAdminSeenHtml(rows) + page.localAdminPoliciesHtml([evil], rows, (p) => page.targetText(p, null));
  assert.doesNotMatch(html, /<img|<i>|<u>|<p>|<script>/);
  const one = page.localAdminPolicyPageHtml(evil, rows, true, '<img src=x>') + page.localAdminAccountHtml(page.localAdminValues(evil, {}));
  assert.doesNotMatch(one, /<img|<i>|<u>|<script>/);
});

test('a dialog lies on top of the host drawer', () => {
  const css = readFileSync(new URL('../static/css/vigil/05-detail-feedback.css', import.meta.url), 'utf8');
  const drawer = Number(css.match(/\.detail-panel \{[^}]*z-index: (\d+)/)[1]);
  const m = page.mountModal('x', {});
  m.open();
  assert.ok(Number(m.overlay.style.zIndex) > drawer);
});

test('the check warns about one password for the machines of several sites', () => {
  const from = { sites: [], tags: [], hosts: [{ id: '1', site_id: 'a' }, { id: '2', site_id: 'b' }] };
  const check = (word) => page._localAdminCheckHtml({ ...page.localAdminValues(undefined, { target_tags: [], target_hosts: [], length: 24, rotate_days: 30 }), linux_account: 'ops', word }, from);
  assert.match(check('same'), /belong to 2 sites/);
  assert.doesNotMatch(check('own'), /belong to/);
});

test('a password that opens other machines has no look-up button for a site admin', () => {
  const button = page._localAdminRevealButton({ host: 'h' }, { id: 1, shared: true });
  assert.match(button, /install admin/);
  assert.doesNotMatch(button, /data-la-reveal/);
});
