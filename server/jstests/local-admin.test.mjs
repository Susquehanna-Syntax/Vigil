import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-local-admin.js');
const pw = (id, state, more = {}) => ({ id, state, account: 'vigiladmin', created_at: 'x', ...more });
const row = (more) => ({ host: 'h1', hostname: 'web-1', policy: 'servers', refusal: '', passwords: [], ...more });
const list = (more) => page.localAdminHostsHtml([row(more)]);

test('a host shows every password that may be in use, and keeps the replaced ones apart', () => {
  const html = list({ passwords: [pw(3, 'unconfirmed'), pw(2, 'current', { set_at: 'x', revealed_at: 'x', revealed_by: 'sam' }), pw(1, 'previous')] });
  assert.match(html, /the host did not confirm it/);
  assert.match(html, / to sam/);
  assert.equal(html.match(/localAdminReveal/g).length, 2);
  assert.doesNotMatch(html, /data-a2="1"/);
  assert.equal(html.match(/localAdminEarlier/g).length, 1);
  assert.equal(html.match(/web-1/g).length, 1, 'the name is said once');
  assert.doesNotMatch(list({ passwords: [pw(2, 'current')] }), /localAdminEarlier/);
});

test('Rotate now is offered only when it can work', () => {
  assert.match(list({}), /localAdminRotate/);
  assert.doesNotMatch(list({ passwords: [pw(1, 'pending')] }), /localAdminRotate/);
  assert.doesNotMatch(list({ policy: null }), /localAdminRotate/);
  const refused = list({ refusal: 'needs agent 2027.1' });
  assert.match(refused, /needs agent 2027\.1/);
  assert.doesNotMatch(refused, /localAdminRotate/);
});

test('only an install admin is offered the policies to edit', () => {
  const policy = { id: 1, name: 'servers', enabled: true, tag: 'srv', rotate_days: 30 };
  assert.match(page.localAdminPoliciesHtml([policy], true), /data-la-edit="1"/);
  assert.doesNotMatch(page.localAdminPoliciesHtml([policy], false), /data-la-edit/);
});

test('nothing a server or host sends becomes markup', () => {
  const html = list({ policy: '<img src=x>', host: '"><b>', hostname: '<p>', refusal: '<i>', passwords: [pw('"><u>', 'current', { account: '<script>' })] })
    + list({ refusal: '<i>' }) + page.localAdminPoliciesHtml([{ id: '"><b>', name: '<i>', enabled: true, tag: '<u>', rotate_days: 1 }], true);
  assert.doesNotMatch(html, /<img|<b>|<i>|<u>|<p>|<script>/);
});

test('a dialog lies on top of the host drawer', () => {
  const css = readFileSync(new URL('../static/css/vigil/05-detail-feedback.css', import.meta.url), 'utf8');
  const drawer = Number(css.match(/\.detail-panel \{[^}]*z-index: (\d+)/)[1]);
  const m = page.mountModal('x', {});
  m.open();
  assert.ok(Number(m.overlay.style.zIndex) > drawer);
});
