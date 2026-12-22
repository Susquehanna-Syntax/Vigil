import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-local-admin.js');
const pw = (id, state, more = {}) => ({ id, state, account: 'vigiladmin', created_at: 'x', ...more });
const card = (data) => page.localAdminCardHtml({ host: 'h1', policy: 'servers', refusal: '', passwords: [], ...data });

test('the card says which password is which', () => {
  const html = card({ passwords: [pw(3, 'unconfirmed'), pw(2, 'current', { set_at: 'x', revealed_at: 'x', revealed_by: 'sam' }), pw(1, 'previous')] });
  assert.match(html, /the host did not confirm it/);
  assert.match(html, /shown to sam /);
  assert.ok(html.indexOf('<details>') > html.indexOf('data-a2="2"'), 'earlier ones are folded away');
  assert.ok(html.indexOf('data-a2="1"') > html.indexOf('<details>'));
  assert.equal(html.match(/localAdminReveal/g).length, 3);
});

test('Rotate now is offered only when it can work', () => {
  assert.match(card({}), /localAdminRotate/);
  assert.doesNotMatch(card({ passwords: [pw(1, 'pending')] }), /localAdminRotate/);
  const refused = card({ refusal: 'needs agent 2027.1' });
  assert.match(refused, /needs agent 2027\.1/);
  assert.doesNotMatch(refused, /localAdminRotate/);
  assert.match(card({ policy: null }), /No policy covers this host/);
});

test('nothing a server or host sends becomes markup', () => {
  const html = card({ policy: '<img src=x>', host: '"><b>', refusal: '<i>', passwords: [pw('"><u>', 'current', { account: '<script>' })] });
  assert.doesNotMatch(html, /<img|<b>|<i>|<u>|<script>/);
});

test('a dialog opened from the host drawer lies on top of it', () => {
  const css = readFileSync(new URL('../static/css/vigil/05-detail-feedback.css', import.meta.url), 'utf8');
  const drawer = Number(css.match(/\.detail-panel \{[^}]*z-index: (\d+)/)[1]);
  const m = page.mountModal('x', {});
  m.open();
  assert.ok(Number(m.overlay.style.zIndex) > drawer);
});
