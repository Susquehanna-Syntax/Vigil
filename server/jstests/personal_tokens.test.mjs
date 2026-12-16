// Settings > Account: the API token section. The rows are built by string
// interpolation and the raw token is shown exactly once, so what these tests
// hold the code to is what the page would hand a browser.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const LIST_URL = '/api/v1/accounts/tokens/';
const DAY = 86400000;

function tokenAt(agoMs) {
  return new Date(Date.now() - agoMs).toISOString();
}

function liveToken(over) {
  return Object.assign({
    id: '7f0f3f2a-8f0e-4f6a-9a2b-1c2d3e4f5a6b',
    name: 'grafana panel',
    prefix: 'Ab3dEf9G',
    created_at: tokenAt(3 * DAY),
    last_used_at: null,
    expires_at: null,
    revoked_at: null,
  }, over);
}

/** A page with the token section on it: the two containers the loader writes
 *  into, plus whatever fields a test needs to type into. */
function page(fields = {}) {
  const w = load('vigil-utils.js', 'vigil-settings.js');
  const ids = {
    'personal-tokens-list': new w.StubElement('div'),
    'personal-tokens-note': new w.StubElement('div'),
    'personal-token-name': new w.StubElement('input'),
    'personal-token-expiry': new w.StubElement('select'),
    'personal-token-create-btn': new w.StubElement('button'),
  };
  for (const [id, value] of Object.entries(fields)) ids[id].value = value;
  w.document.getElementById = (id) => ids[id] || null;
  const toasts = [];
  w.showToast = (message, type) => toasts.push([message, type]);
  return { w, ids, toasts };
}

test('a token name is text in the label and data in the attributes', () => {
  const { w } = page();
  const markup = (name) => w._personalTokenRow(liveToken({ name })).innerHTML;

  const asText = markup('<img src=x onerror=alert(1)>');
  assert.ok(!asText.includes('<img'), asText);
  assert.ok(asText.includes('&lt;img src=x onerror=alert(1)&gt;'), asText);

  // The same name between quotes is a request to close the attribute; the
  // value has to stay inside it.
  const asAttr = markup('"><svg onload=alert(1)>');
  assert.ok(!asAttr.includes('"><svg'), asAttr);
  assert.ok(asAttr.includes('data-a2="&quot;&gt;&lt;svg onload=alert(1)&gt;'), asAttr);
  assert.ok(asAttr.includes('data-a1="7f0f3f2a-8f0e-4f6a-9a2b-1c2d3e4f5a6b"'), asAttr);

  for (const rowMarkup of [asText, asAttr]) {
    assert.ok(!/\son[a-z]+\s*=\s*"/.test(rowMarkup.replace(/&quot;/g, '')), rowMarkup);
  }
});

test('a live row offers both actions and a retired one offers neither', () => {
  const { w } = page();
  const live = w._personalTokenRow(liveToken()).innerHTML;
  assert.ok(live.includes('data-act="regeneratePersonalToken"'), live);
  assert.ok(live.includes('data-act="revokePersonalToken"'), live);

  const revoked = w._personalTokenRow(liveToken({ revoked_at: tokenAt(DAY) })).innerHTML;
  assert.ok(!revoked.includes('data-act='), revoked);
  assert.ok(revoked.includes('revoked '), revoked);

  const lapsed = w._personalTokenRow(liveToken({ expires_at: tokenAt(DAY) })).innerHTML;
  assert.ok(!lapsed.includes('data-act='), lapsed);
  assert.ok(lapsed.includes('expired'), lapsed);

  // A deadline that has not passed is still a token worth rotating.
  const later = w._personalTokenRow(
    liveToken({ expires_at: new Date(Date.now() + DAY).toISOString() })).innerHTML;
  assert.ok(later.includes('data-act="revokePersonalToken"'), later);
  assert.ok(w._tokenRetired({ revoked_at: tokenAt(0), expires_at: null }));
  assert.equal(w._tokenRetired(liveToken()), false);
});

test('the slot note counts the live rows, and every row is still listed', async () => {
  const { w, ids } = page();
  const rows = [
    liveToken({ id: 'a', name: 'live one' }),
    liveToken({ id: 'b', name: 'retired', revoked_at: tokenAt(DAY) }),
    liveToken({ id: 'c', name: 'lapsed', expires_at: tokenAt(DAY) }),
    liveToken({ id: 'd', name: 'live two' }),
  ];
  w.apiJson = async (url) => { assert.equal(url, LIST_URL); return rows; };
  await w.loadPersonalTokens();
  assert.equal(ids['personal-tokens-note'].textContent, '2 of 10 token slots in use.');
  assert.equal(ids['personal-tokens-note'].hidden, false);
  assert.equal(ids['personal-tokens-list'].children.length, rows.length);
  assert.deepEqual(ids['personal-tokens-list'].children.map((r) => r.className),
                  ['user-row', 'user-row', 'user-row', 'user-row']);
});

test('no tokens and a failed load each say which', async () => {
  const empty = page();
  empty.w.apiJson = async () => [];
  await empty.w.loadPersonalTokens();
  assert.equal(empty.ids['personal-tokens-list'].children.length, 1);
  assert.equal(empty.ids['personal-tokens-list'].children[0].textContent, 'No API tokens yet.');
  assert.equal(empty.ids['personal-tokens-note'].textContent, '0 of 10 token slots in use.');

  const broken = page();
  broken.w.apiJson = async () => { throw new Error('403'); };
  await broken.w.loadPersonalTokens();
  assert.equal(broken.ids['personal-tokens-list'].textContent, 'Could not load your API tokens.');
  assert.equal(broken.ids['personal-tokens-list'].children.length, 0);
});

test('create trims the name, sends the chosen expiry and hands the value over', async () => {
  const { w, ids, toasts } = page({ 'personal-token-name': '  grafana panel  ',
                                    'personal-token-expiry': '90' });
  const calls = [];
  const shown = [];
  w.apiJson = async (url, opts) => {
    calls.push([url, opts && opts.method, opts && opts.body]);
    return { id: 'a', name: 'grafana panel', token: 'vpt_secretvalue' };
  };
  w._showPersonalToken = (raw, name) => shown.push([raw, name]);
  await w.createPersonalToken();

  assert.deepEqual(calls, [[LIST_URL, 'POST',
                            JSON.stringify({ name: 'grafana panel', expires_in_days: 90 })]]);
  assert.deepEqual(shown, [['vpt_secretvalue', 'grafana panel']]);
  assert.equal(ids['personal-token-name'].value, '');
  assert.equal(ids['personal-token-expiry'].value, '');
  assert.equal(ids['personal-token-create-btn'].disabled, false);
  assert.equal(toasts.length, 0);
});

test('an empty name is answered on the page, and the error from the server is', async () => {
  const blank = page({ 'personal-token-name': '   ' });
  const calls = [];
  blank.w.apiJson = async (url, opts) => { calls.push([url, opts]); return {}; };
  await blank.w.createPersonalToken();
  assert.deepEqual(calls, []);
  assert.deepEqual(blank.toasts, [['Give the token a name first', 'error']]);

  const refused = page({ 'personal-token-name': 'one too many' });
  refused.w.apiJson = async () => { throw new Error('This account already holds 10 active tokens.'); };
  refused.w._showPersonalToken = () => { throw new Error('shown when nothing was minted'); };
  await refused.w.createPersonalToken();
  assert.deepEqual(refused.toasts, [['This account already holds 10 active tokens.', 'error']]);
  assert.equal(refused.ids['personal-token-name'].value, 'one too many');
  assert.equal(refused.ids['personal-token-create-btn'].disabled, false);
});

test('revoke asks first, then deletes and reloads the list', async () => {
  const { w, ids } = page();
  const calls = [];
  const asked = [];
  w.confirmModal = async (message) => { asked.push(message); return false; };
  w.apiJson = async (url, opts) => { calls.push([url, opts && opts.method]); return []; };
  await w.revokePersonalToken('7f0f/8', 'grafana panel');
  assert.deepEqual(calls, []);
  assert.match(asked[0], /grafana panel/);
  assert.match(asked[0], /stops working straight away/);

  w.confirmModal = async () => true;
  await w.revokePersonalToken('7f0f/8', 'grafana panel');
  assert.deepEqual(calls, [[`${LIST_URL}7f0f%2F8/`, 'DELETE'], [LIST_URL, undefined]]);
  assert.equal(ids['personal-tokens-list'].children.length, 0);
});
