import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const files = ['vigil-utils.js', 'vigil-nav.js', 'vigil-rustdesk.js'];
const { window: page } = load(...files);
const session = (state, more = {}) => ({ id: 's1', host: 'h1', hostname: 'desk-1', username: 'ops', state,
  session_id: '123456789', created_at: '2027-01-04T10:00:00Z', end_reason: '', ...more });
const overview = { relay: 'rd.example.com', not_ready: '', hosts: [], sessions: [] };

test('the ID and password show only while the session lasts', () => {
  for (const state of ['consent_pending', 'consented', 'connected']) {
    const html = page.rustdeskNowHtml(session(state), 'Secret12char', overview);
    assert.match(html, /123456789/);
    assert.match(html, /Secret12char/);
    assert.match(html, /rd\.example\.com/);
  }
  for (const state of ['ended', 'refused', 'expired', 'failed']) {
    const html = page.rustdeskNowHtml(session(state, { end_reason: 'why it ended' }), 'Secret12char', overview);
    assert.doesNotMatch(html, /Secret12char/);
    assert.match(html, /why it ended/);
    assert.match(html, /Ask again/);
  }
});

test('states are in plain words', () => {
  assert.match(page.rustdeskNowHtml(session('consent_pending'), 'x', overview), /Waiting for the person/);
  assert.match(page.rustdeskRowsHtml([session('refused')]), /Refused/);
  assert.match(page.rustdeskNowHtml(null, '', { ...overview, not_ready: 'Set the relay first.' }), /Set the relay first\./);
});

test('only a live session can be ended', () => {
  assert.match(page.rustdeskRowsHtml([session('connected')]), /endRustdesk/);
  assert.doesNotMatch(page.rustdeskRowsHtml([session('ended')]), /endRustdesk/);
});

test('names and reasons are text, not markup', () => {
  const bad = '<img src=x onerror=alert(1)>';
  const mine = session('failed', { hostname: bad, end_reason: bad, username: bad });
  assert.doesNotMatch(page.rustdeskRowsHtml([mine]) + page.rustdeskNowHtml(mine, '', { ...overview, relay: bad }), /<img/);
});
