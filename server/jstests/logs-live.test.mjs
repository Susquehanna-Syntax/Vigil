// The Logs page's Live tab: what it offers for a host, what it asks the server
// for, and that a log line reaches the page as text.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const w = load('vigil-utils.js', 'vigil-nav.js', 'vigil-logs.js', 'vigil-logs-live.js');
const plain = (v) => JSON.parse(JSON.stringify(v));

test('a host offers the logs its system keeps', () => {
  const values = (os) => plain(w._liveSources(os).map((s) => s.value));
  assert.deepEqual(values('Windows Server 2025'), ['eventlog', 'container']);
  assert.deepEqual(values('Darwin 25.1'), ['syslog', 'container']);
  assert.deepEqual(values('Debian 13'), ['journald', 'syslog', 'container']);
});

test('a host that cannot be followed says so in the picker', () => {
  const host = { hostname: 'web', status: 'online', live_logs: true };
  assert.equal(w._liveHostRefusal(host), '');
  assert.match(w._liveHostRefusal({ ...host, status: 'offline' }), /Offline/);
  assert.match(w._liveHostRefusal({ ...host, live_logs: false }), /2027\.1/);
});

test('the start frame carries the fields, and no severity as null', () => {
  assert.deepEqual(plain(w._liveStartFrame({ source: 'journald', stream: ' nginx ', severity: '', grep: '' })),
    { op: 'start', source: 'journald', stream: 'nginx', min_severity: null, grep: '' });
  assert.equal(w._liveStartFrame({ source: 'syslog', stream: '', severity: '3', grep: '' }).min_severity, 3);
});

test('a line is text, whatever the host wrote', () => {
  const html = w._liveLineHtml({ ts: 'junk', stream: '<i>', severity: 3, message: '<img src=x onerror=1>' });
  assert.equal(/<img|<i>/.test(html), false);
  assert.ok(html.includes('&lt;img'));
});

test('every reason the server or the agent can give has its own words', () => {
  const codes = ['offline', 'agent_unsupported', 'forbidden', 'signed_out', 'bad_request', 'host_busy', 'user_busy',
    'no_agent', 'agent_left', 'time_limit', 'too_slow', 'no_journal', 'no_file', 'no_event_log', 'no_channel',
    'security_log_off', 'no_container_name', 'no_docker', 'container_not_running', 'log_gone'];
  const said = new Set(codes.map((c) => w._liveEndText(c)));
  assert.equal(said.size, codes.length);
  assert.equal(said.has(w._liveEndText('something new')), false);
});
