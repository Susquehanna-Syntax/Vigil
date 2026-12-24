// The Accounts page: what is worth a look, what is offered, and what is said about a change.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-steps.js', 'vigil-target.js', 'vigil-local-admin.js', 'vigil-local-admin-edit.js', 'vigil-table.js', 'vigil-accounts.js');
const plain = (v) => JSON.parse(JSON.stringify(v));
const host = (more = {}) => ({ host: 'h1', hostname: 'web-1', system: 'linux', name: 'alice', uid: '1001', admin: true, disabled: false,
  shell: '/bin/bash', last_login: null, keys: [], keys_unreadable: false, managed: false, protected: false, can_manage: true, can_delete: true, ...more });
const key = { fingerprint: 'SHA256:abc', comment: 'alice@laptop', managed: true, set_names: ['ops'] };
const group = (...hosts) => ({ name: 'alice', admin: true, hosts });
const cells = (columns, row) => plain(columns.map((c) => c.html(row)));

test('an account is worth a look when it is an admin on some machines, or unused for long', () => {
  const now = Date.parse('2026-12-22T00:00:00Z');
  assert.match(page.accountOddity(group(host(), host({ admin: false })), now), /some machines/);
  assert.match(page.accountOddity(group(host({ last_login: '2026-01-01T00:00:00Z' })), now), /355 days/);
  assert.equal(page.accountOddity(group(host({ last_login: '2026-12-01T00:00:00Z' })), now), '');
  assert.equal(page.accountOddity(group(host()), now), '', 'never reported is not the same as never used');
  assert.equal(page.accountOddity(group(host({ last_login: '2026-01-01T00:00:00Z', disabled: true })), now), '');
});

test('search looks at names and machines, and a filter narrows it', () => {
  const groups = [group(host()), { name: 'bob', hosts: [host({ name: 'bob', hostname: 'db-1', admin: false, keys: [key] })] }];
  const names = (...args) => plain(page.accountsFound(groups, ...args).map((g) => g.name));
  assert.deepEqual(names('DB', ''), ['bob']);
  assert.deepEqual(names('', 'admin'), ['alice']);
  assert.deepEqual(names('', 'keys'), ['bob']);
  assert.deepEqual(names('alice', 'keys'), []);
});

test('only what is allowed is offered', () => {
  assert.match(page.accountPageHtml(group(host()), true), /data-account-rotate[\s\S]*data-account-all="disable"/);
  assert.match(page.accountPageHtml(group(host({ disabled: true })), false), /data-account-all="enable"/);
  assert.doesNotMatch(page.accountPageHtml(group(host({ can_manage: false }), host({ protected: true })), false), /data-account-(all|rotate)/);
  assert.doesNotMatch(page.accountPageHtml(group(host({ managed: true, protected: true })), true), /data-account-rotate/);
});

test('names, machines and key comments are text', () => {
  const bad = '<img src=x onerror=alert(1)>';
  const g = { name: bad, hosts: [host({ name: bad, hostname: bad, shell: bad, keys: [{ ...key, comment: bad, fingerprint: bad, set_names: [bad] }] })] };
  const html = page.accountPageHtml(g, true) + cells(page.accountColumns(), g) + cells(page.accountHostColumns(), g.hosts[0]);
  assert.doesNotMatch(html, /<img/);
});

test('a key is listed once, with every machine it opens', () => {
  const html = page.accountKeysHtml(group(host({ keys: [key] }), host({ hostname: 'web-2', keys: [key] })));
  assert.equal(html.match(/SHA256:abc/g).length, 1);
  assert.match(html, /web-1, web-2/);
  assert.match(html, /Vigil: ops/);
});

test('the answer says how many were sent and which were left alone', () => {
  const skipped = [{ name: 'alice', hostname: 'web-1', reason: 'it would leave this machine without an admin' }];
  assert.deepEqual(plain(page.accountChangeSaid({ queued: 2, skipped: [] }))[1], 'success');
  const [text, kind] = page.accountChangeSaid({ queued: 1, skipped });
  assert.match(text, /Sent for 1 account.*alice@web-1 \(it would leave/);
  assert.equal(kind, 'error');
});

test('letting Vigil change the password starts from this account and its machines', () => {
  const start = page.accountToRotate(group(host(), host({ host: 'h2', system: 'windows' })));
  const v = page.localAdminValues(undefined, { target_tags: [], target_hosts: [] }, start);
  assert.deepEqual(plain([v.name, v.linux_account, v.windows_account, v.target, v.target_hosts]), ['alice', 'alice', 'alice', 'hosts', ['h1', 'h2']]);
});
