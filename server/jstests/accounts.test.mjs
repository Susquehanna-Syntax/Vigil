import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-accounts.js');

const host = (more = {}) => ({
  host: 'h1', hostname: 'web-1', name: 'alice', uid: '1001', admin: true, disabled: false,
  shell: '/bin/bash', last_login: null, keys: [], keys_unreadable: false, managed: false,
  protected: false, can_manage: true, can_delete: true, ...more,
});
const key = { fingerprint: 'SHA256:abc', comment: 'alice@laptop', managed: true, set_names: ['ops'] };
const group = (hosts) => ({ name: 'alice', admin: true, hosts });
const html = (hosts, open = ['alice']) => page.accountsHtml([group(hosts)], new Set(open));

test('a closed row sums up the account, an open one lists its hosts', () => {
  const hosts = [host({ keys: [key] }), host({ hostname: 'web-2', admin: false, keys: [key] })];
  const closed = html(hosts, []);
  assert.match(closed, /Admin on 1 of 2/);
  assert.match(closed, /2 hosts/);
  assert.doesNotMatch(closed, /SHA256|data-act="accountDisable"/);
  const opened = html(hosts);
  assert.match(opened, /SHA256:abc/);
  assert.match(opened, /Placed by Vigil: ops/);
  assert.equal(opened.match(/data-act="accountDisable"/g).length, 2);
});

test('only what is allowed on that host is offered', () => {
  assert.doesNotMatch(html([host({ can_manage: false }), host({ protected: true })]), /data-act="account(Dis|En|Del)/);
  assert.match(html([host({ disabled: true })]), /accountEnable/);
  assert.doesNotMatch(html([host({ can_delete: false })]), /accountDelete/);
});

test('names and key comments from a host are text', () => {
  const bad = '<img src=x onerror=alert(1)>';
  const out = page.accountsHtml([{ name: bad, hosts: [host({ name: bad, hostname: bad, shell: bad,
    keys: [{ ...key, comment: bad, fingerprint: bad }] })] }], new Set([bad]));
  assert.doesNotMatch(out, /<img/);
});
