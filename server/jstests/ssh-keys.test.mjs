import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-local-admin.js', 'vigil-ssh-keys.js');
const set = (more) => ({ id: 's1', name: 'ops', enabled: true, tag: 'srv', user: 'deploy', keys: [{}, {}], ...more });
const at = (hostname, state, more) => ({ set_id: 's1', set_name: 'ops', hostname, state, detail: '', ...more });

test('the list says how far each set has got, and what is wrong', () => {
  const html = page.sshKeysHtml({ sets: [set()], placements: [at('a', 'applied'), at('b', 'failed', { detail: '.ssh is a link' })] });
  assert.match(html, /in place on 1 of 2[^]*2 key\(s\) log in as deploy on hosts tagged srv/);
  assert.match(html, /failed: \.ssh is a link/);
  assert.doesNotMatch(html, />a</, 'a host that has them needs no line');
});

test('a deleted set stays listed until its keys are gone', () => {
  const html = page.sshKeysHtml({ sets: [], placements: [at('a', 'removing')] });
  assert.match(html, /Its keys are being removed/);
  assert.doesNotMatch(html, /data-ssh-edit="s1"/);
});

test('names and messages are text', () => {
  const html = page.sshKeysHtml({ sets: [set({ name: '<b>', user: '<i>', tag: '<u>', id: '"><s>' })],
    placements: [at('<img>', 'x<p>', { set_id: '"><s>', detail: '<script>' })] });
  assert.doesNotMatch(html, /<b>|<i>|<u>|<s>|<img>|x<p>|<script>/);
});
