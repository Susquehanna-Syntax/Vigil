// The host drawer's signing key line (issue #66): what it says for a host with
// and without a key, and that only an admin is offered an action.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { load } from './harness.mjs';

const JS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'static', 'js');

function drawer() {
  const ctx = load();
  // The script draws its pinned-hosts bar as it loads, so every id must answer.
  ctx.document.getElementById = () => ctx.document.createElement('div');
  for (const file of ['vigil-utils.js', 'vigil-host-cards.js']) {
    vm.runInContext(fs.readFileSync(path.join(JS_DIR, file), 'utf8'), ctx, { filename: file });
  }
  const el = ctx.document.createElement('div');
  ctx.document.getElementById = (id) => (id === 'detail-agent-key' ? el : null);
  return { el, render: vm.runInContext('_renderDetailAgentKey', ctx) };
}

const KEYED = {
  id: 'h1', agent_key_id: 'abcdef0123456789', agent_key_registered_at: '2026-12-21T12:00:00Z',
  agent_key_rotation_due: false, agent_key_enrol_open: false, agent_key_manage: true,
};
const NO_KEY = { ...KEYED, agent_key_id: '', agent_key_registered_at: null };
const buttons = (el) => el.children.filter((c) => c.tagName === 'BUTTON').map((c) => c.textContent);

test('a host with a key shows its short id, with replace and revoke', () => {
  const { el, render } = drawer();
  render(KEYED);
  assert.equal(el.hidden, false);
  assert.match(el.deepText, /abcdef01/);
  assert.deepEqual(buttons(el), ['Replace key', 'Revoke key']);
});

test('while a new key is due only revoking is offered', () => {
  const { el, render } = drawer();
  render({ ...KEYED, agent_key_rotation_due: true });
  assert.match(el.deepText, /waiting for the agent/);
  assert.deepEqual(buttons(el), ['Revoke key']);
});

test('a host without a key says so, and offers to allow one only when none may be stored', () => {
  const { el, render } = drawer();
  render(NO_KEY);
  assert.match(el.deepText, /token alone/);
  assert.deepEqual(buttons(el), ['Allow a new key']);
  render({ ...NO_KEY, agent_key_enrol_open: true });
  assert.deepEqual(buttons(el), []);
});

test('someone who may not manage keys sees the key and no action', () => {
  const { el, render } = drawer();
  render({ ...KEYED, agent_key_manage: false });
  assert.match(el.deepText, /abcdef01/);
  assert.deepEqual(buttons(el), []);
});

test('the next host does not show the last one\'s key', () => {
  const { el, render } = drawer();
  render(KEYED);
  render(null);
  assert.equal(el.hidden, true);
  assert.equal(el.children.length, 0);
});
