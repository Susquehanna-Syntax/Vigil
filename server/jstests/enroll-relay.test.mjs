// Add Host: the relays the API lists reach "Checks in with", and the command
// for both systems is built from the relay.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const RELAYS = {
  enroll_relay: 'r1',
  relays: [
    { id: 'b', name: 'Built-in', kind: 'builtin', enabled: true, over_limit: false },
    { id: 'r1', name: 'Edge', kind: 'remote', enabled: true, over_limit: false },
    { id: 'r2', name: 'Off', kind: 'remote', enabled: false, over_limit: false },
    { id: 'r3', name: 'Idle', kind: 'remote', enabled: true, over_limit: true },
    { id: 'r4', name: 'Branch', kind: 'remote', enabled: true, over_limit: false },
  ],
};

async function page(body = RELAYS) {
  const w = load('vigil-utils.js', 'vigil-agentprofile-form.js', 'vigil-enroll.js');
  w.__body = body;
  w.$("apiJson = async (url) => (url.includes('/relays/') ? __body : []);");
  return { w, ctx: await w.apfLoadContext() };
}

test('usable remote relays are listed; the built-in, off and idle ones are not', async () => {
  const { ctx } = await page();
  assert.equal(ctx.relays.map((r) => r.id).join(), 'r1,r4');
});

test('a profile that names no relay starts on the default one', async () => {
  const { w, ctx } = await page();
  const v = w._enrollValues({ mode: 'managed', primary_relay: null, fallback_relays: ['r1', 'r4'] }, ctx);
  assert.equal(v.primary_relay, 'r1');
  assert.equal(v.mode, 'managed');
  assert.equal(v.fallback_relays.join(), 'r4');
});

test("a profile's own relay is kept", async () => {
  const { w, ctx } = await page();
  assert.equal(w._enrollValues({ primary_relay: 'r4' }, ctx).primary_relay, 'r4');
});

test('without a default relay the profile is left alone', async () => {
  const { w, ctx } = await page({ enroll_relay: null, relays: [] });
  const profile = { primary_relay: null };
  assert.equal(w._enrollValues(profile, ctx), profile);
});

test('both commands download from the address the API returns', async () => {
  const { w } = await page();
  w.$("_enrollToken = 'tok'; _enrollConfigToken = 'cfg'; _enrollServer = 'https://edge.example.com';");
  assert.match(w._enrollWindowsCmd(), /irm https:\/\/edge\.example\.com\/agent\/install\.ps1 \| iex$/);
  assert.match(w._enrollLinuxCmd(), /^curl -fsSL https:\/\/edge\.example\.com\/agent\/install\.sh /);
});

test('the Settings copy buttons copy the command on screen', async () => {
  const w = load('vigil-utils.js', 'vigil-settings.js');
  w.__copied = [];
  w.$(`document.getElementById = (id) => ({ textContent: 'shown:' + id });
       copyText = async (s) => { __copied.push(s); return true; }; showToast = () => {};`);
  w.copyInstallCmd();
  w.copyInstallCmdPs1();
  assert.equal(w.__copied.join(), 'shown:install-cmd,shown:install-cmd-ps1');
});
