// The Encryption card in the host drawer (esc.1b). Data arrives from
// /api/v1/escrow/hosts/<id>/ and every string in it originated with an agent,
// so the render escapes it and only ever shows what the server chose to send
// — the sealed keys never cross the wire except through a reveal.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

function escrowCtx() {
  return load('vigil-utils.js', 'vigil-escrow.js');
}

function card(data) {
  const w = escrowCtx();
  return w.window.escrowCardHtml(data);
}

const DATA = {
  host: 'h-1',
  advertised: true,
  allowed: true,
  platform: 'windows',
  action: 'collect',
  collected_at: '2026-12-12T03:00:00Z',
  volumes: [
    { volume: 'C:', protection: 'on', protected: true, key_available: true, added: false, protectors: 1 },
    { volume: 'D:', protection: 'off', protected: false, key_available: true, added: true, protectors: 1 },
  ],
  keys: [
    { id: 7, volume: 'C:', protector_id: '{PROT}', collected_at: '2026-12-12T03:00:00Z', revealed_at: null },
  ],
};

test('renders volumes, protection state and the escrow answer', () => {
  const html = card(DATA);
  assert.match(html, /C:/);
  assert.match(html, /D:/);
  assert.match(html, /On/);
  assert.match(html, /Off/);
  assert.match(html, /Yes/);
  assert.match(html, /2026-12-12/);
});

test('reveal and rotate act on the escrowed key', () => {
  const html = card(DATA);
  assert.match(html, /data-act="escrowRevealKey" data-a1="h-1" data-a2="7"/);
  assert.match(html, /data-act="escrowRotateKey" data-a1="h-1" data-a2="7"/);
});

test('collect now appears for an opted-in host and nowhere else', () => {
  assert.match(card(DATA), /data-act="escrowCollectNow" data-a1="h-1"/);
  const declined = card({ ...DATA, allowed: false });
  assert.doesNotMatch(declined, /escrowCollectNow/);
  assert.match(declined, /allow_recovery_escrow/);
});

test('a host on an old agent is told what is missing', () => {
  const html = card({ ...DATA, advertised: false, volumes: [], keys: [] });
  assert.match(html, /needs agent 2027\.1/);
  assert.doesNotMatch(html, /escrowCollectNow|escrowRevealKey/);
});

test('a host that never reported has no escrow row yet', () => {
  const html = card({ ...DATA, volumes: [], keys: [], collected_at: null, platform: null });
  assert.match(html, /No recovery keys escrowed yet/);
});

test('agent-supplied strings stay strings', () => {
  const nasty = {
    ...DATA,
    volumes: [{ volume: '<img src=x onerror=alert(1)>', protection: 'on',
                protected: true, key_available: false, added: false, protectors: 0 }],
  };
  const html = card(nasty);
  assert.doesNotMatch(html, /<img/);
  assert.match(html, /&lt;img/);
});
