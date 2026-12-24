// The browser half of the docker live channel: the frames it writes are the
// ones the agent reads, and its streams survive a dropped socket.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const tick = (ms = 1) => new Promise((r) => setTimeout(r, ms));

class FakeWS {
  constructor(url) { this.url = url; this.sent = []; this.readyState = 0; FakeWS.all.push(this); }
  send(text) { this.sent.push(JSON.parse(text)); }
  close() { this.readyState = 3; if (this.onclose) this.onclose({}); }
  open() { this.readyState = 1; this.onopen({}); }
  recv(frame) { this.onmessage({ data: JSON.stringify(frame) }); }
}

function dial() {
  FakeWS.all = [];
  const w = load('vigil-utils.js', 'vigil-docker-live.js');
  const live = w.connectDockerLive('h1', { baseDelayMs: 1, url: 'wss://x/ws/docker/h1/', WebSocket: FakeWS });
  FakeWS.all[0].open();
  return { live, ws: FakeWS.all[0] };
}

test('a read carries its arguments in the frame, a change in args', () => {
  const { live, ws } = dial();
  live.stream('stats', { target: 'web' }, () => {});
  live.request('inspect', { kind: 'image', ref: 'nginx' });
  live.request('stop', { container_name: 'web' });
  const [stats, inspect, stop] = ws.sent.map(({ id, ...rest }) => rest);
  assert.deepEqual(stats, { op: 'stats', target: 'web' });
  assert.deepEqual(inspect, { op: 'inspect', kind: 'image', ref: 'nginx' });
  assert.deepEqual(stop, { op: 'stop', args: { container_name: 'web' } });
});

test('a request resolves with its data and rejects with the agent\'s words', async () => {
  const { live, ws } = dial();
  const [good, bad] = [live.request('list'), live.request('df')];
  ws.recv({ id: ws.sent[1].id, ok: false, error: 'no engine' });
  ws.recv({ id: ws.sent[0].id, ok: true, data: [{ id: 'a' }] });
  assert.deepEqual([...(await good)].map((r) => r.id), ['a']);
  await assert.rejects(bad, /no engine/);
});

test('a stream that is refused or ends says why, and draws nothing', () => {
  const { live, ws } = dial();
  const seen = [];
  const ended = [];
  live.stream('events', {}, (e) => seen.push(e), (why) => ended.push(why));
  ws.recv({ id: ws.sent[0].id, ok: true, stream: 's1' });
  ws.recv({ stream: 's1', event: { id: 'a' } });
  ws.recv({ ok: false, stream: 's1', error: 'engine went away' });
  live.stream('stats', {}, (e) => seen.push(e), (why) => ended.push(why));
  ws.recv({ id: ws.sent[1].id, ok: false, error: 'at most 8 streams at once' });
  assert.equal(seen.length, 1);
  assert.deepEqual(ended, ['engine went away', 'at most 8 streams at once']);
});

test('a stream cancelled before it has an id is cancelled when it gets one', () => {
  const { live, ws } = dial();
  live.stream('stats', {}, () => {})();
  ws.recv({ id: ws.sent[0].id, ok: true, stream: 's7' });
  assert.equal(ws.sent[1].op, 'cancel');
  assert.equal(ws.sent[1].stream, 's7');
});

test('a dropped socket fails what was asked, dials again and re-asks for the streams', async () => {
  const { live, ws } = dial();
  const status = [];
  live.onStatus((s) => status.push(s));
  live.stream('events', {}, () => {});
  const lost = live.request('list');
  ws.close();
  await assert.rejects(lost, /closed/);
  await tick(5);
  FakeWS.all[1].open();
  assert.deepEqual(FakeWS.all[1].sent.map((f) => f.op), ['events'], 'the request is not repeated');
  assert.deepEqual(status, ['live', 'reconnecting', 'live']);
  live.close();
  await tick(5);
  assert.equal(FakeWS.all.length, 2, 'closing stays closed');
});
