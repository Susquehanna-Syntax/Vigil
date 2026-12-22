// The Containers page on a live host (dx.3c): the last check-in's rows with the
// engine's own events and figures over them, painted in place.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const REPORTED = [
  { name: 'db', container_id: 'old-db', image: 'postgres:17', state: 'running', status: 'Up 1 hour', stack: 'shop',
    cpu_percent: 5, mem_usage_bytes: 100, mem_limit_bytes: 400 },
  { name: 'web', container_id: 'old-web', image: 'nginx:1', state: 'running', status: 'Up 1 hour', stack: 'shop',
    outdated: true, previous_image: 'nginx:0' },
];
const row = (id, more) => ({ id, name: id, image: 'img', state: 'running', status: 'Up', health: '', stack: '', service: '', ...more });
const LIST = [row('web', { image: 'sha256:abc', stack: 'shop' }), row('db', { stack: 'shop' }), row('solo')];
const tick = (ms = 5) => new Promise((r) => { setTimeout(r, ms); });

/** The page on host h1, with a channel the test drives. */
async function open({ probe = { live: true, reason: '' }, list = LIST, saved = null, stacks = [] } = {}) {
  const ctx = load('vigil-utils.js');
  ctx.navigateTo = () => {};
  ctx.setInterval = () => 0;
  if (saved !== null) ctx.localStorage.setItem('vigil-ctr-view', saved);
  const el = (id, tag = 'div') => {
    const e = new ctx.StubElement(tag);
    e.id = id;
    ctx.document.body.appendChild(e);
    return e;
  };
  for (const id of ['docker-stacks', 'docker-count', 'ctr-live-pill', 'containers-empty', 'containers-content',
    'ctr-updates', 'ctr-sort', 'ctr-group-btn', 'ctr-n-containers', 'containers-host']) el(id);
  el('page-containers').className = 'page active';
  const channel = { streams: {}, lists: 0, closed: 0, answer: async () => list,
    request() { this.lists += 1; return this.answer(); },
    stream(op, _args, onEvent, onEnd) { this.streams[op] = { onEvent, onEnd }; },
    onStatus(cb) { this.status = cb; cb('connecting'); },
    close() { this.closed += 1; } };
  const page = { ctx, channel, opened: 0, probe, reported: REPORTED };
  ctx.connectDockerLive = () => { page.opened += 1; return channel; };
  ctx.fetch = async (url) => ({ ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => {
    if (url.endsWith('/docker/live/')) return page.probe;
    if (url.endsWith('/docker-summary/')) return [];
    if (url.endsWith('/containers/')) return page.reported;
    if (url.endsWith('/stacks/')) return stacks;
    return url.includes('update-runs') ? { runs: [] } : { images: [], volumes: [], networks: [], usage: null };
  } });
  const src = await import('node:fs').then((fs) => fs.readFileSync(new URL('../static/js/vigil-containers.js', import.meta.url), 'utf8'));
  (await import('node:vm')).runInContext(src, ctx);
  ctx.$('_ctrLoadView()');
  page.rows = () => ctx.document.querySelectorAll('.ctr-row');
  page.names = () => page.rows().map((r) => r.children[0].innerHTML.match(/ctr-name">([^<]*)/)[1]);
  page.row = (name) => page.rows()[page.names().indexOf(name)];
  page.pill = () => ctx.document.getElementById('ctr-live-pill').textContent;
  page.stat = (name, cell) => page.row(name).children[cell].children[0].textContent;
  page.event = async (id, action, attributes = {}, type = 'container') => {
    channel.streams.events.onEvent({ id, type, action, attributes });
    await tick();
  };
  ctx.$("selectContainersHost('h1')");
  await tick();
  if (probe.live) { channel.status('live'); await tick(); }
  return page;
}

test('live rows keep what only the server knows', async () => {
  const p = await open();
  assert.deepEqual(p.names(), ['solo', 'db', 'web']);
  assert.equal(p.pill(), 'Live');
  const [, image, , , , acts] = p.row('web').children;
  assert.equal(image.innerHTML, 'nginx:1', 'not the hash the engine names');
  assert.match(acts.innerHTML, /data-ctr-update/);
  assert.match(acts.innerHTML, /data-ctr-rollback/);
  assert.equal(p.row('web').dataset.cid, 'web');
  p.ctx.$('_ctrCloseLive()');
});

test('an event writes its own row and nothing else', async () => {
  const p = await open();
  const before = p.rows();
  const writes = [];
  for (const r of before) for (const cell of r.children) {
    const { set, get } = Object.getOwnPropertyDescriptor(p.ctx.StubElement.prototype, 'innerHTML');
    Object.defineProperty(cell, 'innerHTML', { get, set(v) { writes.push(r.dataset.cid); set.call(this, v); } });
  }
  await p.event('db', 'die', { exitCode: '137' });
  assert.deepEqual(p.rows(), before, 'the same elements');
  assert.deepEqual([...new Set(writes)], ['db']);
  assert.match(p.row('db').children[2].innerHTML, /crashed \(exit 137\)/);
  assert.match(p.row('db').children[5].innerHTML, /Start container/);
  assert.equal(p.stat('db', 3), '—', 'a stopped container has no figures');
  await p.event('db', 'start');
  assert.match(p.row('db').children[2].innerHTML, />running</);
  await p.event('db', 'pause');
  assert.match(p.row('db').children[2].innerHTML, />paused</);
  await p.event('db', 'unpause');
  await p.event('db', 'health_status: unhealthy');
  assert.match(p.row('db').children[2].innerHTML, /unhealthy/);
  await p.event('db', 'health_status: healthy');
  assert.doesNotMatch(p.row('db').children[2].innerHTML, /healthy/);
  await p.event('db', 'destroy', {}, 'volume');
  await p.event('db', 'exec_start: sh');
  assert.equal(p.rows().length, 3);
  await p.event('db', 'destroy');
  assert.deepEqual(p.rows(), [before[0], before[2]]);
  assert.equal(p.channel.lists, 1, 'none of it needed a new list');
  p.ctx.$('_ctrCloseLive()');
});

test('new containers are listed once, however many there are', async () => {
  const p = await open();
  p.channel.answer = async () => [...LIST, row('new')];
  p.ctx.$('_ctrLive.listedAt = 0');
  for (const id of ['a', 'b', 'new']) p.channel.streams.events.onEvent({ id, type: 'container', action: 'create', attributes: {} });
  await tick(20);
  assert.equal(p.channel.lists, 2);
  assert.deepEqual(p.names(), ['new', 'solo', 'db', 'web']);
  p.channel.streams.events.onEvent({ id: 'c', type: 'container', action: 'create', attributes: {} });
  await tick(20);
  assert.equal(p.channel.lists, 2, 'not again within a second');
  p.ctx.$('_ctrCloseLive()');
});

test('figures move without redrawing or reordering', async () => {
  const p = await open({ saved: '{"sort":"cpu","group":false}' });
  assert.deepEqual(p.names(), ['db', 'solo', 'web'], 'the last check-in has a figure for db alone');
  assert.equal(p.stat('solo', 3), '—');
  const { onEvent } = p.channel.streams.stats;
  onEvent({ id: 'web', name: 'web', cpu_percent: 250, mem_usage_bytes: 1024, mem_limit_bytes: 2048 });
  onEvent({ id: 'gone', name: 'gone', cpu_percent: 1 });
  await tick();
  assert.equal(p.stat('web', 3), '250.0%');
  const [text, bar] = p.row('web').children[4].children;
  assert.equal(text.textContent, '1 KB');
  assert.equal(text.title, '1 KB / 2 KB');
  assert.equal(bar.children[0].style.width, '50.0%');
  assert.equal(p.row('web').children[3].children[1].children[0].style.width, '100.0%');
  assert.deepEqual(p.names(), ['db', 'solo', 'web']);
  p.ctx.$('_ctrRedraw()');
  assert.deepEqual(p.names(), ['web', 'db', 'solo'], 'the next redraw sorts');
  p.ctx.$('_ctrCloseLive()');
});

test('a host that is not live says why, and shows its last report', async () => {
  for (const [reason, words] of [['offline', /offline/], ['agent_unsupported', /agent/]]) {
    const p = await open({ probe: { live: false, reason } });
    assert.match(p.pill(), new RegExp('^Snapshot: .*' + words.source));
    assert.deepEqual(p.names(), ['db', 'web']);
    assert.equal(p.opened, 0);
  }
});

test('a dropped channel never leaves old rows up as live', async () => {
  const p = await open();
  const held = [];
  p.ctx.setTimeout = (fn, ms) => { held.push([fn, ms]); return held.length; };
  p.channel.status('reconnecting');
  assert.equal(p.pill(), 'Reconnecting…');
  assert.equal(p.names().length, 3);
  const [[giveUp, ms]] = held;
  assert.equal(ms, 30000);
  p.ctx.setTimeout = setTimeout;
  giveUp();
  await tick();
  assert.match(p.pill(), /^Snapshot/);
  assert.deepEqual(p.names(), ['db', 'web']);
  assert.equal(p.channel.closed, 1);
  p.ctx.$('refreshContainers()');
  await tick();
  assert.equal(p.opened, 2, 'the refresh tries again');
  p.ctx.$('_ctrCloseLive()');
});

test('coming back in time lists again', async () => {
  const p = await open();
  p.channel.status('reconnecting');
  p.channel.answer = async () => [row('solo')];
  p.channel.status('live');
  await tick();
  assert.equal(p.pill(), 'Live');
  assert.deepEqual(p.names(), ['solo']);
  assert.equal(p.ctx.$('_ctrLive.lostTimer'), null);
  p.ctx.$('_ctrCloseLive()');
});

test('a host that refuses, or an event stream that ends, falls back', async () => {
  const p = await open();
  p.channel.streams.events.onEnd('the engine went away');
  await tick();
  assert.equal(p.pill(), 'Snapshot: the engine went away');
  p.channel.answer = async () => { throw new Error('live Docker is off'); };
  p.ctx.$('refreshContainers()');
  await tick();
  p.channel.status('live');
  await tick();
  assert.equal(p.pill(), 'Snapshot: live Docker is off');
  assert.deepEqual(p.names(), ['db', 'web']);
});

test('a list read before an event is read again', async () => {
  const p = await open();
  let give;
  p.channel.answer = () => new Promise((r) => { give = r; });
  p.ctx.$('_ctrList(_ctrLive)');
  p.ctx.$('_ctrLive.listedAt = 0');
  await p.event('db', 'die', { exitCode: '0' });
  p.channel.answer = async () => [row('db', { state: 'exited', status: 'Exited (0) 1 second ago' })];
  give(LIST);
  await tick(20);
  assert.equal(p.channel.lists, 3);
  assert.match(p.row('db').children[2].innerHTML, /stopped/);
  p.ctx.$('_ctrCloseLive()');
});

test('changing host or leaving the page closes the channel', async () => {
  const p = await open();
  const { onEvent } = p.channel.streams.events;
  p.ctx.$("selectContainersHost('h2')");
  assert.equal(p.channel.closed, 1);
  assert.equal(p.pill(), '');
  onEvent({ id: 'db', type: 'container', action: 'destroy', attributes: {} });
  await tick();
  assert.ok(p.names().includes('db'), 'a late event of the old channel is ignored');
  p.ctx.$("navigateTo('monitor')");
  assert.equal(p.channel.closed, 2);
});

test('a probe answered after the host changed opens nothing', async () => {
  const p = await open({ probe: { live: false, reason: 'offline' } });
  p.probe = { live: true };
  p.ctx.$("refreshContainers(); containersHostId = null;");
  await tick();
  assert.equal(p.opened, 0);
});

test('a stack that is down is listed on a live host too', async () => {
  const p = await open({ stacks: [{ project: 'blog', ownership: 'managed' }, { project: 'shop', ownership: 'managed' }] });
  const blocks = p.ctx.document.getElementById('docker-stacks').children.map((b) => b.innerHTML || b.children[0].innerHTML);
  assert.equal(blocks.length, 3);
  assert.match(blocks[2], /blog.*down/s);
  p.ctx.$('_ctrCloseLive()');
});

test('the view is remembered, and junk is not', async () => {
  const p = await open({ probe: { live: false, reason: 'offline' }, saved: '{"sort":"evil","group":"x"}' });
  assert.deepEqual({ ...p.ctx.$('ctrView') }, { sort: 'name', group: true });
  p.ctx.$("_ctrChangeView({ sort: 'state', group: false })");
  assert.equal(p.ctx.localStorage.getItem('vigil-ctr-view'), '{"sort":"state","group":false}');
  assert.equal(p.ctx.document.querySelectorAll('.docker-stack-header').length, 0);
  for (const junk of ['{', 'null', '[]']) {
    p.ctx.localStorage.setItem('vigil-ctr-view', junk);
    p.ctx.$('_ctrLoadView()');
  }
  assert.equal(p.ctx.$('ctrView').sort, 'state');
});

test('the filter finds a state', async () => {
  const p = await open();
  await p.event('solo', 'pause');
  p.ctx.$("ctrState.q = 'paused'; _ctrRedraw()");
  assert.deepEqual(p.names(), ['solo']);
  p.ctx.$('_ctrCloseLive()');
});
