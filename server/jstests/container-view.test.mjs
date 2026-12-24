import assert from 'node:assert/strict';
import fs from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

import { open, tick } from './containers-page.mjs';

const INFO = { id: 'web', image: 'nginx:1', created: '2026-12-01T10:00:00Z', restart_policy: 'always', stack: 'shop', service: 'web',
  labels: { 'com.example': 'x' }, env: [{ name: 'DB_PASSWORD', value: '•••' }],
  mounts: [{ Type: 'volume', Name: 'data', Source: '/var/lib/docker/volumes/data', Destination: '/data', RW: false }],
  ports: { '80/tcp': [{ HostIp: '127.0.0.1', HostPort: '8080' }], '443/tcp': null },
  spec: { State: { Running: true, StartedAt: '2026-12-02T10:00:00Z', Health: { Log: [{ Start: '2026-12-02T10:01:00Z', ExitCode: 1, Output: 'refused' }] } },
    Config: { Cmd: ['nginx', '-g', 'daemon off;'] }, NetworkSettings: { Networks: { shop_net: { IPAddress: '172.18.0.2', Gateway: '172.18.0.1', Aliases: ['web'] } } } } };
const IDS = ['ctr-view', 'cv-name', 'cv-title', 'cv-state', 'cv-image', 'cv-actions', 'cv-overview', 'cv-env', 'cv-storage', 'cv-network',
  'cv-reveal', 'cv-log', 'cv-log-note', 'cv-log-start', 'cv-log-hits', 'cv-charts'];

/** The page with web open; `answers` replaces what the host says to an op. */
async function view(answers = {}) {
  const page = await open();
  const { ctx, channel } = page;
  for (const id of IDS) { const e = new ctx.StubElement('div'); e.id = id; ctx.document.body.appendChild(e); }
  const q = new ctx.StubElement('input'); q.id = 'cv-log-q'; ctx.document.body.appendChild(q);
  channel.change = async (op, args) => (answers[op] ? answers[op](args) : { inspect: INFO, unlock: { seconds: 900 } }[op] || {});
  ctx.totpPrompt = async () => '123456';
  ctx.toasts = [];
  ctx.showToast = (text) => ctx.toasts.push(text);
  vm.runInContext(fs.readFileSync(new URL('../static/js/vigil-container-view.js', import.meta.url), 'utf8'), ctx);
  ctx.$("openContainerView('web')");
  await tick();
  page.html = (id) => ctx.document.getElementById(id).innerHTML;
  page.text = (id) => ctx.document.getElementById(id).textContent;
  return page;
}

test('the settings of a container are laid out', async () => {
  const page = await view();
  assert.equal(page.text('cv-title'), 'web');
  assert.match(page.html('cv-overview'), /nginx:1[^]*always[^]*nginx -g "daemon off;"[^]*failed[^]*refused[^]*com\.example/);
  assert.match(page.html('cv-storage'), /\/data[^]*volumes\/data[^]*read only/);
  assert.match(page.html('cv-network'), /shop_net[^]*172\.18\.0\.2[^]*80\/tcp[^]*127\.0\.0\.1:8080[^]*443\/tcp[^]*not published/);
});

test('environment values show only after the host says yes, and go with the view', async () => {
  const page = await view({ inspect: (args) => (args.reveal_env ? { ...INFO, env: [{ name: 'DB_PASSWORD', value: 'hunter2' }] } : INFO) });
  assert.match(page.html('cv-env'), /DB_PASSWORD[^]*•••/);
  assert.doesNotMatch(page.ctx.cvEnvHtml([{ name: 'A', value: 'sent by mistake' }], false), /mistake/);
  await page.ctx.$('_cvReveal()');
  assert.deepEqual({ ...page.channel.sent.at(-1)[1] }, { kind: 'container', ref: 'web', reveal_env: true, totp: '123456' });
  assert.match(page.html('cv-env'), /hunter2/);
  await page.ctx.$('_cvReveal()');
  assert.doesNotMatch(page.html('cv-env'), /hunter2/, 'hidden again');
  await page.ctx.$('_cvReveal()');
  const box = page.ctx.document.getElementById('cv-env');
  box.appendChild(new page.ctx.StubElement('div'));   // the stub does not parse innerHTML
  page.ctx.$('closeContainerView()');
  assert.equal(box.children.length, 0);
  assert.equal(page.ctx.$('_cv'), null);
});

test('a refused or still masked answer shows nothing and says so', async () => {
  const masked = await view();
  await masked.ctx.$('_cvReveal()');
  assert.match(masked.ctx.toasts[0], /did not accept/);
  assert.equal(masked.ctx.$('_cv.shown'), null);
  const refused = await view({ inspect: (args) => { if (args.reveal_env) throw new Error('forbidden'); return INFO; } });
  await refused.ctx.$('_cvReveal()');
  assert.match(refused.ctx.toasts[0], /not an administrator/);
});

test('a container made again hides the old values', async () => {
  const page = await view({ inspect: (args) => (args.reveal_env ? { ...INFO, env: [{ name: 'A', value: 'old' }] } : INFO) });
  await page.ctx.$('_cvReveal()');
  page.ctx.$("_ctrLive.rows.delete('web'); _ctrLive.rows.set('new', { id: 'new', name: 'web', state: 'running', image: 'i', status: '' }); paintContainerView()");
  await tick();
  assert.equal(page.ctx.$('_cv.shown'), null);
});

test('logs take a code; none given reads nothing', async () => {
  const page = await view();
  page.ctx.totpPrompt = async () => null;
  await page.ctx.$('_cvReadLog()');
  assert.equal(page.channel.streams.logs, undefined);
  assert.equal(page.ctx.document.getElementById('cv-log-start').hidden, false);
  page.ctx.totpPrompt = async () => '123456';
  await page.ctx.$('_cvReadLog()');
  assert.ok(page.channel.streams.logs);
  page.channel.streams.logs.onEnd('locked');
  assert.match(page.text('cv-log-note'), /renewed/);
});

test('searching a log finds lines by their words, not their colours', () => open().then(({ ctx }) => {
  vm.runInContext(fs.readFileSync(new URL('../static/js/vigil-container-view.js', import.meta.url), 'utf8'), ctx);
  const lines = ['2026-12-01T10:00:00.1Z \x1b[31mERR\x1b[0mOR one', '2026-12-01T10:00:01.1Z fine', '2026-12-01T10:00:02.1Z error two'];
  assert.deepEqual([...ctx.cvMatches(lines, ' error ')], [0, 2]);
  assert.deepEqual([...ctx.cvMatches(lines, '2026')], [], 'the time is not part of the line');
  assert.deepEqual([...ctx.cvMatches(lines, ' ')], []);
  assert.equal(ctx.cvLogText(lines.slice(0, 1), false), 'ERROR one\n');
  assert.equal(ctx.cvLogText(lines.slice(1, 2), true), '2026-12-01T10:00:01.1Z fine\n');
}));

test('running totals become rates, and five minutes are kept', async () => {
  const page = await view();
  const { ctx } = page;
  const ev = { id: 'web', cpu_percent: 5, mem_usage_bytes: 9, net_rx_bytes: 3000, net_tx_bytes: 0, blk_read_bytes: 0, blk_write_bytes: 10 };
  const point = ctx.cvPoint(ev, { at: 1000, ev: { ...ev, net_rx_bytes: 1000, blk_write_bytes: 50 } }, 3000);
  assert.deepEqual([point.rx, point.write, point.cpu], [1000, null, 5]);
  assert.equal(ctx.cvPoint(ev, null, 1).rx, null);
  ctx.onContainerViewStats({ ...ev, id: 'other' });
  assert.equal(ctx.$('_cv.points.length'), 0, 'another container');
  for (let i = 0; i < 160; i += 1) ctx.onContainerViewStats(ev);
  assert.equal(ctx.$('_cv.points.length'), 150);
});

test('nothing a host says becomes markup', async () => {
  const bad = '"><img src=x onerror=alert(1)>';
  const { ctx } = await view();
  const info = { ...INFO, image: bad, labels: { [bad]: bad }, mounts: [{ Name: bad, Source: bad, Destination: bad, Type: bad }],
    ports: { [bad]: [{ HostIp: bad, HostPort: bad }] },
    spec: { State: { Health: { Log: [{ Start: bad, Output: bad }] } }, Config: { Cmd: [bad], User: bad }, NetworkSettings: { Networks: { [bad]: { IPAddress: bad, Aliases: [bad] } } } } };
  const html = ctx.cvOverviewHtml(info) + ctx.cvStorageHtml(info) + ctx.cvNetworkHtml(info) + ctx.cvEnvHtml([{ name: bad, value: bad }], true)
    + ctx.termHtml(bad, { timestamps: 'off' });
  assert.doesNotMatch(html, /<img/);
});
