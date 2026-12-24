// The Containers page on host h1 for the tests, with a live channel they drive.
import fs from 'node:fs';
import vm from 'node:vm';
import { load } from './harness.mjs';

export const REPORTED = [
  { name: 'db', container_id: 'old-db', image: 'postgres:17', state: 'running', status: 'Up 1 hour', stack: 'shop',
    cpu_percent: 5, mem_usage_bytes: 100, mem_limit_bytes: 400 },
  { name: 'web', container_id: 'old-web', image: 'nginx:1', state: 'running', status: 'Up 1 hour', stack: 'shop',
    outdated: true, previous_image: 'nginx:0' },
];
export const row = (id, more) => ({ id, name: id, image: 'img', state: 'running', status: 'Up', health: '', stack: '', service: '', ...more });
export const LIST = [row('web', { image: 'sha256:abc', stack: 'shop' }), row('db', { stack: 'shop' }), row('solo')];
const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });
/** Let the page finish what it is doing. Several short waits, not one: on a busy
 *  machine a single timer can fire before the page's own, which were set later. */
export async function tick(ms = 5) { for (let i = 0; i < 6; i += 1) await sleep(ms); }

/** The page on host h1, with a channel the test drives. */
export async function open({ probe = { live: true, reason: '', can_change: true }, list = LIST, saved = null, stacks = [] } = {}) {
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
    sent: [],
    request(op, args) {
      if (op === 'list') { this.lists += 1; return this.answer(); }
      this.sent.push([op, args]);
      return this.change(op, args);
    },
    change: async (op) => (op === 'unlock' ? { seconds: 900 } : {}),
    stream(op, _args, onEvent, onEnd) { this.streams[op] = { onEvent, onEnd }; return () => {}; },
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
  for (const file of ['vigil-containers.js', 'vigil-container-resources.js']) {
    vm.runInContext(fs.readFileSync(new URL(`../static/js/${file}`, import.meta.url), 'utf8'), ctx);
  }
  ctx.$('_ctrLoadView()');
  page.rows = () => ctx.document.querySelectorAll('.ctr-row');
  page.names = () => page.rows().map((r) => r.children[0].innerHTML.match(/ctr-name">(?:<button[^>]*>)?([^<]*)/)[1]);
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
