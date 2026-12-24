// The Images, Volumes and Networks tabs: live lists, removing, pruning, pulling.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { open, tick } from './containers-page.mjs';

const image = (letter, more) => ({ id: 'sha256:' + letter.repeat(64), short_id: letter.repeat(12), tags: [],
  digests: [], size: 100, shared_size: 0, created: '2026-01-01', used_by: [], dangling: false, ...more });
const IMAGES = [
  image('a', { tags: ['nginx:1'], size: 200, used_by: ['web'] }),
  image('b', { dangling: true }),
  image('c', { tags: ['old:1'], size: 300, shared_size: 50 }),
  image('d', { dangling: true, used_by: ['db'] }),
];
const volume = (name, more) => ({ name, driver: 'local', mountpoint: '', stack: '', size: null, used_by: [], ...more });
const VOLUMES = [
  volume('db', { size: 50, used_by: [{ container: 'db', destination: '/data', rw: true }] }),
  volume('old', { size: 40 }),
];
const network = (name, more) => ({ name, driver: 'bridge', scope: 'local', subnets: [], stack: '', internal: false,
  builtin: false, containers: [], ...more });
const NETWORKS = [
  network('shop', { containers: [{ container: 'web', ip: '172.18.0.2', state: 'running' }] }),
  network('asleep', { containers: [{ container: 'job', ip: '', state: 'exited' }] }),
  network('unused'),
  network('bridge', { builtin: true }),
];
const USAGE = { images_size: 600, images_reclaimable: 400, containers_size: 10, volumes_size: 90, volumes_reclaimable: 40,
  build_cache_size: 100, build_cache_reclaimable: 60, build_cache_count: 2, read_at: '2026-01-01T00:00:00Z' };
const plain = (value) => JSON.parse(JSON.stringify(value));

/** The page on the *tab* with the tables' own elements, and its tasks and toasts written down. */
async function resources(tab, { live = false, canChange = true } = {}) {
  const p = await open({ probe: { live, reason: live ? '' : 'offline', can_change: canChange } });
  for (const id of ['ctr-images', 'ctr-volumes', 'ctr-networks', 'ctr-storage', 'ctr-tab-actions',
    'ctr-filter-chips', 'ctr-filter-q', 'ctr-res-bulk', 'ctr-res-bulk-count']) {
    const el = p.ctx.document.createElement('div');
    el.id = id;
    p.ctx.document.body.appendChild(el);
  }
  p.lists = { images: IMAGES, volumes: VOLUMES.map(v => ({ ...v, size: null })), networks: NETWORKS };
  p.answers = {};
  p.channel.change = async (op, args) => {
    if (op === 'unlock') return { seconds: 900 };
    if (p.lists[op]) return p.lists[op];
    const answer = p.answers[op];
    return typeof answer === 'function' ? answer(args) : answer || {};
  };
  p.sent = (op) => plain(p.channel.sent.filter(([one]) => one === op).map(([, args]) => args));
  p.tasks = [];
  p.toasts = [];
  p.ctx.openBuiltinTask = (name, _host, inputs) => { p.tasks.push([name, plain(inputs)]); };
  p.ctx.showToast = (text) => p.toasts.push(text);
  p.ctx.confirmModal = async () => true;
  p.ctx.totpPrompt = async () => '123456';
  p.ctx.$(`ctrState.docker = ${JSON.stringify({ images: IMAGES, volumes: VOLUMES, networks: NETWORKS, usage: USAGE })}`);
  p.ctx.$(`setCtrTab('${tab}')`);
  await tick();
  p.html = (id) => p.ctx.document.getElementById(id).innerHTML;
  p.pick = (...refs) => p.ctx.$(`${JSON.stringify(refs)}.forEach(ref => ctrPickedResources.add('${tab}:' + ref))`);
  p.end = () => p.ctx.$('_ctrCloseLive()');
  return p;
}

test('what is in use cannot be picked, and its button says why', async () => {
  const p = await resources('images');
  const count = (html, what) => html.split(what).length - 1;
  assert.equal(count(p.html('ctr-images'), 'data-ctr-res-pick'), 2);
  assert.equal(count(p.html('ctr-images'), 'disabled title="In use by a container"'), 2);
  p.ctx.$("setCtrTab('volumes')");
  assert.equal(count(p.html('ctr-volumes'), 'data-ctr-res-pick'), 1);
  p.ctx.$("setCtrTab('networks')");
  assert.equal(count(p.html('ctr-networks'), 'data-ctr-res-pick'), 1, "nor the engine's own network");
  p.end();
});

test('somebody who may not change the host gets no buttons to', async () => {
  const p = await resources('images', { canChange: false });
  assert.equal(p.html('ctr-tab-actions'), '');
  assert.doesNotMatch(p.html('ctr-images'), /data-ctr-res-pick/);
  p.end();
});

test('a live host is read when its tab opens, and again when something changes', async () => {
  const p = await resources('containers', { live: true });
  assert.equal(p.sent('images').length, 0, 'nobody looked yet');
  p.ctx.$("setCtrTab('images')");
  await tick();
  assert.equal(p.sent('images').length, 1);
  p.ctx.$('_renderCtrPanel()');
  await tick();
  assert.equal(p.sent('images').length, 1, 'drawing again asks nothing');
  p.lists.images = [image('e', { tags: ['new:1'] })];
  await p.event('sha256:e', 'pull', {}, 'image');
  await p.event('sha256:e', 'tag', {}, 'image');
  await tick(100);
  assert.equal(p.sent('images').length, 2, 'one read for the burst');
  assert.match(p.html('ctr-images'), /new:1/);
  p.end();
});

test('live lists never measure; sizes last measured stay', async () => {
  const p = await resources('volumes', { live: true });
  assert.equal(p.sent('df').length, 0);
  assert.deepEqual(plain(p.ctx.$('ctrState.docker.volumes')).map(v => v.size), [50, 40]);
  p.answers.df = { ...USAGE, volumes_size: 7, volumes: [{ name: 'old', size: 7 }] };
  await p.ctx.$('_ctrMeasure(_ctrLive)');
  assert.equal(p.sent('df').length, 1);
  assert.deepEqual(plain(p.ctx.$('ctrState.docker.volumes')).map(v => v.size), [50, 7]);
  assert.equal(p.ctx.$('ctrState.docker.usage.volumes_size'), 7);
  p.end();
});

test('a figure that is not a number never reaches the page', async () => {
  const p = await resources('containers', { live: true });
  const bad = '<img src=x onerror=alert(1)>';
  p.lists.images = [image('e', { tags: ['new:1'], size: bad, shared_size: bad })];
  p.answers.df = { ...USAGE, images_size: bad, build_cache_count: bad, volumes: [{ name: 'old', size: bad }] };
  p.ctx.$("setCtrTab('images')");
  await tick();
  await p.ctx.$('_ctrMeasure(_ctrLive)');
  const preview = p.ctx.$("_ctrPreviewHtml({ images: 'unused', build_cache: true }, ctrPrunePreview({ images: 'unused', build_cache: true }))");
  for (const html of [p.html('ctr-images'), p.html('ctr-storage'), preview]) assert.doesNotMatch(html, /<img/);
  assert.match(p.html('ctr-images'), /new:1/);
  p.end();
});

test('every picked row is removed, however many there are', async () => {
  const p = await resources('images', { live: true });
  const names = Array.from({ length: 11 }, (_, n) => `app:${n}`);
  p.ctx.$(`ctrState.docker.images = ${JSON.stringify(names.map(name => image('f', { tags: [name] })))}`);
  p.pick(...names);
  p.answers.remove_image = ({ image: ref }) => { if (ref === 'app:3') throw new Error('in use'); return {}; };
  await p.ctx.$("ctrRemoveResources('images', _ctrPickedRefs())");
  assert.deepEqual(p.sent('remove_image').map(a => a.image).sort(), [...names].sort());
  assert.deepEqual(p.toasts, ['app:3: in use']);
  assert.deepEqual(plain(p.ctx.$('[...ctrPickedResources]')), ['images:app:3'], 'what failed stays ticked');
  p.end();
});

test('a filter keeps what it hides from being removed', async () => {
  const p = await resources('images');
  p.pick('old:1', IMAGES[1].id);
  p.ctx.$("ctrState.q = 'old'");
  assert.deepEqual(plain(p.ctx.$('_ctrPickedRefs()')), ['old:1']);
  p.end();
});

test('ticks do not follow you to another host', async () => {
  const p = await resources('images');
  p.pick('old:1');
  p.ctx.$("selectContainersHost('h2')");
  assert.equal(p.ctx.$('ctrPickedResources.size'), 0);
  p.end();
});

test('volumes are removed by a task, live or not', async () => {
  for (const live of [true, false]) {
    const p = await resources('volumes', { live });
    await p.ctx.$("ctrRemoveResources('volumes', ['old', 'older'])");
    assert.deepEqual(p.tasks, [['Remove volume', { volume: 'old,older' }]]);
    assert.equal(p.sent('remove_volume').length, 0);
    p.end();
  }
});

test('nothing is removed without a yes and a code', async () => {
  const p = await resources('networks', { live: true });
  p.ctx.confirmModal = async () => false;
  await p.ctx.$("ctrRemoveResources('networks', ['unused'])");
  p.ctx.confirmModal = async () => true;
  p.ctx.totpPrompt = async () => null;
  await p.ctx.$("ctrRemoveResources('networks', ['unused'])");
  assert.equal(p.sent('remove_network').length, 0);
  p.end();
});

test('the prune preview counts what the engine would take', async () => {
  const p = await resources('images');
  const preview = (choice) => plain(p.ctx.$(`ctrPrunePreview(${JSON.stringify(choice)})`));
  const all = preview({ images: 'unused', volumes: true, networks: true, build_cache: true });
  assert.deepEqual([all.images.count, all.images.size], [2, 350], 'a shared layer frees nothing');
  assert.deepEqual([all.volumes.names, all.volumes.size, all.volumes.unmeasured], [['old'], 40, false]);
  assert.deepEqual([all.networks.names, all.networks.stopped], [['asleep', 'unused'], true]);
  assert.deepEqual([all.build_cache.count, all.build_cache.size], [2, 60]);
  assert.equal(preview({ images: 'dangling' }).images.count, 1, 'an untagged image in use stays');
  assert.equal(preview({ images: 'dangling' }).volumes.count, 0, 'only what was chosen');
  p.ctx.$('ctrState.docker.usage = null');
  assert.equal(preview({ build_cache: true }).build_cache.unmeasured, true);
  p.end();
});

test('a prune is one task without a channel', async () => {
  const p = await resources('images');
  await p.ctx.$("ctrPrune({ images: 'unused', volumes: true })");
  await p.ctx.$("ctrPrune({ images: '', networks: true })");
  assert.deepEqual(p.tasks, [
    ['Prune selected Docker resources', { image: 'unused', volumes: true, networks: false, build_cache: false }],
    ['Prune unused networks', {}],
  ]);
  p.end();
});

test('a live prune says what it freed, and leaves the volumes to a task', async () => {
  const p = await resources('images', { live: true });
  p.answers.prune = () => ({ removed: 2, space_reclaimed: 1024 });
  await p.ctx.$("ctrPrune({ images: 'unused', volumes: true, networks: true, build_cache: true })");
  assert.deepEqual(p.sent('prune'), [{ kind: 'images', all: true }, { kind: 'networks' }, { kind: 'build_cache' }]);
  assert.deepEqual(p.tasks, [['Prune unused volumes', {}]]);
  assert.match(p.toasts[0], /^Removed 6, freed 3/);
  p.end();
});

test('an image is pulled over the channel, or by a task', async () => {
  for (const live of [true, false]) {
    const p = await resources('images', { live });
    p.ctx.promptModal = async () => ' redis:7 ';
    await p.ctx.$('ctrPullImage()');
    assert.deepEqual(p.sent('pull'), live ? [{ image: 'redis:7' }] : []);
    assert.deepEqual(p.tasks, live ? [] : [['Pull container image', { image: 'redis:7' }]]);
    p.end();
  }
});

test('an update leaves its last word in the row', async () => {
  const p = await open();
  p.ctx.totpPrompt = async () => '123456';
  p.ctx.showToast = () => {};
  p.channel.change = async (op) => (op === 'unlock' ? { seconds: 900 } : { output: 'pulled nginx:1\nweb updated' });
  await p.ctx.$("_ctrDo('update', 'web')");
  await tick();
  assert.match(p.row('web').children[2].innerHTML, /<div class="ctr-svc">web updated</);
  p.ctx.$('_ctrCloseLive()');
});
