// Instant actions and the bulk bar on a live host (dx.3d).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { LIST, open, row, tick } from './containers-page.mjs';

/** The page with an operator who answers the code prompt, and toasts kept. */
async function live(options) {
  const p = await open(options);
  p.prompts = 0;
  p.toasts = [];
  p.tasks = [];
  p.ctx.totpPrompt = async () => { p.prompts += 1; return '123456'; };
  p.ctx.showToast = (text, kind) => p.toasts.push([kind, text]);
  p.ctx.openBuiltinTask = (...args) => p.tasks.push(args);
  p.acts = (name) => p.row(name).children[5].innerHTML;
  p.state = (name) => p.row(name).children[2].innerHTML;
  p.done = () => p.ctx.$('_ctrCloseLive()');
  p.changes = () => p.channel.sent.filter(([op]) => op !== 'unlock').map(([op, args]) => `${op} ${args.container_name}`);
  return p;
}
const many = (n) => Array.from({ length: n }, (_, i) => row(`c${String(i).padStart(2, '0')}`));

test('one code, then a click is pending at once and settles on the event', async () => {
  const p = await live();
  let answer;
  p.channel.change = async (op) => (op === 'unlock' ? { seconds: 900 } : new Promise((r) => { answer = r; }));
  p.ctx.$("_ctrDo('stop', 'db')");
  await tick();
  assert.deepEqual(JSON.parse(JSON.stringify(p.channel.sent)),
    [['unlock', { totp: '123456' }], ['stop', { container_name: 'db' }]]);
  assert.match(p.state('db'), /stopping…/);
  await p.event('db', 'kill');
  assert.match(p.state('db'), /stopping…/, 'the signal is not the end of it');
  await p.event('db', 'die', { exitCode: '0' });
  assert.match(p.state('db'), /stopped/);
  answer({});
  await tick();
  assert.equal(p.channel.lists, 1, 'the event was enough');
  p.channel.change = async () => ({});
  p.ctx.$("_ctrDo('start', 'db')");
  await tick();
  assert.equal(p.prompts, 1, 'the second change asks for nothing');
  p.done();
});

test('an answer without an event settles by listing', async () => {
  const p = await live();
  p.ctx.$('_ctrLive.listedAt = 0');
  p.channel.answer = async () => LIST;
  p.ctx.$("_ctrDo('restart', 'db')");
  await tick(30);
  assert.equal(p.channel.lists, 2);
  assert.match(p.state('db'), />running</);
  p.done();
});

test('no code, no change; a wrong one is said', async () => {
  const p = await live();
  p.ctx.totpPrompt = async () => null;
  p.ctx.$("_ctrDo('stop', 'db')");
  await tick();
  assert.deepEqual(p.channel.sent, []);
  p.ctx.totpPrompt = async () => '000000';
  p.channel.change = async () => { throw new Error('Invalid TOTP code'); };
  p.ctx.$("_ctrDo('stop', 'db')");
  await tick();
  assert.deepEqual(p.toasts, [['error', 'Invalid TOTP code']]);
  assert.deepEqual(p.changes(), []);
  assert.match(p.state('db'), />running</);
  p.done();
});

test('an error puts the row back and says why', async () => {
  const p = await live();
  p.channel.change = async (op) => { if (op !== 'unlock') throw new Error('no such container'); return { seconds: 900 }; };
  p.ctx.$("_ctrDo('stop', 'db')");
  await tick();
  assert.deepEqual(p.toasts, [['error', 'db: no such container']]);
  assert.match(p.state('db'), />running</);
  p.done();
});

test('a lock that ran out asks again and carries on', async () => {
  const p = await live();
  let locked = true;
  p.channel.change = async (op) => {
    if (op === 'unlock') return { seconds: 900 };
    if (locked) { locked = false; throw new Error('locked'); }
    return {};
  };
  p.ctx.$("_ctrDo('stop', 'db')");
  await tick(20);
  assert.equal(p.prompts, 2);
  assert.deepEqual(p.changes(), ['stop db', 'stop db']);
  assert.deepEqual(p.toasts, []);
  p.done();
});

test('a dropped socket leaves nothing pending and locks again', async () => {
  const p = await live();
  let fail;
  p.channel.change = async (op) => (op === 'unlock' ? { seconds: 900 } : new Promise((_, no) => { fail = no; }));
  p.ctx.$("_ctrDo('stop', 'db')");
  await tick();
  p.channel.status('reconnecting');
  fail(new Error('the docker channel closed'));
  await tick();
  assert.equal(p.ctx.$('_ctrLive.busy.size'), 0);
  assert.equal(p.ctx.$('_ctrLive.unlockedUntil'), 0);
  assert.equal(p.ctx.$('_ctrCanAct()'), false);
  p.done();
});

test('kill asks in the row first', async () => {
  const p = await live();
  p.ctx.$("_ctrLive.asking = 'db'; _ctrRedraw()");
  assert.match(p.acts('db'), /data-ctr-ask="no".*data-ctr-ask="kill"/s);
  assert.doesNotMatch(p.acts('db'), /data-ctr-act/);
  assert.match(p.acts('web'), /data-ctr-act/);
  p.done();
});

test('a paused container offers Unpause; Pause, Kill and Remove are in the menu', async () => {
  const p = await live();
  assert.match(p.acts('db'), /data-ctr-op="pause" data-ctr-menu hidden.*data-ctr-op="kill" data-ctr-menu hidden.*data-ctr-remove data-ctr-menu hidden/s);
  await p.event('db', 'pause');
  assert.match(p.acts('db'), /data-ctr-op="unpause"/);
  assert.doesNotMatch(p.acts('db'), /Start container/);
  p.done();
});

test('twenty-five at once: never more than four, and through the rate limit', async () => {
  const p = await live({ list: many(25) });
  let flying = 0, most = 0, limited = 3;
  p.ctx.$('_ctrLive.unlockedUntil = Date.now() + 1e6');
  const real = p.ctx.setTimeout;
  const waits = [];
  p.ctx.setTimeout = (fn, ms) => { waits.push(ms); return real(fn, 0); };
  p.channel.change = async () => {
    flying += 1;
    most = Math.max(most, flying);
    await tick(1);
    flying -= 1;
    if (limited > 0) { limited -= 1; throw new Error('rate limited'); }
    return {};
  };
  p.channel.answer = async () => many(25);
  p.ctx.$("for (const name of _ctrShown()) ctrState.picked.add(name)");
  await p.ctx.$("_ctrBulk('restart')");
  assert.equal(most, 4);
  assert.equal(new Set(p.changes()).size, 25);
  assert.equal(p.changes().length, 28);
  assert.equal(waits.filter((ms) => ms === 2000).length, 3);
  assert.deepEqual(p.toasts, [['success', 'Done: 25 containers']]);
  p.done();
});

test('a bulk run says which failed and why', async () => {
  const p = await live();
  p.channel.change = async (op, args) => {
    if (op === 'unlock') return { seconds: 900 };
    if (args.container_name === 'web') throw new Error('no such container');
    return {};
  };
  p.ctx.$("for (const name of _ctrShown()) ctrState.picked.add(name)");
  await p.ctx.$("_ctrBulk('stop')");
  assert.match(p.state('web'), /ctr-failed">no such container/);
  assert.doesNotMatch(p.state('db'), /ctr-failed/);
  assert.deepEqual(p.toasts, [['error', '1 of 3 containers failed']]);
  p.done();
});

test('a hidden row is never touched, and the ticks outlive an update', async () => {
  const p = await live();
  p.ctx.$("ctrState.picked.add('web'); ctrState.picked.add('db'); ctrState.q = 'db'; _ctrRedraw()");
  await p.ctx.$("_ctrBulk('stop')");
  assert.deepEqual(p.changes(), ['stop db']);
  p.ctx.$("ctrState.q = ''; _ctrLive.rows = new Map([['fresh', { id: 'fresh', name: 'web', image: 'i', state: 'running', status: 'Up' }]]); _ctrRedraw()");
  assert.deepEqual([...p.ctx.$('_ctrPicked()')], ['web']);
  p.ctx.$("selectContainersHost('h2')");
  assert.equal(p.ctx.$('ctrState.picked.size'), 0);
  p.done();
});

test('who may only look sees no way to change anything', async () => {
  for (const isLive of [true, false]) {
    const p = await live({ probe: { live: isLive, reason: isLive ? '' : 'offline', can_change: false } });
    assert.doesNotMatch(p.acts('web'), /data-ctr-(act|update|op|rollback|remove)/);
    assert.match(p.acts('web'), /data-ctr-logs/);
    assert.deepEqual([...p.ctx.$('_ctrShown()')], []);
    assert.equal(p.ctx.$('_ctrCanAct()'), false);
    p.done();
  }
});

test('a host that is not live keeps the tasks', async () => {
  const p = await live({ probe: { live: false, reason: 'offline', can_change: true } });
  assert.match(p.acts('web'), /data-ctr-act="Restart container"/);
  assert.match(p.acts('web'), /data-ctr-update/);
  assert.doesNotMatch(p.acts('web'), /data-ctr-op/);
  assert.match(p.acts('web'), /data-ctr-remove/);
  assert.deepEqual([...p.ctx.$('_ctrShown()')], []);
});

test('what does not fit on one line goes under the dots', async () => {
  const p = await live({ probe: { live: false, reason: 'offline', can_change: true } });
  // The stub has no layout: a box of buttons 50 wide each, given some room.
  const box = (room, menuOnly) => p.ctx.$(`(() => {
    const box = document.createElement('div');
    box.clientWidth = ${room};
    for (const words of ['Restart', 'Stop', 'Shell', 'Logs', ${menuOnly ? "'Kill'," : ''} '⋯']) {
      const b = document.createElement('button');
      b.textContent = words;
      b.offsetWidth = 50;
      if (words === 'Kill') b.setAttribute('data-ctr-menu', '');
      box.appendChild(b);
    }
    _ctrDom = { blocks: new Map(), rows: new Map([['x', { acts: { querySelector: () => box } }]]) };
    _ctrFit();
    return box.children.filter(b => !b.hidden).map(b => b.textContent).join(' ');
  })()`);
  assert.equal(box(212, false), 'Restart Stop Shell Logs', 'exactly fits: no dots');
  assert.equal(box(211, false), 'Restart Stop ⋯', 'the dots need room too');
  assert.equal(box(1000, true), 'Restart Stop Shell Logs ⋯', 'some things are only in the menu');
  assert.equal(box(110, true), 'Restart ⋯');
  assert.equal(box(20, true), '⋯');
});

test('only a container that is gone can be forgotten', async () => {
  const p = await live({ probe: { live: false, reason: 'offline', can_change: true } });
  const run = (container, state) => ({ container, state, policy: 'nightly' });
  const forgettable = () => [...p.ctx.document.getElementById('ctr-updates').innerHTML.matchAll(/data-ctr-forget="([^"]*)"/g)].map((m) => m[1]);
  p.ctx.runs = [run('db', 'failed'), run('old', 'succeeded'), run('busy', 'running')];
  p.ctx.$('ctrState.raw.runs = runs; _renderUpdateHistory()');
  assert.deepEqual(forgettable(), ['old']);
  p.ctx.$('ctrState.canChange = false; _renderUpdateHistory()');
  assert.deepEqual(forgettable(), []);
});
