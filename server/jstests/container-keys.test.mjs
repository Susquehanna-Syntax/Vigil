// Keyboard shortcuts of the Containers page, and what 500 events cost its table.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { open, row, tick } from './containers-page.mjs';

async function openWithKeys(options) {
  const p = await open(options);
  const asked = [];
  p.asked = asked;
  p.yes = true;
  p.ctx.confirmModal = async (text, opts) => { asked.push(opts.title); return p.yes; };
  p.ctx.openBuiltinTask = (name, host, inputs) => { asked.push([name, host, inputs.container_name]); };
  p.ctx.openContainerLogs = (host, name) => { asked.push(['logs', name]); };
  p.ctx.totpPrompt = async () => '123456';
  const code = fs.readFileSync(new URL('../static/js/vigil-container-keys.js', import.meta.url), 'utf8');
  let handler = null;
  const listen = p.ctx.document.addEventListener;
  p.ctx.document.addEventListener = (kind, fn) => { if (kind === 'keydown') handler = fn; };
  vm.runInContext(code, p.ctx);
  p.ctx.document.addEventListener = listen;
  p.press = (key, more = {}) => {
    const ev = { key, target: p.ctx.document.activeElement || p.ctx.document.body, stopped: false,
      preventDefault() { this.stopped = true; }, ...more };
    handler(ev);
    return ev.stopped;
  };
  p.current = () => {
    const at = p.ctx.$('_ctrRowInFocus()');
    return at ? p.names()[p.rows().indexOf(at)] : null;
  };
  // The stub document does not read markup, so the two buttons the keys look for
  // are put in the rows as elements.
  p.rows().forEach((r, i) => {
    for (const [cls, data] of [['ctr-open', {}], ['', { ctrAct: 'Restart container', name: p.names()[i] }]]) {
      const button = new p.ctx.StubElement('button');
      button.className = cls;
      Object.assign(button.dataset, data);
      r.appendChild(button);
      button.ownerDocument = p.ctx.document;
    }
  });
  p.done = () => p.ctx.$('_ctrCloseLive()');
  return p;
}

test('j and k walk the rows and stop at the ends', async () => {
  const p = await openWithKeys();
  assert.equal(p.current(), null);
  for (const [key, name] of [['j', 'solo'], ['j', 'db'], ['j', 'web'], ['j', 'web'], ['k', 'db'], ['k', 'solo'], ['k', 'solo']]) {
    assert.ok(p.press(key));
    assert.equal(p.current(), name);
  }
  assert.ok(p.ctx.document.activeElement.classList.contains('ctr-open'), 'Enter opens it');
  assert.equal(p.press('Enter'), false, 'left to the browser');
  p.done();
});

test('r restarts the row in focus, once it is confirmed', async () => {
  const p = await openWithKeys();
  p.press('r');
  assert.deepEqual(p.asked, [], 'no row, nothing to restart');
  p.press('j');
  p.yes = false;
  p.press('r');
  await tick();
  assert.deepEqual(p.asked, ['Restart solo?']);
  assert.deepEqual(p.channel.sent, []);
  p.yes = true;
  p.press('r');
  await tick();
  assert.deepEqual(JSON.parse(JSON.stringify(p.channel.sent)),
    [['unlock', { totp: '123456' }], ['restart', { container_name: 'solo' }]]);
  p.done();
});

test('keys meant for something else are left alone', async () => {
  const p = await openWithKeys();
  assert.equal(p.press('j', { ctrlKey: true }), false);
  assert.equal(p.press('/'), false, 'the filter, in vigil-containers.js');
  assert.equal(p.press('toString'), false);
  assert.equal(p.press('j', { target: new p.ctx.StubElement('input') }), false, 'typing');
  const page = p.ctx.document.getElementById('page-containers');
  page.classList.add('is-viewing');
  assert.equal(p.press('j'), false, 'one container is open');
  page.classList.remove('is-viewing');
  p.ctx.$("ctrState.tab = 'images'");
  assert.equal(p.press('j'), false, 'another tab');
  p.ctx.$("ctrState.tab = 'containers'");
  page.classList.remove('active');
  assert.equal(p.press('j'), false, 'another page');
  p.done();
});

test('500 events on 300 rows replace none of them', async () => {
  const list = Array.from({ length: 300 }, (_, i) => row(`c${String(i).padStart(3, '0')}`));
  const p = await open({ list });
  const before = p.rows();
  assert.equal(before.length, 300);
  const { onEvent } = p.channel.streams.events;
  for (let i = 0; i < 500; i += 1) {
    onEvent({ id: list[i % 300].id, type: 'container', action: i % 2 ? 'start' : 'die', attributes: { exitCode: '1' } });
  }
  await tick(20);
  const after = p.rows();
  assert.equal(after.filter((r, i) => r !== before[i]).length, 0, 'the same 300 elements, in the same order');
  assert.match(p.row('c298').children[2].innerHTML, /crashed/);
  assert.equal(p.channel.lists, 1, 'and nothing was asked again');
  p.ctx.$('_ctrCloseLive()');
});
