// Settings → Enrollment Keys (#99): what creating a key asks for and sends.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

function form({ auto = false, code = '123456', site = undefined } = {}) {
  const w = load('vigil-utils.js', 'vigil-sitepick.js', 'vigil-enrollment-keys.js');
  const fields = {
    'enroll-key-name': { value: 'Lab fleet' },
    'enroll-key-max-uses': { value: '20' },
    'enroll-key-auto-approve': { checked: auto },
    'enroll-key-site': { value: site ?? '', hidden: site === undefined },
  };
  w.__fields = fields;
  w.__sent = [];
  w.__asked = 0;
  w.__code = code;
  w.$(`
    document.getElementById = (id) => __fields[id] || null;
    apiJson = async (url, opts) => { __sent.push(JSON.parse(opts.body)); return { token: 'k' }; };
    totpPrompt = async () => { __asked += 1; return __code; };
    _ekShowPlainKey = () => {};`);
  return w;
}

test('a plain key asks for no code and sends no site where there are none', async () => {
  const w = form();
  await w.createEnrollmentKey();
  assert.equal(w.__asked, 0);
  assert.equal(JSON.stringify(w.__sent),
    JSON.stringify([{ name: 'Lab fleet', auto_approve: false, max_uses: 20 }]));
});

test('an auto-approve key asks for the code and sends it', async () => {
  const w = form({ auto: true });
  await w.createEnrollmentKey();
  assert.equal(w.__asked, 1);
  assert.equal(w.__sent[0].totp, '123456');
});

test('cancelling the code creates nothing', async () => {
  const w = form({ auto: true, code: '' });
  await w.createEnrollmentKey();
  assert.equal(w.__sent.length, 0);
});

test('the chosen site goes with the key', async () => {
  const w = form({ site: 'west' });
  await w.createEnrollmentKey();
  assert.equal(w.__sent[0].site_id, 'west');
});
