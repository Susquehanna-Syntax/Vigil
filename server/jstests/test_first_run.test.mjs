import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

function checklistStep(id, done = false) {
  return { id, label: id, done, href: `/#${id}`, detail: id };
}

function cardFixture(w) {
  const card = new w.StubElement('section');
  card.id = 'first-run-card';

  const progress = card.appendChild(new w.StubElement('div'));
  progress.className = 'first-run-progress';
  progress.textContent = '0 of 4 done';

  const ids = ['public_url', 'first_host', 'alert_channel', 'review_rules'];
  const rows = {};
  for (const id of ids) {
    const row = card.appendChild(new w.StubElement('li'));
    row.className = 'first-run-step';
    row.dataset.step = id;
    rows[id] = row;
  }
  const button = rows.review_rules.appendChild(new w.StubElement('button'));
  button.dataset.act = 'firstRunReviewed';
  w.document.body.appendChild(card);
  return { card, progress, rows, button };
}

test('dismiss posts to the first-run endpoint and removes the card', async () => {
  const w = load('vigil-utils.js', 'vigil-first-run.js');
  const { card } = cardFixture(w);
  const calls = [];
  w.fetch = async (url, opts) => {
    calls.push({ url, opts });
    return {
      ok: true,
      json: async () => ({ dismissed: true, steps: ['public_url', 'first_host', 'alert_channel', 'review_rules'].map((id) => checklistStep(id)) }),
    };
  };

  await w.firstRunDismiss();

  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, '/api/v1/instance/first-run/dismiss/');
  assert.equal(calls[0].opts.method, 'POST');
  assert.equal(calls[0].opts.body, '{}');
  assert.equal(w.document.getElementById('first-run-card'), null);
  assert.equal(card.parentElement, null);
});

test('mark reviewed posts to its endpoint and updates the card in place', async () => {
  const w = load('vigil-utils.js', 'vigil-first-run.js');
  const { progress, rows, button } = cardFixture(w);
  const calls = [];
  w.fetch = async (url, opts) => {
    calls.push({ url, opts });
    return {
      ok: true,
      json: async () => ({
        dismissed: false,
        steps: [
          checklistStep('public_url'),
          checklistStep('first_host'),
          checklistStep('alert_channel'),
          checklistStep('review_rules', true),
        ],
      }),
    };
  };

  await w.firstRunReviewed();

  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, '/api/v1/instance/first-run/reviewed/');
  assert.equal(calls[0].opts.method, 'POST');
  assert.equal(calls[0].opts.body, '{}');
  assert.equal(progress.textContent, '1 of 4 done');
  assert.ok(rows.review_rules.classList.contains('is-done'));
  assert.equal(button.parentElement, null);
});

test('copy copies the public URL line and reports the result', async () => {
  const w = load('vigil-utils.js', 'vigil-first-run.js');
  const copied = [];
  const toasts = [];
  w.copyText = async (text) => {
    copied.push(text);
    return true;
  };
  w.showToast = (message, type) => toasts.push({ message, type });

  await w.firstRunCopy('VIGIL_PUBLIC_URL=https://monitor.example.test');

  assert.deepEqual(copied, ['VIGIL_PUBLIC_URL=https://monitor.example.test']);
  assert.deepEqual(toasts, [{ message: 'Copied', type: 'success' }]);
});

test('checklist links drive the existing app navigation instead of full page loads', async () => {
  const w = load('vigil-utils.js', 'vigil-nav.js', 'vigil-enroll.js', 'vigil-first-run.js');
  const navigated = [];
  let enrolled = 0;
  const nav = w.document.body.appendChild(new w.StubElement('nav'));
  nav.id = 'settings-nav';
  const notifications = nav.appendChild(new w.StubElement('button'));
  notifications.className = 'settings-nav-item';
  notifications.dataset.pane = 'notifications';
  w.navigateTo = (page) => navigated.push(page);
  w.openEnrollWizard = () => { enrolled += 1; };

  let prevented = 0;
  const event = { preventDefault: () => { prevented += 1; } };
  w.firstRunGo('first_host', event);
  assert.equal(prevented, 1);
  assert.equal(enrolled, 1);

  w.firstRunGo('alert_channel', event);
  assert.equal(prevented, 2);
  assert.deepEqual(navigated, ['settings']);
  assert.deepEqual(notifications.clicks, ['click']);

  w.firstRunGo('review_rules', event);
  assert.equal(prevented, 3);
  assert.deepEqual(navigated, ['settings', 'alerts']);
});
