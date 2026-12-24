// The log watch rules card's pure parts: how a row reads, which kinds the
// form offers, and what the event-ids field accepts.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const w = load('vigil-utils.js', 'vigil-alerts.js');

const rule = (over) => ({
  id: 'r1', name: 'disk-errors', kind: 'eventlog', target_tags: [],
  enabled: true,
  params: { log: 'System', levels: [1, 2], event_ids: null, provider: null, window_minutes: 60 },
  ...over,
});

test('a row names the rule, its log and window, and says who it targets', () => {
  const html = w._logwatchRowHtml(rule());
  assert.match(html, /disk-errors/);
  assert.match(html, /System · levels 1,2 · last 60 min/);
  assert.match(html, /Every host in its site/);
  assert.match(html, /class="relay-status ok"/);
});

test('every value a row renders is escaped, server names included', () => {
  const html = w._logwatchRowHtml(rule({
    name: '<script>steal</script>',
    target_tags: ['"><b>'],
    params: { log: 'A"B', levels: [3], event_ids: [1], provider: '<i>', window_minutes: 5 },
  }));
  assert.ok(!html.includes('<script>'), 'no live script tag');
  assert.ok(!html.includes('<i>'), 'no live provider tag');
  assert.ok(!html.includes('"><b>'), 'no broken attribute');
  assert.match(html, /&lt;script&gt;steal&lt;\/script&gt;/);
});

test('the summary lists event ids and provider only when set', () => {
  assert.equal(
    w._logwatchSummary(rule({
      params: { log: 'Application', levels: [1, 2, 3], event_ids: [7009, 7036],
        provider: 'Microsoft-Windows-Security-Auditing', window_minutes: 15 },
    })),
    'Application · levels 1,2,3 · events 7009,7036 · provider Microsoft-Windows-Security-Auditing · last 15 min');
  assert.equal(
    w._logwatchSummary(rule()),
    'System · levels 1,2 · last 60 min');
});

test('eventlog is offered only once some host reports the feature', () => {
  assert.doesNotMatch(w._logwatchKindOptions(0, null), /eventlog/);
  assert.match(w._logwatchKindOptions(1, null), /<option value="eventlog">/);
});

test('a stored rule keeps its own kind in the select even with no watchers', () => {
  const html = w._logwatchKindOptions(0, 'logwatch');
  assert.match(html, /<option value="logwatch">/);
  assert.doesNotMatch(html, /eventlog/);
});

test('the event-ids field takes comma-separated whole numbers', () => {
  // The arrays are built inside the vm's realm, so compare them as JSON.
  assert.equal(JSON.stringify(w._logwatchNumberList('7009, 7036')), '[7009,7036]');
  assert.equal(JSON.stringify(w._logwatchNumberList('')), '[]');
  assert.equal(JSON.stringify(w._logwatchNumberList(null)), '[]');
  assert.equal(w._logwatchNumberList('7009, x'), null);
  assert.equal(w._logwatchNumberList('7.5'), null);
});

test('logwatch is offered only when a host reports log_watch', () => {
  assert.doesNotMatch(w._logwatchKindOptions(0, null, 0), /logwatch/);
  assert.match(w._logwatchKindOptions(0, null, 1), /<option value="logwatch">/);
  const both = w._logwatchKindOptions(1, null, 1);
  assert.match(both, /<option value="eventlog">/);
  assert.match(both, /<option value="logwatch">/);
});

test('a logwatch row summarizes its unit, pattern and window safely', () => {
  const html = w._logwatchRowHtml(rule({
    kind: 'logwatch',
    params: { unit: 'sshd', pattern: '<error>', window_minutes: 10 },
  }));
  assert.match(html, /sshd/);
  assert.match(html, /&lt;error&gt;/);
  assert.match(html, /last 10 min/);
  assert.ok(!html.includes('<error>'));
});

test('"Alert on it" fills the alert rule form for that one count', () => {
  const page = load('vigil-utils.js', 'vigil-alerts.js');
  const html = page._logwatchRowHtml(rule({ kind: 'logwatch', params: { unit: 'sshd', pattern: 'fail', window_minutes: 10 } }));
  assert.match(html, /data-act="alertOnLogWatchRule" data-a1="r1"/);
  assert.match(html, /Linux and FreeBSD logs/);
});
