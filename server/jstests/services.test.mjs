// The service-requirements pane's pure formatting: what a row says about a
// requirement's grace window, severity, and which covered hosts' agents can
// actually report the service. The compatibility rule lives here: a host whose
// agent has never advertised service_watch is named as unsupported, never as a
// silent OK.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const w = load('vigil-utils.js', 'vigil-services.js');

test('severity reads Critical or Warning, defaulting to Critical', () => {
  assert.equal(w._svcSeverity('critical'), 'Critical');
  assert.equal(w._svcSeverity('warning'), 'Warning');
  assert.equal(w._svcSeverity(undefined), 'Critical');
});

test('the grace period is minutes and seconds, not a raw count', () => {
  assert.equal(w._svcGrace(30), '30 s');
  assert.equal(w._svcGrace(60), '1 min');
  assert.equal(w._svcGrace(90), '1 min 30 s');
  assert.equal(w._svcGrace(120), '2 min');
});

test('a host whose agent supports the feature is just its name', () => {
  const html = w._svcHostChips({ hosts: [{ hostname: 'web1', supports_service_watch: true }] });
  assert.match(html, /web1/);
  assert.doesNotMatch(html, /does not support service watch/);
});

test('a host whose agent does not support it is named as such, never a fake OK', () => {
  const html = w._svcHostChips({ hosts: [{ hostname: 'db1', supports_service_watch: false }] });
  assert.match(html, /db1/);
  assert.match(html, /agent does not support service watch/);
});

test('a requirement with no hosts in scope says so instead of an empty pill', () => {
  assert.match(w._svcHostChips({ hosts: [] }), /No hosts match these tags yet/);
  assert.match(w._svcHostChips({}), /No hosts match these tags yet/);
});

test('host names are escaped, so a host cannot inject markup into the row', () => {
  const html = w._svcHostChips({ hosts: [{ hostname: '<script>x</script>', supports_service_watch: true }] });
  assert.doesNotMatch(html, /<script>/);
  assert.match(html, /&lt;script&gt;/);
});

test('a requirement says which hosts it covers', () => {
  assert.equal(w._svcCovers({ target_tags: ['web'] }), 'Hosts tagged web');
  assert.equal(w._svcCovers({ target_tags: [], site_id: 'west' }), 'Every host in its site');
  assert.equal(w._svcCovers({ target_tags: [], site_id: null }), 'Every host');
});

test('only a requirement with auto-restart on advertises it in its row', () => {
  const req = { id: 'r1', name: 'nginx', severity: 'critical', grace_seconds: 120,
                enabled: true, target_tags: ['web'],
                hosts: [{ hostname: 'web1', supports_service_watch: true }] };
  assert.match(w._svcRowHtml({ ...req, auto_restart: true }),
               /Auto-restarts at most 3 times per hour/);
  assert.doesNotMatch(w._svcRowHtml({ ...req, auto_restart: false }), /Auto-restarts/);
  assert.doesNotMatch(w._svcRowHtml(req), /Auto-restarts/);
});
