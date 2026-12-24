// The Domains tab of the stack editor (dom.1): the pure half of vigil-stacks.js —
// which services a compose file offers, what pills a domain row shows, and what
// the row's markup says. The fetches and the TOTP prompts are the browser's.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const w = load('vigil-utils.js', 'vigil-code-editor.js', 'vigil-stacks.js');

const COMPOSE = [
  'name: media',
  'services:',
  '  jellyfin:',
  '    image: jellyfin/jellyfin',
  '  # a comment service: notreal',
  '  docs_site:',
  '    build:',
  '      context: .',
  'volumes:',
  '  data:',
  'networks:',
  '  edge:',
].join('\n');

// The vm's Array is not the test's, so cross-realm arrays are spread first.
test('the service picker offers the services: keys and nothing else', () => {
  assert.deepEqual([...w.composeServices(COMPOSE)], ['jellyfin', 'docs_site']);
});

test('a compose file without a services block offers nothing', () => {
  assert.deepEqual([...w.composeServices('version: "3"\n')], []);
  assert.deepEqual([...w.composeServices('')], []);
});

const domain = (over) => ({
  id: 'd1', service: 'jellyfin', port: 8096, hostname: 'api.example.com',
  path_prefix: '', https: true, redirect_http: false, dns_ok: true,
  cert_state: 'issued', last_error: '', dns_hint: 'point an A record at 203.0.113.7', ...over,
});

test('a healthy row says DNS points here and the certificate is issued', () => {
  const [dns, cert] = w.sdomPills(domain({}));
  assert.equal(dns.cls, 'sdom-ok');
  assert.match(dns.label, /DNS points here/);
  assert.equal(cert.cls, 'sdom-ok');
  assert.match(cert.label, /certificate issued/);
});

test('a domain whose DNS went elsewhere waits on DNS, not on a certificate', () => {
  const [dns, cert] = w.sdomPills(domain({ dns_ok: false, cert_state: 'dns' }));
  assert.equal(dns.cls, 'sdom-bad');
  assert.match(dns.label, /DNS is elsewhere/);
  assert.equal(cert.cls, 'sdom-bad');
  assert.match(cert.label, /waiting on DNS/);
});

test('an unchecked DNS and a plain-HTTP route say so quietly', () => {
  const [dns, cert] = w.sdomPills(domain({ dns_ok: null, cert_state: 'none' }));
  assert.match(dns.label, /DNS unchecked/);
  assert.match(cert.label, /plain HTTP/);
});

test('the row lists host, prefix, target and the remove handle', () => {
  const html = w._domainsListHtml([domain({ path_prefix: '/docs', id: 'abc-123' })]);
  assert.match(html, /api\.example\.com/);
  assert.match(html, /\/docs/);
  assert.match(html, /jellyfin:8096/);
  assert.match(html, /data-sdom-remove="abc-123"/);
  assert.match(html, /point an A record at 203\.0\.113\.7/);
});

test('a failed reload shows its last error, and everything is escaped', () => {
  const html = w._domainsListHtml([
    domain({ hostname: 'a<b.example.com', last_error: 'caddy said "no" & quit' }),
  ]);
  assert.ok(!html.includes('a<b.'), 'hostnames are escaped');
  assert.match(html, /&lt;b\.example\.com/);
  assert.match(html, /&amp; quit/, 'the error is escaped too');
  assert.ok(!html.includes('"<no>"'), 'quotes never open markup');
});

test('an empty list tells the operator what to do next', () => {
  assert.match(w._domainsListHtml([]), /No domains yet/);
});

/* ── dom.2: DNS-01, wildcards, basic auth and headers ─────────────────── */

const pillLabels = (d) => w.sdomPills(d).map((p) => p.label);

test('a dns01 route shows its issuance mode, an internal route its CA', () => {
  assert.ok(pillLabels(domain({ tls_mode: 'dns01' })).some((l) => /DNS-01/.test(l)));
  assert.ok(pillLabels(domain({ tls_mode: 'internal' })).some((l) => /internal CA/.test(l)));
  assert.equal(pillLabels(domain({ tls_mode: 'http01' })).length, 2, 'http01 adds no pill');
});

test('a route whose edge image lacks the DNS module names the provider', () => {
  const pill = w.sdomPills(domain({ tls_mode: 'dns01', needs_edge_image: 'cloudflare' }))
    .find((p) => /edge image/.test(p.label));
  assert.equal(pill.cls, 'sdom-bad');
  assert.match(pill.label, /needs edge image with cloudflare/);
});

test('a wildcard row prints *.example.com and carries a pill', () => {
  const html = w._domainsListHtml([domain({ hostname: 'example.com', wildcard: true, tls_mode: 'dns01' })]);
  assert.match(html, /\*\.example\.com/);
  assert.ok(pillLabels(domain({ wildcard: true })).some((l) => /wildcard/i.test(l)));
});

test('basic auth and an IP allowlist each add a quiet pill', () => {
  const ls = pillLabels(domain({
    basic_auth_usernames: ['bob', 'amy'], ip_allowlist: ['10.0.0.0/8', '203.0.113.7/32'],
  }));
  assert.ok(ls.some((l) => /basic auth/.test(l)));
  assert.ok(ls.some((l) => /allowlist/.test(l) && /2/.test(l)), 'the allowlist pill counts the CIDRs');
});

test('a provider name with markup stays escaped in the pill', () => {
  const html = w._domainsListHtml([domain({ needs_edge_image: '<b>cloudflare</b>' })]);
  assert.ok(!html.includes('<b>'), 'the provider name never opens markup');
  assert.match(html, /&lt;b&gt;cloudflare&lt;\/b&gt;/);
});
