// Vulnerabilities: the order of the fixes, what a fix's page says, and a machine's findings.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-table.js', 'vigil-vulns.js', 'vigil-vuln-fixes.js');
const plain = (v) => JSON.parse(JSON.stringify(v));
const host = (more = {}) => ({ host_id: 'h1', hostname: 'web-1', installed_version: '3.5.1', evidence: [], evidence_text: ['dpkg: openssl 3.5.1'], confidence: 'confirmed', ...more });
const fix = (more = {}) => ({ fix_key: 'openssl@3.5.4', title: 'openssl', package: 'openssl', installed_version: '3.5.1', fixed_version: '3.5.4', affected_path: '',
  vendor_status: '', severity: 'high', cves: ['CVE-1', 'CVE-2'], finding_count: 2, host_count: 1, hosts: [host()], due_date: '2026-12-31', cvss: 7.5, epss: 0.012, kev: false,
  running: false, scanners: ['vigil'], fix: { kind: 'upgrade', label: 'Upgrade openssl to 3.5.4 or later' }, ...more });
const none = { fix: { kind: 'none', label: 'No fix available' }, fixed_version: '' };

test('the worst comes first, then what attackers use, what runs, and what is widespread', () => {
  const rows = [fix({ fix_key: 'many', host_count: 900 }), fix({ fix_key: 'crit', severity: 'critical' }), fix({ fix_key: 'runs', running: true }), fix({ fix_key: 'kev', kev: true })];
  const column = page.fixColumns().find((c) => c.key === 'bad');
  assert.deepEqual(plain(page.sortRows(rows, column, true).map((g) => g.fix_key)), ['crit', 'kev', 'runs', 'many']);
});

test('the page of a fix says what, how bad and how, and offers to fix it', () => {
  const html = page.fixPageHtml(fix({ kev: true }));
  for (const said of [/Upgrade openssl to 3\.5\.4/, /Needed on 1 machine/, /Attackers use it/, /7\.5 out of 10/, /1\.2% in the next 30 days/, /CVE-1, CVE-2/, /data-fix-all/, /package manager/]) assert.match(html, said);
  assert.doesNotMatch(html, /data-fix-mitigate/);
});

test('without a fix it says so, and offers other ideas instead', () => {
  const html = page.fixPageHtml(fix({ ...none, vendor_status: 'will_not_fix' }));
  assert.match(html, /will not fix/);
  assert.match(html, /There is no update to install yet/);
  assert.match(html, /data-fix-mitigate/);
  assert.doesNotMatch(html, /data-fix-all/);
});

test('what a scanner or a machine reports is text', () => {
  const bad = '<img src=x>';
  const g = fix({ package: bad, title: bad, affected_path: bad, fixed_version: bad, cves: [bad], scanners: [bad], vendor_status: bad, fix: { kind: 'none', label: bad }, hosts: [host({ hostname: bad, installed_version: bad, evidence_text: [bad] })] });
  const f = { id: 1, title: bad, cve_id: bad, plugin_id_or_oid: bad, scanner: bad, severity: 'low', package_name: bad, installed_version: bad, fixed_version: bad, due_date: null, exception: { kind: bad, reason: bad, expires_on: bad } };
  const cells = (columns, row) => columns.map((c) => c.html(row)).join('');
  assert.doesNotMatch(page.fixPageHtml(g) + cells(page.fixColumns(), g) + cells(page.fixHostColumns(), g.hosts[0]) + cells(page.vulnFindingColumns(), f) + page.vulnMachineHtml(bad, []), /<img/);
});

test('a finding says when it is due, and that it is late', () => {
  assert.deepEqual(plain(page.vulnDue({ due_date: null })), ['—', false]);
  assert.deepEqual(plain(page.vulnDue({ due_date: 'x', overdue: true, days_remaining: -3 })), ['3 days late', true]);
  assert.deepEqual(plain(page.vulnDue({ due_date: 'x', overdue: false, days_remaining: 0 })), ['Today', false]);
});

test('findings are found by name, app or CVE', () => {
  const rows = [{ title: 'Bad curl', cve_id: 'CVE-9', package_name: 'curl' }, { title: 'TLS', cve_id: '', package_name: null }];
  assert.equal(page.vulnFindingsFound(rows, 'cve-9').length, 1);
  assert.equal(page.vulnFindingsFound(rows, '').length, 2);
});
