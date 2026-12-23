// @ts-check
// vigil-compliance.js
// Owns: the Compliance page: how machines do on the CIS rules, by machine and by rule, a
//   page for one of either, scanning several at once, exceptions, and your own rules.
//   A rule of your own is a check of a baseline (vigil-baselines.js), which does the work.
// HTML: templates/pages/_compliance.html
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, showToast, totpPrompt, confirmModal,
//   showLoadFailure, showLoading, timeAgo), vigil-table.js (listTable, stateChip),
//   vigil-steps.js (openSteps, stepField, choiceTiles), vigil-target.js (chooseMany, chooseMachines,
//   chooseTags, tagsOfHosts, loadTargets), vigil-nav.js (navigateTo, wrapped below).
// API: /api/v1/compliance/ fleet/ , rules/ , rules/hosts/ , hosts/<id>/ , scan/ , exceptions/ , exceptions/<id>/
//   /api/v1/config-baselines/ rules/ , <id>/ , <id>/results/ , <id>/run/
//
// SECURITY: rule names come from an agent and reasons from a person. They reach the page
// as text only (escHtml, escAttr).

const COMPLIANCE_API = '/api/v1/compliance/';

/** @typedef {{host_id: string, hostname: string, os: string, score: number|null, counts: Record<string, number>,
 *  failed: number, excepted_count: number, scanned_at: string|null, refusal: string|null}} ComplHost */
/** @typedef {{rule_id: string, title: string, severity: string, failed: number, excepted: number, passed: number, unchecked: number}} ComplRule */
/** A rule of your own. `state` and `observed` come with one machine's.
 *  @typedef {{id: string, kind: string, params: any, os: string, baseline: string, baseline_name: string, enabled: boolean,
 *  hosts: number, passed: number, failed: number, state?: string|null, observed?: any}} OwnRule */
/** @typedef {{id: string, rule_id: string, host: string|null, hostname: string, tags: string[], reason: string,
 *  expires_at: string, active: boolean, created_by: string|null}} ComplException */

/** What the page shows. `open` is {host}, {rule} or {own} while one of them has the page. `every` lists the
 *  rules that pass as well, on the page and in the lists. */
const compliance = { hosts: /** @type {ComplHost[]} */ ([]), rules: /** @type {ComplRule[]} */ ([]), exceptions: /** @type {ComplException[]} */ ([]),
  own: /** @type {OwnRule[]} */ ([]), every: false,
  tables: /** @type {Record<string, any>} */ ({}), open: /** @type {{host?: string, rule?: string, own?: string}|null} */ (null) };

/** Whether this person may start scans, make exceptions somewhere, or make rules. @param {'canScan'|'canExcept'|'canRule'} what @returns {boolean} */
function complianceMay(what) { return document.getElementById('page-compliance')?.dataset[what] !== undefined; }

/* ── Words and colours ───────────────────────────────────────────────── */

/** @param {number|null|undefined} score between 0 and 1 @returns {string} */
function complianceScore(score) {
  if (score === null || score === undefined) return '—';
  return `${Math.round(score * 1000) / 10}%`;
}

/** @param {number|null} score @returns {string} */
function complianceScoreHtml(score) {
  if (score === null) return `<span class="muted">${escHtml(t('not scanned'))}</span>`;
  return stateChip(complianceScore(score), score >= 0.85 ? 'ok' : score >= 0.6 ? 'warn' : 'bad');
}

/** A rule id is long. Its last part is its name. @param {string} id @returns {string} */
function complianceRuleName(id) {
  const at = id.lastIndexOf('_rule_');
  return at === -1 ? id : id.slice(at + '_rule_'.length);
}

/** Its number for sorting, worst last, and its word. @returns {Record<string, [number, string, string]>} */
const complianceSeverities = () => ({ high: [4, t('High'), 'bad'], medium: [3, t('Medium'), 'warn'], low: [2, t('Low'), ''], info: [1, t('Notice'), ''] });

/** @param {string} severity @returns {[number, string, string]} */
function complianceSeverity(severity) { return complianceSeverities()[severity] || [0, t('Unknown'), '']; }

/** Days until an exception ends. @param {string} until @param {number} [now] @returns {number} */
function complianceDaysLeft(until, now = Date.now()) { return Math.ceil((new Date(until).getTime() - now) / 86400000); }

/** Why a machine cannot be scanned now, if so. @param {string|null} refusal @returns {string} */
function complianceRefusalHtml(refusal) { return refusal ? `<div class="cell-sub">${escHtml(refusal)}</div>` : ''; }

/* ── The three lists ─────────────────────────────────────────────────── */

/** @returns {TableColumn[]} */
function complianceHostColumns() {
  return [
    { key: 'name', label: t('Machine'), sort: (h) => h.hostname, html: (h) => `<button class="name-link" type="button" data-compl-host="${escAttr(h.host_id)}">${escHtml(h.hostname)}</button>` },
    // One without a score has nothing wrong that is known: it goes after the ones that do.
    { key: 'score', label: t('Score'), sort: (h) => h.score ?? 2, html: (h) => complianceScoreHtml(h.score) + complianceRefusalHtml(h.refusal) },
    { key: 'failed', label: t('Rules that fail'), sort: (h) => h.failed, html: (h) => (h.scanned_at ? String(h.failed) : '—') },
    { key: 'excused', label: t('Excused'), sort: (h) => h.excepted_count, html: (h) => (h.excepted_count ? String(h.excepted_count) : '—') },
    { key: 'when', label: t('Scanned'), sort: (h) => h.scanned_at || '', html: (h) => escHtml(h.scanned_at ? timeAgo(h.scanned_at) : t('never')) },
  ];
}

/** @param {{hosts?: boolean}} [show] hosts: also say on how many machines @returns {TableColumn[]} */
function complianceRuleColumns({ hosts = true } = {}) {
  return [
    { key: 'name', label: t('Rule'), sort: (r) => r.title || complianceRuleName(r.rule_id),
      html: (r) => `<button class="name-link" type="button" data-compl-rule="${escAttr(r.rule_id)}">${escHtml(r.title || complianceRuleName(r.rule_id))}</button>
        <div class="cell-sub mono">${escHtml(complianceRuleName(r.rule_id))}</div>` },
    { key: 'severity', label: t('Severity'), sort: (r) => complianceSeverity(r.severity)[0], html: (r) => { const [, word, kind] = complianceSeverity(r.severity); return stateChip(word, kind); } },
    ...(hosts ? [
      _complianceCount('failed', t('Fails on')), _complianceCount('excepted', t('Excused on')),
      _complianceCount('passed', t('Passes on')), _complianceCount('unchecked', t('Not checked on'))]
      : [{ key: 'state', label: t('State'), sort: _complianceStateOrder, html: _complianceStateHtml }]),
  ];
}

/** A column that says on how many machines. @param {string} key @param {string} label @returns {TableColumn} */
function _complianceCount(key, label) {
  return { key, label, sort: (r) => r[key] || 0, html: (r) => (r[key] ? escHtml(tn('{n} machine', '{n} machines', r[key])) : '—') };
}

/** What a rule found, for the ones that do not fail: the CIS scan's words and the baselines'. @returns {Record<string, [string, string]>} */
const _complianceOutcomes = () => ({ pass: [t('Passes'), 'ok'], compliant: [t('Passes'), 'ok'], drift: [t('Fails'), 'bad'],
  notchecked: [t('Has to be checked by hand'), ''], notapplicable: [t('Not for this machine'), ''], 'n/a': [t('Not for this machine'), ''],
  error: [t('Could not be checked'), 'warn'], '': [t('Not checked yet'), ''] });

/** Worst last. @param {any} row @returns {number} */
function _complianceStateOrder(row) {
  const state = row.result ?? row.state;
  if (state === 'fail' || state === 'drift') return row.excepted ? 3 : 4;
  return state === 'error' ? 2 : ['pass', 'compliant'].includes(state) ? 0 : 1;
}

/** Whether a row is about something that fails, excused or not. @param {any} row @returns {boolean} */
function complianceFails(row) { return _complianceStateOrder(row) >= 3; }

/** @param {any} row @returns {string} */
function _complianceStateHtml(row) {
  const state = row.result ?? row.state ?? '';
  if (state !== 'fail') return stateChip(.../** @type {[string, string]} */ (_complianceOutcomes()[state] || [String(state), '']));
  if (!row.excepted) return stateChip(t('Fails'), 'bad');
  return stateChip(row.exception_expires_at ? t('Excused until {date}', { date: complianceDate(row.exception_expires_at) }) : t('Excused'));
}

/** A day, or the day of a moment, as it is written here. @param {string} iso @returns {string} */
function complianceDate(iso) { return new Date(iso.length === 10 ? `${iso}T00:00` : iso).toLocaleDateString(); }

/** @returns {TableColumn[]} */
function complianceExceptionColumns() {
  return [
    { key: 'rule', label: t('Rule'), sort: (e) => _complianceTitle(e.rule_id), html: (e) => `<b>${escHtml(_complianceTitle(e.rule_id))}</b><div class="cell-sub mono">${escHtml(complianceRuleName(e.rule_id))}</div>` },
    { key: 'covers', label: t('Machines'), sort: (e) => e.hostname || e.tags.join(), html: (e) => escHtml(e.hostname || t('Tagged {tags}', { tags: e.tags.join(t(' or ')) })) },
    { key: 'reason', label: t('Reason'), html: (e) => `<span class="wrap-any">${escHtml(e.reason)}</span>${e.created_by ? `<div class="cell-sub">${escHtml(e.created_by)}</div>` : ''}` },
    { key: 'until', label: t('Until'), sort: (e) => e.expires_at, html: complianceUntilHtml },
  ];
}

/** @param {ComplException} e @returns {string} */
function complianceUntilHtml(e) {
  if (!e.active) return stateChip(t('ended'));
  const left = complianceDaysLeft(e.expires_at);
  return left <= 14 ? stateChip(tn('{n} day left', '{n} days left', left), 'warn') : escHtml(complianceDate(e.expires_at));
}

/** A rule's title when it is known, else its name. @param {string} id @returns {string} */
function _complianceTitle(id) { return compliance.rules.find((r) => r.rule_id === id)?.title || complianceRuleName(id); }

/** Rows with every word of *text* in one of their *words*. @param {any[]} rows @param {string} text @param {(row: any) => string} words @returns {any[]} */
function complianceFound(rows, text, words) {
  const wanted = text.toLowerCase().split(/\s+/).filter(Boolean);
  return rows.filter((row) => { const all = words(row).toLowerCase(); return wanted.every((word) => all.includes(word)); });
}

const _complianceQuery = (/** @type {string} */ id) => /** @type {HTMLInputElement|null} */ (document.getElementById(id))?.value || '';
const _complianceRuleWords = (/** @type {any} */ r) => `${r.title} ${r.rule_id} ${complianceSeverity(r.severity)[1]}`;

function drawComplianceLists() {
  const place = (/** @type {string} */ id) => /** @type {HTMLElement} */ (document.getElementById(id));
  const tables = compliance.tables;
  if (!place('compl-machines')) return;
  tables.hosts ||= listTable(place('compl-machines'), { columns: complianceHostColumns(), rowKey: (h) => h.host_id, sortBy: 'score', empty: t('No machine matches.'),
    canPick: (h) => !h.refusal, picked: (n) => tn('{n} machine selected', '{n} machines selected', n),
    actions: complianceMay('canScan') ? [{ key: 'scan', label: t('Scan now'), kind: 'btn-mint', run: (rows) => scanCompliance(rows.map((h) => h.host_id)) }] : [] });
  tables.rules ||= listTable(place('compl-rules'), { columns: complianceRuleColumns(), rowKey: (r) => r.rule_id, sortBy: 'failed', descending: true,
    empty: t('No rule fails, or nothing has been scanned yet.'), actions: _complianceExcuse((rows) => editComplianceException({ rules: rows.map((r) => r.rule_id) })) });
  tables.exceptions ||= listTable(place('compl-exceptions'), { columns: complianceExceptionColumns(), rowKey: (e) => e.id, sortBy: 'until', empty: t('No exceptions.'),
    actions: complianceMay('canExcept') ? [{ key: 'end', label: t('End them now'), kind: 'btn-rose', run: endComplianceExceptions }] : [] });
  tables.own ||= place('compl-own') && listTable(place('compl-own'), { columns: complianceOwnColumns(), rowKey: (r) => r.id, sortBy: 'failed', descending: true,
    empty: t('No rules of your own yet.'), picked: (n) => tn('{n} rule selected', '{n} rules selected', n),
    actions: [{ key: 'check', label: t('Check now'), kind: 'btn-mint', run: checkOwnRules }] });
  tables.own?.show(complianceFound(compliance.own, _complianceQuery('compl-own-q'), (r) => `${baselineRuleText(r)} ${r.baseline_name}`));
  document.querySelectorAll('#compl-by-rule [data-compl-every]').forEach((el) => el.setAttribute('aria-pressed', String(!!(/** @type {HTMLElement} */ (el).dataset.complEvery) === compliance.every)));
  tables.hosts.show(complianceFound(compliance.hosts, _complianceQuery('compl-machine-q'), (h) => `${h.hostname} ${h.os}`));
  tables.rules.show(complianceFound(compliance.rules.filter((r) => compliance.every || r.failed || r.excepted), _complianceQuery('compl-rule-q'), _complianceRuleWords));
  tables.exceptions.show(complianceFound(compliance.exceptions, _complianceQuery('compl-exc-q'), (e) => [_complianceTitle(e.rule_id), e.rule_id, e.hostname, ...e.tags, e.reason].join(' ')));
}

/** The bar's button for ticked rows, for people who may make an exception. @param {(rows: any[]) => void} run @returns {TableAction[]} */
function _complianceExcuse(run) { return complianceMay('canExcept') ? [{ key: 'excuse', label: t('Make an exception'), kind: 'btn-accent', run }] : []; }

async function loadCompliance() {
  let fleet, rules, excused, own;
  try {
    [fleet, rules, excused, own] = await Promise.all([apiJson(`${COMPLIANCE_API}fleet/`), apiJson(`${COMPLIANCE_API}rules/?all=1`), apiJson(`${COMPLIANCE_API}exceptions/`),
      complianceMay('canRule') ? apiJson(`${BASELINES_API}rules/`) : { results: [] }]);
  } catch (e) {
    const place = document.getElementById('compl-machines');
    compliance.tables = {};
    if (place) showLoadFailure(place, t('the scores'), e, () => loadCompliance());
    return;
  }
  Object.assign(compliance, { hosts: fleet.hosts, rules: rules.rules, exceptions: excused.exceptions, own: own.results });
  const say = (/** @type {string} */ id, /** @type {string} */ text) => { const el = document.getElementById(id); if (el) el.textContent = text; };
  say('compl-average', complianceScore(fleet.average_score));
  say('compl-scanned', t('{n} of {all}', { n: fleet.scanned_hosts, all: fleet.host_count }));
  say('compl-failing', String(rules.rules.filter((/** @type {ComplRule} */ r) => r.failed).length));
  drawComplianceLists();
}

/* ── Your own rules ──────────────────────────────────────────────────── */

/** @param {OwnRule} r @returns {string} */
function _ownRuleHtml(r) {
  return `<button class="name-link" type="button" data-compl-own="${escAttr(r.id)}">${escHtml(baselineRuleText(r))}</button>
    <div class="cell-sub">${escHtml(r.enabled ? r.baseline_name : t('{name} (switched off)', { name: r.baseline_name }))}</div>`;
}

/** @returns {TableColumn[]} */
function complianceOwnColumns() {
  return [{ key: 'name', label: t('Rule'), sort: baselineRuleText, html: _ownRuleHtml }, _complianceCount('failed', t('Fails on')), _complianceCount('passed', t('Passes on')),
    { key: 'rest', label: t('Not checked on'), sort: (r) => r.hosts - r.passed - r.failed, html: (r) => { const n = r.hosts - r.passed - r.failed; return n ? escHtml(tn('{n} machine', '{n} machines', n)) : '—'; } }];
}

/** Make a rule, or change the one it is part of. @param {string} [baseline] */
function editOwnRule(baseline) { editBaseline(baseline, { mode: 'audit' }, _complianceAgain); }

/** @param {OwnRule[]} rows */
async function checkOwnRules(rows) {
  let sent = 0;
  for (const id of new Set(rows.map((r) => r.baseline))) {
    try { sent += (await apiJson(`${BASELINES_API}${id}/run/`, { method: 'POST' })).dispatched; } catch (e) { showToast(e.message, 'error'); }
  }
  showToast(sent ? t('Checking. The answers come in within a few minutes.') : t('Nothing to check: they are being checked already, or need agent 2027.1'), sent ? 'success' : 'info');
  compliance.tables.own?.clear();
}

/** The page of one rule of your own. @param {{own?: string}} what */
async function _openOwnRule(what) {
  const page = /** @type {HTMLElement} */ (document.getElementById('compl-one'));
  let rule, baseline, results;
  try {
    rule = compliance.own.find((r) => r.id === what.own) || (await apiJson(`${BASELINES_API}rules/`)).results.find((/** @type {OwnRule} */ r) => r.id === what.own);
    // Changed since: a check that was edited is a new one.
    if (!rule) { _complianceBack(); return; }
    [baseline, results] = await Promise.all([apiJson(`${BASELINES_API}${rule.baseline}/`), apiJson(`${BASELINES_API}${rule.baseline}/results/`)]);
  } catch (e) {
    if (compliance.open === what) showLoadFailure(page, t('this rule'), e, () => openCompliance(what));
    return;
  }
  if (compliance.open !== what) return;
  const rows = results.hosts.map((/** @type {any} */ h) => ({ ...h, ...(h.results.find((/** @type {any} */ r) => r.rule_id === rule.id) || { state: '', observed: {} }) }));
  page.innerHTML = complianceOwnHtml(rule, baseline, rows);
  /** @type {HTMLElement} */ (page.querySelector('[data-compl-own-delete]')).onclick = () => deleteOwnRule(rule, baseline);
  _complianceOneList(rows, (h) => h.hostname, { rowKey: (h) => h.host_id, sortBy: 'name', empty: t('It fails on no machine now.'),
    columns: [{ key: 'name', label: t('Machine'), sort: (h) => h.hostname, html: (h) => escHtml(h.hostname) },
      { key: 'state', label: t('State'), sort: _complianceStateOrder, html: _complianceStateHtml },
      { key: 'found', label: t('What was found'), html: (h) => `<span class="wrap-any">${escHtml(h.state ? _baselineFound(h.observed) : h.needs_agent ? t('Needs agent 2027.1') : '')}</span>` },
      { key: 'when', label: t('Checked'), sort: (h) => h.checked_at || '', html: (h) => escHtml(h.checked_at ? timeAgo(h.checked_at) : t('never')) }] });
}

/** @param {OwnRule} rule @param {any} baseline */
async function deleteOwnRule(rule, baseline) {
  if (!await confirmModal(t('Delete the rule “{rule}”? Nothing changes on the machines.', { rule: baselineRuleText(rule) }), { confirmText: t('Delete') })) return;
  const others = baseline.rules.filter((/** @type {any} */ r) => r.id !== rule.id);
  try {
    // A baseline that did nothing else goes with it.
    if (!others.length && !baseline.playbook) await apiJson(`${BASELINES_API}${baseline.id}/`, { method: 'DELETE' });
    else if (!await _sendBaseline(baseline.id, { rules: others }, baseline)) return;
  } catch (e) { showToast(e.message, 'error'); return; }
  showToast(t('Rule deleted'), 'success');
  _complianceBack();
  loadCompliance();
}

/** @param {OwnRule} rule @param {any} baseline @param {any[]} rows @returns {string} */
function complianceOwnHtml(rule, baseline, rows) {
  const facts = [[t('Part of'), `<button class="name-link" type="button" data-baseline-go="${escAttr(baseline.id)}">${escHtml(baseline.name)}</button>`],
    [t('Machines'), escHtml(targetText(baseline))], [t('Checked'), escHtml(baseline.enabled ? baselineWhenText(baseline) : t('Switched off'))],
    [t('When a machine fails'), escHtml(_baselineDriftText(baseline))]];
  const button = (/** @type {string} */ attr, /** @type {string} */ kind, /** @type {string} */ label) => `<button class="btn ${kind} btn-sm" type="button" ${attr}="${escAttr(baseline.id)}">${escHtml(label)}</button>`;
  return _complianceOneHtml(baselineRuleText(rule), tn('Fails on {n} machine', 'Fails on {n} machines', rows.filter(complianceFails).length),
    button('data-compl-own-edit', 'btn-outline', t('Edit')) + (baseline.enabled ? button('data-baseline-check', 'btn-accent', t('Check now')) : ''),
    `<div class="facts-card"><dl class="facts">${facts.map(([name, value]) => `<dt>${escHtml(name)}</dt><dd class="wrap-any">${value}</dd>`).join('')}</dl></div>`, t('Machines'), t('Every machine'))
    + `<p class="page-end"><button class="btn btn-ghost btn-sm" type="button" data-compl-own-delete>${escHtml(t('Delete this rule'))}</button></p>`;
}

/* ── One machine, or one rule ────────────────────────────────────────── */

/** @param {boolean} one */
function _complianceShow(one) {
  const page = document.getElementById('compl-one');
  if (!page) return;
  page.hidden = !one;
  /** @type {HTMLElement} */ (document.getElementById('compl-all')).hidden = one;
  if (!one) page.innerHTML = '';
}

/** The page of a machine or a rule. @param {{host?: string, rule?: string, own?: string}} what */
async function openCompliance(what) {
  const page = document.getElementById('compl-one');
  if (!page) return;
  compliance.open = what;
  _complianceShow(true);
  window.scrollTo(0, 0);
  showLoading(page, t('Loading…'));
  if (what.own) { _openOwnRule(what); return; }
  let found, own = [];
  try {
    if (what.host) {
      [found, { results: own }] = await Promise.all([apiJson(`${COMPLIANCE_API}hosts/${encodeURIComponent(what.host)}/?all=1`), _ownRulesOf(what.host)]);
    } else found = await apiJson(`${COMPLIANCE_API}rules/hosts/?all=1&rule=${encodeURIComponent(String(what.rule))}`);
  } catch (e) {
    if (compliance.open === what) showLoadFailure(page, what.host ? t('this machine') : t('this rule'), e, () => openCompliance(what));
    return;
  }
  if (compliance.open !== what) return;      // another one was opened meanwhile
  page.innerHTML = what.host ? complianceHostHtml(found, own) : complianceRuleHtml(found);
  if (what.host) {
    _complianceOneList(found.rules, _complianceRuleWords, { columns: complianceRuleColumns({ hosts: false }), rowKey: (r) => r.rule_id, sortBy: 'severity', descending: true,
      empty: found.scan ? t('No rule fails.') : t('Nothing to show before the first scan.'), canPick: (r) => r.result === 'fail' && !r.excepted,
      actions: _complianceExcuse((picked) => editComplianceException({ rules: picked.map((r) => r.rule_id), hosts: [found.host_id] })) });
    if (own.length) listTable(/** @type {HTMLElement} */ (document.getElementById('compl-one-own')), { columns: complianceOwnHostColumns(), rowKey: (r) => r.id, sortBy: 'state', descending: true, empty: '' }).show(own);
  } else {
    _complianceOneList(found.hosts, (h) => `${h.hostname} ${h.os}`, { columns: complianceHostStateColumns(), rowKey: (h) => h.host_id, sortBy: 'name', empty: t('It fails on no machine now.'),
      canPick: (h) => h.result === 'fail' && !h.excepted, actions: _complianceExcuse((picked) => editComplianceException({ rules: [found.rule_id], hosts: picked.map((h) => h.host_id) })) });
  }
}

/** Your own rules for one machine. Only its admins may read what they found. @param {string} host @returns {Promise<{results: OwnRule[]}>} */
async function _ownRulesOf(host) {
  if (!complianceMay('canRule')) return { results: [] };
  try { return await apiJson(`${BASELINES_API}rules/?host=${encodeURIComponent(host)}`); } catch (e) { return { results: [] }; /* state-ok: an admin of another site */ }
}

/** @returns {TableColumn[]} */
function complianceOwnHostColumns() {
  return [{ key: 'name', label: t('Rule'), sort: baselineRuleText, html: _ownRuleHtml }, { key: 'state', label: t('State'), sort: _complianceStateOrder, html: _complianceStateHtml },
    { key: 'found', label: t('What was found'), html: (r) => `<span class="wrap-any">${escHtml(r.state ? _baselineFound(r.observed) : '')}</span>` }];
}

/** The list on the page of one thing: what fails, or everything, with a search.
 *  @param {any[]} rows @param {(row: any) => string} words @param {Parameters<typeof listTable>[1]} options */
function _complianceOneList(rows, words, options) {
  const table = listTable(/** @type {HTMLElement} */ (document.getElementById('compl-one-list')), options);
  const search = /** @type {HTMLInputElement} */ (document.getElementById('compl-one-q'));
  const choices = /** @type {HTMLElement[]} */ ([...document.querySelectorAll('#compl-one [data-compl-every]')]);
  const show = () => {
    choices.forEach((el) => el.setAttribute('aria-pressed', String(!!el.dataset.complEvery === compliance.every)));
    table.show(complianceFound(rows.filter((row) => compliance.every || complianceFails(row)), search.value, words));
  };
  search.oninput = show;
  choices.forEach((el) => { el.onclick = () => { compliance.every = !!el.dataset.complEvery; show(); }; });
  show();
}

/** @returns {TableColumn[]} */
function complianceHostStateColumns() {
  const [name] = complianceHostColumns();
  return [name, { key: 'os', label: t('System'), sort: (h) => h.os, html: (h) => escHtml(h.os) },
    { key: 'state', label: t('State'), sort: _complianceStateOrder, html: _complianceStateHtml }];
}

/** @param {string} title @param {string} sub @param {string} buttons @param {string} body @param {string} find
 *  @param {string} every what the list holds when it is not only what fails @returns {string} */
function _complianceOneHtml(title, sub, buttons, body, find, every) {
  return `<button class="name-link back-link" type="button" data-compl-back>${escHtml(t('Compliance'))}</button>
    <div class="page-header"><div><div class="page-title">${escHtml(title)}<span>.</span></div><div class="page-sub">${escHtml(sub)}</div></div>
      <div class="right">${buttons}</div></div>${body}
    <div class="view-head"><h3 class="section-title">${escHtml(find)}</h3>
      <div class="tag-choices"><button class="tag-choice" type="button" data-compl-every="">${escHtml(t('What fails'))}</button>
        <button class="tag-choice" type="button" data-compl-every="1">${escHtml(every)}</button></div>
      <input type="search" class="form-control" id="compl-one-q" placeholder="${escAttr(t('Search'))}" aria-label="${escAttr(t('Search'))}" autocomplete="off"></div>
    <div id="compl-one-list"></div>`;
}

/** @param {any} found what hosts/<id>/ answers @param {OwnRule[]} [own] @returns {string} */
function complianceHostHtml(found, own = []) {
  const { scan, refusal } = found;
  const counts = scan?.counts || {};
  const facts = scan ? [[t('Score'), complianceScore(scan.score)], [t('Passed'), counts.pass || 0], [t('Failed'), counts.fail || 0],
    [t('Excused'), scan.excepted_count], [t('Not checked, or not for this machine'), (counts.notchecked || 0) + (counts.notapplicable || 0)],
    ...(counts.error ? [[t('Could not be checked'), counts.error]] : []), ...(scan.omitted_rules ? [[t('Left out of the report'), scan.omitted_rules]] : [])] : [];
  const button = complianceMay('canScan') && !refusal ? `<button class="btn btn-accent btn-sm" type="button" data-compl-scan="${escAttr(found.host_id)}">${escHtml(t('Scan now'))}</button>` : '';
  return _complianceOneHtml(found.hostname, scan ? t('Scanned {when}', { when: timeAgo(scan.finished_at) }) : t('Not scanned yet'), button,
    `${refusal ? `<p class="page-note">${escHtml(t('It cannot be scanned now: {reason}.', { reason: refusal }))}</p>` : ''}
    ${facts.length ? `<div class="facts-card"><dl class="facts">${facts.map(([name, value]) => `<dt>${escHtml(name)}</dt><dd>${escHtml(value)}</dd>`).join('')}</dl></div>` : ''}`,
    t('CIS rules'), t('Every rule that applied')) + (own.length ? `<h3 class="section-title">${escHtml(t('Your own rules'))}</h3><div id="compl-one-own"></div>` : '');
}

/** @param {any} found what rules/hosts/ answers @returns {string} */
function complianceRuleHtml(found) {
  const facts = [[t('Severity'), complianceSeverity(found.severity)[1]], [t('Rule'), found.rule_id]];
  return _complianceOneHtml(found.title || complianceRuleName(found.rule_id), tn('Fails on {n} machine', 'Fails on {n} machines', found.hosts.filter((/** @type {any} */ h) => complianceFails(h) && !h.excepted).length), '',
    `<div class="facts-card"><dl class="facts">${facts.map(([name, value]) => `<dt>${escHtml(name)}</dt><dd class="wrap-any">${escHtml(value)}</dd>`).join('')}</dl></div>`, t('Machines'), t('Every machine'));
}

/** From the page of one back to the lists. */
function _complianceBack() { compliance.open = null; _complianceShow(false); }

/** Draw again what is open, after something changed. */
function _complianceAgain() {
  loadCompliance();
  if (compliance.open) openCompliance(compliance.open);
}

/* ── Scanning ────────────────────────────────────────────────────────── */

/** @param {string[]} hosts */
async function scanCompliance(hosts) {
  if (!hosts.length) return;
  const totp = await totpPrompt(tn('It reads the settings of {n} machine and changes nothing.', 'It reads the settings of {n} machines and changes nothing.', hosts.length), { title: t('Scan now') });
  if (!totp) return;
  try {
    const { started, skipped } = await apiJson(`${COMPLIANCE_API}scan/`, { method: 'POST', body: JSON.stringify({ hosts, totp }) });
    if (started) showToast(tn('Scanning {n} machine. The result comes in within a few minutes.', 'Scanning {n} machines. The results come in within a few minutes.', started), 'success');
    skipped.slice(0, 3).forEach((/** @type {any} */ s) => showToast([s.hostname, s.reason].join(': '), 'error'));
    compliance.tables.hosts?.clear();
    _complianceAgain();
  } catch (e) { showToast(e.message, 'error'); }
}

function pickComplianceScan() {
  const able = compliance.hosts.filter((h) => !h.refusal);
  chooseMany({ title: t('Scan machines'), find: t('Search machines'), items: able.map((h) => ({ id: h.host_id, name: h.hostname, meta: h.scanned_at ? timeAgo(h.scanned_at) : t('never scanned'), words: h.os })),
    chosen: [], done: scanCompliance, count: (n) => tn('{n} machine chosen', '{n} machines chosen', n), none: t('No machine that can be scanned.') });
}

/* ── Exceptions ──────────────────────────────────────────────────────── */

/** @param {ComplException[]} rows */
async function endComplianceExceptions(rows) {
  if (!await confirmModal(tn('End {n} exception now? The rule counts again.', 'End {n} exceptions now? The rules count again.', rows.length), { confirmText: t('End now'), danger: true })) return;
  for (const row of rows) {
    try { await apiJson(`${COMPLIANCE_API}exceptions/${row.id}/`, { method: 'DELETE' }); } catch (e) { showToast([_complianceTitle(row.rule_id), e.message].join(': '), 'error'); }
  }
  _complianceAgain();
}

/** @param {{rules?: string[], hosts?: string[]}} start @returns {any} */
function complianceExceptionValues(start) {
  const until = new Date(Date.now() + 90 * 86400000);
  return { rules: start.rules || [], target: 'hosts', hosts: start.hosts || [], tags: [], reason: '', until: until.toISOString().slice(0, 10) };
}

/** What is sent for one rule. @param {any} v @param {string} rule @returns {any} */
function complianceExceptionBody(v, rule) {
  // A day alone means until that day is over: the server reads it so.
  return { rule_id: rule, reason: v.reason.trim(), expires_at: v.until, ...(v.target === 'tags' ? { tags: v.tags } : { hosts: v.hosts }) };
}

/** @param {any} v @returns {string} */
function complianceExceptionSentence(v) {
  const where = v.target === 'tags' ? t('every machine tagged {tags}', { tags: v.tags.join(t(' or ')) }) : tn('{n} machine', '{n} machines', v.hosts.length);
  return t('{rules} will not count on {where} until {date}. After that it counts again.', {
    rules: v.rules.length === 1 ? _complianceTitle(v.rules[0]) : tn('{n} rule', '{n} rules', v.rules.length), where, date: complianceDate(v.until) });
}

/** @param {TargetChoices} from @returns {any[]} */
function _complianceExceptionSteps(from) {
  const button = (/** @type {string} */ what, /** @type {string} */ label, /** @type {string} */ text) => `<div><span class="form-label">${escHtml(label)}</span>
    <button class="form-control pick-control" type="button" data-compl-pick="${what}">${escHtml(text)}</button></div>`;
  const today = new Date().toISOString().slice(0, 10);
  return [
    { name: t('What'), html: (v) => `${button('rules', t('Rules'), v.rules.length === 1 ? _complianceTitle(v.rules[0]) : v.rules.length ? tn('{n} rule chosen', '{n} rules chosen', v.rules.length) : t('Choose rules'))}
        ${choiceTiles('target', v.target, [{ value: 'hosts', title: t('Machines you choose'), text: t('By name.') }, { value: 'tags', title: t('By tag'), text: t('Also machines that get the tag later.') }])}
        ${v.target === 'tags' ? button('tags', t('Tags'), v.tags.join(', ') || t('Choose tags')) : button('hosts', t('Machines'), v.hosts.length ? tn('{n} machine chosen', '{n} machines chosen', v.hosts.length) : t('Choose machines'))}`,
      ready: (root, v, redraw) => {
        root.querySelectorAll('[name=target]').forEach((el) => { /** @type {HTMLElement} */ (el).onchange = redraw; });
        const picks = {
          rules: () => chooseMany({ title: t('Choose rules'), find: t('Search rules'), chosen: v.rules, items: compliance.rules.filter((r) => r.failed || r.excepted || v.rules.includes(r.rule_id)).map((r) => ({ id: r.rule_id, name: r.title || complianceRuleName(r.rule_id), meta: complianceSeverity(r.severity)[1], words: r.rule_id })),
            done: (ids) => { v.rules = ids; redraw(); }, count: (n) => tn('{n} rule chosen', '{n} rules chosen', n), none: t('No rule matches.') }),
          hosts: () => chooseMachines(from, v.hosts, (ids) => { v.hosts = ids; redraw(); }),
          tags: () => chooseTags(tagsOfHosts(from.hosts), v.tags, (tags) => { v.tags = tags; redraw(); }),
        };
        root.querySelectorAll('[data-compl-pick]').forEach((node) => { const el = /** @type {HTMLElement} */ (node); el.onclick = picks[/** @type {'rules'} */ (el.dataset.complPick)]; });
      },
      check: (v) => (!v.rules.length ? t('Choose at least one rule.') : v.target === 'tags' ? (v.tags.length ? '' : t('Choose at least one tag.')) : v.hosts.length ? '' : t('Choose at least one machine.')) },
    { name: t('Why'), html: (v) => `${stepField(t('Reason'), `<textarea class="form-control" name="reason" rows="3">${escHtml(v.reason)}</textarea>`, t('Why the rule does not suit these machines, and what protects them instead. It is in every report.'))}
        ${stepField(t('Until'), `<input class="form-control" type="date" name="until" min="${today}" value="${escAttr(v.until)}">`, t('At most two years. On this day somebody should look at it again.'))}`,
      check: (v) => (!v.reason.trim() ? t('Give a reason.') : v.until >= today ? '' : t('Choose a day that is still to come.')) },
    { name: t('Check'), html: (v) => `<p class="page-note">${escHtml(complianceExceptionSentence(v))}</p><p class="wrap-any">${escHtml(v.reason)}</p>` },
  ];
}

/** @param {{rules?: string[], hosts?: string[]}} [start] what is chosen already */
async function editComplianceException(start = {}) {
  let from;
  try { from = await loadTargets(); } catch (e) { showToast(e.message, 'error'); return; }
  openSteps('compl-exception', { title: t('New exception'), steps: _complianceExceptionSteps(from), values: complianceExceptionValues(start), finish: t('Make the exception'),
    save: async (v) => {
      // One at a time. A rule that is done leaves the list, so trying again does not repeat it.
      while (v.rules.length) {
        await apiJson(`${COMPLIANCE_API}exceptions/`, { method: 'POST', body: JSON.stringify(complianceExceptionBody(v, v.rules[0])) });
        v.rules = v.rules.slice(1);
      }
      showToast(t('Exception made'), 'success');
      _complianceAgain();
      return true;
    } });
}

/* ── Wiring ──────────────────────────────────────────────────────────── */

delegateClick('[data-compl-host]', (el) => openCompliance({ host: String(el.dataset.complHost) }));
delegateClick('[data-compl-rule]', (el) => openCompliance({ rule: String(el.dataset.complRule) }));
delegateClick('[data-compl-own]', (el) => openCompliance({ own: String(el.dataset.complOwn) }));
delegateClick('[data-compl-own-new]', () => editOwnRule());
delegateClick('[data-compl-own-edit]', (el) => editOwnRule(String(el.dataset.complOwnEdit)));
delegateClick('#compl-by-rule [data-compl-every]', (el) => { compliance.every = !!el.dataset.complEvery; drawComplianceLists(); });
delegateClick('[data-compl-back]', _complianceBack);
delegateClick('[data-compl-scan]', (el) => scanCompliance([String(el.dataset.complScan)]));
delegateClick('[data-compl-scan-pick]', pickComplianceScan);
delegateClick('[data-compl-except-new]', () => editComplianceException());
document.addEventListener('DOMContentLoaded', () => ['compl-machine-q', 'compl-rule-q', 'compl-own-q', 'compl-exc-q'].forEach((id) => document.getElementById(id)?.addEventListener('input', drawComplianceLists)));

const _origNavForCompliance = navigateTo;
window.navigateTo = function (pageName) {
  _origNavForCompliance(pageName);
  if (pageName !== 'compliance') return;
  _complianceBack();
  loadCompliance();
};
