// @ts-check
// vigil-compliance.js
// Owns: the Compliance page: how machines do on the CIS rules, by machine and by rule, a
//   page for one of either, scanning several at once, and exceptions.
// HTML: templates/pages/_compliance.html
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, showToast, totpPrompt, confirmModal,
//   showLoadFailure, showLoading, timeAgo), vigil-table.js (listTable, stateChip),
//   vigil-steps.js (openSteps, stepField, choiceTiles), vigil-target.js (chooseMany, chooseMachines,
//   chooseTags, tagsOfHosts, loadTargets), vigil-nav.js (navigateTo, wrapped below).
// API: /api/v1/compliance/ fleet/ , rules/ , rules/hosts/ , hosts/<id>/ , scan/ , exceptions/ , exceptions/<id>/
//
// SECURITY: rule names come from an agent and reasons from a person. They reach the page
// as text only (escHtml, escAttr).

const COMPLIANCE_API = '/api/v1/compliance/';

/** @typedef {{host_id: string, hostname: string, os: string, score: number|null, counts: Record<string, number>,
 *  failed: number, excepted_count: number, scanned_at: string|null, refusal: string|null}} ComplHost */
/** @typedef {{rule_id: string, title: string, severity: string, failed: number, excepted: number}} ComplRule */
/** @typedef {{id: string, rule_id: string, host: string|null, hostname: string, tags: string[], reason: string,
 *  expires_at: string, active: boolean, created_by: string|null}} ComplException */

/** What the page shows. `open` is {host} or {rule} while one of them has the page. */
const compliance = { hosts: /** @type {ComplHost[]} */ ([]), rules: /** @type {ComplRule[]} */ ([]), exceptions: /** @type {ComplException[]} */ ([]),
  tables: /** @type {Record<string, any>} */ ({}), open: /** @type {{host?: string, rule?: string}|null} */ (null) };

/** Whether this person may start scans, or make exceptions somewhere. @param {'canScan'|'canExcept'} what @returns {boolean} */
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
      { key: 'failed', label: t('Fails on'), sort: (/** @type {any} */ r) => r.failed, html: (/** @type {any} */ r) => escHtml(tn('{n} machine', '{n} machines', r.failed)) },
      { key: 'excused', label: t('Excused on'), sort: (/** @type {any} */ r) => r.excepted, html: (/** @type {any} */ r) => (r.excepted ? escHtml(tn('{n} machine', '{n} machines', r.excepted)) : '—') }]
      : [{ key: 'state', label: t('State'), sort: (/** @type {any} */ r) => (r.excepted ? 0 : 1), html: _complianceStateHtml }]),
  ];
}

/** Fails, or fails and is excused. @param {any} row @returns {string} */
function _complianceStateHtml(row) {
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
  tables.hosts.show(complianceFound(compliance.hosts, _complianceQuery('compl-machine-q'), (h) => `${h.hostname} ${h.os}`));
  tables.rules.show(complianceFound(compliance.rules, _complianceQuery('compl-rule-q'), _complianceRuleWords));
  tables.exceptions.show(complianceFound(compliance.exceptions, _complianceQuery('compl-exc-q'), (e) => [_complianceTitle(e.rule_id), e.rule_id, e.hostname, ...e.tags, e.reason].join(' ')));
}

/** The bar's button for ticked rows, for people who may make an exception. @param {(rows: any[]) => void} run @returns {TableAction[]} */
function _complianceExcuse(run) { return complianceMay('canExcept') ? [{ key: 'excuse', label: t('Make an exception'), kind: 'btn-accent', run }] : []; }

async function loadCompliance() {
  let fleet, rules, excused;
  try {
    [fleet, rules, excused] = await Promise.all([apiJson(`${COMPLIANCE_API}fleet/`), apiJson(`${COMPLIANCE_API}rules/`), apiJson(`${COMPLIANCE_API}exceptions/`)]);
  } catch (e) {
    const place = document.getElementById('compl-machines');
    compliance.tables = {};
    if (place) showLoadFailure(place, t('the scores'), e, () => loadCompliance());
    return;
  }
  Object.assign(compliance, { hosts: fleet.hosts, rules: rules.rules, exceptions: excused.exceptions });
  const say = (/** @type {string} */ id, /** @type {string} */ text) => { const el = document.getElementById(id); if (el) el.textContent = text; };
  say('compl-average', complianceScore(fleet.average_score));
  say('compl-scanned', t('{n} of {all}', { n: fleet.scanned_hosts, all: fleet.host_count }));
  say('compl-failing', String(rules.rules.filter((/** @type {ComplRule} */ r) => r.failed).length));
  drawComplianceLists();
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

/** The page of a machine or a rule. @param {{host?: string, rule?: string}} what */
async function openCompliance(what) {
  const page = document.getElementById('compl-one');
  if (!page) return;
  compliance.open = what;
  _complianceShow(true);
  window.scrollTo(0, 0);
  showLoading(page, t('Loading…'));
  let found;
  try {
    found = await apiJson(COMPLIANCE_API + (what.host ? `hosts/${encodeURIComponent(what.host)}/` : `rules/hosts/?rule=${encodeURIComponent(String(what.rule))}`));
  } catch (e) {
    if (compliance.open === what) showLoadFailure(page, what.host ? t('this machine') : t('this rule'), e, () => openCompliance(what));
    return;
  }
  if (compliance.open !== what) return;      // another one was opened meanwhile
  page.innerHTML = what.host ? complianceHostHtml(found) : complianceRuleHtml(found);
  const rows = what.host ? found.rules : found.hosts;
  const table = listTable(/** @type {HTMLElement} */ (document.getElementById('compl-one-list')), what.host
    ? { columns: complianceRuleColumns({ hosts: false }), rowKey: (r) => r.rule_id, sortBy: 'severity', descending: true, empty: found.scan ? t('No rule fails.') : t('Nothing to show before the first scan.'),
      canPick: (r) => !r.excepted, actions: _complianceExcuse((picked) => editComplianceException({ rules: picked.map((r) => r.rule_id), hosts: [found.host_id] })) }
    : { columns: complianceHostStateColumns(), rowKey: (h) => h.host_id, sortBy: 'name', empty: t('It fails on no machine now.'),
      canPick: (h) => !h.excepted, actions: _complianceExcuse((picked) => editComplianceException({ rules: [found.rule_id], hosts: picked.map((h) => h.host_id) })) });
  const search = /** @type {HTMLInputElement} */ (document.getElementById('compl-one-q'));
  const show = () => table.show(complianceFound(rows, search.value, what.host ? _complianceRuleWords : (h) => `${h.hostname} ${h.os}`));
  search.oninput = show;
  show();
}

/** @returns {TableColumn[]} */
function complianceHostStateColumns() {
  const [name] = complianceHostColumns();
  return [name, { key: 'os', label: t('System'), sort: (h) => h.os, html: (h) => escHtml(h.os) },
    { key: 'state', label: t('State'), sort: (h) => (h.excepted ? 0 : 1), html: _complianceStateHtml }];
}

/** @param {string} title @param {string} sub @param {string} buttons @param {string} body @param {string} find @returns {string} */
function _complianceOneHtml(title, sub, buttons, body, find) {
  return `<button class="name-link back-link" type="button" data-compl-back>${escHtml(t('Compliance'))}</button>
    <div class="page-header"><div><div class="page-title">${escHtml(title)}<span>.</span></div><div class="page-sub">${escHtml(sub)}</div></div>
      <div class="right">${buttons}</div></div>${body}
    <div class="view-head"><h3 class="section-title">${escHtml(find)}</h3>
      <input type="search" class="form-control" id="compl-one-q" placeholder="${escAttr(t('Search'))}" aria-label="${escAttr(t('Search'))}" autocomplete="off"></div>
    <div id="compl-one-list"></div>`;
}

/** @param {any} found what hosts/<id>/ answers @returns {string} */
function complianceHostHtml(found) {
  const { scan, refusal } = found;
  const counts = scan?.counts || {};
  const facts = scan ? [[t('Score'), complianceScore(scan.score)], [t('Passed'), counts.pass || 0], [t('Failed'), counts.fail || 0],
    [t('Excused'), scan.excepted_count], [t('Not checked, or not for this machine'), (counts.notchecked || 0) + (counts.notapplicable || 0)],
    ...(counts.error ? [[t('Could not be checked'), counts.error]] : []), ...(scan.omitted_rules ? [[t('Left out of the report'), scan.omitted_rules]] : [])] : [];
  const button = complianceMay('canScan') && !refusal ? `<button class="btn btn-accent btn-sm" type="button" data-compl-scan="${escAttr(found.host_id)}">${escHtml(t('Scan now'))}</button>` : '';
  return _complianceOneHtml(found.hostname, scan ? t('Scanned {when}', { when: timeAgo(scan.finished_at) }) : t('Not scanned yet'), button,
    `${refusal ? `<p class="page-note">${escHtml(t('It cannot be scanned now: {reason}.', { reason: refusal }))}</p>` : ''}
    ${facts.length ? `<div class="facts-card"><dl class="facts">${facts.map(([name, value]) => `<dt>${escHtml(name)}</dt><dd>${escHtml(value)}</dd>`).join('')}</dl></div>` : ''}`,
    t('Rules that fail'));
}

/** @param {any} found what rules/hosts/ answers @returns {string} */
function complianceRuleHtml(found) {
  const facts = [[t('Severity'), complianceSeverity(found.severity)[1]], [t('Rule'), found.rule_id]];
  return _complianceOneHtml(found.title || complianceRuleName(found.rule_id), tn('Fails on {n} machine', 'Fails on {n} machines', found.hosts.filter((/** @type {any} */ h) => !h.excepted).length), '',
    `<div class="facts-card"><dl class="facts">${facts.map(([name, value]) => `<dt>${escHtml(name)}</dt><dd class="wrap-any">${escHtml(value)}</dd>`).join('')}</dl></div>`, t('Machines'));
}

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
          rules: () => chooseMany({ title: t('Choose rules'), find: t('Search rules'), chosen: v.rules, items: compliance.rules.map((r) => ({ id: r.rule_id, name: r.title || complianceRuleName(r.rule_id), meta: complianceSeverity(r.severity)[1], words: r.rule_id })),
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
delegateClick('[data-compl-back]', () => { compliance.open = null; _complianceShow(false); });
delegateClick('[data-compl-scan]', (el) => scanCompliance([String(el.dataset.complScan)]));
delegateClick('[data-compl-scan-pick]', pickComplianceScan);
delegateClick('[data-compl-except-new]', () => editComplianceException());
document.addEventListener('DOMContentLoaded', () => ['compl-machine-q', 'compl-rule-q', 'compl-exc-q'].forEach((id) => document.getElementById(id)?.addEventListener('input', drawComplianceLists)));

const _origNavForCompliance = navigateTo;
window.navigateTo = function (pageName) {
  _origNavForCompliance(pageName);
  if (pageName !== 'compliance') return;
  compliance.open = null;
  _complianceShow(false);
  loadCompliance();
};
