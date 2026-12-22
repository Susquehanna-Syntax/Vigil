// @ts-check
// vigil-compliance.js
// Owns: the Compliance page — the fleet average and the lowest scores, one
//   host's failed rules by severity, the exceptions in force with their expiry,
//   granting an exception (Policies authority), and Export (CSV, printable
//   summary). The page is a URL of its own (/compliance/), so this script has no
//   sidebar to wrap: it loads and reads.
// HTML: templates/pages/_compliance.html (through templates/compliance.html)
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, showToast, totpPrompt,
//   confirmModal, showLoadFailure, loadingHtml, stateRowHtml, emptyHtml,
//   mountModal) — this page loads no picker script, so _pickHost() below is its
//   own host chooser, built from the dialog helper like every other one.
// API: GET  /api/v1/compliance/fleet/
//      GET  /api/v1/compliance/hosts/<id>/       (+ POST .../scan/)
//      GET  /api/v1/compliance/exceptions/       (+ POST, DELETE /<id>/)
//      GET  /api/v1/compliance/export.csv · exceptions.csv · report.html
//
// SECURITY: rule ids, titles and exception reasons were reported by an agent or
// typed by a person; every one reaches the DOM as text (escHtml/escAttr), never
// as markup — the same discipline vigil-firewall.js states at its top.

/** One host of /fleet/'s `worst`, as the view builds it. */
/** @typedef {{host_id: string, hostname: string, os: string, score: number|null,
 *  failed: number, excepted_count: number, scanned_at: string|null, status: string}} ComplWorst */
/** @typedef {{average_score: number|null, scanned_hosts: number, host_count: number, worst: ComplWorst[]}} ComplFleet */
/** One failing rule of /hosts/<id>/'s `rules`. */
/** @typedef {{rule_id: string, title: string, severity: string, result: string,
 *  excepted: boolean, exception_expires_at: string|null}} ComplRule */
/** One row of the detail view's `scan` (apps/compliance/views.py::_row). */
/** @typedef {{profile: string|null, profile_ref: string, score: number|null,
 *  counts: Record<string, number>, excepted_count: number, omitted_rules: number,
 *  finished_at: string|null}} ComplScanRow */
/** @typedef {{host_id: string, hostname: string, os: string, scan: ComplScanRow|null,
 *  features: string[], refusal: string|null, rules: ComplRule[], exceptions: ComplExc[]}} ComplHost */
/** One exception row (views.py::_exception_row). `active` is false once expired;
 *  the list keeps those so a rule that quietly came back is not read as a new
 *  regression. */
/** @typedef {{id: string, rule_id: string, os: string, host: string|null,
 *  hostname: string, tags: string[], reason: string, expires_at: string|null,
 *  active: boolean, created_by: string|null}} ComplExc */

/** What the page is showing, so a re-render never re-fetches the world. */
const complState = {
  /** @type {string|null} */ hostId: null,
  /** @type {ComplHost|null} */ host: null,
  /** @type {ComplExc[]} */ exceptions: [],
  /** True until the first 403 says this caller may not grant one. */
  mayGrant: true,
};

const COMPL_ONE_DAY = 86400000;

/** @param {string} key @param {string} value */
function _complRemember(key, value) {
  try { localStorage.setItem(key, value); } catch (e) { /* state-ok: private window */ }
}
/** @param {string} key @returns {string} */
function _complRecall(key) {
  try { return localStorage.getItem(key) || ''; } catch (e) { return ''; }
}

/** Percent for a 0..1 score, one decimal dropped when it is whole. */
function _complPct(score) {
  if (score === null || score === undefined) return '—';
  const pct = Math.round(Number(score) * 1000) / 10;
  return String(pct % 1 ? pct.toFixed(1) : pct.toFixed(0));
}

/** The score colour tiers the Vulnerabilities page uses, in pastel order. */
function _complScoreColor(score) {
  const pct = Number(score) * 100;
  if (pct >= 95) return 'compl-c-mint';
  if (pct >= 85) return 'compl-c-sky';
  if (pct >= 70) return 'compl-c-lemon';
  if (pct >= 50) return 'compl-c-peach';
  return 'compl-c-rose';
}

/** A rule id is long and machine-shaped: keep the name, drop the prefix. */
function _complRuleName(ruleId) {
  const text = String(ruleId || '');
  const marker = '_rule_';
  const at = text.lastIndexOf(marker);
  return at === -1 ? text : text.slice(at + marker.length);
}

/** Days left before an exception expires. Negative means it already did. */
function _complDaysLeft(expiresAt) {
  if (!expiresAt) return null;
  const then = new Date(expiresAt).getTime();
  if (Number.isNaN(then)) return null;
  return Math.ceil((then - Date.now()) / COMPL_ONE_DAY);
}

/* ── Fleet headline and the lowest scores ─────────────────────────────── */
/** @returns {Promise<void>} */
async function loadComplianceFleet() {
  const tbody = document.getElementById('compl-worst-body');
  if (tbody) tbody.innerHTML = stateRowHtml(6, loadingHtml());
  /** @type {ComplFleet} */
  let fleet;
  try {
    fleet = await apiJson('/api/v1/compliance/fleet/');
  } catch (e) {
    if (tbody) {
      tbody.innerHTML = '';
      showLoadFailure(/** @type {HTMLElement|null} */ (document.getElementById('compl-worst-wrap')),
        t('the benchmark scores'), e, loadComplianceFleet);
    }
    return;
  }
  renderComplianceFleet(fleet);
}

/** @param {ComplFleet} fleet @returns {void} */
function renderComplianceFleet(fleet) {
  const average = document.getElementById('compl-average');
  if (average) {
    average.textContent = fleet.average_score === null ? '—' : _complPct(fleet.average_score);
    average.className = 'mono compl-score '
      + (fleet.average_score === null ? '' : _complScoreColor(fleet.average_score));
  }
  const note = document.getElementById('compl-headline-note');
  if (note) {
    note.textContent = fleet.scanned_hosts
      ? tn('{n} of {total} host benchmarked', '{n} of {total} hosts benchmarked',
        fleet.scanned_hosts, { n: String(fleet.scanned_hosts), total: String(fleet.host_count) })
      : t('No host has been benchmarked yet.');
  }
  const wrap = document.getElementById('compl-worst-wrap');
  if (wrap) wrap.hidden = false;
  const tailNote = document.getElementById('compl-worst-note');
  if (tailNote) {
    tailNote.textContent = fleet.host_count > fleet.scanned_hosts
      ? tn('{n} host has no benchmark yet', '{n} hosts have none yet',
        fleet.host_count - fleet.scanned_hosts,
        { n: String(fleet.host_count - fleet.scanned_hosts) })
      : t('every host in your scope');
  }
  _renderWorstRows(fleet.worst);
}

/** @param {ComplWorst[]} worst @returns {void} */
function _renderWorstRows(worst) {
  const tbody = document.getElementById('compl-worst-body');
  if (!tbody) return;
  if (!worst.length) {
    tbody.innerHTML = stateRowHtml(6, emptyHtml({
      compact: true,
      title: t('Nothing has been benchmarked.'),
      desc: escHtml(t('Open a host and choose Scan now, or wait for the weekly schedule.')),
    }));
    return;
  }
  tbody.innerHTML = worst.map(w => {
    const status = w.status === 'scanned' ? '' : `<span class="chip chip-muted">${escHtml(w.status)}</span>`;
    return `<tr class="apps-row compl-host-row" data-act="openComplianceHostId" data-a1="${escAttr(w.host_id)}">
      <td><span class="apps-name">${escHtml(w.hostname)}</span>${status}</td>
      <td class="apps-mono">${escHtml(_complRuleName(w.os || '')) || '—'}</td>
      <td class="num compl-score-cell ${_complScoreColor(w.score)}">${escHtml(_complPct(w.score))}%</td>
      <td class="num">${w.failed ? `<span class="chip chip-rose">${w.failed}</span>` : '<span class="compl-zero">0</span>'}</td>
      <td class="num">${w.excepted_count || '—'}</td>
      <td class="compl-when">${escHtml(_complWhen(w.scanned_at))}</td>
    </tr>`;
  }).join('');
}

/** "3d ago" — an operator cares how old the evidence is, not its timestamp. */
function _complWhen(iso) {
  if (!iso) return '—';
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return '—';
  const mins = Math.max(0, Math.floor((Date.now() - then) / 60000));
  if (mins < 1) return t('just now');
  if (mins < 60) return t('{n}m ago', { n: String(mins) });
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return t('{n}h ago', { n: String(hrs) });
  return t('{n}d ago', { n: String(Math.floor(hrs / 24)) });
}

/* ── One host's detail ────────────────────────────────────────────────── */
/** @returns {Promise<void>} */
async function openComplianceHost() {
  const host = await _pickHost(t('Pick a host'));
  if (host) await openComplianceHostId(host.id);
}

/** One row of /api/v1/hosts/, as far as this page's chooser reads it. */
/** @typedef {{id: string, hostname: string, status?: string}} ComplHostRow */
/** @type {Promise<ComplHostRow[]>|null} */
let _complHosts = null;

/** The fleet, fetched once per page load and shared by both host choosers. */
/** @returns {Promise<ComplHostRow[]>} */
function _complianceHosts() {
  if (!_complHosts) {
    _complHosts = apiJson('/api/v1/hosts/')
      .then(rows => (Array.isArray(rows) ? rows : rows.results || []))
      .catch(e => { _complHosts = null; throw e; });
  }
  return _complHosts;
}

/** A searchable host list in the shared pop modal. Resolves to the chosen host,
 *  or null when it was closed — which is why neither caller treats null as an
 *  error: choosing is optional on this page.
 *  @param {string} title @returns {Promise<ComplHostRow|null>} */
function _pickHost(title) {
  return new Promise((resolve) => {
    let chosen = null;
    const m = mountModal('compl-pick', { wide: true, variant: 'm-pop m-sheet-sm' });
    m.setBody(`
      <div class="modal-title">
        <span id="compl-pick-title"></span>
        <button class="modal-close" id="compl-pick-close" aria-label="${escAttr(t('Close'))}">
          <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
        </button>
      </div>
      <input type="search" class="form-control compl-pick-search" id="compl-pick-q"
             placeholder="${escAttr(t('Search hosts…'))}" autocomplete="off">
      <div class="picker-list" id="compl-pick-list"></div>`);
    m.modal.querySelector('#compl-pick-title').textContent = title;
    const list = /** @type {HTMLElement} */ (m.modal.querySelector('#compl-pick-list'));
    const search = /** @type {HTMLInputElement} */ (m.modal.querySelector('#compl-pick-q'));
    /** @type {ComplHostRow[]} */
    let hosts = [];

    const finish = () => { m.close(); setTimeout(() => resolve(chosen), 200); };
    const render = () => _renderPickList(list, hosts, search.value, (row) => {
      chosen = row;
      finish();
    });
    showLoading(list, t('Loading hosts…'));
    _complianceHosts()
      .then(rows => { hosts = rows; render(); search.focus(); })
      .catch(e => { list.innerHTML = emptyHtml({ compact: true, title: e.message }); });
    search.oninput = render;
    /** @type {HTMLElement} */ (m.modal.querySelector('#compl-pick-close')).onclick = finish;
    m.overlay.onclick = finish;
    m.open();
  });
}

/** One host per row, the same shape every other picker's list takes.
 *  @param {HTMLElement} list @param {ComplHostRow[]} hosts @param {string} q
 *  @param {(row: ComplHostRow) => void} choose @returns {void} */
function _renderPickList(list, hosts, q, choose) {
  const needle = String(q || '').trim().toLowerCase();
  const shown = needle ? hosts.filter(h => h.hostname.toLowerCase().includes(needle)) : hosts;
  if (!shown.length) {
    showEmpty(list, { compact: true, title: t('No host matches.') });
    return;
  }
  list.innerHTML = shown.map(row => `<button type="button" class="picker-row compl-pick-row"
      data-compl-host="${escAttr(row.id)}">
      <span class="picker-row-main"><span class="picker-row-name">${escHtml(row.hostname)}</span>
      <span class="picker-row-meta">${escHtml(row.status || '')}</span></span>
    </button>`).join('');
  // addEventListener rather than a data-act attribute: these rows are the page's
  // own markup, not host-reported text, and one listener over them beats N
  // handlers the dispatcher would have to look up by name. The search box
  // re-renders on every keystroke, so the previous render's listener goes first.
  const prev = /** @type {any} */ (list)._complPick;
  if (prev) list.removeEventListener('click', prev);
  /** @param {Event} ev */
  const onPick = (ev) => {
    const row = /** @type {HTMLElement} */ (/** @type {HTMLElement} */ (ev.target).closest &&
      /** @type {HTMLElement} */ (ev.target).closest('[data-compl-host]'));
    if (!row) return;
    const picked = hosts.find(h => h.id === row.dataset.complHost);
    if (picked) choose(picked);
  };
  /** @type {any} */ (list)._complPick = onPick;
  list.addEventListener('click', onPick);
}

/** @param {string} hostId @returns {Promise<void>} */
async function openComplianceHostId(hostId) {
  if (!hostId) return;
  complState.hostId = String(hostId);
  _complRemember('vigil.compliance.host', complState.hostId);
  const wrap = document.getElementById('compl-host-wrap');
  if (wrap) { wrap.hidden = false; showLoading(wrap, t('Loading the benchmark result…')); }
  /** @type {ComplHost} */
  let detail;
  try {
    detail = await apiJson(`/api/v1/compliance/hosts/${encodeURIComponent(complState.hostId)}/`);
  } catch (e) {
    if (complState.hostId === String(hostId)) {
      complState.hostId = null;
      if (wrap) wrap.hidden = true;
      showToast(t('Could not read this host: {message}', { message: e.message }), 'error');
    }
    return;
  }
  // A slow second answer must not paint over the host clicked after it.
  if (complState.hostId !== String(hostId)) return;
  complState.host = detail;
  renderComplianceHost(detail);
}

function closeComplianceHost() {
  complState.hostId = null;
  complState.host = null;
  const wrap = document.getElementById('compl-host-wrap');
  if (wrap) wrap.hidden = true;
}

/** @param {ComplHost} detail @returns {void} */
function renderComplianceHost(detail) {
  const wrap = document.getElementById('compl-host-wrap');
  if (!wrap) return;
  wrap.hidden = false;
  const title = document.getElementById('compl-host-title');
  if (title) title.textContent = detail.hostname;
  const meta = document.getElementById('compl-host-meta');
  if (meta) {
    meta.textContent = detail.scan
      ? t('{profile} · scanned {when}', {
        profile: detail.scan.profile_ref || '—', when: _complWhen(detail.scan.finished_at) })
      : t('no benchmark yet');
  }
  _renderRefusal(detail);
  const counts = document.getElementById('compl-host-counts');
  if (counts) counts.innerHTML = _countsHtml(detail.scan);
  _renderRuleRows(detail.rules);
}

/** @param {ComplScanRow|null} scan @returns {string} */
function _countsHtml(scan) {
  if (!scan) return `<span class="compl-zero">${escHtml(t('Nothing to show until a scan has finished.'))}</span>`;
  const counts = scan.counts || {};
  // The labels are literals so the string catalog can find them.
  const label = {
    pass: t('pass'), fail: t('fail'), notchecked: t('notchecked'),
    notapplicable: t('notapplicable'), error: t('error'),
  };
  const chip = (/** @type {string} */ key, /** @type {string} */ cls) =>
    (counts[key] ? `<span class="chip ${cls}">${escHtml(label[key] || key)} ${counts[key]}</span>` : '');
  return [chip('pass', 'chip-mint'), chip('fail', 'chip-rose'),
    chip('notchecked', 'chip-muted'), chip('notapplicable', 'chip-muted'),
    chip('error', 'chip-lemon'),
    scan.excepted_count ? `<span class="chip chip-sky">${escHtml(tn('{n} rule excepted', '{n} rules excepted', scan.excepted_count, { n: String(scan.excepted_count) }))}</span>` : '',
    // A capped report says so: 12 failures out of an unknown remainder is not
    // the same claim as 12 out of 60.
    scan.omitted_rules ? `<span class="chip chip-muted">${escHtml(tn('{n} rule left out of the report', '{n} rules left out of the report', scan.omitted_rules, { n: String(scan.omitted_rules) }))}</span>` : '',
  ].filter(Boolean).join(' ') || `<span class="compl-zero">${escHtml(t('No rules were assessed.'))}</span>`;
}

/** @param {ComplHost} detail @returns {void} */
function _renderRefusal(detail) {
  const el = document.getElementById('compl-host-refusal');
  if (!el) return;
  // An unscannable host is the one thing about this page's answer that an
  // operator can act on (update the agent, allow the action), so it goes above
  // the results rather than in a tooltip.
  if (!detail.refusal) { el.hidden = true; el.replaceChildren(); return; }
  el.hidden = false;
  el.textContent = detail.refusal;
}

/** @param {ComplRule[]} rules @returns {void} */
function _renderRuleRows(rules) {
  const tbody = document.getElementById('compl-rules-body');
  if (!tbody) return;
  if (!rules.length) {
    tbody.innerHTML = stateRowHtml(3, emptyHtml({
      compact: true, title: t('No failing rule.'),
      desc: escHtml(t('Rules excused by an exception are not counted here.')),
    }));
    return;
  }
  tbody.innerHTML = rules.map(r => `<tr>
    <td><span class="chip compl-sev-${escAttr(r.severity)}">${escHtml(r.severity)}</span></td>
    <td><span class="compl-rule" title="${escAttr(r.rule_id)}">${escHtml(_complRuleName(r.rule_id))}</span>
        ${r.title ? `<div class="compl-rule-title">${escHtml(r.title)}</div>` : ''}</td>
    <td>${r.excepted
      ? `<span class="chip chip-sky" title="${escAttr(t('Excepted until {date}', { date: _complDate(r.exception_expires_at) }))}">${escHtml(t('excepted'))}</span>`
      : `<button type="button" class="btn btn-ghost btn-xs" data-act="prefillComplianceException" data-a1="${escAttr(r.rule_id)}">${escHtml(t('Excuse…'))}</button>`}</td>
  </tr>`).join('');
}

/** @param {string|null} iso @returns {string} */
function _complDate(iso) {
  if (!iso) return '—';
  const then = new Date(iso);
  return Number.isNaN(then.getTime()) ? '—' : then.toISOString().slice(0, 10);
}

/* ── Exceptions ───────────────────────────────────────────────────────── */
/** @returns {Promise<void>} */
async function loadComplianceExceptions() {
  const tbody = document.getElementById('compl-exc-body');
  if (tbody) tbody.innerHTML = stateRowHtml(5, loadingHtml());
  try {
    const data = await apiJson('/api/v1/compliance/exceptions/');
    complState.exceptions = data.exceptions || [];
  } catch (e) {
    if (tbody) {
      tbody.innerHTML = '';
      showLoadFailure(/** @type {HTMLElement|null} */ (document.getElementById('compl-exc-wrap')),
        t('the exceptions'), e, loadComplianceExceptions);
    }
    return;
  }
  renderComplianceExceptions();
}

/** @returns {void} */
function renderComplianceExceptions() {
  const tbody = document.getElementById('compl-exc-body');
  if (!tbody) return;
  const active = complState.exceptions.filter(e => e.active);
  const note = document.getElementById('compl-exc-note');
  if (note) {
    note.textContent = active.length
      ? tn('{n} in force', '{n} in force', active.length, { n: String(active.length) })
      : t('none in force');
  }
  if (!complState.exceptions.length) {
    tbody.innerHTML = stateRowHtml(5, emptyHtml({
      compact: true, title: t('No exception.'),
      desc: escHtml(t('An exception carries a reason and an expiry; when it expires the rule counts again.')),
    }));
    return;
  }
  tbody.innerHTML = complState.exceptions.map(exc => _excRowHtml(exc)).join('');
}

/** @param {ComplExc} exc @returns {string} */
function _excRowHtml(exc) {
  const left = _complDaysLeft(exc.expires_at);
  const when = !exc.active
    ? `<span class="chip chip-muted">${escHtml(t('expired'))}</span>`
    : (left !== null && left <= 14
      ? `<span class="chip chip-lemon">${escHtml(tn('{n} day left', '{n} days left', left, { n: String(left) }))}</span>`
      : `<span class="mono">${escHtml(_complDate(exc.expires_at))}</span>`);
  const scope = exc.hostname
    ? escHtml(exc.hostname)
    : (exc.tags || []).map(tag => `<span class="chip chip-muted">${escHtml(tag)}</span>`).join(' ');
  const revoke = complState.mayGrant && exc.active
    ? `<button type="button" class="btn btn-ghost btn-xs compl-exc-revoke" data-act="revokeComplianceException" data-a1="${escAttr(exc.id)}">${escHtml(t('Revoke'))}</button>`
    : '';
  return `<tr>
    <td><span class="compl-rule" title="${escAttr(exc.rule_id)}">${escHtml(_complRuleName(exc.rule_id))}</span></td>
    <td>${scope || '<span class="compl-zero">—</span>'}</td>
    <td class="compl-exc-reason-cell">${escHtml(exc.reason)}</td>
    <td>${when}</td>
    <td class="num">${revoke}</td>
  </tr>`;
}

/** @param {string} ruleId @returns {void} */
function prefillComplianceException(ruleId) {
  const input = /** @type {HTMLInputElement|null} */ (document.getElementById('compl-exc-rule'));
  if (!input) return;
  input.value = ruleId;
  if (complState.hostId) _setComplianceExcScope('host', complState.hostId, complState.host?.hostname || '');
  document.getElementById('compl-exc-reason')?.focus();
  const hint = document.getElementById('compl-exc-hint');
  if (hint && !complState.mayGrant) {
    hint.textContent = t('You need the Policies permission to add an exception.');
  }
}

/** @param {'host'|'tag'} kind @param {string} id @param {string} label */
function _setComplianceExcScope(kind, id, label) {
  const select = /** @type {HTMLSelectElement|null} */ (document.getElementById('compl-exc-scope'));
  if (select) select.value = kind;
  _syncComplianceExcTargets();
  const hidden = /** @type {HTMLInputElement|null} */ (document.getElementById('compl-exc-host'));
  const shown = document.getElementById('compl-exc-host-label');
  if (kind === 'host') {
    if (hidden) hidden.value = id;
    if (shown) shown.textContent = label || t('Choose a host…');
  } else {
    const tag = /** @type {HTMLInputElement|null} */ (document.getElementById('compl-exc-tag'));
    if (tag) tag.value = id;
  }
}

async function pickComplianceExceptionHost() {
  const host = await _pickHost(t('Which host does it cover?'));
  if (host) _setComplianceExcScope('host', host.id, host.hostname);
}

/** Show the target field the chosen scope needs — and not the other one. */
function _syncComplianceExcTargets() {
  const select = /** @type {HTMLSelectElement|null} */ (document.getElementById('compl-exc-scope'));
  const hostMode = !select || select.value !== 'tag';
  document.querySelectorAll('#compl-exc-form .compl-exc-target').forEach((/** @type {HTMLElement} */ el) => {
    el.hidden = hostMode ? el.id !== 'compl-exc-host-group' : el.id !== 'compl-exc-tag-group';
  });
}

/** @param {Event} ev @returns {Promise<void>} */
async function saveComplianceException(ev) {
  if (ev && typeof ev.preventDefault === 'function') ev.preventDefault();
  const rule = /** @type {HTMLInputElement|null} */ (document.getElementById('compl-exc-rule'));
  const reason = /** @type {HTMLTextAreaElement|null} */ (document.getElementById('compl-exc-reason'));
  const expiry = /** @type {HTMLInputElement|null} */ (document.getElementById('compl-exc-expiry'));
  if (!rule || !reason || !expiry) return;
  if (!rule.value.trim() || !reason.value.trim()) {
    showToast(t('A rule and a reason are both required.'), 'error');
    return;
  }
  const select = /** @type {HTMLSelectElement|null} */ (document.getElementById('compl-exc-scope'));
  const hostHidden = /** @type {HTMLInputElement|null} */ (document.getElementById('compl-exc-host'));
  const tagInput = /** @type {HTMLInputElement|null} */ (document.getElementById('compl-exc-tag'));
  const body = {
    rule_id: rule.value.trim(), reason: reason.value.trim(),
    // The API takes an instant; a date picker gives a day. End of that day is
    // the honest reading — "expires 1 March" must not mean "gone at midnight".
    expires_at: expiry.value ? `${expiry.value}T23:59:00` : '',
  };
  if (select && select.value === 'tag') {
    if (!tagInput || !tagInput.value.trim()) { showToast(t('Say which tag it covers.'), 'error'); return; }
    body.tags = [tagInput.value.trim()];
  } else if (hostHidden && hostHidden.value) {
    body.host = hostHidden.value;
  } else {
    showToast(t('Say which host or tag it covers.'), 'error');
    return;
  }
  const save = /** @type {HTMLButtonElement|null} */ (document.getElementById('compl-exc-save'));
  if (save) save.disabled = true;
  try {
    const created = await apiJson('/api/v1/compliance/exceptions/', {
      method: 'POST', body: JSON.stringify(body),
    });
    complState.exceptions.unshift(created);
    complState.mayGrant = true;
    renderComplianceExceptions();
    if (complState.hostId) await openComplianceHostId(complState.hostId);
    reason.value = '';
    showToast(t('Exception added. It expires {date}.', { date: _complDate(created.expires_at) }), 'success');
  } catch (e) {
    if (e.status === 403) complState.mayGrant = false;
    showToast(e.message, 'error');
  } finally {
    if (save) save.disabled = false;
  }
}

/** @param {string} excId @returns {Promise<void>} */
async function revokeComplianceException(excId) {
  const ok = await confirmModal(t('Revoking it makes the rule count against the score again at the next scan.'),
    { title: t('Revoke exception'), okLabel: t('Revoke'), danger: true });
  if (!ok) return;
  try {
    await apiJson(`/api/v1/compliance/exceptions/${encodeURIComponent(excId)}/`, { method: 'DELETE' });
    complState.exceptions = complState.exceptions.filter(e => e.id !== excId);
    renderComplianceExceptions();
    if (complState.hostId) await openComplianceHostId(complState.hostId);
    showToast(t('Exception revoked'), 'success');
  } catch (e) {
    showToast(e.message, 'error');
  }
}

/* ── Scan now, and Export ─────────────────────────────────────────────── */
/** @returns {Promise<void>} */
async function scanComplianceHostNow() {
  if (!complState.hostId) return;
  const code = await totpPrompt(t('A benchmark scan reads every config file the benchmark names on this host.'),
    { title: t('Scan now') });
  if (!code) return;
  try {
    await apiJson(`/api/v1/compliance/hosts/${encodeURIComponent(complState.hostId)}/scan/`,
      { method: 'POST', body: JSON.stringify({ totp: code }) });
    showToast(t('Scan queued — the host starts it on its next check-in.'), 'success');
  } catch (e) {
    showToast(e.message, 'error');
  }
}

function exportComplianceCsv() {
  // A plain link is what the browser needs to save the file; a fetch would have
  // to rebuild the download by hand for no gain (the same idiom as the Reports
  // page's per-widget CSV button).
  const a = document.createElement('a');
  a.href = '/api/v1/compliance/export.csv';
  a.download = 'compliance.csv';
  document.body.appendChild(a);
  a.click();
  a.remove();
}

function openComplianceSummary() {
  window.open('/api/v1/compliance/benchmarks.html', '_blank', 'noopener');
}

/* ── Wiring ───────────────────────────────────────────────────────────── */
document.addEventListener('DOMContentLoaded', () => {
  const form = document.getElementById('compl-exc-form');
  if (form) form.addEventListener('submit', (ev) => saveComplianceException(ev));
  const scope = document.getElementById('compl-exc-scope');
  if (scope) scope.addEventListener('change', _syncComplianceExcTargets);
  _syncComplianceExcTargets();

  // The expiry can never be in the past; the API would refuse it anyway.
  const expiry = /** @type {HTMLInputElement|null} */ (document.getElementById('compl-exc-expiry'));
  if (expiry) {
    const soon = new Date(Date.now() + 90 * COMPL_ONE_DAY).toISOString().slice(0, 10);
    expiry.value = soon;
    expiry.min = new Date().toISOString().slice(0, 10);
  }
  document.getElementById('compl-exc-host-btn')?.addEventListener('click', pickComplianceExceptionHost);

  loadComplianceFleet();
  loadComplianceExceptions();

  // A host chosen on a previous visit comes back: this page is read daily, and
  // re-picking the same machine each morning is the kind of friction that makes
  // people stop reading it.
  const remembered = _complRecall('vigil.compliance.host');
  if (remembered) openComplianceHostId(remembered);
});
