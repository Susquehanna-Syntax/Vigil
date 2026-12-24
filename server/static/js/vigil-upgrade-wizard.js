// @ts-check
/* Settings → Upgrade to 2027.1 (mig.3), and the /settings/upgrade/ page.
 *
 * The four steps are server-rendered in _settings.html so the pane reads
 * correctly before any JS; this draws what lives behind them: the check
 * cards (GET /api/v1/instance/upgrade/), the automatic fixes (POST .../fix/,
 * second-factor confirmed), the agent wave dialog (POST .../runs/) and its
 * five-second progress poll — which updates rows in place, so a poll never
 * flickers the page. The banner's dismiss button (base.html) lands here too.
 *
 * The pure parts (_uwChip, _uwShowStep, _uwWaveErrors, _uwUpdateProgress,
 * _uwReportMarkdown, …) are what jstests/upgrade-wizard.test.mjs reads; keep
 * them free of fetches and globals. */

const _UW_AREAS = ['server', 'containers', 'agents'];
const _UW_STEPS = ['server', 'containers', 'agents', 'done'];
const _UW_POLL_MS = 5000;

let _uwReport = null;
/** @type {Map<string, {tags: string[], site_name: string}>} */
let _uwHostMeta = new Map();
let _uwHostsLoaded = false;
/** @type {Set<string>} */
let _uwSelected = new Set();
let _uwSort = { key: 'name', dir: 1 };
let _uwWired = false;
let _uwPollTimer = null;
let _uwRunId = null;

/* ── status chips ─────────────────────────────────────────────────────── */

/** One check status as a chip. The look lives in .uw-chip--* (09-settings).
 *  @param {string} status @returns {string} */
function _uwChip(status) {
  const mod = ({ ok: 'ok', action: 'action', blocker: 'blocker', 'n/a': 'na' })[status]
    || 'other';
  return `<span class="uw-chip uw-chip--${mod}">${escHtml(status || 'n/a')}</span>`;
}

/* ── stepper ──────────────────────────────────────────────────────────── */

/** Show one step: its button and panel gain .active, the other three lose it.
 *  @param {any} root @param {number} index @returns {void} */
function _uwShowStep(root, index) {
  stepperShow(root, index);
}

/** Next/previous from wherever the wizard stands, clamped at both ends.
 *  @param {any} root @param {number} delta @returns {void} */
function _uwStepperNavigate(root, delta) {
  stepperMove(root, delta);
}

/* ── wave dialog: defaults, validation, payload ───────────────────────── */

/** The runner's opening settings, as the dialog shows them.
 *  @returns {{batchSize: string, waitMinutes: string, maxFailures: string, canaryTag: string}} */
function _uwWaveDefaults() {
  return { batchSize: '10', waitMinutes: '5', maxFailures: '2', canaryTag: '' };
}

/** Per-field errors for the dialog, {} when the settings are usable. A wave
 *  replaces binaries across a fleet, so the dialog refuses nonsense before
 *  the server ever sees it — and the server validates again anyway.
 *  @param {{batchSize: string, waitMinutes: string, maxFailures: string, canaryTag: string}} v
 *  @returns {Record<string, string>} */
function _uwWaveErrors(v) {
  /** @type {Record<string, string>} */
  const errors = {};
  if (!/^\d+$/.test(v.batchSize || '') || parseInt(v.batchSize, 10) < 1) {
    errors.batchSize = t('A whole number of hosts, at least 1.');
  }
  if (!/^\d+$/.test(v.waitMinutes || '')) {
    errors.waitMinutes = t('Whole minutes, 0 or more.');
  }
  if (!/^\d+$/.test(v.maxFailures || '')) {
    errors.maxFailures = t('A whole number, 0 or more.');
  }
  const tag = (v.canaryTag || '').trim();
  if (tag && !/^[A-Za-z0-9][A-Za-z0-9_.:-]*$/.test(tag)) {
    errors.canaryTag = t('One tag name, no spaces. Leave it empty for no canary.');
  }
  return errors;
}

/** The dialog's field values as the API wants them: minutes become seconds.
 *  @param {{batchSize: string, waitMinutes: string, maxFailures: string, canaryTag: string, hostIds: string[]}} v
 *  @returns {any} */
function _uwWavePayload(v) {
  return {
    batch_size: parseInt(v.batchSize, 10),
    wait_seconds: parseInt(v.waitMinutes, 10) * 60,
    max_failures: parseInt(v.maxFailures, 10),
    canary_tag: (v.canaryTag || '').trim(),
    host_ids: [...(v.hostIds || [])],
  };
}

/* ── progress rows ────────────────────────────────────────────────────── */

/** Repaint the wave's host rows against the newest poll, updating each
 *  surviving row in place: a five-second poll must not rebuild (and reshuffle
 *  the scroll of) a table an admin is watching.
 *  @param {any} container @param {any[]} rows @returns {void} */
function _uwUpdateProgress(container, rows) {
  const seen = new Set();
  rows.forEach((row) => {
    seen.add(row.host_id);
    let el = container.querySelector(`[data-host="${row.host_id}"]`);
    if (!el) {
      el = document.createElement('div');
      el.className = 'uw-row';
      el.dataset.host = row.host_id;
      const name = document.createElement('span');
      name.className = 'uw-row-name';
      const state = document.createElement('span');
      state.className = 'uw-row-state';
      const error = document.createElement('span');
      error.className = 'uw-row-error';
      el.append(name, state, error);
      container.appendChild(el);
    }
    el.querySelector('.uw-row-name').textContent = row.name;
    el.querySelector('.uw-row-state').textContent = row.state;
    el.querySelector('.uw-row-error').textContent = row.error || '';
  });
  container.querySelectorAll('[data-host]').forEach((/** @type {any} */ el) => {
    if (!seen.has(el.dataset.host)) el.remove();
  });
}

/* ── markdown report ──────────────────────────────────────────────────── */

/** The whole report as one Markdown document — the Done step's download, and
 *  the thing to paste into a change ticket.
 *  @param {any} rep @returns {string} */
function _uwReportMarkdown(rep) {
  // The heading says 2027.1, not 2027.1.0 — the wizard migrates to the release
  // line, and the guide a reader files this with is named for it too.
  const series = String(rep.target || '2027.1').split('.').slice(0, 2).join('.');
  const lines = [`# ${series} upgrade report`, ''];
  lines.push(`**${rep.blockers} blockers, ${rep.actions} actions**`, '');
  _UW_AREAS.forEach((area) => {
    const checks = (rep.checks || []).filter((c) => c.area === area);
    lines.push(`## ${area}`, '');
    if (!checks.length) lines.push('_none_', '');
    checks.forEach((c) => {
      lines.push(`### ${c.title}`, '');
      lines.push(`**status:** ${c.status}`, '');
      if (c.detail) lines.push(c.detail, '');
      if (c.count) lines.push(`**${c.count} ${c.count === 1 ? 'item' : 'items'}**`, '');
      if (c.fix_text) lines.push('```docker', c.fix_text, '```', '');
    });
  });
  lines.push('## deadlines', '',
    '2027.2 refuses bearer-only agents and body-only task approvals.', '');
  return lines.join('\n');
}

/* ── the live pane ────────────────────────────────────────────────────── */

/** Load (or reload) the wizard: the report, the host metadata behind the
 *  Agents filters, and any wave already running. Called when the pane is
 *  opened — see vigil-settings.js — and by every Re-check.
 *  @returns {Promise<void>} */
async function loadUpgradeWizard() {
  const root = document.querySelector('#page-settings .settings-pane[data-pane="upgrade"]');
  if (!root) return;
  if (!_uwWired) _uwWire(root);
  try {
    _uwReport = await apiJson('/api/v1/instance/upgrade/');
  } catch (e) {
    showToast(/** @type {Error} */ (e).message, 'error');
    return;
  }
  _uwRenderChecks();
  _uwRenderDone();
  if (!_uwHostsLoaded) _uwLoadHostMeta();
  try {
    const active = await apiJson('/api/v1/instance/upgrade/runs/active/');
    if (active && active.run_id) _uwAttachWave(active.run_id);
  } catch (e) { /* state-ok: a list read that failed leaves the wave box closed */ }
}

function _uwWire(root) {
  _uwWired = true;
  root.querySelectorAll('.uw-step-btn').forEach((/** @type {any} */ btn) => {
    btn.addEventListener('click', () =>
      _uwShowStep(root, _UW_STEPS.indexOf(btn.dataset.step)));
  });
  document.querySelectorAll('.uw-recheck').forEach((/** @type {any} */ btn) => {
    btn.addEventListener('click', () => loadUpgradeWizard());
  });
  const openWave = document.getElementById('uw-open-wave');
  if (openWave) openWave.addEventListener('click', () => _uwOpenWaveDialog([..._uwSelected]));
  const download = document.getElementById('uw-download-report');
  if (download) download.addEventListener('click', () => _uwDownloadReport());
  ['pause', 'resume', 'stop'].forEach((action) => {
    const btn = document.getElementById('uw-wave-' + action);
    if (btn) btn.addEventListener('click', () => _uwWaveAction(action));
  });
}

function _uwRenderChecks() {
  const rep = _uwReport;
  if (!rep) return;
  _UW_AREAS.forEach((area) => {
    const box = document.getElementById('uw-checks-' + area);
    if (!box) return;
    box.innerHTML = '';
    const checks = rep.checks.filter((/** @type {any} */ c) => c.area === area);
    if (!checks.length) {
      const none = document.createElement('p');
      none.className = 'totp-sub';
      none.textContent = t('Nothing to check here yet.');
      box.appendChild(none);
    }
    checks.forEach((/** @type {any} */ c) => box.appendChild(_uwCheckCard(c)));
  });
  _uwRenderAgentTable();
}

function _uwCheckCard(c) {
  const card = document.createElement('div');
  card.className = `uw-check uw-check--${c.status}`;
  const head = document.createElement('div');
  head.className = 'uw-check-head';
  const chip = document.createElement('span');
  chip.innerHTML = _uwChip(c.status);
  const title = document.createElement('span');
  title.className = 'uw-check-title';
  title.textContent = c.title;
  head.append(chip, title);
  card.appendChild(head);
  if (c.detail) {
    const detail = document.createElement('p');
    detail.className = 'uw-check-detail';
    detail.textContent = c.detail;
    card.appendChild(detail);
  }
  const machines = _uwMachinesText(c);
  if (machines) {
    const line = document.createElement('p');
    line.className = 'uw-check-detail uw-check-machines';
    line.textContent = machines;
    card.appendChild(line);
  }
  if (c.fix_text) card.appendChild(_uwFixBlock(c));
  if (c.fix_id) card.appendChild(c.fix_id === 'upgrade_agents' ? _uwUpgradeButton(c) : _uwApplyButton(c));
  return card;
}

const UW_MACHINES_SHOWN = 10;

/** Which machines a check is about, with their agent version: "" when it is
 *  not about machines. A long list is cut; the table below the checks has all. */
function _uwMachinesText(c) {
  const hosts = (c.items || []).filter((/** @type {any} */ item) => item.host_id && item.name);
  if (!hosts.length) return '';
  const names = hosts.slice(0, UW_MACHINES_SHOWN)
    .map((/** @type {any} */ h) => (h.agent_version ? `${h.name} (${h.agent_version})` : h.name)).join(', ');
  const more = Math.max(c.count || 0, hosts.length) - UW_MACHINES_SHOWN;
  return more > 0 ? t('{names} and {n} more', { names, n: more }) : names;
}

/** The exact command, as a block you can read off the screen or copy. */
function _uwFixBlock(c) {
  const wrap = document.createElement('div');
  wrap.className = 'uw-fix-code';
  const pre = document.createElement('pre');
  const code = document.createElement('code');
  code.textContent = c.fix_text;
  pre.appendChild(code);
  const copy = document.createElement('button');
  copy.type = 'button';
  copy.className = 'btn btn-outline btn-sm';
  copy.textContent = t('Copy');
  copy.addEventListener('click', () =>
    copyText(c.fix_text).then((/** @type {boolean} */ ok) =>
      showToast(ok ? t('Copied') : t('Copy failed'), ok ? 'success' : 'error')));
  wrap.append(pre, copy);
  return wrap;
}

function _uwApplyButton(c) {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'btn btn-mint btn-sm';
  btn.textContent = t('Apply');
  btn.addEventListener('click', () => _uwApplyFix(c));
  return btn;
}

/** Upgrading agents is a wave with its own dialog, not a setting to apply. */
function _uwUpgradeButton(c) {
  const hostIds = (c.items || []).map((/** @type {any} */ item) => item.host_id);
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'btn btn-mint btn-sm';
  btn.textContent = t('Upgrade {n} agents', { n: hostIds.length });
  btn.addEventListener('click', () => _uwOpenWaveDialog(hostIds));
  return btn;
}

async function _uwApplyFix(c) {
  const reason = t('Applying “{title}” changes this install’s settings.', { title: c.title });
  const code = await totpPrompt(reason);
  if (!code) return;
  try {
    const res = await apiJson('/api/v1/instance/upgrade/fix/', {
      method: 'POST', body: JSON.stringify({ fix_id: c.fix_id, totp: code }),
    });
    showToast(res.detail || t('Fix applied.'), 'success');
    await loadUpgradeWizard();
  } catch (e) {
    showToast(/** @type {Error} */ (e).message, 'error');
  }
}

/* ── the Agents step: table, filters, selection ───────────────────────── */

async function _uwLoadHostMeta() {
  _uwHostsLoaded = true;
  const hosts = await fetchAllHosts();
  _uwHostMeta = new Map(hosts.map((/** @type {any} */ h) =>
    [String(h.id), { tags: h.tags || [], site_name: h.site_name || '' }]));
  _uwRenderAgentTable();
}

/** Every host the agents-area checks name, once each. */
function _uwAgentHosts() {
  const byId = new Map();
  (_uwReport ? _uwReport.checks : []).forEach((/** @type {any} */ c) => {
    if (c.area !== 'agents') return;
    (c.items || []).forEach((/** @type {any} */ item) => {
      if (!item.host_id) return;
      if (!byId.has(item.host_id)) {
        byId.set(item.host_id, { host_id: item.host_id, name: item.name,
          site: item.site || '', agent_version: item.agent_version || '' });
      }
    });
  });
  return [...byId.values()];
}

function _uwRenderAgentTable() {
  const table = document.getElementById('uw-agent-table');
  const tools = document.getElementById('uw-agent-tools');
  if (!table) return;
  const hosts = _uwAgentHosts();
  if (tools) tools.hidden = !hosts.length;
  table.innerHTML = '';
  if (!hosts.length) return;
  _uwFillFilters(hosts);

  const site = /** @type {any} */ (document.querySelector('.uw-site-filter')).value;
  const tag = /** @type {any} */ (document.querySelector('.uw-tag-filter')).value;
  let rows = hosts.filter((/** @type {any} */ h) =>
    (!site || h.site === site)
    && (!tag || ((_uwHostMeta.get(h.host_id) || {}).tags || []).includes(tag)));
  rows.sort((/** @type {any} */ a, /** @type {any} */ b) =>
    String(a[_uwSort.key] || '').localeCompare(String(b[_uwSort.key] || '')) * _uwSort.dir);

  const tbl = document.createElement('table');
  tbl.className = 'uw-host-table';
  const cols = [['name', t('Host')], ['agent_version', t('Agent')], ['site', t('Site')]];
  const thead = document.createElement('thead');
  const hrow = document.createElement('tr');
  hrow.appendChild(document.createElement('th'));
  cols.forEach(([key, label]) => {
    const th = document.createElement('th');
    th.textContent = label;
    th.addEventListener('click', () => {
      _uwSort = _uwSort.key === key ? { key, dir: -_uwSort.dir } : { key, dir: 1 };
      _uwRenderAgentTable();
    });
    hrow.appendChild(th);
  });
  thead.appendChild(hrow);
  tbl.appendChild(thead);
  const tbody = document.createElement('tbody');
  rows.forEach((/** @type {any} */ h) => {
    const tr = document.createElement('tr');
    const boxCell = document.createElement('td');
    const box = document.createElement('input');
    box.type = 'checkbox';
    box.className = 'uw-host-check';
    box.checked = _uwSelected.has(h.host_id);
    box.addEventListener('change', () => {
      if (box.checked) _uwSelected.add(h.host_id); else _uwSelected.delete(h.host_id);
      _uwSyncSelectAll(rows);
    });
    boxCell.appendChild(box);
    tr.appendChild(boxCell);
    [['name', h.name], ['agent_version', h.agent_version], ['site', h.site]].forEach(([cls, text]) => {
      const td = document.createElement('td');
      td.className = 'uw-host-' + cls;
      td.textContent = text;
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  });
  tbl.appendChild(tbody);
  table.appendChild(tbl);
  _uwSyncSelectAll(rows);
}

function _uwFillFilters(hosts) {
  const siteSel = /** @type {any} */ (document.querySelector('.uw-site-filter'));
  const tagSel = /** @type {any} */ (document.querySelector('.uw-tag-filter'));
  if (!siteSel || siteSel.options.length) {
    if (siteSel && !siteSel.dataset.wired) return;
  }
  const sites = [...new Set(hosts.map((/** @type {any} */ h) => h.site).filter(Boolean))].sort();
  const tags = [...new Set([..._uwHostMeta.values()].flatMap((m) => m.tags))].sort();
  const fill = (/** @type {any} */ sel, /** @type {string[]} */ values, /** @type {string} */ allLabel) => {
    const had = sel.value;
    sel.innerHTML = '';
    const all = document.createElement('option');
    all.value = '';
    all.textContent = allLabel;
    sel.appendChild(all);
    values.forEach((v) => {
      const opt = document.createElement('option');
      opt.value = v;
      opt.textContent = v;
      sel.appendChild(opt);
    });
    sel.value = values.includes(had) ? had : '';
  };
  fill(siteSel, sites, t('All sites'));
  fill(tagSel, tags, t('All tags'));
  if (!siteSel.dataset.wired) {
    siteSel.dataset.wired = '1';
    siteSel.addEventListener('change', () => _uwRenderAgentTable());
    tagSel.addEventListener('change', () => _uwRenderAgentTable());
    const all = /** @type {any} */ (document.querySelector('.uw-select-all'));
    if (all) all.addEventListener('change', () => {
      _uwFilteredHosts().forEach((/** @type {any} */ h) => {
        if (all.checked) _uwSelected.add(h.host_id); else _uwSelected.delete(h.host_id);
      });
      _uwRenderAgentTable();
    });
  }
}

function _uwFilteredHosts() {
  const site = /** @type {any} */ (document.querySelector('.uw-site-filter')).value;
  const tag = /** @type {any} */ (document.querySelector('.uw-tag-filter')).value;
  return _uwAgentHosts().filter((/** @type {any} */ h) =>
    (!site || h.site === site)
    && (!tag || ((_uwHostMeta.get(h.host_id) || {}).tags || []).includes(tag)));
}

function _uwSyncSelectAll(rows) {
  const all = /** @type {any} */ (document.querySelector('.uw-select-all'));
  if (all) all.checked = rows.length > 0 && rows.every((/** @type {any} */ h) => _uwSelected.has(h.host_id));
  const btn = /** @type {HTMLButtonElement | null} */ (document.getElementById('uw-open-wave'));
  if (btn) btn.disabled = _uwSelected.size === 0;
}

/* ── the wave dialog ──────────────────────────────────────────────────── */

function _uwOpenWaveDialog(hostIds) {
  if (!hostIds.length) return;
  const d = _uwWaveDefaults();
  const m = mountModal('uw-wave', {});
  m.setBody(`
    <div class="modal-title"><span>${escHtml(t('Upgrade {n} agents', { n: hostIds.length }))}</span></div>
    <div class="form-group">
      <label class="form-label" for="uw-w-batch">${escHtml(t('Batch size'))}</label>
      <input class="form-control" id="uw-w-batch" inputmode="numeric">
      <div class="uw-field-error" id="uw-w-batch-err"></div>
    </div>
    <div class="form-group">
      <label class="form-label" for="uw-w-wait">${escHtml(t('Wait between batches (minutes)'))}</label>
      <input class="form-control" id="uw-w-wait" inputmode="numeric">
      <div class="uw-field-error" id="uw-w-wait-err"></div>
    </div>
    <div class="form-group">
      <label class="form-label" for="uw-w-fail">${escHtml(t('Stop when more than N fail'))}</label>
      <input class="form-control" id="uw-w-fail" inputmode="numeric">
      <div class="uw-field-error" id="uw-w-fail-err"></div>
    </div>
    <div class="form-group">
      <label class="form-label" for="uw-w-canary">${escHtml(t('Upgrade hosts with this tag first (optional canary)'))}</label>
      <input class="form-control" id="uw-w-canary">
      <div class="uw-field-error" id="uw-w-canary-err"></div>
    </div>
    <div class="confirm-actions">
      <button class="btn btn-outline btn-sm" id="uw-w-cancel">${escHtml(t('Cancel'))}</button>
      <button class="btn btn-mint btn-sm" id="uw-w-ok">${escHtml(t('Start wave'))}</button>
    </div>`);
  /** @param {string} sel */
  const field = (sel) => /** @type {HTMLInputElement} */ (m.modal.querySelector(sel));
  field('#uw-w-batch').value = d.batchSize;
  field('#uw-w-wait').value = d.waitMinutes;
  field('#uw-w-fail').value = d.maxFailures;
  field('#uw-w-canary').value = d.canaryTag;
  m.modal.querySelector('#uw-w-cancel').addEventListener('click', m.close);
  m.modal.querySelector('#uw-w-ok').addEventListener('click', async () => {
    const v = {
      batchSize: field('#uw-w-batch').value.trim(),
      waitMinutes: field('#uw-w-wait').value.trim(),
      maxFailures: field('#uw-w-fail').value.trim(),
      canaryTag: field('#uw-w-canary').value,
    };
    const errors = _uwWaveErrors(v);
    [['batchSize', 'batch'], ['waitMinutes', 'wait'], ['maxFailures', 'fail'], ['canaryTag', 'canary']]
      .forEach(([field, id]) => {
        m.modal.querySelector(`#uw-w-${id}-err`).textContent = errors[field] || '';
      });
    if (Object.keys(errors).length) return;

    const code = await totpPrompt(
      t('A wave replaces the agent binary on {n} hosts, in batches.', { n: hostIds.length }),
      { title: t('Start an upgrade wave'), confirmText: t('Start wave') });
    if (!code) return;
    const payload = _uwWavePayload({ ...v, hostIds });
    payload.totp = code;
    try {
      const res = await apiJson('/api/v1/instance/upgrade/runs/', {
        method: 'POST', body: JSON.stringify(payload),
      });
      m.close();
      showToast(t('Wave queued for {items} hosts.', { items: res.items }), 'success');
      _uwSelected.clear();
      _uwAttachWave(res.run_id);
    } catch (e) {
      showToast(/** @type {Error} */ (e).message, 'error');
    }
  });
  m.open();
}

/* ── wave progress: poll, steer ───────────────────────────────────────── */

function _uwAttachWave(runId) {
  _uwRunId = runId;
  const box = document.getElementById('uw-wave-progress');
  if (box) box.hidden = false;
  if (_uwPollTimer) clearPollingInterval(_uwPollTimer);
  _uwPollWave();
  _uwPollTimer = pollingInterval(_uwPollWave, _UW_POLL_MS);
}

async function _uwPollWave() {
  if (!_uwRunId) return;
  let detail;
  try {
    detail = await apiJson(`/api/v1/instance/upgrade/runs/${_uwRunId}/`);
  } catch (e) {
    _uwEndPolling();
    showToast(/** @type {Error} */ (e).message, 'error');
    return;
  }
  const rows = document.getElementById('uw-progress-rows');
  if (rows) _uwUpdateProgress(rows, detail.items);
  const label = document.getElementById('uw-wave-state');
  if (label) {
    const c = detail.counts;
    label.textContent = t('{state} — {done}/{total} upgraded',
      { state: detail.state, done: c.upgraded, total: detail.items.length })
      + (c.failed ? `, ${t('{n} failed', { n: c.failed })}` : '');
  }
  const pause = document.getElementById('uw-wave-pause');
  const resume = document.getElementById('uw-wave-resume');
  if (pause) pause.hidden = detail.state !== 'running';
  if (resume) resume.hidden = detail.state !== 'paused';
  if (detail.state === 'done' || detail.state === 'stopped') {
    _uwEndPolling();
    showToast(detail.state === 'done' ? t('Upgrade wave finished.') : t('Upgrade wave stopped.'),
      detail.state === 'done' ? 'success' : 'warning');
    await loadUpgradeWizard();
  }
}

function _uwEndPolling() {
  if (_uwPollTimer) clearPollingInterval(_uwPollTimer);
  _uwPollTimer = null;
}

async function _uwWaveAction(action) {
  if (!_uwRunId) return;
  try {
    await apiJson(`/api/v1/instance/upgrade/runs/${_uwRunId}/${action}/`,
      { method: 'POST', body: JSON.stringify({}) });
    await _uwPollWave();
  } catch (e) {
    showToast(/** @type {Error} */ (e).message, 'error');
  }
}

/* ── Done step ────────────────────────────────────────────────────────── */

function _uwRenderDone() {
  const el = document.getElementById('uw-done-summary');
  if (!el || !_uwReport) return;
  const { blockers, actions } = _uwReport;
  el.textContent = blockers || actions
    ? t('{b} blockers and {a} actions are still open.', { b: blockers, a: actions })
    : t('Every check is clear. This install is ready for 2027.2.');
}

function _uwDownloadReport() {
  if (!_uwReport) return;
  const blob = new Blob([_uwReportMarkdown(_uwReport)], { type: 'text/markdown' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'upgrade-report-2027.1.md';
  document.body.appendChild(a);
  a.click();
  a.remove();
}

/* ── the banner (base.html) ───────────────────────────────────────────── */

/** data-act on the banner's dismiss button.
 *  @returns {Promise<void>} */
async function dismissUpgradeBanner() {
  try {
    await apiJson('/api/v1/instance/upgrade/banner/dismiss/', { method: 'POST', body: JSON.stringify({}) });
  } catch (e) { /* state-ok: hiding it locally is right even if the POST failed */ }
  document.querySelectorAll('.upgrade-banner').forEach((/** @type {any} */ el) => el.remove());
}

/* ── open on load: /settings/upgrade/ ─────────────────────────────────── */

function _uwOpenFromAddress() {
  // The page's data-open-pane says which Settings pane to land on
  // (vigil/urls.py); clicking its nav item reuses the pane switcher's rules.
  const wanted = (document.body && document.body.dataset ? document.body.dataset.openPane : '') || '';
  if (wanted !== 'upgrade') return;
  const item = document.querySelector('#settings-nav .settings-nav-item[data-pane="upgrade"]');
  if (!item) return;
  navigateTo('settings');  // the pane sits on the Settings page; its nav item alone leaves the Dashboard showing
  /** @type {HTMLElement} */ (item).click();
}
document.addEventListener('DOMContentLoaded', _uwOpenFromAddress);
