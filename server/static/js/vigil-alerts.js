// @ts-check
// vigil-alerts.js
// Owns: Alerts page — client-side rendered firing/acknowledged/resolved lists,
//       ack / un-ack (single + bulk multi-select), ack duration menu,
//       Docker update links. Actions update in place; no page reload.
// HTML: templates/pages/_alerts.html
// Depends on: vigil-utils.js (apiJson, showToast, escHtml),
//             vigil-tasks.js (openDefinitionEditor), vigil-nav.js (navigateTo),
//             vigil-deploy.js (openUpdateContainer)
// API: GET  /api/v1/alerts/?state=...
//      POST /api/v1/alerts/{id}/acknowledge/  /unacknowledge/
//      POST /api/v1/alerts/bulk/
//      GET/POST /api/v1/alerts/rules/{id}/overrides/  ·  DELETE .../overrides/{oid}/

/* ── State ───────────────────────────────────────────────────────────── */
/** One alert row from /api/v1/alerts/?state=... . `id` is a server UUID, and
 *  the checkbox set holds ids of both kinds. */
/** @typedef {{id: any, host?: any, host_hostname?: string, message?: string, severity?: string,
 *  metric_value?: number|string|null, fired_at?: string, acknowledged_at?: string,
 *  acknowledged_until?: string|null, resolved_at?: string, fix_context?: {container_name?: string},
 *  [k: string]: any}} Alert */
/** @type {{firing: Alert[], acknowledged: Alert[], resolved: Alert[]}} */
const alertsCache = { firing: [], acknowledged: [], resolved: [] };
/** @type {Set<any>} */
const alertSelection = new Set();

/* ── Time formatting ─────────────────────────────────────────────────── */
/** @param {string|null|undefined} iso @returns {string} */
function _alertRelTime(iso) {
  if (!iso) return '';
  const diff = Date.now() - new Date(iso).getTime();
  const abs = Math.abs(diff);
  const mins = Math.round(abs / 60000);
  let span;
  if (mins < 1) span = t('moments');
  else if (mins < 60) span = `${mins}m`;
  else if (mins < 1440) span = `${Math.round(mins / 60)}h`;
  else span = `${Math.round(mins / 1440)}d`;
  return diff >= 0 ? t('{span} ago', { span }) : t('in {span}', { span });
}

/* ── Rendering ───────────────────────────────────────────────────────── */
/** @param {Alert} alert @param {string} tab @returns {string} */
function _alertDotColor(alert, tab) {
  if (tab === 'ack') return 'var(--lemon)';
  if (tab === 'resolved') return 'var(--mint)';
  return alert.severity === 'critical' ? 'var(--rose)'
    : alert.severity === 'warning' ? 'var(--lemon)' : 'var(--lavender)';
}

/** @param {Alert} alert @param {string} tab @returns {string} */
function _alertItemHtml(alert, tab) {
  const dot = _alertDotColor(alert, tab);
  const checked = alertSelection.has(alert.id) ? 'checked' : '';
  const selectable = tab !== 'resolved';
  const checkbox = selectable
    ? `<input type="checkbox" class="alert-check" data-alert-id="${alert.id}" ${checked} aria-label="${escAttr(t('Select alert'))}">`
    : '';

  let sub, time, actions = '';
  if (tab === 'firing') {
    sub = `${escHtml(alert.host_hostname || '—')} · ${escHtml(alert.severity)}` +
          (alert.metric_value != null ? ` · ${escHtml(t('Value: {value}', { value: alert.metric_value }))}` : '');
    time = `${_alertRelTime(alert.fired_at)}`;
    const fixBtn = `<button class="btn btn-sm btn-lav" data-alert-action="suggest-fix" data-alert-id="${alert.id}">${escHtml(t('Suggest Fix'))}</button>`;
    // An outdated image has a known fix: the built-in Update container task (M11).
    const ctr = (alert.fix_context || {}).container_name;
    const updateBtn = ctr
      ? `<button class="btn btn-sm btn-outline" data-alert-action="update-container" data-alert-id="${escAttr(alert.id)}">${escHtml(t('Update container'))}</button>`
      : '';
    actions = `
      <div class="alert-actions">
        ${updateBtn}${fixBtn}
        <div class="ack-menu-wrap">
          <button class="btn btn-sm btn-outline" data-ack-menu="${escAttr(alert.id)}">
            ${escHtml(t('Ack'))}
            <svg class="alerts-chevron" viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"/></svg>
          </button>
          <div class="ack-menu" id="ack-menu-${escAttr(alert.id)}">
            <div class="ack-menu-item" data-ack="${escAttr(alert.id)}" data-secs="3600">${escHtml(t('For 1 hour'))}</div>
            <div class="ack-menu-item" data-ack="${escAttr(alert.id)}" data-secs="28800">${escHtml(t('For 8 hours'))}</div>
            <div class="ack-menu-item" data-ack="${escAttr(alert.id)}" data-secs="86400">${escHtml(t('For 24 hours'))}</div>
            <div class="ack-menu-item" data-ack="${escAttr(alert.id)}" data-secs="604800">${escHtml(t('For 7 days'))}</div>
            <div class="ack-menu-divider"></div>
            <div class="ack-menu-item" data-ack="${escAttr(alert.id)}">${escHtml(t('Permanently'))}</div>
          </div>
        </div>
      </div>`;
  } else if (tab === 'ack') {
    const refire = alert.acknowledged_until
      ? t('Re-fires {when}', { when: _alertRelTime(alert.acknowledged_until) })
      : t('Permanent');
    sub = `${escHtml(alert.host_hostname || '—')} · ${escHtml(t("Ack'd {when}", { when: _alertRelTime(alert.acknowledged_at) }))} · ${escHtml(refire)}`;
    time = t('Fired {when}', { when: _alertRelTime(alert.fired_at) });
    actions = `
      <div class="alert-actions">
        <button class="btn btn-sm btn-lemon" data-unack="${escAttr(alert.id)}">${escHtml(t('Un-ack'))}</button>
      </div>`;
  } else {
    sub = `${escHtml(alert.host_hostname || '—')} · ${escHtml(t('Resolved {when}', { when: _alertRelTime(alert.resolved_at) }))}`;
    time = t('Fired {when}', { when: _alertRelTime(alert.fired_at) });
  }

  let titleClass = 'alert-title';
  if (tab === 'resolved') titleClass += ' alert-title-muted';
  const dotStyle = tab === 'resolved' ? `background: ${dot}; opacity: 0.5;` : `background: ${dot};`;
  return `
    <div class="alert-item" data-alert-id="${alert.id}">
      ${checkbox}
      <div class="alert-dot" data-css="${dotStyle}"></div>
      <div class="alert-content">
        <div class="${titleClass}">${escHtml(alert.message)}</div>
        <div class="alert-sub">${sub}</div>
      </div>
      <div class="alert-time">${escHtml(time)}</div>
      ${actions}
    </div>`;
}

const _ALERT_EMPTY = {
  firing: `
    <div class="empty-state">
      <div class="empty-state-icon empty-state-mint">
        <svg viewBox="0 0 24 24" class="empty-state-svg-mint"><polyline points="20 6 9 17 4 12"/></svg>
      </div>
      <div class="empty-state-title">${escHtml(t('All clear'))}</div>
      <div class="empty-state-desc">${escHtml(t('No alerts are currently firing. Everything looks healthy.'))}</div>
    </div>`,
  ack: `
    <div class="empty-state">
      <div class="empty-state-icon empty-state-lemon">
        <svg viewBox="0 0 24 24" class="empty-state-svg-lemon"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>
      </div>
      <div class="empty-state-title">${escHtml(t('No acknowledged alerts'))}</div>
      <div class="empty-state-desc">${escHtml(t('Alerts you acknowledge move here until they resolve or re-fire.'))}</div>
    </div>`,
  resolved: `
    <div class="empty-state">
      <div class="empty-state-icon empty-state-mint">
        <svg viewBox="0 0 24 24" class="empty-state-svg-mint"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
      </div>
      <div class="empty-state-title">${escHtml(t('No resolved alerts yet'))}</div>
      <div class="empty-state-desc">${escHtml(t('Resolved alerts keep their history here for reference.'))}</div>
    </div>`,
};

/** @param {string} tab @param {Alert[]} alerts @returns {void} */
function _renderAlertList(tab, alerts) {
  const el = document.getElementById(`alerts-list-${tab}`);
  if (!el) return;
  el.innerHTML = alerts.length
    ? alerts.map(a => _alertItemHtml(a, tab)).join('')
    : _ALERT_EMPTY[tab];
}

function _renderAlertCounts() {
  const firing = document.getElementById('alerts-count-firing');
  const ack = document.getElementById('alerts-count-ack');
  if (firing) firing.textContent = alertsCache.firing.length ? `(${alertsCache.firing.length})` : '';
  if (ack) ack.textContent = alertsCache.acknowledged.length ? `(${alertsCache.acknowledged.length})` : '';
}

/** @returns {Promise<void>} */
async function refreshAlerts() {
  try {
    const [firing, acked, resolved] = await Promise.all([
      apiJson('/api/v1/alerts/?state=firing'),
      apiJson('/api/v1/alerts/?state=acknowledged'),
      apiJson('/api/v1/alerts/?state=resolved&limit=20'),
    ]);
    alertsCache.firing = firing;
    alertsCache.acknowledged = acked;
    alertsCache.resolved = resolved;

    // Drop selections for alerts that changed state out from under us
    const live = new Set([...firing, ...acked].map(a => a.id));
    for (const id of alertSelection) if (!live.has(id)) alertSelection.delete(id);

    _renderAlertList('firing', firing);
    _renderAlertList('ack', acked);
    _renderAlertList('resolved', resolved);
    _renderAlertCounts();
    _updateBulkBar();
    refreshDeviceAlerts();
  } catch (e) {
    showLoadFailure(document.getElementById('alerts-list-firing'), t('alerts'), e, () => refreshAlerts());
  }
  loadRules();
}

/* ── Device alerts (S9 04b) ─────────────────────────────────────────────
   A block above the host alert list, shown only while a device check is
   down. Built with createElement/textContent: the message carries a
   poller-supplied detail, so it is data and never markup. */
async function refreshDeviceAlerts() {
  try {
    const alerts = await apiJson('/api/v1/alerts/devices/');
    _renderDeviceAlerts(alerts);
  } catch (e) {
    // A failed device block must not take the host alert list down with it.
    showToast(t('Failed to load device alerts: {message}', { message: e.message }), 'error');
  }
}

function _renderDeviceAlerts(alerts) {
  const block = document.getElementById('device-alerts-block');
  const list = document.getElementById('device-alerts-list');
  if (!block || !list) return;
  while (list.firstChild) list.removeChild(list.firstChild);
  // The open set only: an acknowledged device alert stays here until the
  // check passes, so there is one visible row per down device at most.
  const open = alerts.filter(a => a.state === 'firing' || a.state === 'acknowledged');
  block.hidden = !open.length;
  for (const alert of open) list.appendChild(_deviceAlertRow(alert));
}

function _deviceAlertRow(alert) {
  const row = document.createElement('div');
  row.className = 'device-alert-item';

  const dot = document.createElement('div');
  dot.className = 'device-alert-dot' +
    (alert.state === 'acknowledged' ? ' device-alert-dot-ack' : '');
  row.appendChild(dot);

  const content = document.createElement('div');
  content.className = 'device-alert-content';
  const name = document.createElement('div');
  name.className = 'device-alert-name';
  name.textContent = alert.device_name;
  const message = document.createElement('div');
  message.className = 'device-alert-message';
  message.textContent = alert.message;
  content.appendChild(name);
  content.appendChild(message);
  row.appendChild(content);

  const time = document.createElement('div');
  time.className = 'device-alert-time';
  time.textContent = timeAgo(alert.fired_at);
  row.appendChild(time);

  if (alert.state === 'firing') {
    const ack = document.createElement('button');
    ack.className = 'btn btn-sm btn-outline';
    ack.type = 'button';
    ack.textContent = t('Acknowledge');
    // data-act, not onclick: the page's CSP allows no inline handlers.
    ack.dataset.act = 'acknowledgeDeviceAlert';
    ack.dataset.a1 = alert.id;
    row.appendChild(ack);
  }
  return row;
}

async function acknowledgeDeviceAlert(alertId) {
  try {
    await apiJson(`/api/v1/alerts/devices/${alertId}/acknowledge/`, { method: 'POST' });
    showToast(t('Device alert acknowledged'), 'success');
    refreshAlerts();
  } catch (e) {
    showToast(t('Failed: {message}', { message: e.message }), 'error');
  }
}

/* ── Alert rules (issue #96) ─────────────────────────────────────────────
   The thresholds that raise alerts, and which hosts each one applies to. A
   rule with no scope reaches every host — the behaviour before scope existed;
   tagging a rule or pinning it to a site narrows it. A rule editing away a
   host's alert resolves it on the next check. Only an admin may save; the
   server says so, and the error comes back as a toast. */
/** A rule row from /api/v1/alerts/rules/. */
/** @typedef {{id: string, name: string, category: string, metric: string, operator: string,
 *  threshold: number, severity: string, duration_seconds?: number, enabled?: boolean,
 *  is_default?: boolean, target_tags?: string[], target_site_id?: string|null,
 *  target_hosts?: string[]}} AlertRule */
/** @type {Record<string, AlertRule>} */
const _rulesById = {};

const _RULE_OPERATORS = ['gt', 'lt', 'gte', 'lte', 'eq'];
const _RULE_SEVERITIES = ['info', 'warning', 'critical'];

/* Which hosts a rule reaches, in words — the same reading the evaluator uses. */
/** @param {AlertRule} rule @returns {string} */
function _ruleCovers(rule) {
  const tags = rule.target_tags || [];
  const hosts = (rule.target_hosts || []).length;
  if (!tags.length && !hosts && !rule.target_site_id) return t('Every host');
  const parts = [];
  if (rule.target_site_id) parts.push(t('one site'));
  if (hosts) parts.push(tn('{n} host', '{n} hosts', hosts));
  if (tags.length) parts.push(t('tags: {tags}', { tags: tags.join(', ') }));
  return parts.join(', ');
}

/** @param {AlertRule} rule @returns {string} */
function _ruleRowHtml(rule) {
  const id = escAttr(rule.id);
  const when = rule.duration_seconds
    ? t('after {n}s', { n: rule.duration_seconds }) : t('immediately');
  return '<div class="relay-row">'
    + '<div class="relay-main">'
      + `<div class="relay-name">${escHtml(rule.name)}`
      + `<span class="relay-badge">${escHtml(rule.severity)}</span></div>`
      + `<div class="relay-meta">${escHtml(`${rule.metric} ${rule.operator} ${rule.threshold} — ${when}`)}</div>`
      + `<div class="relay-meta">${escHtml(_ruleCovers(rule))}</div>`
    + '</div>'
    + `<div class="relay-status-cell">`
      + `<span class="relay-status ${rule.enabled === false ? 'off' : 'ok'}">${escHtml(rule.enabled === false ? t('Off') : t('On'))}</span>`
      + `<div class="relay-actions"><button class="btn btn-sm btn-outline" data-act="editAlertRule" data-a1="${id}">${escHtml(t('Edit'))}</button></div>`
    + '</div>'
  + '</div>';
}

async function loadRules() {
  const list = document.getElementById('rules-list');
  if (!list) return;
  /** @type {AlertRule[]} */
  let rows;
  try {
    rows = await apiJson('/api/v1/alerts/rules/');
  } catch (e) {
    list.innerHTML = `<p class="muted">${escHtml(t('Could not load rules: {error}', { error: e.message }))}</p>`;
    return;
  }
  for (const key of Object.keys(_rulesById)) delete _rulesById[key];
  rows.forEach((r) => { _rulesById[r.id] = r; });
  list.innerHTML = rows.length ? rows.map(_ruleRowHtml).join('')
    : `<p class="muted">${escHtml(t('No alert rules.'))}</p>`;
}

const _RULE_OPERATOR_OPTIONS = _RULE_OPERATORS
  .map((op) => `<option value="${op}">${escHtml(op)}</option>`).join('');
const _RULE_SEVERITY_OPTIONS = _RULE_SEVERITIES
  .map((s) => `<option value="${s}">${escHtml(s)}</option>`).join('');

/* ── Rule exceptions (issue #96): per-host / per-tag overrides of a saved
   rule. They live on their own endpoint and are saved as they are added,
   separately from the rule form's own Save. ─────────────────────────────── */

/** One override row from /api/v1/alerts/rules/<id>/overrides/
 *  (views.py::_override_row). A null field inherits from the rule. */
/** @typedef {{id: any, rule?: any, host: any, hostname?: string|null, tag?: string|null,
 *  threshold?: number|null, duration_seconds?: number|null, enabled?: boolean|null}} RuleOverride */

/** @param {any} e @returns {string} */
function _serverErrorText(e) {
  return (e && e.body && (e.body.error || e.body.detail)) || (e && e.message) || t('Request failed');
}

/** One exception row: what it targets, what it changes, and Remove.
 *  @param {RuleOverride} row @returns {string} */
function _exceptionRowHtml(row) {
  const changes = [];
  if (row.threshold != null) changes.push(t('threshold {n}', { n: row.threshold }));
  if (row.duration_seconds != null) changes.push(t('sustained for {n} s', { n: row.duration_seconds }));
  if (row.enabled === false) changes.push(t('no alerts'));
  if (row.enabled === true) changes.push(t('alerts on'));
  const target = row.tag ? t('Tag: {tag}', { tag: row.tag }) : (row.hostname || String(row.host || ''));
  return '<div class="arf-exception-row">'
    + `<div class="arf-exception-target">${escHtml(target)}</div>`
    + `<div class="arf-exception-changes">${escHtml(changes.join(' · '))}</div>`
    + `<button class="btn btn-sm btn-outline" data-act="removeRuleException"`
      + ` data-a1="${escAttr(row.rule)}" data-a2="${escAttr(row.id)}" data-a3="$el">`
      + `${escHtml(t('Remove'))}</button>`
    + '</div>';
}

/** The POST body for the add row: the target plus only the fields that were
 *  filled. Returns null when there is nothing to post (no target, or a
 *  target that changes no value — that is an exception that inherits).
 *  @param {{kind: string, host: string, tag: string, threshold: string,
 *  duration: string, neverAlert: boolean}} f @returns {Record<string, any>|null} */
function _exceptionAddBody(f) {
  /** @type {Record<string, any>} */
  const body = {};
  if (f.kind === 'tag') {
    const tag = String(f.tag || '').trim();
    if (!tag) return null;
    body.tag = tag;
  } else {
    const host = String(f.host || '').trim();
    if (!host) return null;
    body.host = host;
  }
  const num = (/** @type {string} */ v) =>
    (String(v === undefined || v === null ? '' : v).trim() === '' || isNaN(Number(v)) ? null : Number(v));
  const threshold = num(f.threshold);
  if (threshold !== null) body.threshold = threshold;
  const duration = num(f.duration);
  if (duration !== null) body.duration_seconds = duration;
  if (f.neverAlert) body.enabled = false;
  if (!('threshold' in body) && !('duration_seconds' in body) && !('enabled' in body)) return null;
  return body;
}

/** @returns {string} */
function _exceptionSectionHtml() {
  return '<div class="form-group arf-exceptions">'
    + `<span class="form-label">${escHtml(t('Exceptions'))}</span>`
    + '<div class="arf-exception-list" id="arf-exception-list"></div>'
    + '<div class="arf-exception-add">'
      + `<select class="form-control" id="arf-exception-kind" aria-label="${escAttr(t('Exception for'))}">`
        + `<option value="host">${escHtml(t('Host'))}</option>`
        + `<option value="tag">${escHtml(t('Tag'))}</option></select>`
      + '<select class="form-control arf-exception-which" id="arf-exception-host" aria-label="'
        + `${escAttr(t('Host'))}"></select>`
      + `<input type="text" class="form-control arf-exception-which" id="arf-exception-tag" autocomplete="off" hidden`
        + ` aria-label="${escAttr(t('Tag'))}" placeholder="${escAttr(t('Tag'))}">`
      + `<input type="number" class="form-control" id="arf-exception-threshold" step="any"`
        + ` aria-label="${escAttr(t('Threshold'))}" placeholder="${escAttr(t('Threshold'))}">`
      + `<input type="number" class="form-control" id="arf-exception-duration" min="0" step="1"`
        + ` aria-label="${escAttr(t('Sustained for seconds'))}" placeholder="${escAttr(t('Seconds'))}">`
      + `<label class="setting-check"><input type="checkbox" id="arf-exception-nonalarm">`
        + ` ${escHtml(t('Never alert'))}</label>`
      + `<button class="btn btn-sm btn-outline" id="arf-exception-add">${escHtml(t('Add'))}</button>`
    + '</div>'
    + `<div class="totp-sub">${escHtml(t("Exceptions are saved as you add them. A host's exception beats a tag's."))}</div>`
    + '</div>';
}

/** @param {any} ruleId @param {HTMLElement|null} list @returns {Promise<void>} */
async function _loadRuleExceptions(ruleId, list) {
  if (!list) return;
  showLoading(list);
  try {
    /** @type {RuleOverride[]} */
    const rows = await apiJson(`/api/v1/alerts/rules/${encodeURIComponent(ruleId)}/overrides/`);
    list.innerHTML = rows.length ? rows.map((r) => _exceptionRowHtml(r)).join('')
      : `<p class="muted">${escHtml(t('No exceptions yet.'))}</p>`;
  } catch (e) {
    // The form itself stays usable; only this section loses its rows.
    list.innerHTML = `<p class="muted">${escHtml(t('Could not load exceptions.'))}</p>`;
    showToast(_serverErrorText(e), 'error');
  }
}

/** @param {HTMLSelectElement|null} sel @returns {Promise<void>} */
async function _fillExceptionHosts(sel) {
  if (!sel || typeof fetchAllHosts !== 'function') return;
  // fetchAllHosts keeps the pages it read when one fails, like every other
  // picker here; a short list is no reason to hide the tag half of the row.
  const hosts = await fetchAllHosts();
  sel.innerHTML = `<option value="">${escHtml(t('Choose a host…'))}</option>`
    + hosts.map((h) => `<option value="${escAttr(h.id)}">${escHtml(h.hostname || h.id)}</option>`).join('');
}

/** @param {any} ruleId @param {Record<string, any>|null} body @param {any} button
 *  @param {HTMLElement|null} list @returns {Promise<boolean>} whether it was saved */
async function addRuleException(ruleId, body, button, list) {
  if (!body) { showToast(t('Pick a host or tag, and change at least one value'), 'error'); return false; }
  if (button) button.disabled = true;
  try {
    await apiJson(`/api/v1/alerts/rules/${encodeURIComponent(ruleId)}/overrides/`, {
      method: 'POST', body: JSON.stringify(body),
    });
  } catch (e) {
    if (button) button.disabled = false;
    showToast(_serverErrorText(e), 'error');
    return false;
  }
  await _loadRuleExceptions(ruleId, list);
  if (button) button.disabled = false;
  return true;
}

/** @param {any} ruleId @param {any} overrideId @param {any} button @returns {Promise<void>} */
async function removeRuleException(ruleId, overrideId, button) {
  if (button) button.disabled = true;
  try {
    await apiJson(
      `/api/v1/alerts/rules/${encodeURIComponent(ruleId)}/overrides/${encodeURIComponent(overrideId)}/`,
      { method: 'DELETE' });
  } catch (e) {
    if (button) button.disabled = false;
    showToast(_serverErrorText(e), 'error');
    return;
  }
  await _loadRuleExceptions(ruleId, document.getElementById('arf-exception-list'));
  if (button) button.disabled = false;
}

/** @param {AlertRule|null=} rule @returns {Promise<void>} */
async function openRuleForm(rule) {
  const editing = Boolean(rule && rule.id);
  // A draft rule from a log analysis (logs.5) has no id but still seeds the
  // fields; saving it stays a new-rule POST, exactly like any blank form.
  const seeded = Boolean(rule);
  /** @type {Record<string, string>} the one series it reads, e.g. a log watch rule's */
  const labels = (rule && /** @type {any} */ (rule).labels) || {};
  const m = mountModal('alert-rule-form', { wide: true });
  m.setBody(`
    <div class="modal-title"><span id="arf-title"></span>
      <button class="modal-close" id="arf-x" aria-label="${escAttr(t('Close'))}">
        <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>
    <section data-form-step="${escAttr(t('What it watches'))}">
    <div class="form-group"><label class="form-label" for="arf-name">${escHtml(t('Name'))}</label>
      <input type="text" class="form-control" id="arf-name" data-needed="${escAttr(t('Name'))}" maxlength="255" autocomplete="off"
             value="${seeded ? escAttr(rule.name) : ''}"></div>
    <div class="form-group"><label class="form-label" for="arf-metric">${escHtml(t('Metric'))}</label>
      <input type="text" class="form-control" id="arf-metric" data-needed="${escAttr(t('Metric'))}" maxlength="100" autocomplete="off"
             value="${seeded ? escAttr(rule.metric) : ''}"></div>
    <div class="form-group"><label class="form-label" for="arf-category">${escHtml(t('Category'))}</label>
      <input type="text" class="form-control" id="arf-category" data-needed="${escAttr(t('Category'))}" maxlength="50" autocomplete="off"
             value="${seeded ? escAttr(rule.category) : ''}">
      ${Object.keys(labels).length ? `<div class="totp-sub">${escHtml(t('Reads only: {labels}', { labels: Object.entries(labels).map(([k, v]) => `${k} = ${v}`).join(', ') }))}</div>` : ''}</div>
    <div class="form-group"><label class="form-label" for="arf-threshold">${escHtml(t('Threshold'))}</label>
      <div class="auto-cond-row">
        <select class="form-control" id="arf-operator">${_RULE_OPERATOR_OPTIONS}</select>
        <input type="number" class="form-control auto-cond-value" id="arf-threshold" data-needed="${escAttr(t('Threshold'))}" step="any"
               value="${seeded ? escAttr(rule.threshold) : ''}">
      </div></div>
    <div class="form-group"><label class="form-label" for="arf-severity">${escHtml(t('Severity'))}</label>
      <select class="form-control" id="arf-severity">${_RULE_SEVERITY_OPTIONS}</select></div>
    <div class="form-group"><label class="form-label" for="arf-duration">${escHtml(t('Sustained for (seconds)'))}</label>
      <input type="number" class="form-control" id="arf-duration" min="0" step="1"
             value="${seeded ? escAttr(rule.duration_seconds || 0) : 0}"></div>
    </section><section data-form-step="${escAttr(t('Which machines'))}">
    <div class="form-group"><span class="form-label">${escHtml(t('Applies to'))}</span>
      <div class="mwf-tag-row"><input type="text" class="form-control" id="arf-tags" autocomplete="off"
             placeholder="${escAttr(t('db, edge'))}" value="${seeded ? escAttr((rule.target_tags || []).join(', ')) : ''}"></div>
      <div class="arf-site-field" hidden><label class="form-label" for="arf-site">${escHtml(t('Site'))}</label>
        <select class="form-control" id="arf-site"></select></div>
      <div class="totp-sub">${escHtml(t('Leave both empty to apply to every host.'))}</div></div>
    <label class="setting-check"><input type="checkbox" id="arf-enabled" checked> ${escHtml(t('Enabled'))}</label>
    </section>${editing ? `<section data-form-step="${escAttr(t('Exceptions'))}">${_exceptionSectionHtml()}</section>` : ''}
    <div class="confirm-actions">
      <button class="btn btn-outline btn-sm" id="arf-cancel">${escHtml(t('Cancel'))}</button>
      <button class="btn btn-mint btn-sm" id="arf-save">${escHtml(t('Save'))}</button>
    </div>`);
  const $ = (/** @type {string} */ sel) => /** @type {any} */ (m.modal.querySelector(sel));
  $('#arf-title').textContent = editing ? t('Edit {name}', { name: rule.name }) : t('New alert rule');
  if (seeded) {
    if (rule.operator) $('#arf-operator').value = rule.operator;
    if (rule.severity) $('#arf-severity').value = rule.severity;
    $('#arf-enabled').checked = rule.enabled !== false;
  }
  sitePickFill($('#arf-site'), m.modal.querySelector('.arf-site-field'),
    editing ? rule.target_site_id : null, { editing });
  if (typeof attachTagPicker === 'function') {
    attachTagPicker('arf-tags', { title: t('Hosts this rule applies to are tagged') });
  }

  const close = () => m.close();
  $('#arf-x').onclick = close;
  $('#arf-cancel').onclick = close;
  if (editing) {
    // Exceptions save straight to their own endpoint as they are added or
    // removed; the rule Save below never carries them.
    const excList = $('#arf-exception-list');
    const excKind = $('#arf-exception-kind');
    const excHost = $('#arf-exception-host');
    const excTag = $('#arf-exception-tag');
    const excAdd = $('#arf-exception-add');
    const showExcTarget = () => {
      const isTag = excKind.value === 'tag';
      excHost.hidden = isTag;
      excTag.hidden = !isTag;
    };
    excKind.onchange = showExcTarget;
    showExcTarget();
    excAdd.onclick = async () => {
      const saved = await addRuleException(rule.id, _exceptionAddBody({
        kind: excKind.value,
        host: excHost.value,
        tag: excTag.value,
        threshold: $('#arf-exception-threshold').value,
        duration: $('#arf-exception-duration').value,
        neverAlert: $('#arf-exception-nonalarm').checked,
      }), excAdd, excList);
      if (!saved) return;
      [excHost, excTag, $('#arf-exception-threshold'), $('#arf-exception-duration')].forEach((el) => { el.value = ''; });
      $('#arf-exception-nonalarm').checked = false;
    };
    _loadRuleExceptions(rule.id, excList);
    _fillExceptionHosts(excHost);
  }
  $('#arf-save').onclick = async () => {
    const name = $('#arf-name').value.trim();
    const metric = $('#arf-metric').value.trim();
    const category = $('#arf-category').value.trim();
    if (!name) { showToast(t('Give the rule a name'), 'error'); return; }
    if (!metric) { showToast(t('Say which metric the rule watches'), 'error'); return; }
    if (!category) { showToast(t('Give the rule a category'), 'error'); return; }
    const thresholdRaw = $('#arf-threshold').value;
    if (thresholdRaw === '' || isNaN(Number(thresholdRaw))) {
      showToast(t('Set a threshold'), 'error'); return;
    }
    /** @type {Record<string, any>} */
    const body = {
      name, metric, category,
      operator: $('#arf-operator').value,
      threshold: Number(thresholdRaw),
      severity: $('#arf-severity').value,
      duration_seconds: Number($('#arf-duration').value) || 0,
      enabled: $('#arf-enabled').checked,
      target_tags: $('#arf-tags').value.split(',').map((s) => s.trim()).filter(Boolean),
    };
    if (!editing && Object.keys(labels).length) body.labels = labels;
    const site = sitePickValue($('#arf-site'), m.modal.querySelector('.arf-site-field'));
    if (site !== undefined) body.target_site_id = site;
    try {
      await apiJson(editing ? `/api/v1/alerts/rules/${rule.id}/` : '/api/v1/alerts/rules/', {
        method: editing ? 'PATCH' : 'POST', body: JSON.stringify(body),
      });
      close();
      showToast(t('Rule saved'), 'success');
      loadRules();
    } catch (e) {
      showToast(e.body && e.body.error ? e.body.error : e.message, 'error');
    }
  };
  pageDialog(m.modal, { finish: '#arf-save', anytime: editing });
  requestAnimationFrame(() => { m.open(); $('#arf-name').focus(); });
}

function addAlertRule() { openRuleForm(null); }

/** @param {string} id @returns {void} */
function editAlertRule(id) {
  const rule = _rulesById[id];
  if (rule) openRuleForm(rule);
}

/* ── Selection + bulk actions ────────────────────────────────────────── */
function _updateBulkBar() {
  const bar = document.getElementById('alerts-bulk-bar');
  if (!bar) return;
  const n = alertSelection.size;
  bar.hidden = n === 0;
  const count = document.getElementById('alerts-bulk-count');
  if (count) count.textContent = t('{n} selected', { n });
}

function clearAlertSelection() {
  alertSelection.clear();
  document.querySelectorAll('.alert-check:checked').forEach((/** @type {HTMLInputElement} */ cb) => { cb.checked = false; });
  _updateBulkBar();
}

/** @param {string} action @param {number|null=} durationSeconds @returns {Promise<void>} */
async function bulkAlertAction(action, durationSeconds = null) {
  closeAckMenus();
  if (!alertSelection.size) return;
  try {
    const body = { ids: [...alertSelection], action };
    if (action === 'acknowledge' && durationSeconds) body.duration_seconds = durationSeconds;
    const res = await apiJson('/api/v1/alerts/bulk/', { method: 'POST', body: JSON.stringify(body) });
    const verb = action === 'acknowledge' ? t('acknowledged') : t('re-fired');
    showToast(tn('{n} alert {verb}', '{n} alerts {verb}', res.updated, { verb }) +
              (res.skipped ? ` (${t('{n} skipped', { n: res.skipped })})` : ''), 'success');
    alertSelection.clear();
    refreshAlerts();
  } catch (e) {
    showToast(t('Bulk action failed: {message}', { message: e.message }), 'error');
  }
}

/* ── Single-alert actions (no reload — lists re-render in place) ─────── */
/** @param {any} alertId @param {number|null=} durationSeconds @returns {Promise<void>} */
async function acknowledgeAlert(alertId, durationSeconds = null) {
  closeAckMenus();
  try {
    const body = durationSeconds ? { duration_seconds: durationSeconds } : {};
    await apiJson(`/api/v1/alerts/${alertId}/acknowledge/`, {
      method: 'POST',
      body: JSON.stringify(body),
    });
    showToast(durationSeconds ? t('Acknowledged — will re-fire if still open') : t('Alert acknowledged'), 'success');
    refreshAlerts();
  } catch (e) {
    showToast(t('Failed: {message}', { message: e.message }), 'error');
  }
}

/** @param {any} alertId @returns {Promise<void>} */
async function unacknowledgeAlert(alertId) {
  try {
    await apiJson(`/api/v1/alerts/${alertId}/unacknowledge/`, { method: 'POST' });
    showToast(t('Alert re-fired'), 'success');
    refreshAlerts();
  } catch (e) {
    showToast(t('Failed: {message}', { message: e.message }), 'error');
  }
}

/* ── Ack duration menu ───────────────────────────────────────────────── */
function closeAckMenus() {
  document.querySelectorAll('.ack-menu.open').forEach(m => m.classList.remove('open'));
  // Drop the z-index lift from whichever card owned the open menu
  document.querySelectorAll('.alert-item.menu-open').forEach(el => el.classList.remove('menu-open'));
}

/** @param {MouseEvent} event @param {any} alertId @returns {void} */
function toggleAckMenu(event, alertId) {
  event.stopPropagation();
  const menu = document.getElementById('ack-menu-' + alertId);
  if (!menu) return;
  const wasOpen = menu.classList.contains('open');
  closeAckMenus();
  if (!wasOpen) {
    menu.classList.add('open');
    // Lift the owning card above its siblings so the menu isn't painted
    // under the next alert card (hover transforms create stacking contexts)
    const item = menu.closest('.alert-item');
    if (item) item.classList.add('menu-open');
  }
}

// A click anywhere else closes them. The button that opens one closes the others itself.
document.addEventListener('click', (ev) => {
  const el = /** @type {HTMLElement} */ (ev.target);
  if (!el.closest || !el.closest('[data-ack-menu], [data-act="toggleAckMenu"]')) closeAckMenus();
});

/* ── Event delegation for rendered content ───────────────────────────── */
document.addEventListener('change', (/** @type {Event} */ e) => {
  const cb = /** @type {HTMLInputElement} */ (/** @type {HTMLElement} */ (e.target).closest('.alert-check'));
  if (!cb) return;
  if (cb.checked) alertSelection.add(cb.dataset.alertId);
  else alertSelection.delete(cb.dataset.alertId);
  _updateBulkBar();
});

document.addEventListener('click', (/** @type {MouseEvent} */ e) => {
  const btn = /** @type {HTMLElement|null} */ (/** @type {HTMLElement} */ (e.target).closest('[data-alert-action="suggest-fix"]'));
  if (!btn) return;
  e.stopPropagation();
  const alert = alertsCache.firing.find(a => a.id === btn.dataset.alertId);
  if (!alert) return;
  // Ask the operator's own model for a real remediation. Falls back to the
  // static template only when AI isn't wired (the modal handles the 409 with
  // a link to Settings).
  if (typeof suggestFixForAlert === 'function') {
    const sub = `${alert.host_hostname || ''} · ${alert.message || ''}`.trim();
    suggestFixForAlert(alert.id, sub);
  } else if (alert.fix_context && alert.fix_context.container_name) {
    openUpdateContainer(alert.host, alert.fix_context.container_name);
  }
});

document.addEventListener('click', (/** @type {MouseEvent} */ e) => {
  const btn = /** @type {HTMLElement|null} */ (/** @type {HTMLElement} */ (e.target).closest('[data-alert-action="update-container"]'));
  if (!btn) return;
  e.stopPropagation();
  const alert = alertsCache.firing.find(a => a.id === btn.dataset.alertId);
  if (alert) openUpdateContainer(alert.host, alert.fix_context.container_name);
});

/* ── Fix suggestions ─────────────────────────────────────────────────── */
/** @param {any} hostId @returns {void} */
function suggestAgentUpdate(hostId) {
  const yaml = [
    `name: "Update Vigil Agent"`, // i18n-ignore — a Playbook YAML definition's name field, not UI text
    `description: "Download the latest Vigil agent binary from the server and restart the service"`, // i18n-ignore — a Playbook YAML definition's description field, not UI text
    `actions:`,
    `  - id: update`,
    `    type: update_agent`,
    `    params: {}`,
  ].join('\n');
  openDefinitionEditor(null, yaml);
}

/* ── Load triggers ───────────────────────────────────────────────────── */
// Refresh whenever the user lands on the Alerts page, and once at startup
// so the tab counts are populated before the first visit.
if (typeof navigateTo === 'function') {
  const _origNavigateAlerts = navigateTo;
  window.navigateTo = function (pageName) {
    _origNavigateAlerts(pageName);
    if (pageName === 'alerts') refreshAlerts();
  };
}
document.addEventListener('DOMContentLoaded', refreshAlerts);


/* The alert-row buttons were inline onclick attributes built from alert ids.
   Those ids are server UUIDs, so nothing was injectable — but the attributes
   are why the CSP had to allow 'unsafe-inline' for scripts, which is the
   directive that would contain an injected <script> anywhere else. Bound at
   the document so they work for rows that do not exist yet. */
delegateClick('[data-ack-menu]', (el, ev) => toggleAckMenu(ev, el.dataset.ackMenu));
delegateClick('[data-ack]', (el) => {
  const secs = el.dataset.secs;
  // No data-secs means "Permanently" — acknowledgeAlert's own default.
  if (secs) acknowledgeAlert(el.dataset.ack, Number(secs));
  else acknowledgeAlert(el.dataset.ack);
});
delegateClick('[data-unack]', (el) => unacknowledgeAlert(el.dataset.unack));


/* bulkAlertAction's second argument is an explicit null for "permanently", and
   the dispatcher's argument grammar has no null token — a name is clearer than
   inventing one. */
function bulkAlertAcknowledgePermanently() {
  bulkAlertAction('acknowledge', null);
}

/* ── Log watch rules (issue #100) ────────────────────────────────────── */
/* The card in _alerts.html. Rules travel to agents advertising the feature
   for their kind in the check-in response, so the editor is a thin admin form
   over /api/v1/alerts/log-watch/. Each kind is offered only while a watching
   host exists — GET .../log-watch/watchers/?kind=.... Rows reuse the relay
   row styles, like maintenance windows do. */
let _logwatchRulesById = {};

/* "System · levels 1,2 · events 7009,7036 · last 60 min" — the params of an
   eventlog rule in one line. Plain text: the caller escapes it. */
function _logwatchSummary(rule) {
  const p = rule.params || {};
  if (rule.kind === 'logwatch') {
    const parts = [p.unit || t('all units'), p.pattern || t('all error lines')];
    parts.push(t('last {n} min', { n: p.window_minutes || 10 }));
    return parts.join(' · ');
  }
  const parts = [p.log || '—'];
  if (p.levels && p.levels.length) parts.push(t('levels {levels}', { levels: p.levels.join(',') }));
  if (p.event_ids && p.event_ids.length) parts.push(t('events {ids}', { ids: p.event_ids.join(',') }));
  if (p.provider) parts.push(t('provider {provider}', { provider: p.provider }));
  parts.push(t('last {n} min', { n: p.window_minutes || 60 }));
  return parts.join(' · ');
}

function _logwatchKindName(kind) {
  if (kind === 'eventlog') return t('Windows Event Log');
  return kind === 'logwatch' ? t('Linux and FreeBSD logs') : kind;
}

/* The kind select's options. Each new kind appears only when a host reports
   its feature; a stored row keeps its own kind while it is edited. The third
   argument is the log_watch watcher count (the first is event_watch). */
function _logwatchKindOptions(watcherCount, currentKind, logWatcherCount = 0) {
  const kinds = [];
  if (watcherCount > 0 || currentKind === 'eventlog') kinds.push('eventlog');
  if (logWatcherCount > 0 || currentKind === 'logwatch') kinds.push('logwatch');
  if (currentKind && !kinds.includes(currentKind)) kinds.push(currentKind);
  return kinds.map((k) => `<option value="${escAttr(k)}">${escHtml(_logwatchKindName(k))}</option>`).join('');
}

function _logwatchRowHtml(rule) {
  const id = escAttr(rule.id);
  const name = String(rule.name);
  return '<div class="relay-row">'
    + '<div class="relay-main">'
      + `<div class="relay-name">${escHtml(name)}`
      + `<span class="relay-badge">${escHtml(_logwatchKindName(rule.kind))}</span></div>`
      + `<div class="relay-meta">${escHtml(_logwatchSummary(rule))}</div>`
      + `<div class="relay-meta">${(rule.target_tags || []).length
        ? escHtml(t('tags: {tags}', { tags: rule.target_tags.join(', ') }))
        : escHtml(t('Every host in its site'))}</div>`
    + '</div>'
    + `<div class="relay-status-cell">`
      + `<span class="relay-status ${rule.enabled ? 'ok' : 'off'}">`
      + `${escHtml(rule.enabled ? t('On') : t('Off'))}</span>`
      + '<div class="relay-actions">'
        + `<button class="btn btn-sm btn-outline" data-act="alertOnLogWatchRule" data-a1="${id}">${escHtml(t('Alert on it'))}</button>`
        + `<button class="btn btn-sm btn-outline" data-act="editLogWatchRule" data-a1="${id}">${escHtml(t('Edit'))}</button>`
        + `<button class="btn btn-sm btn-outline" data-act="toggleLogWatchRule" data-a1="${id}">${rule.enabled ? escHtml(t('Turn off')) : escHtml(t('Turn on'))}</button>`
        + `<button class="btn btn-sm btn-rose" data-act="deleteLogWatchRule" data-a1="${id}">${escHtml(t('Delete'))}</button>`
      + '</div>'
    + '</div>'
  + '</div>';
}

async function loadLogWatchRules() {
  const card = document.getElementById('logwatch-card');
  const list = document.getElementById('logwatch-list');
  if (!card || !list) return;
  let rows;
  try {
    rows = await apiJson('/api/v1/alerts/log-watch/');
  } catch (e) {
    // state-ok: admin-only card. A viewer's 403 keeps it hidden, which is
    // the page's normal face for them, not a failure to report.
    card.hidden = true;
    return;
  }
  _logwatchRulesById = {};
  rows.forEach((r) => { _logwatchRulesById[r.id] = r; });
  document.getElementById('logwatch-label').hidden = false;
  card.hidden = false;
  list.innerHTML = rows.length ? rows.map(_logwatchRowHtml).join('')
    : `<p class="muted">${escHtml(t('No log watch rules yet.'))}</p>`;
}

/** The alert rule form, filled in to read only this log watch rule's count. @param {string} id */
function alertOnLogWatchRule(id) {
  const rule = _logwatchRulesById[id];
  if (!rule) return;
  const [category, metric] = rule.kind === 'logwatch' ? ['logwatch', 'matches'] : ['eventlog', 'count'];
  openRuleForm(/** @type {any} */ ({ name: rule.name, category, metric, labels: { rule: rule.name },
    operator: 'gt', threshold: 0, severity: 'warning', duration_seconds: 0, target_tags: rule.target_tags }));
}

function _logwatchNumberList(text) {
  // "7009, 7036" -> [7009, 7036]; [] for empty text; null on junk, which the
  // caller refuses before hitting the server.
  const parts = String(text || '').split(',').map((p) => p.trim()).filter(Boolean);
  if (!parts.length) return [];
  const nums = [];
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    nums.push(Number(p));
  }
  return nums;
}

async function openLogWatchForm(rule) {
  const editing = Boolean(rule && rule.id);
  let eventWatchers = 0;
  let logWatchers = 0;
  try {
    eventWatchers = (await apiJson('/api/v1/alerts/log-watch/watchers/?kind=eventlog')).count;
  } catch (e) { /* state-ok: a missing watcher count only shortens the kind
                   select; the save re-checks watchers on the server. */ }
  try {
    logWatchers = (await apiJson('/api/v1/alerts/log-watch/watchers/?kind=logwatch')).count;
  } catch (e) { /* state-ok: the server remains the final feature check on save */ }
  const p = (rule && rule.params) || {};
  const initialKind = editing ? rule.kind
    : (eventWatchers > 0 || logWatchers === 0 ? 'eventlog' : 'logwatch');
  const m = mountModal('logwatch-form', { wide: true });
  const levelsOn = new Set(p.levels && p.levels.length ? p.levels : [1, 2]);
  const levelBoxes = [1, 2, 3, 4, 5].map((lv) => '<label class="setting-check">'
    + `<input type="checkbox" data-level="${lv}"${levelsOn.has(lv) ? ' checked' : ''}> ${lv}</label>`).join('');
  m.setBody(`
    <div class="modal-title"><span id="lwf-title"></span>
      <button class="modal-close" id="lwf-x" aria-label="${escAttr(t('Close'))}">
        <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>
    <section data-form-step="${escAttr(t('What to count'))}">
    <div class="form-group"><label class="form-label" for="lwf-name">${escHtml(t('Name'))}</label>
      <input type="text" class="form-control" id="lwf-name" data-needed="${escAttr(t('Name'))}" maxlength="60" autocomplete="off"
             placeholder="${escAttr(t('disk-errors'))}"></div>
    <div class="form-group"><label class="form-label" for="lwf-kind">${escHtml(t('Kind'))}</label>
      <select class="form-control" id="lwf-kind">${_logwatchKindOptions(eventWatchers, editing ? rule.kind : null, logWatchers)}</select>
      <div class="totp-sub">${escHtml(t('Only kinds that one of your hosts can count are listed.'))}</div></div>
    <div id="lwf-eventlog-fields">
    <div class="form-group"><label class="form-label" for="lwf-log">${escHtml(t('Event log'))}</label>
      <input type="text" class="form-control" id="lwf-log" maxlength="120" autocomplete="off"
             placeholder="${escAttr(t('System'))}">
      <div class="totp-sub">${escHtml(t('System, Application, Security, or any channel name.'))}</div></div>
    <div class="form-group"><span class="form-label">${escHtml(t('Levels (1 critical … 5 verbose)'))}</span>
      <div class="maint-days">${levelBoxes}</div></div>
    <div class="form-group"><label class="form-label" for="lwf-ids">${escHtml(t('Event ids'))}</label>
      <input type="text" class="form-control" id="lwf-ids" autocomplete="off"
             placeholder="${escAttr(t('7009, 7036'))}">
      <div class="totp-sub">${escHtml(t('Leave empty to count every event of the chosen levels.'))}</div></div>
    <div class="form-group"><label class="form-label" for="lwf-provider">${escHtml(t('Provider'))}</label>
      <input type="text" class="form-control" id="lwf-provider" maxlength="120" autocomplete="off"></div>
    </div>
    <div id="lwf-logwatch-fields" hidden>
      <div class="form-group"><label class="form-label" for="lwf-unit">${escHtml(t('Unit (optional)'))}</label>
        <input type="text" class="form-control" id="lwf-unit" autocomplete="off"
               placeholder="${escAttr(t('sshd'))}">
        <div class="totp-sub">${escHtml(t('Leave empty to count every unit.'))}</div></div>
      <div class="form-group"><label class="form-label" for="lwf-pattern">${escHtml(t('Error pattern'))}</label>
        <input type="text" class="form-control" id="lwf-pattern" maxlength="200" autocomplete="off"
               placeholder="${escAttr(t('error'))}">
        <div class="totp-sub">${escHtml(t('A Python regular expression, at most 200 characters.'))}</div></div>
    </div>
    <div class="form-group"><label class="form-label" for="lwf-window">${escHtml(t('Window in minutes'))}</label>
      <input type="number" class="form-control" id="lwf-window" data-needed="${escAttr(t('Window in minutes'))}" min="1" max="1440" step="1"
             value="${editing && p.window_minutes ? escAttr(p.window_minutes) : (initialKind === 'logwatch' ? 10 : 60)}"></div>
    </section><section data-form-step="${escAttr(t('Which machines'))}">
    <div class="form-group"><label class="form-label" for="lwf-tags">${escHtml(t('Tags'))}</label>
      <input type="text" class="form-control" id="lwf-tags" autocomplete="off"
             placeholder="${escAttr(t('web, edge'))}" value="${editing ? escAttr((rule.target_tags || []).join(', ')) : ''}">
      <div class="totp-sub">${escHtml(t('Leave empty to reach every host in the site that reports the feature.'))}</div></div>
    <div class="form-group" id="lwf-site-field" hidden><label class="form-label" for="lwf-site">${escHtml(t('Site'))}</label>
      <select class="form-control" id="lwf-site"></select></div>
    </section>
    <div class="confirm-actions">
      <button class="btn btn-outline btn-sm" id="lwf-cancel">${escHtml(t('Cancel'))}</button>
      <button class="btn btn-mint btn-sm" id="lwf-save">${escHtml(t('Save'))}</button>
    </div>`);
  const $ = (sel) => m.modal.querySelector(sel);
  $('#lwf-title').textContent = editing ? t('Edit {name}', { name: rule.name }) : t('Add a log watch rule');
  if (editing) {
    $('#lwf-name').value = rule.name;
    $('#lwf-kind').value = rule.kind;
    $('#lwf-log').value = p.log || '';
    $('#lwf-ids').value = (p.event_ids || []).join(', ');
    $('#lwf-provider').value = p.provider || '';
    $('#lwf-unit').value = p.unit || '';
    $('#lwf-pattern').value = p.pattern || '';
  }
  sitePickFill($('#lwf-site'), $('#lwf-site-field'), editing ? rule.site_id : null, { editing });
  let shownKind = initialKind;
  const updateKindFields = () => {
    const kind = $('#lwf-kind').value;
    $('#lwf-eventlog-fields').hidden = kind !== 'eventlog';
    $('#lwf-logwatch-fields').hidden = kind !== 'logwatch';
    if (kind !== shownKind || !editing) {
      $('#lwf-window').value = kind === 'logwatch' ? 10 : 60;
    }
    shownKind = kind;
  };
  attachTagPicker($('#lwf-tags'), { title: t('Hosts this rule applies to are tagged'), includeReserved: true });
  $('#lwf-kind').addEventListener('change', updateKindFields);
  updateKindFields();
  pageDialog(m.modal, { finish: '#lwf-save', anytime: editing });
  const close = () => m.close();
  $('#lwf-x').onclick = close;
  $('#lwf-cancel').onclick = close;
  $('#lwf-save').onclick = async () => {
    const name = $('#lwf-name').value.trim();
    if (!name) { showToast(t('Give the rule a name'), 'error'); return; }
    const kind = $('#lwf-kind').value;
    const windowMinutes = Number($('#lwf-window').value);
    if (!Number.isInteger(windowMinutes) || windowMinutes < 1 || windowMinutes > 1440) {
      showToast(t('The window must be 1 to 1440 minutes'), 'error'); return;
    }
    let params;
    if (kind === 'logwatch') {
      const pattern = $('#lwf-pattern').value;
      if (pattern.length > 200) { showToast(t('The pattern must be at most 200 characters'), 'error'); return; }
      params = {
        unit: $('#lwf-unit').value.trim() || null,
        pattern,
        window_minutes: windowMinutes,
      };
    } else {
      const eventIds = _logwatchNumberList($('#lwf-ids').value);
      if (eventIds === null) { showToast(t('Event ids must be whole numbers, separated by commas'), 'error'); return; }
      const levels = [];
      /** @type {NodeListOf<HTMLInputElement>} */ (m.modal.querySelectorAll('input[data-level]'))
        .forEach((cb) => { if (cb.checked) levels.push(Number(cb.dataset.level)); });
      if (!levels.length) { showToast(t('Pick at least one level'), 'error'); return; }
      params = {
        log: $('#lwf-log').value.trim() || 'System', // i18n-ignore — a Windows channel name, not UI text
        levels,
        event_ids: eventIds.length ? eventIds : null,
        provider: $('#lwf-provider').value.trim() || null,
        window_minutes: windowMinutes,
      };
    }
    const body = {
      name,
      kind,
      target_tags: $('#lwf-tags').value.split(',').map((tag) => tag.trim()).filter(Boolean),
      params,
    };
    const site = sitePickValue($('#lwf-site'), $('#lwf-site-field'));
    if (site !== undefined) body.site_id = site;
    try {
      await apiJson(editing ? `/api/v1/alerts/log-watch/${rule.id}/` : '/api/v1/alerts/log-watch/', {
        method: editing ? 'PATCH' : 'POST', body: JSON.stringify(body),
      });
      close();
      showToast(t('Log watch rule saved'), 'success');
      loadLogWatchRules();
    } catch (e) {
      showToast(e.body && e.body.error ? e.body.error : e.message, 'error');
    }
  };
  requestAnimationFrame(() => { m.open(); $('#lwf-name').focus(); });
}

function addLogWatchRule() { openLogWatchForm(null); }

function editLogWatchRule(id) {
  const rule = _logwatchRulesById[id];
  if (rule) openLogWatchForm(rule);
}

async function toggleLogWatchRule(id) {
  const rule = _logwatchRulesById[id];
  if (!rule) return;
  try {
    await apiJson(`/api/v1/alerts/log-watch/${id}/`, {
      method: 'PATCH', body: JSON.stringify({ enabled: !rule.enabled }),
    });
  } catch (e) {
    showToast(e.body && e.body.error ? e.body.error : e.message, 'error');
  }
  loadLogWatchRules();
}

async function deleteLogWatchRule(id) {
  const rule = _logwatchRulesById[id];
  if (!rule) return;
  const ok = await confirmModal(t('Delete {name}? Hosts stop counting those events.', { name: rule.name }),
    { title: t('Delete log watch rule'), confirmText: t('Delete'), danger: true });
  if (!ok) return;
  try {
    await apiJson(`/api/v1/alerts/log-watch/${id}/`, { method: 'DELETE' });
    showToast(t('{name} deleted', { name: rule.name }), 'success');
  } catch (e) {
    showToast(e.body && e.body.error ? e.body.error : e.message, 'error');
  }
  loadLogWatchRules();
}

/* The alerts-page reload hook above only refreshes alert lists; wrap it once
   more so landing on Alerts also re-reads the rules card. */
if (typeof navigateTo === 'function') {
  const _origNavigateLogWatch = navigateTo;
  window.navigateTo = function (pageName) {
    _origNavigateLogWatch(pageName);
    if (pageName === 'alerts') loadLogWatchRules();
  };
}
document.addEventListener('DOMContentLoaded', loadLogWatchRules);
