// @ts-check
// vigil-deploy.js
// Owns: Full deploy modal (templates/base.html) — YAML preview, options,
//   schedule/retry/success-criteria policy editors, host & tag pickers,
//   fleet cache. Also the "deploy from host card" entry point and the
//   publish / unpublish definition actions.
// HTML: deploy modal in templates/base.html (modal-xwide).
// Depends on: vigil-utils.js (apiJson, showToast),
//   vigil-tasks.js (riskBadgeHtml, refreshTaskLibrary called after publish),
//   vigil-nav.js (navigateTo for openDeployForHost handoff).
// Reads: window.VIGIL_CONFIG.timezone (set in templates/base.html).
// API: GET /api/v1/hosts/, GET /api/v1/hosts/tags/,
//   GET /api/v1/tasks/definitions/{id}/, POST .../deploy/,
//   POST .../{publish,unpublish}/

/** The deploy modal's per-definition state, reset by openDeployModal. `spec` is
 *  the definition's parsed spec (apps/tasks/api_schema.py
 *  TasksParsedSpecSerializer): `actions` and `inputs` are what this file
 *  renders, so they are typed, and everything else a spec may carry — flow,
 *  uses, schedule — rides on the index signature. */
/** One flattened action of `parsed_spec.actions`. */
/** @typedef {{type?: string, label?: string, name?: string, risk?: string, when?: string, outputs?: string[]}} DeployAction */
/** One input declaration of `parsed_spec.inputs` — _renderDeployInputs branches on `type`. */
/** @typedef {{id: string, type?: string, label?: string, description?: string, required?: boolean, default?: any, choices?: {value: string, label?: string}[]}} DeployInput */
/** @typedef {{name?: string, declared_risk?: string, actions?: DeployAction[], inputs?: DeployInput[], [k: string]: any}} DeploySpec */
let deployState = {
  definitionId: null,
  /** @type {DeploySpec|null} */
  spec: null,
  availableHosts: [],
  selectedHosts: new Set(),
  /** @type {'hosts'|'tags'} */
  targetMode: 'hosts',          // 'hosts' or 'tags'
  availableTags: [],
  selectedTags: new Set(),
  refusals: {},                 // host id → actions its agent would refuse
};

/* ── Entry point invoked from a host card: jump to Tasks, preselect host */
function openDeployForHost(hostId) {
  // Switch to the Tasks page and let the user pick a definition;
  // pre-seed the deploy modal so this host is preselected.
  navigateTo('tasks');
  window._pendingDeployPreselectHost = hostId;
  showToast(t('Pick a task to deploy to this host'), 'info');
}

/* ── Modal close + YAML highlighter ──────────────────────────────────── */
function closeDeployModal() {
  document.getElementById('deploy-overlay').classList.remove('open');
  document.getElementById('deploy-modal').classList.remove('open');
}

/* Tiny YAML highlighter — just enough to colorize keys, strings, numbers,
   booleans, comments, and dashes. Returns escaped HTML. */
function highlightYaml(src) {
  const lines = (src || '').split('\n');
  const out = [];
  for (const raw of lines) {
    // Comments take the rest of the line.
    const hashIdx = (() => {
      let inStr = null;
      for (let i = 0; i < raw.length; i++) {
        const c = raw[i];
        if (inStr) { if (c === inStr && raw[i-1] !== '\\') inStr = null; continue; }
        if (c === '"' || c === "'") inStr = c;
        else if (c === '#' && (i === 0 || /\s/.test(raw[i-1]))) return i;
      }
      return -1;
    })();

    let body = raw, comment = '';
    if (hashIdx >= 0) { body = raw.slice(0, hashIdx); comment = raw.slice(hashIdx); }

    // Match: leading whitespace, optional dash, then either `key:` or a scalar.
    const m = body.match(/^(\s*)(- )?(.*)$/);
    const indent = m[1] || '';
    const dash = m[2] || '';
    let rest = m[3] || '';

    let html = escHtml(indent);
    if (dash) html += '<span class="yh-dash">- </span>';

    const kvMatch = rest.match(/^([A-Za-z_][\w.-]*)(\s*:)(\s*)(.*)$/);
    if (kvMatch) {
      html += '<span class="yh-key">' + escHtml(kvMatch[1]) + '</span>';
      html += escHtml(kvMatch[2] + kvMatch[3]);
      html += highlightYamlValue(kvMatch[4]);
    } else if (rest) {
      html += highlightYamlValue(rest);
    }

    if (comment) html += '<span class="yh-comment">' + escHtml(comment) + '</span>';
    out.push(html);
  }
  return out.join('\n');
}

function highlightYamlValue(v) {
  if (!v) return '';
  // String literal
  const strM = v.match(/^("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')(.*)$/);
  if (strM) return '<span class="yh-string">' + escHtml(strM[1]) + '</span>' + highlightYamlValue(strM[2]);
  // Boolean / null
  if (/^(true|false|yes|no|on|off)\b/i.test(v)) {
    const b = v.match(/^(true|false|yes|no|on|off)(.*)$/i);
    return '<span class="yh-bool">' + escHtml(b[1]) + '</span>' + highlightYamlValue(b[2]);
  }
  if (/^(null|~)\b/i.test(v)) {
    const n = v.match(/^(null|~)(.*)$/i);
    return '<span class="yh-null">' + escHtml(n[1]) + '</span>' + highlightYamlValue(n[2]);
  }
  // Number
  const numM = v.match(/^(-?\d+(?:\.\d+)?)(.*)$/);
  if (numM && /^[\s,\]\}]?/.test(numM[2])) {
    return '<span class="yh-number">' + escHtml(numM[1]) + '</span>' + highlightYamlValue(numM[2]);
  }
  // Inline mapping/sequence delimiters and the rest
  return escHtml(v);
}

const DEPLOY_DAY_LABELS = ['Mon','Tue','Wed','Thu','Fri','Sat','Sun'];
const VIGIL_TIMEZONE = window.VIGIL_CONFIG.timezone;

/* ── Target mode, policy editors, host/tag pickers, submit ────── */
function setDeployTargetMode(mode) {
  deployState.targetMode = (mode === 'tags') ? 'tags' : 'hosts';
  for (const t of document.querySelectorAll('.deploy-tab[data-target-mode]')) {
    /** @type {HTMLElement} */ (t).classList.toggle('active', /** @type {HTMLElement} */ (t).dataset.targetMode === deployState.targetMode);
  }
  document.getElementById('deploy-target-hosts').style.display =
    deployState.targetMode === 'hosts' ? '' : 'none';
  document.getElementById('deploy-target-tags').style.display =
    deployState.targetMode === 'tags' ? '' : 'none';
  updateDeployHostSummary();
}

function _renderDeployTagChips() {
  const wrap = document.getElementById('deploy-tag-chips');
  if (!wrap) return;
  wrap.replaceChildren();
  if (!deployState.availableTags.length) {
    const empty = document.createElement('div');
    // "We could not ask" and "there are none" send an operator in opposite
    // directions: one waits, the other goes off tagging hosts that are
    // already tagged.
    if (deployState.tagsUnavailable) {
      empty.className = 'deploy-policy-help dash-failed';
      empty.textContent = t(
        'Could not load the tag list — the request failed. Close and reopen this dialog to try again; deploying by host still works.');
    } else {
      empty.className = 'deploy-policy-help';
      empty.textContent = t('No tags exist yet. Tag agents in the host detail panel or via agent.yml.');
    }
    wrap.appendChild(empty);
    return;
  }
  const pick = document.createElement('button');
  pick.type = 'button';
  pick.className = 'form-control pick-control';
  pick.textContent = [...deployState.selectedTags].join(', ') || t('Choose tags');
  pick.onclick = () => chooseTags(deployState.availableTags.map((one) => ({ name: one.tag, count: one.host_count })),
    [...deployState.selectedTags], (tags) => {
      deployState.selectedTags = new Set(tags);
      _renderDeployTagChips();
      updateDeployHostSummary();
    });
  wrap.appendChild(pick);
}

/** @param {number[]|null|undefined} activeDays @returns {void} */
function _populateDeployDayChips(activeDays) {
  const wrap = document.getElementById('deploy-day-chips');
  if (!wrap) return;
  const set = new Set(activeDays || [0,1,2,3,4,5,6]);
  wrap.replaceChildren();
  DEPLOY_DAY_LABELS.forEach((label, idx) => {
    const chip = document.createElement('span');
    chip.className = 'deploy-day-chip' + (set.has(idx) ? ' on' : '');
    chip.textContent = label;
    chip.dataset.day = String(idx);
    chip.addEventListener('click', () => chip.classList.toggle('on'));
    wrap.appendChild(chip);
  });
}

function _readDeployDays() {
  const out = [];
  for (const chip of document.querySelectorAll('#deploy-day-chips .deploy-day-chip.on')) {
    out.push(Number(/** @type {HTMLElement} */ (chip).dataset.day));
  }
  return out.sort((a,b) => a-b);
}

function _toTimeValue(hour, minute) {
  return String(hour ?? 0).padStart(2,'0') + ':' + String(minute ?? 0).padStart(2,'0');
}

function _onRunNowToggle() {
  // Grey out the start/end/day inputs when "Run now" is checked so the form
  // can't visually suggest a window that won't actually be sent.
  const runNow = /** @type {HTMLInputElement} */ (document.getElementById('deploy-schedule-run-now'));
  const fields = document.getElementById('deploy-schedule-fields');
  const start  = document.getElementById('deploy-schedule-start');
  const end    = document.getElementById('deploy-schedule-end');
  const chips  = document.getElementById('deploy-day-chips');
  const disabled = !!(runNow && runNow.checked);
  if (start) /** @type {HTMLInputElement} */ (start).disabled = disabled;
  if (end)   /** @type {HTMLInputElement} */ (end).disabled   = disabled;
  if (fields) fields.style.opacity = disabled ? '0.4' : '1';
  if (chips)  chips.style.pointerEvents = disabled ? 'none' : 'auto';
}
window._onRunNowToggle = _onRunNowToggle;

/** The policy objects _readDeployPolicy reads off the form and submitDeploy
 *  sends. `schedule` is null for a "run now" task, which the server stores as
 *  an empty schedule — always eligible; the other two are null when unset. */
/** @typedef {{window?: {start_hour: number, start_minute: number, end_hour: number, end_minute: number, days: number[]}}|null} DeploySchedule */
/** @typedef {{retry?: {attempts: number, delay_seconds: number}}|null} DeployOnFailure */
/** @typedef {{exit_code: number, output_contains?: string, output_regex?: string}} DeployCriteria */

/* ── The deploy modal's DOM, as templates/base.html ships it ───────────────
 * Every lookup below is a static id in that markup or an element this file
 * builds itself, so each cast names what the untyped code already assumed: a
 * missing element throws on the property access exactly as it did before tsc. */

/** @param {DeploySpec|undefined|null} spec @returns {void} */
function _populateDeployPolicy(spec) {
  // Schedule defaults from spec; otherwise "Run now" — no window at all.
  // The Run now checkbox is the source of truth: when checked, _readDeployPolicy
  // returns schedule=null so the server stores schedule={} and the dispatcher
  // doesn't gate the task.
  const sched = (spec && spec.schedule && spec.schedule.window) || null;
  const runNow = document.getElementById('deploy-schedule-run-now');
  if (runNow) {
    /** @type {HTMLInputElement} */ (runNow).checked = !sched;
  }
  /** @type {HTMLInputElement} */ (document.getElementById('deploy-schedule-start')).value = sched
    ? _toTimeValue(sched.start_hour, sched.start_minute) : '08:00';
  /** @type {HTMLInputElement} */ (document.getElementById('deploy-schedule-end')).value = sched
    ? _toTimeValue(sched.end_hour, sched.end_minute) : '17:00';
  const tzLabel = document.getElementById('deploy-tz-label');
  if (tzLabel) tzLabel.textContent = VIGIL_TIMEZONE;
  _populateDeployDayChips(sched ? sched.days : [0,1,2,3,4,5,6]);
  _onRunNowToggle();

  // Retry defaults
  const retry = (spec && spec.on_failure && spec.on_failure.retry) || null;
  /** @type {HTMLInputElement} */ (document.getElementById('deploy-retry-attempts')).value = retry ? retry.attempts ?? 0 : 0;
  /** @type {HTMLInputElement} */ (document.getElementById('deploy-retry-delay')).value    = retry ? retry.delay_seconds ?? 30 : 30;

  // Success criteria defaults
  const crit = (spec && spec.success_criteria) || null;
  /** @type {HTMLInputElement} */ (document.getElementById('deploy-criteria-exit')).value     = crit && crit.exit_code !== undefined ? crit.exit_code : 0;
  /** @type {HTMLInputElement} */ (document.getElementById('deploy-criteria-contains')).value = (crit && crit.output_contains) || '';
  /** @type {HTMLInputElement} */ (document.getElementById('deploy-criteria-regex')).value    = (crit && crit.output_regex) || '';
}

/** @param {string} id @param {number} defaultHour @param {number} [defaultMinute] @returns {[number, number]} */
function _parseTimeInput(id, defaultHour, defaultMinute = 0) {
  const val = ((/** @type {HTMLInputElement|null} */ (document.getElementById(id)))?.value || '').trim();
  if (!val) return [defaultHour, defaultMinute];
  const [hStr, mStr] = val.split(':');
  return [parseInt(hStr, 10) || 0, parseInt(mStr, 10) || 0];
}

function _readDeployPolicy() {
  // "Run now" wins over the form fields. Returning schedule=null here makes
  // the deploy endpoint store schedule={} on the Task row, which is what
  // schedule_window_active() treats as "always eligible".
  const runNow = /** @type {HTMLInputElement|null} */ (document.getElementById('deploy-schedule-run-now'));
  let schedule = null;
  if (!runNow || !runNow.checked) {
    const [startH, startM] = _parseTimeInput('deploy-schedule-start', 8, 0);
    const [endH,   endM]   = _parseTimeInput('deploy-schedule-end',   17, 0);
    const days = _readDeployDays();
    schedule = { window: {
      start_hour: startH, start_minute: startM,
      end_hour: endH,     end_minute: endM,
      days: days.length ? days : [0,1,2,3,4,5,6],
    } };
  }

  const attempts = Number(/** @type {HTMLInputElement} */ (document.getElementById('deploy-retry-attempts')).value || 0);
  const delay    = Number(/** @type {HTMLInputElement} */ (document.getElementById('deploy-retry-delay')).value || 0);
  const on_failure = attempts > 0 ? { retry: { attempts, delay_seconds: delay } } : null;

  const exit_code = Number(/** @type {HTMLInputElement} */ (document.getElementById('deploy-criteria-exit')).value || 0);
  const contains  = /** @type {HTMLInputElement} */ (document.getElementById('deploy-criteria-contains')).value.trim();
  const regex     = /** @type {HTMLInputElement} */ (document.getElementById('deploy-criteria-regex')).value.trim();
  const success_criteria = { exit_code };
  if (contains) success_criteria.output_contains = contains;
  if (regex)    success_criteria.output_regex = regex;

  return { schedule, on_failure, success_criteria };
}

function _renderDeployInputs(inputs) {
  const wrap = document.getElementById('deploy-inputs-wrap');
  const list = document.getElementById('deploy-inputs');
  // A task that asks for nothing has no step for it.
  document.getElementById('deploy-step-inputs').toggleAttribute('data-step-off', !(inputs && inputs.length));
  if (!inputs || !inputs.length) {
    list.replaceChildren();
    return;
  }
  list.replaceChildren();
  for (const inp of inputs) {
    const row = document.createElement('div');
    row.className = 'deploy-input-row' + (inp.type === 'boolean' ? ' bool' : '');
    row.dataset.inputId = inp.id;
    row.dataset.inputType = inp.type;

    const label = document.createElement('label');
    label.className = 'deploy-input-label';
    label.textContent = inp.label || inp.id;
    if (inp.type === 'text' && inp.required) {
      const req = document.createElement('span');
      req.className = 'deploy-input-req';
      req.textContent = ' ' + t('(required)');
      label.appendChild(req);
    }

    /** @type {HTMLSelectElement|HTMLInputElement} */
    let control;
    if (inp.type === 'choice') {
      control = document.createElement('select');
      control.className = 'form-control';
      for (const c of (inp.choices || [])) {
        const opt = document.createElement('option');
        opt.value = c.value;
        opt.textContent = c.label || c.value;
        if (c.value === inp.default) opt.selected = true;
        control.appendChild(opt);
      }
    } else if (inp.type === 'boolean') {
      control = document.createElement('input');
      control.type = 'checkbox';
      control.checked = !!inp.default;
    } else if (inp.type === 'number') {
      control = document.createElement('input');
      control.type = 'number';
      control.step = 'any';   // the server accepts decimals; the browser default (1) would refuse 3.7
      control.className = 'form-control';
      control.value = inp.default ?? '';
    } else {
      control = document.createElement('input');
      control.type = 'text';
      control.className = 'form-control';
      control.value = inp.default ?? '';
      if (inp.required) control.required = true;
    }
    control.classList.add('deploy-input-control');

    if (inp.type === 'boolean') {
      row.appendChild(control);
      row.appendChild(label);
    } else {
      row.appendChild(label);
      if (inp.description) {
        const d = document.createElement('div');
        d.className = 'deploy-input-desc';
        d.textContent = inp.description;
        row.appendChild(d);
      }
      row.appendChild(control);
    }
    list.appendChild(row);
  }
}

/* A `.deploy-input-row`: the row _renderDeployInputs builds, and its control —
 * an <input class="form-control deploy-input-control"> or a <select> carrying
 * the same two classes. The boolean rows read `checked`, the number rows
 * `checkValidity()`, the rest `value`. */
/** @typedef {(HTMLInputElement|HTMLSelectElement|null)} DeployInputControl */
function _firstInvalidDeployInput() {
  for (const row of document.querySelectorAll('#deploy-inputs .deploy-input-row')) {
    const ctrl = /** @type {DeployInputControl} */ (row.querySelector('.deploy-input-control'));
    if (!ctrl) continue;
    const name = (/** @type {HTMLElement} */ (row.querySelector('.deploy-input-label'))?.firstChild?.textContent || /** @type {HTMLElement} */ (row).dataset.inputId).trim();
    if (/** @type {HTMLElement} */ (row).dataset.inputType === 'number' && (ctrl.value === '' || !ctrl.checkValidity())) {
      return { control: ctrl, message: t('{name}: enter a number', { name }) };
    }
    if (ctrl.required && !ctrl.value.trim()) {
      return { control: ctrl, message: t('{name} is required', { name }) };
    }
  }
  return null;
}

function _readDeployInputs() {
  const out = {};
  for (const row of document.querySelectorAll('#deploy-inputs .deploy-input-row')) {
    const id = /** @type {HTMLElement} */ (row).dataset.inputId;
    const type = /** @type {HTMLElement} */ (row).dataset.inputType;
    const ctrl = /** @type {DeployInputControl} */ (row.querySelector('.deploy-input-control'));
    if (!ctrl) continue;
    if (type === 'boolean') out[id] = !!(/** @type {HTMLInputElement} */ (ctrl)).checked;
    else if (type === 'number') out[id] = ctrl.value === '' ? null : Number(ctrl.value);
    else out[id] = ctrl.value;
  }
  return out;
}

function _renderDeployHostRows() {
  const rowsEl = document.getElementById('deploy-host-rows');
  const all = deployState.availableHosts || [];
  const q = (/** @type {HTMLInputElement|null} */ (document.getElementById('deploy-host-search'))?.value || '').trim().toLowerCase();
  let visible = all;
  if (q) {
    visible = all.filter(h =>
      (h.hostname || '').toLowerCase().includes(q)
      || (h.ip_address || '').toLowerCase().includes(q)
      || (h.mode || '').toLowerCase().includes(q)
    );
  }
  if (!all.length) {
    rowsEl.replaceChildren();
    const empty = document.createElement('div');
    empty.className = 'host-pick-empty';
    empty.textContent = t('No online, executable hosts available.');
    rowsEl.appendChild(empty);
    return;
  }
  rowsEl.replaceChildren();
  if (!visible.length) {
    const empty = document.createElement('div');
    empty.className = 'host-pick-empty';
    empty.textContent = t('No hosts match your search.');
    rowsEl.appendChild(empty);
    return;
  }
  for (const h of visible) {
    const row = document.createElement('label');
    row.className = 'deploy-host-row';
    if (deployState.selectedHosts.has(h.id)) row.classList.add('selected');

    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.value = h.id;
    cb.checked = deployState.selectedHosts.has(h.id);
    cb.addEventListener('change', () => {
      if (cb.checked) deployState.selectedHosts.add(h.id);
      else deployState.selectedHosts.delete(h.id);
      row.classList.toggle('selected', cb.checked);
      updateDeployHostSummary();
      _syncSelectAllCheckbox();
    });

    const nameWrap = document.createElement('div');
    const name = document.createElement('div');
    name.className = 'dh-name';
    name.textContent = h.hostname;
    const meta = document.createElement('div');
    meta.className = 'dh-meta';
    meta.textContent = h.ip_address || '';
    nameWrap.appendChild(name);
    if (h.ip_address) nameWrap.appendChild(meta);

    const mode = document.createElement('div');
    mode.className = 'dh-meta';
    mode.textContent = h.mode;
    const refused = (deployState.refusals || {})[h.id];
    if (refused) {
      const chip = document.createElement('span');
      chip.className = 'chip chip-rose dh-refuse';
      chip.textContent = t('will refuse: {actions}', { actions: refused.join(', ') });
      chip.title = "This host's agent allowlist does not include these actions.";
      nameWrap.appendChild(chip);
    }

    row.appendChild(cb);
    row.appendChild(nameWrap);
    row.appendChild(mode);
    rowsEl.appendChild(row);
  }
  _syncSelectAllCheckbox();
}

function _syncSelectAllCheckbox() {
  const all = deployState.availableHosts || [];
  const checkbox = /** @type {HTMLInputElement} */ (document.getElementById('deploy-host-all'));
  if (!checkbox) return;
  if (!all.length) { checkbox.checked = false; checkbox.indeterminate = false; return; }
  const selected = all.filter(h => deployState.selectedHosts.has(h.id)).length;
  checkbox.checked = selected === all.length && all.length > 0;
  checkbox.indeterminate = selected > 0 && selected < all.length;
}

function toggleAllDeployHosts(checked) {
  const all = deployState.availableHosts || [];
  if (checked) all.forEach(h => deployState.selectedHosts.add(h.id));
  else deployState.selectedHosts.clear();
  _renderDeployHostRows();
  updateDeployHostSummary();
}

function filterDeployHosts() { _renderDeployHostRows(); }

// Cached fleet data — refreshed lazily (max once per 60s) so the deploy
// modal opens instantly on repeat uses without waiting for API round-trips.
/** @type {any[]|null} */
let _deployHostCache = null;
/** @type {{tag: string, host_count?: number}[]|null} */
let _deployTagCache  = null;
let _deployFleetFetchedAt = 0;

async function _ensureFleetCache(force) {
  const age = Date.now() - _deployFleetFetchedAt;
  if (!force && _deployHostCache && age < 60_000) return;
  // null, not []: an empty array is a statement that the fleet has no tags,
  // and the By Tag tab renders it as exactly that. A failed request has to
  // stay tellable apart from a true answer — and it must not be cached for a
  // minute as though it were one, or the tab keeps lying after the endpoint
  // has recovered.
  const [hosts, tags] = await Promise.all([
    apiJson('/api/v1/hosts/'),
    apiJson('/api/v1/hosts/tags/').catch(() => null),
  ]);
  _deployHostCache = hosts.filter(h => h.status === 'online' && h.mode !== 'monitor');
  _deployTagCache  = Array.isArray(tags) ? tags : null;
  // Only a real answer counts as fresh. A failure expires immediately so the
  // next open retries instead of serving the gap for another minute.
  _deployFleetFetchedAt = _deployTagCache === null ? 0 : Date.now();
}

async function openDeployModal(definitionId, prefill) {
  prefill = prefill || {};
  // Show modal skeleton immediately so the UI feels instant: the title keeps
  // its static "Deploy Task" text and the target list says what is still
  // arriving.
  const rowsEl = document.getElementById('deploy-host-rows');
  if (rowsEl) rowsEl.innerHTML = loadingHtml();
  document.getElementById('deploy-risk-label').innerHTML = '';
  document.getElementById('deploy-yaml-view').innerHTML = '';
  /** @type {HTMLInputElement} */ (document.getElementById('deploy-host-search')).value = '';
  deployState.definitionId = definitionId;
  deployState.selectedHosts = new Set();
  deployState.refusals = {};
  const sendRefusing = document.getElementById('deploy-send-refusing');
  if (sendRefusing) /** @type {HTMLInputElement} */ (sendRefusing).checked = false;
  const refusalBox = document.getElementById('deploy-refusals');
  if (refusalBox) refusalBox.hidden = true;
  deployState.selectedTags = new Set();
  document.getElementById('deploy-overlay').classList.add('open');
  document.getElementById('deploy-modal').classList.add('open');
  _pageDeploy();

  try {
    // Fetch definition + fleet in parallel, fleet may come from cache.
    const [def] = await Promise.all([
      apiJson(`/api/v1/tasks/definitions/${definitionId}/`),
      _ensureFleetCache(),
    ]);

    deployState.spec = def.parsed_spec;
    setDeployTargetMode('hosts');
    document.getElementById('deploy-modal-title').textContent = t('Deploy — {name}', { name: def.name });
    document.getElementById('deploy-risk-label').innerHTML = riskBadgeHtml(def.risk_level || 'standard');

    // YAML highlighting deferred one frame so the modal paints first.
    requestAnimationFrame(() => {
      document.getElementById('deploy-yaml-view').innerHTML = highlightYaml(def.yaml_source || '');
    });

    _renderDeployInputs((def.parsed_spec && def.parsed_spec.inputs) || []);
    for (const [id, value] of Object.entries(prefill.inputs || {})) {
      const row = document.querySelector(`#deploy-inputs .deploy-input-row[data-input-id="${CSS.escape(id)}"]`);
      const ctrl = row && row.querySelector('.deploy-input-control');
      if (ctrl) /** @type {DeployInputControl} */ (ctrl).value = value;
    }
    _populateDeployPolicy(def.parsed_spec || {});

    deployState.availableHosts = _deployHostCache || [];
    deployState.availableTags  = _deployTagCache  || [];
    deployState.tagsUnavailable = _deployTagCache === null;
    _renderDeployTagChips();

    if (window._pendingDeployPreselectHost) {
      const preId = window._pendingDeployPreselectHost;
      if (deployState.availableHosts.some(h => h.id === preId)) {
        deployState.selectedHosts.add(preId);
      }
      window._pendingDeployPreselectHost = null;
    }
    if (prefill.hostId && deployState.availableHosts.some(h => h.id === prefill.hostId)) {
      deployState.selectedHosts.add(prefill.hostId);
    }
    // Several hosts at once — e.g. every host a vulnerability fix applies to.
    for (const id of prefill.hostIds || []) {
      if (deployState.availableHosts.some(h => h.id === id)) deployState.selectedHosts.add(id);
    }
    _renderDeployHostRows();
    updateDeployHostSummary();
    _pageDeploy();
  } catch (e) {
    document.getElementById('deploy-overlay').classList.remove('open');
    document.getElementById('deploy-modal').classList.remove('open');
    showToast(t('Failed to open deploy modal: {message}', { message: e.message }), 'error');
  }
}

/* ── Update one container: the built-in task, host and name prefilled ── */
async function openBuiltinTask(name, hostId, inputs) {
  // Every container and stack button (M11) opens one of the seeded built-in
  // tasks in the normal deploy dialog: signed, TOTP-confirmed, audited.
  let defs;
  try {
    defs = await apiJson('/api/v1/tasks/definitions/?scope=community');
  } catch (e) {
    showToast(t('Could not load tasks: {message}', { message: e.message }), 'error');
    return;
  }
  const def = (defs || []).find(d => d.name === name && !d.owner);
  if (!def) {
    showToast(t('The built-in "{name}" task is missing — run migrations', { name }), 'error');
    return;
  }
  openDeployModal(def.id, { hostId, inputs });
}

function openUpdateContainer(hostId, containerName) {
  return openBuiltinTask('Update container', hostId, { container_name: containerName });
}

/* ── Refusals: hosts whose agent would refuse this task (M7) ─────────────── */
let _deployRefusalTimer = null;

function _deployTargetIds() {
  if (deployState.targetMode === 'tags') {
    return (deployState.availableHosts || [])
      .filter(h => (h.tags || []).some(t => deployState.selectedTags.has(t)))
      .map(h => h.id);
  }
  return [...(deployState.selectedHosts || [])];
}

function _scheduleDeployRefusals() {
  clearTimeout(_deployRefusalTimer);
  _deployRefusalTimer = setTimeout(_refreshDeployRefusals, 250);
}

async function _refreshDeployRefusals() {
  const ids = _deployTargetIds();
  const box = document.getElementById('deploy-refusals');
  if (!deployState.definitionId || !ids.length) {
    deployState.refusals = {};
    if (box) box.hidden = true;
    return;
  }
  let rows = [];
  try {
    const qs = encodeURIComponent(ids.join(','));
    rows = (await apiJson(`/api/v1/tasks/definitions/${deployState.definitionId}/refusals/?host_ids=${qs}`)).refusals || [];
  } catch { rows = []; /* state-ok: the refusal note is an extra on the target list; the deploy still opens and runs without it */ }
  const before = JSON.stringify(deployState.refusals || {});
  deployState.refusals = Object.fromEntries(rows.map(r => [r.host_id, r.actions]));
  if (box) {
    box.hidden = !rows.length;
    const text = document.getElementById('deploy-refusals-text');
    if (text) text.textContent = rows.length
      ? `${rows.length} host${rows.length === 1 ? '' : 's'} will refuse this task (not in the agent's allowlist) and will be skipped.`
      : '';
  }
  if (JSON.stringify(deployState.refusals) !== before && deployState.targetMode !== 'tags') _renderDeployHostRows();
}

function updateDeployHostSummary() {
  _scheduleDeployRefusals();
  const stepCount = (deployState.spec && deployState.spec.actions && deployState.spec.actions.length) || 0;

  if (deployState.targetMode === 'tags') {
    const tagSummary = document.getElementById('deploy-tag-summary');
    const selectedTagList = [...deployState.selectedTags];
    if (!selectedTagList.length) {
      tagSummary.textContent = t('No tags selected.');
      return;
    }
    // Estimate matched hosts using the available host list, since the
    // server makes the final decision (this is just a preview).
    const matched = (deployState.availableHosts || []).filter(h =>
      (h.tags || []).some(tag => deployState.selectedTags.has(tag))
    );
    const totalSteps = stepCount * matched.length;
    tagSummary.textContent = t('{tags} → {hosts} · {steps}', {
      tags: tn('{n} tag', '{n} tags', selectedTagList.length),
      hosts: tn('{n} matched host', '{n} matched hosts', matched.length),
      steps: tn('{n} step will run', '{n} steps will run', totalSteps),
    });
    return;
  }

  const total = (deployState.availableHosts || []).length;
  const count = deployState.selectedHosts ? deployState.selectedHosts.size : 0;
  const summary = document.getElementById('deploy-host-summary');
  if (!total) { summary.textContent = t('No online hosts available.'); return; }
  if (!count) { summary.textContent = tn('Select one or more of {n} host.', 'Select one or more of {n} hosts.', total); return; }
  const totalSteps = stepCount * count;
  summary.textContent = t('{hosts} · {steps}', {
    hosts: tn('{n} host selected', '{n} hosts selected', count),
    steps: tn('{n} step will run in order', '{n} steps will run in order', totalSteps),
  });
}

/** Shows the dialog a part at a time. Called again once it is known what the task asks. */
function _pageDeploy() {
  pageDialog(document.getElementById('deploy-modal'), {
    finish: '#deploy-submit-btn', missing: _deployMissing,
    moved: (part) => {
      if (part.id !== 'deploy-step-check') return;
      document.getElementById('deploy-check').textContent =
        document.getElementById(deployState.targetMode === 'tags' ? 'deploy-tag-summary' : 'deploy-host-summary').textContent;
    },
  });
}

/** What still has to be filled in there. The form is novalidate: the browser's own check
 *  silently refuses to submit when the field it is about is hidden.
 *  @param {HTMLElement} part @returns {string} */
function _deployMissing(part) {
  if (part.id === 'deploy-step-inputs') return _firstInvalidDeployInput()?.message || '';
  if (part.id !== 'deploy-step-machines') return '';
  if (deployState.targetMode === 'tags') return deployState.selectedTags.size ? '' : t('Select at least one tag');
  return deployState.selectedHosts?.size ? '' : t('Select at least one host');
}

/** @param {Event} event @returns {Promise<void>} */
async function submitDeploy(event) {
  event.preventDefault();

  const policy = _readDeployPolicy();
  const body = {
    inputs: _readDeployInputs(),
    schedule: policy.schedule,
    on_failure: policy.on_failure,
    success_criteria: policy.success_criteria,
  };

  if (deployState.targetMode === 'tags') {
    const tags = [...deployState.selectedTags];
    if (!tags.length) { showToast(t('Select at least one tag'), 'error'); return; }
    body.tags = tags;
  } else {
    const host_ids = [...(deployState.selectedHosts || [])];
    if (!host_ids.length) { showToast(t('Select at least one host'), 'error'); return; }
    body.host_ids = host_ids;
  }

  body.send_to_refusing = !!(/** @type {HTMLInputElement|null} */ (document.getElementById('deploy-send-refusing')))?.checked;

  const target = body.tags
    ? t('every host tagged {tags}', { tags: body.tags.join(', ') })
    : tn('{n} host', '{n} hosts', body.host_ids.length);
  const totp = await totpPrompt(t('Deploying to {target}.', { target }), { title: t('Confirm deploy'), confirmText: t('Deploy') });
  if (!totp) return;
  body.totp = totp;

  const btn = /** @type {HTMLButtonElement} */ (document.getElementById('deploy-submit-btn'));
  btn.disabled = true; btn.style.opacity = '0.6';
  try {
    const run = await apiJson(`/api/v1/tasks/definitions/${deployState.definitionId}/deploy/`, {
      method: 'POST',
      body: JSON.stringify(body),
    });
    const skipped = (run.skipped || []).length;
    showToast(tn('Deployed to {n} host', 'Deployed to {n} hosts', run.host_count)
      + (skipped ? ' · ' + t('skipped {n} that would refuse', { n: skipped }) : ''), 'success');
    closeDeployModal();
  } catch (e) {
    showToast(t('Deploy failed: {message}', { message: e.message }), 'error');
  } finally {
    btn.disabled = false; btn.style.opacity = '1';
  }
}

document.addEventListener('keydown', e => {
  if (e.key === 'Escape') closeDeployModal();
});

