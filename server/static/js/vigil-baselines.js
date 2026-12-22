// @ts-check
// vigil-baselines.js
// Owns: the Baselines page: the list, one baseline's hosts, and its editor.
// HTML: templates/pages/_baselines.html
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, t, tn, timeAgo, showToast,
//   confirmModal, totpPrompt, loadingHtml, showLoadFailure), vigil-sitepick.js, vigil-nav.js.
// API: /api/v1/config-baselines/ , /<id>/ , /<id>/run/ , /<id>/results/ , /<id>/changes/

const BASELINES_API = '/api/v1/config-baselines/';
/* Samples, not words to translate. */
const SAMPLE_CONFIG = '/etc/ssh/sshd_config';
const SAMPLE_LINE = 'PermitRootLogin no';
const SAMPLE_KEY = 'SOFTWARE\\Policies\\Example';
const REGISTRY_TYPES = ['REG_SZ', 'REG_DWORD', 'REG_QWORD', 'REG_EXPAND_SZ', 'REG_MULTI_SZ', 'REG_BINARY'];

const YES_NO = () => [['true', t('Yes')], ['false', t('No')]];
const EITHER = () => [['', t('Either')], ...YES_NO()];

/* One entry for each kind of rule: its name in the editor, its fields, and how
   it reads in a sentence. A field is [key, label, choices or hints]. */
/** @type {Record<string, {name: string, fields: any[], text: (p: any) => string}>} */
const BASELINE_KINDS = {
  line_in_file: { name: t('A line in a file'),
    fields: [['path', t('File'), { sample: SAMPLE_CONFIG, required: true }], ['line', t('The whole line'), { sample: SAMPLE_LINE, required: true }],
      ['present', t('Should it be there?'), { choices: YES_NO() }]],
    text: (p) => (p.present === false ? t('{path} does not have the line "{line}"', { path: p.path, line: p.line })
      : t('{path} has the line "{line}"', { path: p.path, line: p.line })) },
  file_content: { name: t('A file and its contents'),
    fields: [['path', t('File'), { sample: SAMPLE_CONFIG, required: true }], ['text', t('Exact text'), { long: true }], ['sha256', t('Or its SHA-256')],
      ['owner', t('Owner')], ['group', t('Group')], ['mode', t('Permissions'), { sample: '0644' }]],
    text: (p) => t('{path} is as described', { path: p.path }) },
  file_absent: { name: t('No such file'),
    fields: [['path', t('File'), { sample: '/tmp/old', required: true }]],
    text: (p) => t('{path} does not exist', { path: p.path }) },
  service: { name: t('A service'),
    fields: [['name', t('Service'), { sample: 'sshd', required: true }],
      ['state', t('Now'), { choices: [['running', t('Running')], ['stopped', t('Stopped')], ['', t('Either')]] }],
      ['enabled', t('Starts with the system'), { choices: EITHER() }]],
    text: (p) => [p.state === 'stopped' ? t('{name} is stopped', { name: p.name }) : p.state ? t('{name} is running', { name: p.name }) : p.name,
      p.enabled === undefined ? '' : p.enabled ? t('starts with the system') : t('does not start with the system')].filter(Boolean).join(', ') },
  package: { name: t('A package'),
    fields: [['name', t('Package'), { sample: 'openssh-server', required: true }], ['present', t('Installed?'), { choices: YES_NO() }],
      ['min_version', t('At least version')]],
    text: (p) => (p.present === false ? t('{name} is not installed', { name: p.name })
      : p.min_version ? t('{name} is version {version} or newer', { name: p.name, version: p.min_version }) : t('{name} is installed', { name: p.name })) },
  sysctl: { name: t('A kernel setting (sysctl)'),
    fields: [['key', t('Setting'), { sample: 'net.ipv4.ip_forward', required: true }], ['value', t('Value'), { sample: '0', required: true }]],
    text: (p) => t('{key} is {value}', { key: p.key, value: p.value }) },
  registry_value: { name: t('A Windows registry value'),
    fields: [['hive', t('Hive'), { choices: ['HKLM', 'HKU', 'HKCR'].map((h) => [h, h]) }], ['path', t('Key'), { sample: SAMPLE_KEY, required: true }],
      ['name', t('Value name')], ['type', t('Type'), { choices: REGISTRY_TYPES.map((r) => [r, r]) }], ['data', t('Data'), { long: true }]],
    text: (p) => t('{path} is {value}', { path: `${p.hive}\\${p.path}\\${p.name || ''}`, value: p.data }) },
  user_present: { name: t('An account that exists'), fields: [['name', t('Account'), { required: true }]],
    text: (p) => t('The account {name} exists', { name: p.name }) },
  user_absent: { name: t('An account nobody may use'), fields: [['name', t('Account'), { required: true }]],
    text: (p) => t('The account {name} is gone or disabled', { name: p.name }) },
  firewall_enabled: { name: t('The firewall is on'), fields: [], text: () => t('The firewall is on') },
};
const BASELINE_OS = { any: t('Any system'), linux: 'Linux', windows: 'Windows', macos: 'macOS' }; // i18n-ignore: product names
/* Rules Vigil can check but not put right. */
const BASELINE_REPORT_ONLY = ['user_present', 'firewall_enabled'];
const BASELINE_DAYS = [['*', t('Every day')], ['1-5', t('Monday to Friday')], ['1', t('Mondays')], ['0', t('Sundays')]];

/** @type {{rows: any[], open: Set<string>, shown: string}} */
const baselinesState = { rows: [], open: new Set(), shown: '' };

/** @param {any} rule @returns {string} */
function baselineRuleText(rule) {
  const kind = BASELINE_KINDS[rule.kind];
  return kind ? kind.text(rule.params) : rule.kind;
}

/** @param {any} b @returns {string} */
function baselineWhenText(b) {
  const plain = /^\d{1,2}$/.test(b.cron_hour) && /^\d{1,2}$/.test(b.cron_minute);
  const day = BASELINE_DAYS.find((d) => d[0] === b.cron_dow);
  if (!plain || !day) return t('on the schedule {cron}', { cron: `${b.cron_minute} ${b.cron_hour} * * ${b.cron_dow}` });
  return t('{days} at {time}', { days: day[1], time: `${b.cron_hour.padStart(2, '0')}:${b.cron_minute.padStart(2, '0')}` });
}

/** @param {any} b @returns {string} */
function _baselineChip(b) {
  if (!b.enabled) return `<span class="state-chip">${escHtml(t('Off'))}</span>`;
  if (!b.checked) return `<span class="state-chip">${escHtml(t('Not checked yet'))}</span>`;
  const all = b.compliant === b.checked;
  // Rounded down: 99.6% in place is not 100%.
  return `<span class="state-chip ${all ? 'ok' : 'warn'}">${escHtml(t('{pct}% in place', { pct: Math.floor(100 * b.compliant / b.checked) }))}</span>`;
}

/** @param {any[]} rows @returns {string} */
function baselinesHtml(rows) {
  if (!rows.length) return `<p class="muted">${escHtml(t('No baselines yet.'))}</p>`;
  return rows.map((b) => `<div class="stack-card">
    <div class="stack-card-head"><span class="stack-card-name">${escHtml(b.name)}</span>
      <span>${_baselineChip(b)} <button class="btn btn-sm btn-outline" type="button" data-act="showBaseline" data-a1="${escAttr(b.id)}">${escHtml(t('Open'))}</button></span></div>
    ${b.description ? `<p>${escHtml(b.description)}</p>` : ''}
    <p class="muted">${escHtml([b.mode === 'enforce' ? t('Fixes drift') : t('Only reports'), b.target_tags.length ? t('Hosts tagged {tags}', { tags: b.target_tags.join(', ') }) : t('Every managed host'),
      tn('{count} rule', '{count} rules', b.rules.length, { count: b.rules.length }), baselineWhenText(b)].join(' · '))}</p></div>`).join('');
}

async function loadBaselines() {
  const list = document.getElementById('baselines-list');
  if (!list) return;
  _baselineShow(false);
  if (!baselinesState.rows.length) list.innerHTML = loadingHtml(t('Loading baselines…'));
  try {
    baselinesState.rows = (await apiJson(BASELINES_API)).results;
    list.innerHTML = baselinesHtml(baselinesState.rows);
  } catch (e) {
    showLoadFailure(list, t('baselines'), e, loadBaselines);
  }
}

/** The list, or the view of one baseline in its place. @param {boolean} one */
function _baselineShow(one) {
  const view = document.getElementById('baseline-view');
  const list = document.getElementById('baselines-list-view');
  if (!view || !list) return;
  view.hidden = !one;
  list.hidden = one;
  if (!one) { view.innerHTML = ''; baselinesState.shown = ''; }
}

/* ── One baseline ─────────────────────────────────────────────────────── */

/** @param {any} observed @returns {string} what was found, short */
function _baselineFound(observed) {
  if (observed.error) return String(observed.error);
  if (observed.symlink) return t('A link is in its place');
  if (observed.present === false) return t('It is not there');
  if (observed.present === true && !observed.version) return t('It is there');
  return Object.entries(observed).filter(([k]) => !['path', 'name', 'key', 'line', 'hive'].includes(k))
    .map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : v}`).join(', ').slice(0, 300);
}

/** @param {any} b @param {any[]} hosts @param {Set<string>} open @returns {string} */
function baselineHostsHtml(b, hosts, open) {
  if (!hosts.length) return `<tr><td colspan="3" class="muted">${escHtml(t('No host has these tags.'))}</td></tr>`;
  return hosts.map((h) => {
    const results = h.results.filter((r) => r.state !== 'n/a');
    const off = results.filter((r) => r.state !== 'compliant');
    const chip = h.needs_agent ? ['', t('Needs agent 2027.1')] : !h.results.length ? ['', t('Not checked yet')]
      : !results.length ? ['', t('No rule applies')] : off.length ? ['warn', tn('{count} rule off', '{count} rules off', off.length, { count: off.length })] : ['ok', t('All in place')];
    const isOpen = open.has(h.host_id) && off.length > 0;
    const name = off.length ? `<button class="btn btn-sm btn-ghost" type="button" aria-expanded="${isOpen}" data-act="toggleBaselineHost" data-a1="${escAttr(h.host_id)}">${isOpen ? '▾' : '▸'} ${escHtml(h.hostname)}</button>` : escHtml(h.hostname);
    const why = off.map((r) => {
      const rule = b.rules.find((x) => x.id === r.rule_id);
      return `<li>${escHtml(rule ? baselineRuleText(rule) : '')} ${r.state === 'error' ? `<span class="state-chip bad">${escHtml(t('Could not check'))}</span>` : ''}
        <div class="cell-sub">${escHtml(t('Found: {found}', { found: _baselineFound(r.observed) }))}</div></li>`;
    }).join('');
    const reportsOnly = b.mode === 'enforce' && !h.needs_agent && !h.can_fix;
    return `<tr><td>${name}</td><td><span class="state-chip ${chip[0]}">${escHtml(chip[1])}</span>
        ${reportsOnly ? `<div class="cell-sub">${escHtml(t('Only reported here: its agent.yml does not set {setting}', { setting: 'allow_baseline_enforce' }))}</div>` : ''}</td>
      <td>${h.checked_at ? escHtml(timeAgo(h.checked_at)) : '—'}</td></tr>${isOpen ? `<tr class="baseline-open"><td colspan="3"><ul class="accounts-keys">${why}</ul></td></tr>` : ''}`;
  }).join('');
}

/** @param {any[]} changes @returns {string} */
function baselineChangesHtml(changes) {
  if (!changes.length) return `<tr><td colspan="3" class="muted">${escHtml(t('Vigil has not changed anything yet.'))}</td></tr>`;
  return changes.map((c) => `<tr><td>${escHtml(c.hostname)}</td>
    <td>${escHtml(baselineRuleText(c))} <span class="state-chip ${c.error ? 'bad' : 'ok'}">${escHtml(c.error ? t('Not fixed') : t('Fixed'))}</span>
      <div class="cell-sub">${escHtml(c.error || t('Before: {found}', { found: _baselineFound(c.before) }))}</div></td>
    <td>${escHtml(timeAgo(c.created_at))}</td></tr>`).join('');
}

/** @type {{b: any, hosts: any[]}} */
const baselineShown = { b: null, hosts: [] };

function _baselineDrawHosts() {
  const rows = document.getElementById('baseline-hosts');
  if (rows) rows.innerHTML = baselineHostsHtml(baselineShown.b, baselineShown.hosts, baselinesState.open);
}

/** @param {string} id */
async function showBaseline(id) {
  const view = document.getElementById('baseline-view');
  if (!view) return;
  baselinesState.shown = id;
  _baselineShow(true);
  view.innerHTML = loadingHtml(t('Loading…'));
  try {
    const [b, results, changes] = await Promise.all(['', 'results/', 'changes/'].map((part) => apiJson(`${BASELINES_API}${id}/${part}`)));
    if (baselinesState.shown !== id) return;
    baselineShown.b = b;
    baselineShown.hosts = results.hosts;
    view.innerHTML = `<button class="btn btn-sm btn-ghost" type="button" data-act="loadBaselines">← ${escHtml(t('Baselines'))}</button>
      <div class="view-head"><div><div class="page-title">${escHtml(b.name)}</div><p>${escHtml(b.description || baselineWhenText(b))}</p></div>
        <span class="baseline-actions">${_baselineChip(b)}
          <button class="btn btn-sm btn-outline" type="button" data-act="editBaseline" data-a1="${escAttr(b.id)}">${escHtml(t('Edit'))}</button>
          <button class="btn btn-sm btn-accent" type="button" data-act="runBaseline" data-a1="${escAttr(b.id)}">${escHtml(t('Check now'))}</button></span></div>
      <div class="table-wrap"><table class="hunt-table table-roomy table-baseline"><thead><tr><th>${escHtml(t('Host'))}</th><th>${escHtml(t('State'))}</th><th>${escHtml(t('Checked'))}</th></tr></thead>
        <tbody id="baseline-hosts"></tbody></table></div>
      <h3 class="section-label">${escHtml(t('Rules'))}</h3>
      <ul class="accounts-keys">${b.rules.map((r) => `<li>${escHtml(baselineRuleText(r))}${r.os === 'any' ? '' : ` <span class="state-chip">${escHtml(BASELINE_OS[r.os])}</span>`}</li>`).join('') || `<li class="muted">${escHtml(t('No rules yet.'))}</li>`}</ul>
      ${b.mode === 'enforce' || changes.results.length ? `<h3 class="section-label">${escHtml(t('What Vigil changed'))}</h3>
      <div class="table-wrap"><table class="hunt-table table-roomy table-baseline"><thead><tr><th>${escHtml(t('Host'))}</th><th>${escHtml(t('Rule'))}</th><th>${escHtml(t('When'))}</th></tr></thead>
        <tbody>${baselineChangesHtml(changes.results)}</tbody></table></div>` : ''}`;
    _baselineDrawHosts();
  } catch (e) {
    showLoadFailure(view, t('this baseline'), e, () => showBaseline(id));
  }
}

/** @param {string} hostId */
function toggleBaselineHost(hostId) {
  if (!baselinesState.open.delete(hostId)) baselinesState.open.add(hostId);
  _baselineDrawHosts();
}

/** @param {string} id */
async function runBaseline(id) {
  try {
    const { dispatched } = await apiJson(`${BASELINES_API}${id}/run/`, { method: 'POST' });
    showToast(dispatched ? tn('Checking {count} host', 'Checking {count} hosts', dispatched, { count: dispatched })
      : t('No host to check: they are being checked already, or need agent 2027.1'), dispatched ? 'success' : 'info');
  } catch (e) { showToast(e.message, 'error'); }
}

/* ── The editor ───────────────────────────────────────────────────────── */

/** @param {any} rule @returns {string} */
function baselineRuleFieldsHtml(rule) {
  const note = BASELINE_REPORT_ONLY.includes(rule.kind) ? `<p class="muted is-long">${escHtml(t('Vigil reports this one but does not fix it.'))}</p>` : '';
  return note + BASELINE_KINDS[rule.kind].fields.map(([key, label, opts = {}]) => {
    const value = rule.params[key];
    const attrs = `class="form-control" data-param="${key}"`;
    let input;
    if (opts.choices) {
      const now = value === undefined && rule.id ? '' : String(value === undefined ? opts.choices[0][0] : value);
      input = `<select ${attrs}>${opts.choices.map(([v, name]) => `<option value="${escAttr(v)}"${v === now ? ' selected' : ''}>${escHtml(name)}</option>`).join('')}</select>`;
    } else if (opts.long) {
      // The parser drops one newline right after the tag; this is the one it drops.
      input = `<textarea ${attrs} rows="4" spellcheck="false">\n${escHtml(value === undefined ? '' : value)}</textarea>`;
    } else {
      input = `<input ${attrs} value="${escAttr(value === undefined ? '' : value)}" placeholder="${escAttr(opts.sample || '')}" autocomplete="off" spellcheck="false"${opts.required ? ' required' : ''}>`;
    }
    return `<label class="form-group${opts.long ? ' is-long' : ''}"><span class="form-label">${escHtml(label)}</span>${input}</label>`;
  }).join('');
}

/** @param {any} rule @returns {string} */
function baselineRuleHtml(rule) {
  const options = (pairs, now) => pairs.map(([v, name]) => `<option value="${escAttr(v)}"${v === now ? ' selected' : ''}>${escHtml(name)}</option>`).join('');
  return `<div class="stack-card" data-rule>
    <div class="stack-card-head"><span class="baseline-rule-what">
        <select class="form-control" data-rule-kind aria-label="${escAttr(t('Kind of rule'))}">${options(Object.entries(BASELINE_KINDS).map(([k, v]) => [k, v.name]), rule.kind)}</select>
        <select class="form-control" data-rule-os aria-label="${escAttr(t('System'))}">${options(Object.entries(BASELINE_OS), rule.os)}</select></span>
      <button class="btn btn-sm btn-ghost" type="button" data-rule-remove>${escHtml(t('Remove'))}</button></div>
    <div class="baseline-fields" data-rule-fields>${baselineRuleFieldsHtml(rule)}</div></div>`;
}

/** @param {Element} card @returns {any} */
function baselineReadRule(card) {
  const kind = /** @type {HTMLSelectElement} */ (card.querySelector('[data-rule-kind]')).value;
  /** @type {Record<string, any>} */
  const params = {};
  BASELINE_KINDS[kind].fields.forEach(([key]) => {
    const { value } = /** @type {HTMLInputElement} */ (card.querySelector(`[data-param="${key}"]`));
    if (value !== '') params[key] = ['present', 'enabled'].includes(key) ? value === 'true' : value;
  });
  if (kind === 'registry_value') params.data = params.data || '';
  return { kind, os: /** @type {HTMLSelectElement} */ (card.querySelector('[data-rule-os]')).value, params };
}

/** @param {string=} id none for a new one */
async function editBaseline(id) {
  const view = document.getElementById('baseline-view');
  if (!view) return;
  const old = id ? baselineShown.b : null;
  const b = old || { name: '', description: '', enabled: true, target_tags: [], cron_minute: '0', cron_hour: '2', cron_dow: '*',
    rules: [{ kind: 'line_in_file', os: 'any', params: {} }] };
  const timed = /^\d{1,2}$/.test(b.cron_hour) && /^\d{1,2}$/.test(b.cron_minute);
  const days = BASELINE_DAYS.some((d) => d[0] === b.cron_dow) ? BASELINE_DAYS : [...BASELINE_DAYS, [b.cron_dow, b.cron_dow]];
  baselinesState.shown = id || '';
  _baselineShow(true);
  view.innerHTML = `<form class="baseline-form">
    <div class="page-title">${escHtml(old ? t('Edit {name}', { name: old.name }) : t('New baseline'))}</div>
    <div class="baseline-fields">
      <label class="form-group"><span class="form-label">${escHtml(t('Name'))}</span><input class="form-control" name="name" maxlength="120" required value="${escAttr(b.name)}" autocomplete="off"></label>
      <label class="form-group"><span class="form-label">${escHtml(t('Hosts with one of these tags'))}</span><input class="form-control" name="tags" value="${escAttr(b.target_tags.join(', '))}" placeholder="${escAttr(t('Every managed host'))}" autocomplete="off"></label>
      <label class="form-group" data-site hidden><span class="form-label">${escHtml(t('Site'))}</span><select class="form-control" name="site"></select></label>
      ${timed ? `<label class="form-group"><span class="form-label">${escHtml(t('Checked at'))}</span><input class="form-control" type="time" name="time" required value="${b.cron_hour.padStart(2, '0')}:${b.cron_minute.padStart(2, '0')}"></label>` : ''}
      <label class="form-group"><span class="form-label">${escHtml(t('On'))}</span><select class="form-control" name="days">${days.map(([v, name]) => `<option value="${escAttr(v)}"${v === b.cron_dow ? ' selected' : ''}>${escHtml(name)}</option>`).join('')}</select></label>
      <label class="form-group is-long"><span class="form-label">${escHtml(t('What it is for'))}</span><input class="form-control" name="description" value="${escAttr(b.description)}" autocomplete="off"></label>
    </div>
    <label class="form-group"><span class="form-label">${escHtml(t('When a host has drifted'))}</span><select class="form-control" name="mode">
      <option value="audit">${escHtml(t('Only report it'))}</option><option value="enforce"${b.mode === 'enforce' ? ' selected' : ''}>${escHtml(t('Fix it after the scheduled check'))}</option></select></label>
    <p class="muted" data-enforce ${b.mode === 'enforce' ? '' : 'hidden'}>${escHtml(t('Vigil changes the hosts as root. It does so only where a host allows it: {setting} in its agent.yml. Every save takes your two-factor code. Try the baseline with "Only report it" first.', { setting: 'allow_baseline_enforce: true' }))}</p>
    <label class="form-check"><input type="checkbox" name="enabled" ${b.enabled ? 'checked' : ''}> ${escHtml(t('Check it on this schedule'))}</label>
    <h3 class="section-label">${escHtml(t('Rules'))}</h3>
    <div class="card-stack" data-rules>${b.rules.map(baselineRuleHtml).join('')}</div>
    <button class="btn btn-sm btn-outline" type="button" data-rule-add>${escHtml(t('Add a rule'))}</button>
    <p class="editor-error" role="alert" data-error></p>
    <div class="confirm-actions">${old ? `<button class="btn btn-ghost btn-sm" type="button" data-delete>${escHtml(t('Delete'))}</button>` : ''}
      <button class="btn btn-outline btn-sm" type="button" data-cancel>${escHtml(t('Cancel'))}</button>
      <button class="btn btn-accent btn-sm" type="submit">${escHtml(t('Save and check'))}</button></div></form>`;
  const form = /** @type {HTMLFormElement} */ (view.querySelector('form'));
  const rules = /** @type {HTMLElement} */ (form.querySelector('[data-rules]'));
  const field = (name) => /** @type {any} */ (form.elements.namedItem(name));
  const siteField = /** @type {HTMLElement} */ (form.querySelector('[data-site]'));
  sitePickFill(field('site'), siteField, old ? old.site_id : null, { editing: !!old });
  const leave = () => (old ? showBaseline(old.id) : loadBaselines());
  const fail = (e) => {
    const error = /** @type {HTMLElement} */ (form.querySelector('[data-error]'));
    error.textContent = e.message;
    error.classList.add('show');
  };
  field('mode').addEventListener('change', () => { /** @type {HTMLElement} */ (form.querySelector('[data-enforce]')).hidden = field('mode').value !== 'enforce'; });
  form.addEventListener('change', (ev) => {
    const card = /** @type {HTMLElement} */ (ev.target).closest('[data-rule-kind]')?.closest('[data-rule]');
    if (!card) return;
    const kind = /** @type {HTMLSelectElement} */ (ev.target).value;
    /** @type {HTMLElement} */ (card.querySelector('[data-rule-fields]')).innerHTML = baselineRuleFieldsHtml({ kind, params: {} });
  });
  form.addEventListener('click', (ev) => {
    const el = /** @type {HTMLElement} */ (ev.target);
    if (el.closest('[data-rule-remove]')) el.closest('[data-rule]').remove();
    if (el.closest('[data-rule-add]')) rules.insertAdjacentHTML('beforeend', baselineRuleHtml({ kind: 'line_in_file', os: 'any', params: {} }));
    if (el.closest('[data-cancel]')) leave();
  });
  /** @type {HTMLElement|null} */ (form.querySelector('[data-delete]'))?.addEventListener('click', async () => {
    if (!await confirmModal(t('Delete {name} and its results? Nothing changes on the hosts.', { name: old.name }), { confirmText: t('Delete') })) return;
    try { await apiJson(`${BASELINES_API}${old.id}/`, { method: 'DELETE' }); loadBaselines(); } catch (e) { fail(e); }
  });
  form.onsubmit = async (ev) => {
    ev.preventDefault();
    /** @type {Record<string, any>} */
    const body = { name: field('name').value, description: field('description').value, enabled: field('enabled').checked, mode: field('mode').value,
      target_tags: field('tags').value.split(',').map((s) => s.trim()).filter(Boolean), cron_dow: field('days').value,
      rules: [...rules.querySelectorAll('[data-rule]')].map(baselineReadRule) };
    if (timed) [body.cron_hour, body.cron_minute] = field('time').value.split(':').map((n) => String(Number(n)));
    const site = sitePickValue(field('site'), siteField);
    if (site !== undefined) body.site_id = site;
    if (body.mode === 'enforce' && body.enabled) {
      const totp = await totpPrompt(t('Let {name} change the hosts it covers.', { name: body.name }), { title: t('Save baseline'), confirmText: t('Save') });
      if (!totp) return;
      body.totp = totp.trim();
    }
    try {
      const saved = await apiJson(old ? `${BASELINES_API}${old.id}/` : BASELINES_API, { method: old ? 'PATCH' : 'POST', body: JSON.stringify(body) });
      showToast(t('Baseline saved'), 'success');
      showBaseline(saved.id);
    } catch (e) { fail(e); }
  };
  field('name').focus();
}

const _origNavForBaselines = navigateTo;
window.navigateTo = function (pageName) {
  _origNavForBaselines(pageName);
  if (pageName === 'baselines') loadBaselines();
};
