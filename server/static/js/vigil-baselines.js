// @ts-check
// vigil-baselines.js
// Owns: Deployments → Baselines: the list, the page of one baseline, and its editor.
//   A baseline says what a group of machines should have: a playbook, checks, or both.
// HTML: templates/pages/_playbooks.html (#base-panel, #baseline-one)
// Depends on: vigil-utils.js, vigil-table.js (listTable, stateChip), vigil-cards.js (thingCard), vigil-steps.js (openSteps,
//   stepField, choiceTiles), vigil-target.js, vigil-pickers.js (openPicker), vigil-sitepick.js, vigil-nav.js.
// API: /api/v1/config-baselines/ , /<id>/ , /<id>/run/ , /<id>/fix/ , /<id>/results/ , /<id>/changes/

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

/** How a machine stands, as the server names it: its colour and words. */
const BASELINE_STATES = {
  good: ['ok', t('As it should be')], running: ['', t('Being put right')], waiting: ['', t('Waiting its turn')],
  drift: ['warn', t('Drifted')], failed: ['bad', t('The playbook failed')], stuck: ['bad', t('Keeps drifting')],
  unknown: ['', t('Could not check')],
};
/** The ones at the top of the list first. */
const BASELINE_STATE_ORDER = ['stuck', 'failed', 'drift', 'unknown', 'running', 'waiting', 'good'];

/** `open` is the baseline whose page is shown, `hosts` its machines.
 *  @type {{rows: any[], open: string, one: any, hosts: any[], all: boolean}} */
const baselinesState = { rows: [], open: '', one: null, hosts: [], all: false };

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

/** What it does about drift. @param {any} b @returns {string} a chip */
function baselineModeChip(b) {
  if (!b.enabled) return stateChip(t('Off'), '');
  if (!b.rules.length) return stateChip(t('Runs once on each'), '');
  return b.mode === 'enforce' ? stateChip(t('Fixed by itself'), 'ok') : stateChip(t('Only told'), '');
}

/** What it gives each machine, in a few words. @param {any} b @returns {string} */
function baselineWhat(b) {
  const checks = b.rules.length ? tn('{n} check', '{n} checks', b.rules.length) : '';
  return [b.playbook_name, checks, targetText(b)].filter(Boolean).join(' · ') || t('Nothing chosen yet');
}

/** @param {any} b @returns {string} how many machines have it, with a bar */
function baselineBarHtml(b) {
  if (!b.hosts) return `<span class="muted">${escHtml(t('No machine matches'))}</span>`;
  const text = t('{good} of {all}', { good: b.good, all: b.hosts });
  return `<div class="in-place"><span>${escHtml(text)}</span><progress max="${b.hosts}" value="${b.good}" aria-label="${escAttr(text)}"></progress></div>`;
}

/** @param {any} b @returns {string} */
function baselineCard(b) {
  const id = escAttr(b.id);
  return thingCard({ name: b.name, open: `data-baseline-open="${id}"`, chips: baselineModeChip(b), text: escHtml(baselineWhat(b)),
    body: `<div class="bl-meta">${baselineBarHtml(b)}${b.rules.length ? `<span>${escHtml(t('Checked'))} ${escHtml(baselineWhenText(b))}</span>` : ''}</div>`,
    actions: [...(b.enabled && b.rules.length ? [{ attrs: `data-baseline-check="${id}"`, label: t('Check now'), kind: 'btn-mint' }] : []),
      { attrs: `data-baseline-edit="${id}"`, label: t('Edit'), menu: true },
      { attrs: `data-baseline-switch="${id}"`, label: b.enabled ? t('Switch off') : t('Switch on'), menu: true },
      { attrs: `data-baseline-delete="${id}"`, label: t('Delete'), menu: true, danger: true }] });
}

function _baselineQuery() { return (/** @type {HTMLInputElement|null} */ (document.getElementById('baselines-q'))?.value || '').trim().toLowerCase(); }

function drawBaselines() {
  const place = document.getElementById('baselines-list');
  if (!place) return;
  const q = _baselineQuery();
  const rows = baselinesState.rows.filter((b) => `${b.name} ${baselineWhat(b)}`.toLowerCase().includes(q))
    // The ones that need a look first.
    .sort((a, b) => (a.hosts ? a.good / a.hosts : 2) - (b.hosts ? b.good / b.hosts : 2) || a.name.localeCompare(b.name));
  place.innerHTML = rows.map(baselineCard).join('') || `<div class="empty-block"><h4>${escHtml(q ? t('No baseline matches') : t('No baselines yet'))}</h4>
    <p>${escHtml(q ? t('Clear the search to see them all.') : t('Make one for the first thing every machine should have.'))}</p></div>`;
}

async function loadBaselines() {
  const place = document.getElementById('baselines-list');
  if (!place) return;
  if (!baselinesState.rows.length) showLoading(place, t('Loading baselines…'));
  try {
    baselinesState.rows = (await apiJson(BASELINES_API)).results;
    drawBaselines();
  } catch (e) {
    showLoadFailure(place, t('the baselines'), e, loadBaselines);
  }
}

/** The tabs, or the page of one baseline in their place. @param {boolean} one */
function _baselineShow(one) {
  const page = document.getElementById('baseline-one');
  const all = document.getElementById('deploy-all');
  if (!page || !all) return;
  page.hidden = !one;
  all.hidden = one;
  if (!one) { page.innerHTML = ''; baselinesState.open = ''; }
}

function closeBaseline() {
  _baselineShow(false);
  loadBaselines();
}

/* ── The page of one baseline ────────────────────────────────────────── */

/** @param {any} observed @returns {string} what was found, short */
function _baselineFound(observed) {
  if (observed.error) return String(observed.error);
  if (observed.symlink) return t('A link is in its place');
  if (observed.present === false) return t('It is not there');
  if (observed.present === true && !observed.version) return t('It is there');
  return Object.entries(observed).filter(([k]) => !['path', 'name', 'key', 'line', 'hive'].includes(k))
    .map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : v}`).join(', ').slice(0, 300);
}

/** What is wrong on one machine. @param {any} b @param {any} h @returns {string} */
function baselineWhyHtml(b, h) {
  const off = h.results.filter((r) => r.state === 'drift' || r.state === 'error');
  const lines = off.map((r) => {
    const rule = b.rules.find((x) => x.id === r.rule_id);
    return `<li>${escHtml(rule ? baselineRuleText(rule) : '')}<div class="cell-sub">${escHtml(r.state === 'error'
      ? t('Could not check: {found}', { found: _baselineFound(r.observed) }) : t('Found: {found}', { found: _baselineFound(r.observed) }))}</div></li>`;
  });
  if (lines.length) return `<ul class="plain-list">${lines.join('')}</ul>`;
  if (h.state === 'unknown' && h.needs_agent) return escHtml(t('Its agent is too old to check this. It needs 2027.1.'));
  if (h.state === 'failed') return escHtml(t('See its last run in History. “Fix now” tries again.'));
  if (h.state === 'waiting') return escHtml(b.enabled ? t('It hasn’t had its turn yet.') : t('This baseline is off.'));
  return '—';
}

/** Only the agent's own fixes need its permission; a playbook is checked step by step.
 *  @param {any} b @param {any} h @returns {string} */
function _baselineLeftAlone(b, h) {
  if (b.playbook || b.mode !== 'enforce' || h.needs_agent || h.can_fix) return '';
  return `<div class="cell-sub">${escHtml(t('Only told: its agent.yml does not set {setting}', { setting: 'allow_baseline_enforce' }))}</div>`;
}

/** @param {any} b */
function baselineHostColumns(b) {
  return [
    { key: 'name', label: t('Machine'), sort: (h) => h.hostname, html: (h) => escHtml(h.hostname) },
    { key: 'state', label: t('State'), sort: (h) => BASELINE_STATE_ORDER.indexOf(h.state),
      html: (h) => stateChip(BASELINE_STATES[h.state][1], BASELINE_STATES[h.state][0]) + _baselineLeftAlone(b, h) },
    { key: 'why', label: t('What is off'), html: (h) => baselineWhyHtml(b, h) },
    { key: 'checked', label: t('Checked'), sort: (h) => h.checked_at || '', html: (h) => escHtml(h.checked_at ? timeAgo(h.checked_at) : '—') },
  ];
}

/** @param {any} b @returns {string} what happens to a machine that drifts */
function _baselineDriftText(b) {
  if (!b.rules.length) return t('Nothing is checked, so it runs once on each machine');
  if (b.mode !== 'enforce') return t('You get an alert. Nothing is changed.');
  if (!b.playbook) return t('The agent puts back what changed');
  return tn('The playbook runs again, once. Then you get an alert.', 'The playbook runs again, up to {n} times. Then you get an alert.', b.max_tries);
}

/** @param {any} b @param {any[]} changes @returns {string} */
function baselinePageHtml(b, changes) {
  const facts = [
    [t('Machines'), escHtml(targetText(b))],
    [t('Playbook'), escHtml(b.playbook_name || t('None, it only checks'))],
    [t('Checked'), escHtml(b.rules.length ? baselineWhenText(b) : t('Never'))],
    [t('When a machine drifts'), escHtml(_baselineDriftText(b))],
  ];
  const rules = b.rules.map((r) => `<li>${escHtml(baselineRuleText(r))}${r.os === 'any' ? '' : ` ${stateChip(BASELINE_OS[r.os], '')}`}</li>`).join('');
  return `<button class="name-link back-link" type="button" data-baseline-back>${escHtml(t('Baselines'))}</button>
    <div class="page-header"><div><div class="page-title">${escHtml(b.name)}<span>.</span></div>
      <div class="page-sub">${escHtml(!b.hosts ? t('No machine matches') : t('{good} of {all} machines are as they should be', { good: b.good, all: b.hosts }))}</div></div>
      <div class="right"><button class="btn btn-outline btn-sm" type="button" data-baseline-edit="${escAttr(b.id)}">${escHtml(t('Edit'))}</button>
        <button class="btn btn-outline btn-sm" type="button" data-baseline-switch="${escAttr(b.id)}">${escHtml(b.enabled ? t('Switch off') : t('Switch on'))}</button>
        ${b.rules.length ? `<button class="btn btn-accent btn-sm" type="button" data-baseline-check="${escAttr(b.id)}">${escHtml(t('Check now'))}</button>` : ''}</div></div>
    ${b.description ? `<p class="page-note">${escHtml(b.description)}</p>` : ''}
    <div class="fix-about">
      <div class="facts-card"><dl class="facts">${facts.map(([name, value]) => `<dt>${escHtml(name)}</dt><dd class="wrap-any">${value}</dd>`).join('')}</dl></div>
      <div class="facts-card"><h3 class="section-title">${escHtml(t('What is checked'))}</h3>${rules ? `<ul class="plain-list">${rules}</ul>`
        : `<p class="field-help">${escHtml(t('Nothing yet. Add a check to notice when a machine drifts.'))}</p>`}</div>
    </div>
    <div class="view-head"><div class="tag-choices">
        <button class="tag-choice" type="button" data-baseline-all="" aria-pressed="false">${escHtml(t('Need a look'))}</button>
        <button class="tag-choice" type="button" data-baseline-all="1" aria-pressed="false">${escHtml(t('Every machine'))}</button></div>
      <input type="search" class="form-control" id="baseline-hosts-q" placeholder="${escAttr(t('Search machines'))}" aria-label="${escAttr(t('Search machines'))}" autocomplete="off"></div>
    <div id="baseline-hosts"></div>
    ${changes.length ? `<h3 class="section-title">${escHtml(t('What the agent changed'))}</h3>
      <div class="table-wrap"><table class="hunt-table table-roomy"><thead><tr><th>${escHtml(t('Machine'))}</th><th>${escHtml(t('Check'))}</th><th>${escHtml(t('When'))}</th></tr></thead>
        <tbody>${baselineChangesHtml(changes)}</tbody></table></div>` : ''}
    <p class="page-end"><button class="btn btn-ghost btn-sm" type="button" data-baseline-delete="${escAttr(b.id)}">${escHtml(t('Delete this baseline'))}</button></p>`;
}

/** @param {any[]} changes @returns {string} */
function baselineChangesHtml(changes) {
  if (!changes.length) return `<tr><td colspan="3" class="muted">${escHtml(t('Vigil has not changed anything yet.'))}</td></tr>`;
  return changes.map((c) => `<tr><td>${escHtml(c.hostname)}</td>
    <td>${escHtml(baselineRuleText(c))} <span class="state-chip ${c.error ? 'bad' : 'ok'}">${escHtml(c.error ? t('Not fixed') : t('Fixed'))}</span>
      <div class="cell-sub">${escHtml(c.error || t('Before: {found}', { found: _baselineFound(c.before) }))}</div></td>
    <td>${escHtml(timeAgo(c.created_at))}</td></tr>`).join('');
}

/** @param {string} id */
async function showBaseline(id) {
  const page = document.getElementById('baseline-one');
  if (!page) return;
  const again = baselinesState.open === id;
  baselinesState.open = id;
  _baselineShow(true);
  if (!again) { page.innerHTML = loadingHtml(t('Loading…')); baselinesState.all = false; }
  try {
    const [b, results, changes] = await Promise.all(['', 'results/', 'changes/'].map((part) => apiJson(`${BASELINES_API}${id}/${part}`)));
    if (baselinesState.open !== id) return;
    baselinesState.one = b;
    baselinesState.hosts = results.hosts;
    page.innerHTML = baselinePageHtml(b, changes.results);
    _baselineDrawHosts(page, b);
  } catch (e) {
    showLoadFailure(page, t('this baseline'), e, () => showBaseline(id));
  }
}

/** @param {HTMLElement} page @param {any} b */
function _baselineDrawHosts(page, b) {
  const search = /** @type {HTMLInputElement} */ (page.querySelector('#baseline-hosts-q'));
  const table = listTable(/** @type {HTMLElement} */ (page.querySelector('#baseline-hosts')), {
    columns: baselineHostColumns(b), rowKey: (h) => h.host_id, sortBy: 'state', empty: t('Nothing here. Every machine is as it should be.'),
    canPick: (h) => h.state !== 'running', picked: (n) => tn('{n} machine selected', '{n} machines selected', n),
    actions: b.enabled ? [{ key: 'fix', label: t('Fix now'), kind: 'btn-mint', run: (rows) => fixBaselineHosts(b, rows) },
      { key: 'draft', label: t('Draft a new fix'), kind: 'btn-outline', run: (rows) => openBuilderFrom('drift', [b.id, ...rows.map((h) => h.host_id)]) }] : [],
  });
  const show = () => {
    page.querySelectorAll('[data-baseline-all]').forEach((el) => el.setAttribute('aria-pressed', String(!!(/** @type {HTMLElement} */ (el).dataset.baselineAll) === baselinesState.all)));
    const q = search.value.trim().toLowerCase();
    table.show(baselinesState.hosts.filter((h) => (baselinesState.all || h.state !== 'good') && h.hostname.toLowerCase().includes(q)));
  };
  search.oninput = show;
  page.querySelectorAll('[data-baseline-all]').forEach((el) => {
    /** @type {HTMLElement} */ (el).onclick = () => { baselinesState.all = !!(/** @type {HTMLElement} */ (el).dataset.baselineAll); show(); };
  });
  show();
}

/** @param {any} b @param {any[]} rows */
async function fixBaselineHosts(b, rows) {
  const what = b.playbook ? t('{name} runs again on them, at most 25 at a time.', { name: b.playbook_name })
    : t('The agent puts back what changed, where its agent.yml allows it.');
  const totp = await totpPrompt(what, { title: tn('Fix {n} machine', 'Fix {n} machines', rows.length), confirmText: t('Fix now') });
  if (!totp) return;
  try {
    const { dispatched } = await apiJson(`${BASELINES_API}${b.id}/fix/`, { method: 'POST', body: JSON.stringify({ hosts: rows.map((h) => h.host_id), totp: totp.trim() }) });
    showToast(dispatched ? tn('{n} machine is being fixed', '{n} machines are being fixed', dispatched) : t('None of them can be fixed from here'), dispatched ? 'success' : 'info');
    showBaseline(b.id);
  } catch (e) { showToast(e.message, 'error'); }
}

/** @param {string} id */
async function _baselineCheckNow(id) {
  try {
    const { dispatched } = await apiJson(`${BASELINES_API}${id}/run/`, { method: 'POST' });
    showToast(dispatched ? tn('Checking {n} machine', 'Checking {n} machines', dispatched)
      : t('Nothing to check: they are being checked already, or need agent 2027.1'), dispatched ? 'success' : 'info');
  } catch (e) { showToast(e.message, 'error'); }
}

/** One that is on its page, or in the list. @param {string} id @returns {any} */
function _baselineOf(id) { return baselinesState.open === id ? baselinesState.one : baselinesState.rows.find((b) => b.id === id); }

/** Draw again wherever it was changed from. @param {string} id */
function _baselineAgain(id) { if (baselinesState.open === id) showBaseline(id); else loadBaselines(); }

/** @param {string} id */
async function _baselineSwitch(id) {
  const b = _baselineOf(id);
  if (!b.enabled && !await confirmModal(t('Switch {name} on? It starts on {machines} within five minutes.', { name: b.name, machines: targetText(b) }), { confirmText: t('Switch on'), danger: false })) return;
  try { if (await _sendBaseline(id, { enabled: !b.enabled }, b)) _baselineAgain(id); } catch (e) { showToast(e.message, 'error'); }
}

/** @param {string} id */
async function _baselineDelete(id) {
  const b = _baselineOf(id);
  if (!await confirmModal(t('Delete {name}? Nothing changes on the machines, and its playbook stays.', { name: b.name }), { confirmText: t('Delete') })) return;
  try { await apiJson(`${BASELINES_API}${id}/`, { method: 'DELETE' }); closeBaseline(); } catch (e) { showToast(e.message, 'error'); }
}

/** Save, asking for a code when the server wants one. @param {string} id "" for a new one
 *  @param {any} body @param {{name: string}} b @returns {Promise<any>} the saved baseline, or null when no code was given */
async function _sendBaseline(id, body, b) {
  const send = (/** @type {any} */ more) => apiJson(id ? `${BASELINES_API}${id}/` : BASELINES_API, { method: id ? 'PATCH' : 'POST', body: JSON.stringify({ ...body, ...more }) });
  try {
    return await send({});
  } catch (e) {
    if (!e.body?.needs_totp) throw e;
  }
  const totp = await totpPrompt(t('{name} will change machines by itself.', { name: b.name }), { title: t('Save baseline'), confirmText: t('Save') });
  return totp ? send({ totp: totp.trim() }) : null;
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
  const systems = Object.entries(BASELINE_OS).map(([v, name]) => `<option value="${escAttr(v)}"${v === rule.os ? ' selected' : ''}>${escHtml(name)}</option>`).join('');
  return `<div class="facts-card" data-rule="${escAttr(rule.kind)}">
    <div class="view-head"><b>${escHtml(BASELINE_KINDS[rule.kind].name)}</b>
      <span class="baseline-actions"><select class="form-control" data-rule-os aria-label="${escAttr(t('System'))}">${systems}</select>
        <button class="btn btn-sm btn-ghost" type="button" data-rule-remove>${escHtml(t('Remove'))}</button></span></div>
    <div class="baseline-fields">${baselineRuleFieldsHtml(rule)}</div></div>`;
}

/** @param {Element} card @returns {any} */
function baselineReadRule(card) {
  const kind = String(/** @type {HTMLElement} */ (card).dataset.rule);
  /** @type {Record<string, any>} */
  const params = {};
  BASELINE_KINDS[kind].fields.forEach(([key]) => {
    const { value } = /** @type {HTMLInputElement} */ (card.querySelector(`[data-param="${key}"]`));
    if (value !== '') params[key] = ['present', 'enabled'].includes(key) ? value === 'true' : value;
  });
  if (kind === 'registry_value') params.data = params.data || '';
  return { kind, os: /** @type {HTMLSelectElement} */ (card.querySelector('[data-rule-os]')).value, params };
}

/** @param {any} v @returns {string} what a check still needs, or "" */
function baselineRulesMissing(v) {
  for (const rule of v.rules) {
    const empty = BASELINE_KINDS[rule.kind].fields.find(([key, , opts = {}]) => opts.required && !String(rule.params[key] ?? '').trim());
    if (empty) return t('{check}: fill in “{field}”.', { check: BASELINE_KINDS[rule.kind].name, field: empty[1] });
  }
  return v.playbook || v.rules.length ? '' : t('Choose a playbook in the step before, or add a check here.');
}

/** @param {any} v @param {string} [about] what checks are for, here @returns {string} */
function baselineChecksHtml(v, about = t('A check notices when a machine is no longer as it should be. Without one, the playbook runs once on each machine and that is it.')) {
  return `<p class="field-help">${escHtml(about)}</p>
    <div class="tag-choices">${Object.entries(BASELINE_KINDS).map(([kind, k]) => `<button class="tag-choice" type="button" data-rule-add="${kind}">+ ${escHtml(k.name)}</button>`).join('')}</div>
    <div class="card-stack">${v.rules.map(baselineRuleHtml).join('')}</div>`;
}

/** Keeps v.rules up to date while the cards are being filled in. @param {HTMLElement} root @param {any} v @param {() => void} redraw */
function baselineChecksReady(root, v, redraw) {
  const read = () => { v.rules = [...root.querySelectorAll('[data-rule]')].map(baselineReadRule); };
  root.querySelectorAll('[data-rule]').forEach((card) => {
    card.addEventListener('input', read);
    card.addEventListener('change', read);
  });
  root.querySelectorAll('[data-rule-add]').forEach((el) => {
    /** @type {HTMLElement} */ (el).onclick = () => {
      const kind = String(/** @type {HTMLElement} */ (el).dataset.ruleAdd);
      v.rules.push({ kind, os: kind === 'registry_value' ? 'windows' : kind === 'sysctl' ? 'linux' : 'any', params: {} });
      redraw();
    };
  });
  root.querySelectorAll('[data-rule-remove]').forEach((el, i) => {
    /** @type {HTMLElement} */ (el).onclick = () => { v.rules.splice(i, 1); redraw(); };
  });
}

/** When the checks run and what a drifted machine gets. The builder asks the same.
 *  @param {any} v {time, cron_dow, mode, playbook, max_tries} @returns {string} */
function baselineDriftFields(v) {
  const days = BASELINE_DAYS.some((d) => d[0] === v.cron_dow) ? BASELINE_DAYS : [...BASELINE_DAYS, [v.cron_dow, v.cron_dow]];
  return `<div class="field-row">${v.time === undefined ? ''
    : stepField(t('Check at'), `<input class="form-control" type="time" name="time" required value="${escAttr(v.time)}">`)}
      ${stepField(t('On'), `<select class="form-control" name="cron_dow">${optionsHtml(days, v.cron_dow)}</select>`)}</div>
    <span class="form-label">${escHtml(t('When a machine drifts'))}</span>
    ${choiceTiles('mode', v.mode, [
      { value: 'enforce', title: t('Fix it'), text: v.playbook ? t('The playbook runs again by itself.') : t('The agent puts back what changed.') },
      { value: 'audit', title: t('Only tell me'), text: t('You get an alert. Nothing is changed.') }])}
    ${v.mode === 'enforce' && v.playbook ? stepField(t('Give up after'), `<select class="form-control" name="max_tries">${optionsHtml([1, 3, 5].map((n) => [n, tn('{n} try', '{n} tries', n)]), v.max_tries)}</select>`,
      t('Then you get an alert. Vigil never fixes more than 25 machines at once, and leaves the ones in maintenance alone.')) : ''}
    ${v.mode === 'enforce' && !v.playbook ? `<p class="field-help">${escHtml(t('A machine only lets the agent do this with {setting} in its agent.yml.', { setting: 'allow_baseline_enforce: true' }))}</p>` : ''}`;
}

/** @param {any} v @returns {string} */
function _baselineDriftHtml(v) {
  const when = v.rules.length ? baselineDriftFields(v) : '';
  return `${stepField(t('Name'), `<input class="form-control" name="name" maxlength="120" value="${escAttr(v.name)}" autocomplete="off">`, t('Say what is true when it is in place, such as “Web servers are hardened”.'))}
    ${when}
    ${stepField(t('What it is for'), `<input class="form-control" name="description" value="${escAttr(v.description)}" autocomplete="off">`)}
    <label class="form-group" data-site hidden><span class="form-label">${escHtml(t('Site'))}</span><select class="form-control" data-site-pick></select></label>
    <p class="page-note">${escHtml(baselineSentence(v))}</p>`;
}

/** The whole baseline in one or two sentences. @param {any} v @returns {string} */
function baselineSentence(v) {
  const first = v.playbook ? t('Vigil runs {playbook} once on each of these: {machines}. New machines get it too.', { playbook: v.playbook_name, machines: targetText(v) })
    : t('Vigil checks these: {machines}.', { machines: targetText(v) });
  return v.rules.length ? `${first} ${_baselineDriftText(v)}` : first;
}

/** The steps of a baseline without a playbook: what to check comes first.
 *  @param {any} from @param {{old: any, playbooks: any[]}} more @returns {any[]} */
function _ruleSteps(from, more) {
  const [machines, , checks, finish] = _baselineSteps(from, more);
  return [
    { ...checks, name: t('What to check'), html: (v) => baselineChecksHtml(v, t('Choose what must be true. Vigil looks at it on each machine and tells you where it is not.')),
      check: (v) => (v.rules.length ? baselineRulesMissing(v) : t('Choose what to check.')) },
    machines,
    { ...finish, html: (v) => {
      v.name ||= baselineRuleText(v.rules[0]).slice(0, 120);
      return finish.html(v);
    } },
  ];
}

/** @param {any} from @param {{old: any, playbooks: any[]}} more @returns {any[]} */
function _baselineSteps(from, { old, playbooks }) {
  return [
    { name: t('Machines'), html: (v) => targetHtml(v, from), ready: (root, v, redraw) => targetReady(root, v, from, redraw), check: targetMissing },
    { name: t('Playbook'),
      html: (v) => `${stepField(t('What should each machine have had?'), `<button class="form-control pick-control" type="button" data-playbook-pick>${escHtml(v.playbook_name || t('Choose a playbook'))}</button>`,
        t('Vigil runs it once on each machine. Leave it empty to only check them.'))}
        ${v.playbook ? `<button class="btn btn-ghost btn-sm" type="button" data-playbook-none>${escHtml(t('Use no playbook'))}</button>` : ''}`,
      ready: (root, v, redraw) => {
        const set = (/** @type {any} */ p) => { v.playbook = p && p.id; v.playbook_name = p ? p.name : ''; if (p && !v.name) v.name = p.name; redraw(); };
        /** @type {HTMLElement} */ (root.querySelector('[data-playbook-pick]')).onclick = () => openPicker({ type: 'playbook', title: t('Choose a playbook'), allowAdd: false,
          items: playbooks.map((p) => ({ key: p.id, name: p.name, meta: tn('{n} step', '{n} steps', p.steps.length) })), onSelect: (item) => set(playbooks.find((p) => p.id === item.key)) });
        /** @type {HTMLElement|null} */ (root.querySelector('[data-playbook-none]'))?.addEventListener('click', () => set(null));
      } },
    { name: t('Checks'), html: baselineChecksHtml, ready: baselineChecksReady, check: baselineRulesMissing },
    { name: t('Finish'), html: _baselineDriftHtml,
      ready: (root, v, redraw) => {
        root.querySelectorAll('[name=mode]').forEach((el) => { /** @type {HTMLElement} */ (el).onchange = redraw; });
        const field = /** @type {HTMLElement} */ (root.querySelector('[data-site]'));
        const select = /** @type {HTMLSelectElement} */ (field.querySelector('select'));
        sitePickFill(select, field, v.site_id === undefined ? (old ? old.site_id : null) : v.site_id, { editing: !!old });
        select.onchange = () => { v.site_id = sitePickValue(select, field); };
      },
      check: (v) => (String(v.name).trim() ? '' : t('Give it a name.')) },
  ];
}

/** What the editor starts with. @param {any} [old] @param {any} [start] @returns {any} */
function baselineValues(old, start) {
  const b = old || { name: '', description: '', target: 'all', target_site: null, target_tags: [], target_hosts: [], playbook: null, playbook_name: '',
    mode: 'enforce', max_tries: 3, cron_minute: '0', cron_hour: '2', cron_dow: '*', rules: [], ...start };
  const v = { ...b, rules: b.rules.map((r) => ({ kind: r.kind, os: r.os, params: { ...r.params } })), site_id: undefined };
  // A schedule typed in through the API keeps its hours as they are.
  if (/^\d{1,2}$/.test(b.cron_hour) && /^\d{1,2}$/.test(b.cron_minute)) v.time = `${b.cron_hour.padStart(2, '0')}:${b.cron_minute.padStart(2, '0')}`;
  return v;
}

/** @param {any} v @returns {any} what the server is sent */
function baselineBody(v) {
  const body = { name: v.name.trim(), description: v.description, target: v.target, target_site: v.target_site, target_tags: v.target_tags,
    target_hosts: v.target_hosts, playbook: v.playbook || null, rules: v.rules, cron_dow: v.cron_dow, max_tries: Number(v.max_tries),
    // Without a check nothing can drift, so there is nothing to fix by itself.
    mode: v.rules.length ? v.mode : 'audit' };
  if (v.time) [body.cron_hour, body.cron_minute] = v.time.split(':').map((/** @type {string} */ n) => String(Number(n)));
  if (v.site_id !== undefined) body.site_id = v.site_id;
  return body;
}

/** @param {string} [id] none for a new one @param {any} [start] what a new one begins with
 *  @param {(saved: any) => void} [ruleSaved] given when it is edited as a rule of your own (vigil-compliance.js) */
async function editBaseline(id, start, ruleSaved) {
  let from, playbooks, old;
  try {
    [from, playbooks, old] = await Promise.all([loadTargets(), apiJson('/api/v1/playbooks/'), id ? apiJson(`${BASELINES_API}${id}/`) : null]);
  } catch (e) { showToast(e.message, 'error'); return; }
  // One with a playbook keeps the step that shows it.
  const asRule = ruleSaved && !old?.playbook;
  openSteps('baseline-steps', { title: old ? t('Edit {name}', { name: old.name }) : asRule ? t('New rule') : t('New baseline'),
    steps: (asRule ? _ruleSteps : _baselineSteps)(from, { old, playbooks }),
    values: baselineValues(old, start), finish: old ? t('Save') : asRule ? t('Make the rule') : t('Switch it on'),
    save: async (v) => {
      const saved = await _sendBaseline(old ? old.id : '', baselineBody(v), v);
      if (!saved) return false;
      showToast(asRule ? t('Rule saved') : t('Baseline saved'), 'success');
      (ruleSaved || (() => showBaseline(saved.id)))(saved);
      return true;
    } });
}

/* ── Wiring ──────────────────────────────────────────────────────────── */

delegateClick('[data-baseline-open]', (el) => showBaseline(String(el.dataset.baselineOpen)));
delegateClick('[data-baseline-go]', (el) => { openBaselines(); showBaseline(String(el.dataset.baselineGo)); });
delegateClick('[data-baseline-back]', closeBaseline);
delegateClick('[data-baseline-edit]', (el) => editBaseline(String(el.dataset.baselineEdit)));
delegateClick('[data-baseline-check]', (el) => _baselineCheckNow(String(el.dataset.baselineCheck)));
delegateClick('[data-baseline-switch]', (el) => _baselineSwitch(String(el.dataset.baselineSwitch)));
delegateClick('[data-baseline-delete]', (el) => _baselineDelete(String(el.dataset.baselineDelete)));
document.getElementById('baselines-q')?.addEventListener('input', drawBaselines);
document.querySelector('.sub-tab[data-subtab="base-panel"]')?.addEventListener('click', loadBaselines);

/** Deployments, on its Baselines tab. */
function openBaselines() {
  navigateTo('playbooks');
  /** @type {HTMLElement|null} */ (document.querySelector('.sub-tab[data-subtab="base-panel"]'))?.click();
}

const _origNavForBaselines = navigateTo;
window.navigateTo = function (pageName) {
  // The old page's name still works, as a link or a pinned sidebar entry.
  if (pageName === 'baselines') { openBaselines(); return; }
  _origNavForBaselines(pageName);
  if (pageName === 'playbooks') {
    _baselineShow(false);
    if (document.getElementById('base-panel')?.classList.contains('active')) loadBaselines();
  }
};
