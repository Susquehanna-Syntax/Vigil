// @ts-check
// vigil-backups.js
// Owns: the Backups page (one list of every backup, one page for each, and the storage
//   places), and the dialog that makes one, which the stack editor opens too.
// HTML: templates/pages/_backups.html
// Depends on: vigil-utils.js, vigil-steps.js, vigil-pickers.js (openPicker), vigil-nav.js
//   (navigateTo, wrapped below), vigil-local-admin.js (smallDialog), vigil-backup-jobs.js
//   (backups another tool makes).
// API: /api/v1/backups/plans/, /files/, /stores/, /jobs/. Every change to a plan or a
//   place takes a code: it sends data away, on a schedule.

const BACKUPS_API = '/api/v1/backups/';
const BACKUP_STATES = { ok: t('OK'), waiting: t('Waiting for the first one'), late: t('Late'),
  failed: t('Failed'), running: t('Running'), off: t('Off') };
const BACKUP_CHIPS = { ok: 'ok', late: 'bad', failed: 'bad', running: 'warn' };
const BACKUP_ORDER = ['failed', 'late', 'running', 'waiting', 'ok', 'off'];

/** @type {{plans: any[], jobs: any[], stores: any[], vigilStorage: boolean, canManage: boolean}} */
const backupData = { plans: [], jobs: [], stores: [], vigilStorage: false, canManage: false };

/* ── Reading ─────────────────────────────────────────────────────────── */
async function loadBackups() {
  const list = document.getElementById('backups-list');
  if (!list) return;
  try {
    const [plans, jobs] = await Promise.all([apiJson(`${BACKUPS_API}plans/`), apiJson(`${BACKUPS_API}jobs/`), loadBackupStores()]);
    backupData.plans = plans.plans;
    backupData.jobs = jobs;
  } catch (e) {
    showLoadFailure(list, t('backups'), e, () => loadBackups());
    return;
  }
  drawBackups();
  _el('backup-stores').innerHTML = backupStoresHtml(backupData);
  _el('backup-store-add').hidden = !backupData.canManage;
}

async function loadBackupStores() {
  const got = await apiJson(`${BACKUPS_API}stores/`);
  Object.assign(backupData, { stores: got.stores, vigilStorage: got.vigil_storage, canManage: got.can_manage });
}

/** @returns {HTMLElement} */
function _el(id) { return /** @type {HTMLElement} */ (document.getElementById(id)); }

/** Plans and watched jobs as rows of one list, the ones that need someone first. */
function backupRows({ plans, jobs }) {
  return [
    ...plans.map((p) => ({ kind: 'plan', id: p.id, name: p.name, by: t('Made by Vigil'), host: p.hostname,
      what: planSource(p), where: storeName(p), when: cronText(p.cron), state: p.state, good: p.last_good_at })),
    ...jobs.map((j) => ({ kind: 'job', id: j.id, name: j.name, by: t('Made by {tool}', { tool: BACKUP_KINDS[j.kind] || j.kind }),
      host: j.hostname, what: j.covers, where: j.goes_to, when: everyText(j.expected_interval_minutes), state: j.state, good: j.last_success_at })),
  ].sort((a, b) => BACKUP_ORDER.indexOf(a.state) - BACKUP_ORDER.indexOf(b.state) || a.name.localeCompare(b.name));
}

function drawBackups() {
  const rows = backupRows(backupData);
  const need = rows.filter((r) => ['failed', 'late'].includes(r.state)).length;
  _el('backups-sum').textContent = !rows.length ? t('Copies of your files and Docker volumes, and a warning when one is missing.')
    : need ? tn('{n} backup needs attention.', '{n} backups need attention.', need) : t('Every backup is fine.');
  const q = /** @type {HTMLInputElement} */ (_el('backups-filter')).value.trim().toLowerCase();
  const found = rows.filter((r) => !q || [r.name, r.host, r.what, r.where, r.by].join(' ').toLowerCase().includes(q));
  _el('backups-list').innerHTML = backupListHtml(found, rows.length);
}

/** @returns {string} table rows */
function backupListHtml(rows, all) {
  if (!rows.length) {
    return `<tr><td colspan="7" class="muted">${escHtml(all ? t('Nothing matches.') : t('No backups yet. New backup sets up the first one.'))}</td></tr>`;
  }
  const missing = `<span class="muted">${escHtml(t('Not filled in'))}</span>`;
  return rows.map((r) => `<tr>
    <td><button class="name-link" type="button" data-backup-open="${escAttr(`${r.kind}:${r.id}`)}">${escHtml(r.name)}</button><div class="cell-sub">${escHtml(r.by)}</div></td>
    <td>${escHtml(r.host)}</td>
    <td class="wrap-any">${r.what ? escHtml(r.what) : missing}</td>
    <td class="wrap-any">${r.where ? escHtml(r.where) : missing}</td>
    <td>${escHtml(r.when)}</td>
    <td>${backupChip(r.state)}</td>
    <td>${escHtml(r.good ? timeAgo(r.good) : t('Never'))}</td></tr>`).join('');
}

function backupChip(state) {
  return `<span class="state-chip ${BACKUP_CHIPS[state] || ''}">${escHtml(BACKUP_STATES[state] || state)}</span>`;
}

function planSource(p) {
  if (!p.stack) return p.folders.join(', ');
  return p.volumes.length ? t('Docker volumes {volumes} of {stack}', { volumes: p.volumes.join(', '), stack: p.stack_name })
    : t('All Docker volumes of {stack}', { stack: p.stack_name });
}

function storeName(p) { return p.store ? p.store_name : t("Vigil's own backup storage"); }

/* ── When ────────────────────────────────────────────────────────────── */
const WEEKDAYS = [t('Sunday'), t('Monday'), t('Tuesday'), t('Wednesday'), t('Thursday'), t('Friday'), t('Saturday')];

/** What the form's choices are called in cron, and back. "own" is a schedule typed by hand. */
function cronFrom({ every, time, weekday, cron }) {
  const [hour, minute] = String(time || '03:00').split(':').map(Number);
  if (every === 'own') return String(cron || '').trim();
  if (every === 'hours') return '0 */6 * * *';
  return `${minute} ${hour} * * ${every === 'week' ? Number(weekday) : '*'}`;
}

function cronParts(cron) {
  const day = /^(\d{1,2}) (\d{1,2}) \* \* (\*|[0-6])$/.exec(cron || '');
  if (cron === '0 */6 * * *') return { every: 'hours', time: '03:00', weekday: '0', cron };
  if (!day) return { every: 'own', time: '03:00', weekday: '0', cron };
  return { every: day[3] === '*' ? 'day' : 'week', time: `${day[2].padStart(2, '0')}:${day[1].padStart(2, '0')}`,
    weekday: day[3] === '*' ? '0' : day[3], cron };
}

function cronText(cron) {
  const p = cronParts(cron);
  if (p.every === 'hours') return t('Every 6 hours');
  if (p.every === 'day') return t('Every day at {time}', { time: p.time });
  if (p.every === 'week') return t('Every {weekday} at {time}', { weekday: WEEKDAYS[Number(p.weekday)], time: p.time });
  return t('Own schedule: {cron}', { cron });
}

function everyText(minutes) {
  if (minutes % 1440 === 0) return tn('Every day', 'Every {n} days', minutes / 1440);
  if (minutes % 60 === 0) return tn('Every hour', 'Every {n} hours', minutes / 60);
  return t('Every {n} minutes', { n: minutes });
}

/* ── New backup ──────────────────────────────────────────────────────── */
/** Ask for everything and save. @param {{plan?: any, stack?: any}} from a plan to change, or
 *  the stack to back up @param {() => void} done */
async function openBackupDialog(from, done) {
  const plan = from.plan, stack = from.stack || (plan && plan.stack && { id: plan.stack, name: plan.stack_name });
  try {
    await loadBackupStores();
  } catch (e) {
    showToast(e.message, 'error');
    return;
  }
  const v = {
    kind: stack ? 'volumes' : 'folders', fixed: !!(plan || stack), id: plan && plan.id, name: plan ? plan.name : '',
    host: plan ? { id: plan.host, name: plan.hostname } : null, folders: plan ? plan.folders.join('\n') : '',
    stack: stack || null, parts: null, volumes: plan ? plan.volumes : [], store: plan ? plan.store || 'vigil' : '',
    retention: plan ? plan.retention : 14, stop_services: !!(plan && plan.stop_services),
    now: !plan, enabled: plan ? plan.enabled : true, ...cronParts(plan ? plan.cron : '0 3 * * *'),
    ..._hookValues('pre', plan && plan.pre_hook), ..._hookValues('post', plan && plan.post_hook),
  };
  if (!v.store) v.store = backupData.vigilStorage ? 'vigil' : (backupData.stores[0] || {}).id || '';
  if (v.stack) await _loadStackParts(v);
  openSteps('backup-new', {
    title: plan ? plan.name : t('New backup'), values: v, finish: plan ? t('Save') : t('Create backup'),
    steps: [
      { name: t('What'), html: _whatHtml, ready: _whatReady, check: _whatMissing },
      { name: t('Where to'), html: _whereHtml, ready: _whereReady, skip: (x) => x.kind === 'watch',
        check: (x) => (x.store ? '' : t('Choose where the copies go.')) },
      { name: t('When'), html: _whenHtml, ready: _whenReady, skip: (x) => x.kind === 'watch', check: _whenMissing },
      { name: t('Check'), html: _checkHtml, skip: (x) => x.kind === 'watch' },
      ...(plan ? [] : watchSteps()),
    ],
    save: async (x) => {
      const saved = x.kind === 'watch' ? await saveWatchedBackup(x) : await _savePlan(x);
      if (saved) done();
      return saved;
    },
  });
}

function _hookValues(when, hook) {
  return { [`${when}_service`]: hook ? hook.service : '', [`${when}_argv`]: hook ? hook.argv.join('\n') : '' };
}

async function _loadStackParts(v) {
  try {
    v.parts = await apiJson(`/api/v1/stacks/${v.stack.id}/backups/`);
  } catch (e) {
    v.parts = { volumes: [], services: [] };
    showToast(e.message, 'error');
  }
}

function _pickButton(attr, picked, empty) {
  return `<button class="form-control pick-control" type="button" ${attr}>${escHtml(picked || empty)}</button>`;
}

function _whatHtml(v) {
  const kinds = v.fixed ? '' : choiceTiles('kind', v.kind, [
    { value: 'folders', title: t('Copy folders'), text: t('Vigil copies folders of a machine to storage you choose.') },
    { value: 'volumes', title: t('Copy Docker volumes'), text: t('Vigil copies the data of a stack to storage you choose.') },
    { value: 'watch', title: t('Watch a backup another tool makes'), text: t('Veeam, restic, a NAS. Vigil copies nothing and tells you when one fails or is missing.') },
  ]);
  if (v.kind === 'folders') {
    return `${kinds}${stepField(t('Machine'), v.id ? `<input class="form-control" value="${escAttr(v.host.name)}" disabled>`
      : _pickButton('data-pick-host', v.host && v.host.name, t('Choose a machine')))}
      ${stepField(t('Folders to copy, one per line'), `<textarea class="form-control mono" name="folders" rows="4" spellcheck="false"
        placeholder="${escAttr('/srv/shares\n/etc')}">${escHtml(v.folders)}</textarea>`, t('Full paths. Everything inside is copied too. On Windows, such as C:\\Shares.'))}`;
  }
  if (v.kind === 'volumes') {
    const names = (v.parts && v.parts.volumes) || [];
    return `${kinds}${stepField(t('Stack'), v.fixed ? `<input class="form-control" value="${escAttr(v.stack.name)}" disabled>`
      : _pickButton('data-pick-stack', v.stack && v.stack.name, t('Choose a stack')))}
      ${v.stack ? `<div class="form-group"><span class="form-label">${escHtml(t('Volumes'))}</span>
        ${names.map((name) => `<label class="form-check"><input type="checkbox" data-volume="${escAttr(name)}" ${v.volumes.includes(name) ? 'checked' : ''}> ${escHtml(name)}</label>`).join('')
          || `<p class="field-help">${escHtml(t('The compose file of this stack declares no volumes of its own.'))}</p>`}
        ${names.length ? `<p class="field-help">${escHtml(t('Tick none to copy all of them, also ones added later.'))}</p>` : ''}</div>` : ''}`;
  }
  return kinds;
}

function _whatReady(root, v, redraw) {
  root.querySelectorAll('[name=kind]').forEach((el) => { /** @type {HTMLElement} */ (el).onchange = redraw; });
  root.querySelectorAll('[data-volume]').forEach((el) => {
    /** @type {HTMLElement} */ (el).onchange = () => {
      v.volumes = [...root.querySelectorAll('[data-volume]')].filter((/** @type {any} */ box) => box.checked)
        .map((/** @type {any} */ box) => box.dataset.volume);
    };
  });
  const host = root.querySelector('[data-pick-host]'), stack = root.querySelector('[data-pick-stack]');
  if (host) {
    /** @type {HTMLElement} */ (host).onclick = () => openPicker({ type: 'machine', title: t('Choose a machine'), allowAdd: false,
      onSelect: (item) => { v.host = { id: item.key, name: item.name }; redraw(); } });
  }
  if (stack) {
    /** @type {HTMLElement} */ (stack).onclick = async () => {
      try {
        const all = await apiJson('/api/v1/stacks/');
        openPicker({ type: 'stack', title: t('Choose a stack'), allowAdd: false,
          items: stackChoices(all),
          onSelect: async (item) => { v.stack = { id: item.key, name: item.name }; v.volumes = []; await _loadStackParts(v); redraw(); } });
      } catch (e) { showToast(e.message, 'error'); }
    };
  }
}

/** What a stack is picked from: the page of stacks the server answers with. @param {{results: any[]}} page @returns {any[]} */
function stackChoices(page) { return page.results.map((s) => ({ key: s.id, name: s.name, meta: s.hostname || '' })); }

function planFolders(text) { return String(text).split('\n').map((line) => line.trim()).filter(Boolean); }

function _whatMissing(v) {
  if (v.kind === 'folders') return !v.host ? t('Choose a machine.') : planFolders(v.folders).length ? '' : t('Name at least one folder.');
  if (v.kind === 'volumes') return !v.stack ? t('Choose a stack.') : v.parts && v.parts.volumes.length ? '' : t('This stack has no volumes to copy.');
  return '';
}

function _whereHtml(v) {
  const places = [
    ...(backupData.vigilStorage || v.store === 'vigil' ? [{ value: 'vigil', title: t("Vigil's own backup storage"), text: t('Where Vigil keeps the backups of itself. Set up in Settings.') }] : []),
    ...backupData.stores.map((s) => ({ value: s.id, title: s.name, text: s.s3_bucket ? `${s.s3_bucket} · ${s.s3_url}` : t('Storage place') })),
  ];
  return `<p class="steps-lead">${escHtml(t('Files are encrypted on the machine before they leave it. The storage never sees what is in them.'))}</p>
    ${places.length ? choiceTiles('store', v.store, places) : `<p class="empty-hint">${escHtml(backupData.canManage
      ? t('There is no storage place yet. Add one to go on.') : t('There is no storage place yet. Ask a full admin to add one.'))}</p>`}
    ${backupData.canManage ? `<button class="btn btn-outline btn-sm" type="button" data-store-new>${escHtml(t('Add a storage place'))}</button>` : ''}`;
}

function _whereReady(root, v, redraw) {
  const add = root.querySelector('[data-store-new]');
  if (add) /** @type {HTMLElement} */ (add).onclick = () => editBackupStore(null, (saved) => { redraw(); v.store = saved.id; redraw(); });
}

function _whenHtml(v) {
  const options = (list, picked) => list.map(([value, text]) => `<option value="${escAttr(value)}" ${String(value) === String(picked) ? 'selected' : ''}>${escHtml(text)}</option>`).join('');
  const services = (v.parts && v.parts.services) || [];
  const hook = (when, label) => `${stepField(label, `<select class="form-control" name="${when}_service">${options([['', t('Nothing')], ...services.map((s) => [s, t('in {service}', { service: s })])], v[`${when}_service`])}</select>`)}
    ${v[`${when}_service`] ? stepField(t('Command, one argument per line'), `<textarea class="form-control mono" name="${when}_argv" rows="3" spellcheck="false">${escHtml(v[`${when}_argv`])}</textarea>`) : ''}`;
  return `<div class="steps-pair">
    ${stepField(t('How often'), `<select class="form-control" name="every">${options([['day', t('Every day')], ['week', t('Every week')], ['hours', t('Every 6 hours')], ['own', t('Own schedule')]], v.every)}</select>`)}
    ${v.every === 'week' ? stepField(t('On'), `<select class="form-control" name="weekday">${options(WEEKDAYS.map((day, i) => [i, day]), v.weekday)}</select>`) : ''}
    ${v.every === 'day' || v.every === 'week' ? stepField(t('At'), `<input class="form-control" type="time" name="time" value="${escAttr(v.time)}">`, t("In the server's time zone.")) : ''}
    ${v.every === 'own' ? stepField(t('Schedule (cron)'), `<input class="form-control mono" name="cron" value="${escAttr(v.cron)}" autocomplete="off">`, t('Minute, hour, day of month, month, weekday. Such as 0 3 * * 1-5.')) : ''}
    ${stepField(t('Good copies to keep'), `<input class="form-control" type="number" name="retention" min="1" max="3650" value="${escAttr(v.retention)}">`, t('Older ones are deleted. A failed one never counts.'))}</div>
    ${v.kind === 'volumes' ? `<label class="form-check"><input type="checkbox" name="stop_services" ${v.stop_services ? 'checked' : ''}> ${escHtml(t('Stop the stack while its files are read'))}</label>
      <p class="field-help">${escHtml(t('A database that is running can change its files halfway through a copy. Stop it, or have it write a dump first.'))}</p>
      <div class="steps-pair">${hook('pre', t('Run before'))}${hook('post', t('Run after'))}</div>` : ''}`;
}

function _whenReady(root, _v, redraw) {
  root.querySelectorAll('[name=every], [name$=_service]').forEach((el) => { /** @type {HTMLElement} */ (el).onchange = redraw; });
}

function _whenMissing(v) {
  if (v.every === 'own' && v.cron.trim().split(/\s+/).length !== 5) return t('An own schedule has five parts, such as 0 3 * * 1-5.');
  const keep = Number(v.retention);
  return Number.isInteger(keep) && keep >= 1 && keep <= 3650 ? '' : t('Keep between 1 and 3650 copies.');
}

function _checkHtml(v) {
  const what = v.kind === 'volumes' ? planSource({ stack: v.stack.id, stack_name: v.stack.name, volumes: v.volumes }) : planFolders(v.folders).join(', ');
  const place = v.store === 'vigil' ? t("Vigil's own backup storage") : (backupData.stores.find((s) => s.id === v.store) || {}).name;
  const row = (label, value) => `<dt>${escHtml(label)}</dt><dd class="wrap-any">${escHtml(value)}</dd>`;
  return `<dl class="facts">${v.host ? row(t('Machine'), v.host.name) : ''}${row(t('Copies'), what)}${row(t('To'), place)}
      ${row(t('When'), cronText(cronFrom(v)))}${row(t('Keeps'), tn('{n} good copy', '{n} good copies', Number(v.retention)))}</dl>
    ${stepField(t('Name'), `<input class="form-control" name="name" maxlength="120" autocomplete="off" value="${escAttr(v.name || (v.kind === 'volumes' ? v.stack.name : t('Folders of {machine}', { machine: v.host.name })))}">`, t('What you will see in the list and in alerts.'))}
    ${v.id ? `<label class="form-check"><input type="checkbox" name="enabled" ${v.enabled ? 'checked' : ''}> ${escHtml(t('Run on schedule'))}</label>`
      : `<label class="form-check"><input type="checkbox" name="now" ${v.now ? 'checked' : ''}> ${escHtml(t('Make the first copy right away'))}</label>`}`;
}

/** The request body from the dialog's values. */
function planBody(v) {
  const hook = (when) => (v[`${when}_service`] ? { service: v[`${when}_service`], argv: planFolders(v[`${when}_argv`] || '') } : null);
  return {
    name: String(v.name).trim(), cron: cronFrom(v), retention: Number(v.retention), store: v.store === 'vigil' ? null : v.store,
    enabled: v.enabled,
    ...(v.kind === 'volumes' ? { volumes: v.volumes, stop_services: v.stop_services, pre_hook: hook('pre'), post_hook: hook('post') }
      : { folders: planFolders(v.folders) }),
    ...(v.id ? {} : v.kind === 'volumes' ? { stack: v.stack.id } : { host: v.host.id }),
  };
}

async function _savePlan(v) {
  const saved = await backupSend(v.id ? `plans/${v.id}/` : 'plans/', v.id ? 'PATCH' : 'POST',
    t('It copies data of this machine to the storage you chose, on a schedule.'), v.id ? t('Save') : t('Create backup'), planBody(v));
  if (!saved) return false;
  showToast(t('Backup saved'), 'success');
  // A second code: each is good for one use.
  if (!v.id && v.now) await runBackup(saved, () => {});
  return true;
}

/* ── Doing things ────────────────────────────────────────────────────── */
/** Ask for a code, then send. Resolves with the answer, or null after a cancel. */
async function backupSend(path, method, reason, title, body = {}) {
  const code = await totpPrompt(reason, { title, confirmText: title });
  if (!code) return null;
  return await apiJson(BACKUPS_API + path, { method, body: JSON.stringify({ ...body, totp: code.trim() }) }) || {};
}

async function runBackup(plan, done) {
  if (!plan.can_back_up) {
    const flag = plan.stack ? 'allow_volume_backup' : 'allow_folder_backup';
    showToast(t('{machine} does not allow this yet. Set {flag}: true in its agent.yml and restart the agent.', { machine: plan.hostname, flag }), 'error');
    return;
  }
  try {
    if (!await backupSend(`plans/${plan.id}/run/`, 'POST', t('It starts at the next check-in.'), t('Back up now'))) return;
    showToast(t('Backup started'), 'success');
    done();
  } catch (e) { showToast(e.message, 'error'); }
}

async function deleteBackup(plan, done) {
  const kept = !!plan.last_good_at;
  const sure = await confirmModal(kept ? t('This also deletes the copies it made. They cannot be brought back.') : t('It has made no copies yet.'),
    { title: t('Delete {name}?', { name: plan.name }), danger: true, confirmText: t('Delete') });
  if (!sure) return;
  try {
    if (await backupSend(`plans/${plan.id}/`, 'DELETE', t('Deleting the backup and its copies.'), t('Delete'))) done();
  } catch (e) {
    showToast(e.message, 'error');
    if (kept) await _forgetBackup(plan, done);
  }
}

/** The storage may be gone for good. Then only the plan itself can go. */
async function _forgetBackup(plan, done) {
  const sure = await confirmModal(
    t('If the storage is gone for good, this can be deleted without its files. Files that are still there can never be opened again.'),
    { title: t('Delete it without the files?'), danger: true, confirmText: t('Delete without the files') });
  if (!sure) return;
  try {
    if (await backupSend(`plans/${plan.id}/`, 'DELETE', t('Deleting the backup, not its files.'), t('Delete'), { keep_files: true })) done();
  } catch (e) { showToast(e.message, 'error'); }
}

async function restoreBackup(plan, backup, done) {
  const typed = await promptModal(plan.stack
    ? t('Leave this as it is to restore to a new volume, beside the one in use. To replace what is in the volume now, type the name of the stack: {name}. The stack is stopped for that.', { name: plan.stack_name })
    : t('Vigil puts the files in a new folder and leaves the old one alone. Leave this as it is for a folder beside it, or type the full path of another new folder.'),
  { value: plan.stack ? t('new volume') : t('new folder'), confirmText: t('Restore') });
  if (!typed) return;
  let body = {}, reason = plan.stack ? t('This makes a new volume on the machine.') : t('This makes a new folder on the machine.');
  if (!plan.stack && typed !== t('new folder')) body = { target: typed.trim() };
  if (plan.stack && typed !== t('new volume')) {
    if (typed !== plan.stack_name) {
      showToast(t('That is not the name of the stack. Nothing was restored.'), 'error');
      return;
    }
    body = { in_place: true, confirm_name: typed };
    reason = t('This replaces what is in the volume now.');
  }
  try {
    if (!await backupSend(`files/${backup}/restore/`, 'POST', reason, t('Restore'), body)) return;
    showToast(t('Restore started'), 'success');
    done();
  } catch (e) { showToast(e.message, 'error'); }
}

async function downloadBackup(backup) {
  try {
    const answer = await backupSend(`files/${backup}/download/`, 'POST',
      t('The file is decrypted: whoever has it can read everything in it.'), t('Download'));
    if (answer) window.location.assign(answer.url);
  } catch (e) { showToast(e.message, 'error'); }
}

/* ── One backup ──────────────────────────────────────────────────────── */
/** @type {{kind: string, id: string}|null} */
let _openBackup = null;

function showBackupList() {
  _openBackup = null;
  _el('backups-one').hidden = true;
  _el('backups-all').hidden = false;
}

async function openBackup(kind, id) {
  _openBackup = { kind, id };
  const root = _el('backups-one');
  _el('backups-all').hidden = true;
  root.hidden = false;
  if (kind === 'job') {
    const job = backupData.jobs.find((j) => j.id === id);
    if (!job) { showBackupList(); return; }
    root.innerHTML = watchedBackupHtml(job);
    wireWatchedBackup(root, job, async (gone) => { await loadBackups(); if (gone) showBackupList(); else openBackup(kind, id); });
  } else {
    root.innerHTML = loadingHtml();
    let got;
    try {
      got = await apiJson(`${BACKUPS_API}plans/${id}/files/`);
    } catch (e) {
      showLoadFailure(root, t('this backup'), e, () => openBackup(kind, id));
      return;
    }
    if (!_openBackup || _openBackup.id !== id) return;
    root.innerHTML = backupPageHtml(got);
    const again = async () => { await loadBackups(); await openBackup(kind, id); };
    wireBackupFiles(root, got.plan, again);
    const on = (name, run) => { /** @type {HTMLElement} */ (root.querySelector(`[data-plan-${name}]`)).onclick = run; };
    on('run', () => runBackup(got.plan, again));
    on('edit', () => openBackupDialog({ plan: got.plan }, again));
    on('delete', () => deleteBackup(got.plan, async () => { await loadBackups(); showBackupList(); }));
  }
  /** @type {HTMLElement} */ (root.querySelector('[data-backups-back]')).onclick = showBackupList;
}

/** The top of one backup's page. @returns {string} */
function backupHeadHtml(name, sub, buttons) {
  return `<button class="name-link back-link" type="button" data-backups-back>${escHtml(t('All backups'))}</button>
    <div class="page-header"><div><div class="page-title">${escHtml(name)}<span>.</span></div><div class="page-sub">${escHtml(sub)}</div></div>
      <div class="right">${buttons}</div></div>`;
}

function backupPageHtml({ plan: p, backups, restores, can_restore: canRestore }) {
  const row = (label, value) => `<dt>${escHtml(label)}</dt><dd class="wrap-any">${value}</dd>`;
  const flags = [p.can_back_up ? '' : p.stack ? 'allow_volume_backup: true' : 'allow_folder_backup: true',
    canRestore ? '' : p.stack ? 'allow_volume_restore: true' : 'allow_folder_restore: true'].filter(Boolean).join(', ');
  return `${backupHeadHtml(p.name, t('{what} on {machine}', { what: planSource(p), machine: p.hostname }), `
      <button class="btn btn-accent btn-sm" type="button" data-plan-run>${escHtml(t('Back up now'))}</button>
      <button class="btn btn-outline btn-sm" type="button" data-plan-edit>${escHtml(t('Edit'))}</button>
      <button class="btn btn-danger btn-sm" type="button" data-plan-delete>${escHtml(t('Delete'))}</button>`)}
    ${flags ? `<p class="page-note">${escHtml(t("{machine} does not allow all of it yet. Its agent.yml needs: {flags}. Restart the agent afterwards.", { machine: p.hostname, flags }))}</p>` : ''}
    <section class="card facts-card"><dl class="facts">${row(t('Now'), backupChip(p.state))}${row(t('Copies'), escHtml(planSource(p)))}
      ${row(t('To'), escHtml(storeName(p)))}${row(t('When'), escHtml(cronText(p.cron)))}
      ${row(t('Keeps'), escHtml(tn('{n} good copy', '{n} good copies', p.retention)))}
      ${row(t('Last good copy'), escHtml(p.last_good_at ? timeAgo(p.last_good_at) : t('Never')))}</dl></section>
    ${backupFilesHtml(backups, restores, canRestore)}`;
}

function _fileState(row) {
  const [text, chip] = { pending: [t('Waiting for the machine'), ''], running: [t('Running'), 'warn'], success: [t('Done'), 'ok'],
    failed: [t('Failed'), 'bad'], pruned: [t('Deleted'), ''] }[row.state] || [row.state, ''];
  return `<span class="state-chip ${chip}">${escHtml(text)}</span>
    ${row.error ? `<div class="cell-sub wrap-any">${escHtml(row.error)}</div>` : ''}${row.warning ? `<div class="cell-sub wrap-any">${escHtml(row.warning)}</div>` : ''}`;
}

function _when(value) { return value ? new Date(value).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—'; }

/** The copies and restores of a plan, or of all plans of a stack. @returns {string} */
function backupFilesHtml(backups, restores, canRestore) {
  const table = (heads, rows, empty) => (rows.length ? `<div class="table-wrap"><table class="hunt-table table-roomy"><thead><tr>${
    heads.map((h) => `<th>${escHtml(h)}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>` : `<p class="empty-hint">${escHtml(empty)}</p>`);
  return `<h2 class="section-title">${escHtml(t('Copies'))}</h2>${table([t('What'), t('State'), t('Started'), t('Size'), ''],
    backups.map((b) => `<tr><td class="wrap-any">${escHtml(b.volume)}</td><td>${_fileState(b)}</td><td>${escHtml(_when(b.created_at))}</td>
      <td>${b.size ? escHtml(formatBytes(b.size)) : '—'}</td><td class="row-actions">${b.state !== 'success' ? '' : `
        ${canRestore ? `<button class="btn btn-outline btn-xs" type="button" data-file-restore="${escAttr(b.id)}">${escHtml(t('Restore'))}</button>` : ''}
        <button class="btn btn-ghost btn-xs" type="button" data-file-download="${escAttr(b.id)}">${escHtml(t('Download'))}</button>`}</td></tr>`),
    t('No copies yet.'))}
    ${restores.length ? `<h2 class="section-title">${escHtml(t('Restores'))}</h2>${table([t('What'), t('State'), t('Started'), t('Went to'), t('By')],
      restores.map((r) => `<tr><td class="wrap-any">${escHtml(r.volume)}</td><td>${_fileState(r)}</td><td>${escHtml(_when(r.created_at))}</td>
        <td class="wrap-any">${escHtml(r.in_place ? t('In place') : r.target || '—')}</td><td>${escHtml(r.requested_by)}</td></tr>`), '')}` : ''}`;
}

function wireBackupFiles(root, plan, done) {
  root.querySelectorAll('[data-file-restore]').forEach((el) => {
    /** @type {HTMLElement} */ (el).onclick = () => restoreBackup(plan, /** @type {HTMLElement} */ (el).dataset.fileRestore, done);
  });
  root.querySelectorAll('[data-file-download]').forEach((el) => {
    /** @type {HTMLElement} */ (el).onclick = () => downloadBackup(/** @type {HTMLElement} */ (el).dataset.fileDownload);
  });
}

/* ── Storage places ──────────────────────────────────────────────────── */
/** @returns {string} table rows */
function backupStoresHtml({ stores, vigilStorage, canManage }) {
  const own = `<tr><td>${escHtml(t("Vigil's own backup storage"))}<div class="cell-sub">${escHtml(t('Set up in Settings, Retention & Limits.'))}</div></td>
    <td>${escHtml(vigilStorage ? t('Ready') : t('Not set up'))}</td><td></td></tr>`;
  return own + stores.map((s) => `<tr>
    <td>${canManage ? `<button class="name-link" type="button" data-store="${escAttr(s.id)}">${escHtml(s.name)}</button>` : escHtml(s.name)}</td>
    <td class="wrap-any">${escHtml(s.s3_bucket ? t('{bucket} at {address}', { bucket: s.s3_bucket, address: s.s3_url }) : '')}</td>
    <td>${escHtml(s.plans === undefined ? '' : tn('{n} backup', '{n} backups', s.plans))}</td></tr>`).join('');
}

/** @param {any} store null for a new one @param {(saved: any) => void} done */
function editBackupStore(store, done) {
  const s = store || { name: '', s3_url: '', s3_bucket: '', s3_region: '', s3_access_key: '', shared: true };
  const input = (name, label, hint, more = '') => stepField(label, `<input class="form-control" name="${name}" value="${escAttr(s[name] || '')}" autocomplete="off" spellcheck="false" ${more}>`, hint);
  const m = smallDialog('backup-store', store ? store.name : t('New storage place'), `<form>
    ${input('name', t('Name'), t('What people see when they choose where a backup goes.'), 'required maxlength="80"')}
    ${input('s3_url', t('Address'), t('Any S3-compatible storage: Amazon S3, Backblaze B2, Wasabi, MinIO. Such as https://s3.example.com.'), 'required')}
    ${input('s3_bucket', t('Bucket'), t('It must exist already.'), 'required')}
    ${input('s3_region', t('Region'), t('Leave empty if your storage has none.'))}
    ${input('s3_access_key', t('Access key'))}
    ${stepField(t('Secret key'), '<input class="form-control" type="password" name="s3_secret" autocomplete="new-password">',
      s.s3_secret_set ? t('Leave empty to keep the stored one.') : t('Stored encrypted. It is never shown again and never sent to a machine.'))}
    <label class="form-check"><input type="checkbox" name="shared" ${s.shared ? 'checked' : ''}> ${escHtml(t('Admins of every site can choose it'))}</label>
    <div class="steps-error" role="alert" hidden></div>
    <div class="confirm-actions">
      ${store ? `<button class="btn btn-danger btn-sm" type="button" data-store-delete>${escHtml(t('Delete'))}</button>` : ''}
      <button class="btn btn-mint btn-sm" type="submit">${escHtml(t('Save'))}</button></div></form>`);
  const form = /** @type {HTMLFormElement} */ (m.modal.querySelector('form'));
  const send = async (method, body, title) => {
    try {
      const saved = await backupSend(store ? `stores/${store.id}/` : 'stores/', method, t('Backups of any machine can be sent to a storage place.'), title, body);
      if (!saved) return;
      await loadBackupStores();
      m.close();
      done(saved);
    } catch (e) {
      const box = /** @type {HTMLElement} */ (form.querySelector('.steps-error'));
      box.textContent = e.message;
      box.hidden = false;
    }
  };
  form.onsubmit = (event) => {
    event.preventDefault();
    /** @type {Record<string, any>} */
    const body = Object.fromEntries(new FormData(form));
    body.shared = 'shared' in body;
    if (!body.s3_secret) delete body.s3_secret;      // left out, the stored one stays
    send(store ? 'PATCH' : 'POST', body, t('Save'));
  };
  const gone = form.querySelector('[data-store-delete]');
  if (gone) /** @type {HTMLElement} */ (gone).onclick = () => send('DELETE', {}, t('Delete'));
  m.open();
}

/* ── Wiring ──────────────────────────────────────────────────────────── */
function newBackup() { openBackupDialog({}, () => loadBackups()); }
function newBackupStore() { editBackupStore(null, () => loadBackups()); }
delegateClick('[data-backup-open]', (el) => { const [kind, id] = el.dataset.backupOpen.split(':'); openBackup(kind, id); });
delegateClick('[data-store]', (el) => editBackupStore(backupData.stores.find((s) => s.id === el.dataset.store), () => loadBackups()));
document.addEventListener('input', (ev) => {
  if (/** @type {HTMLElement} */ (ev.target).id === 'backups-filter') drawBackups();
});

const _origNavForBackups = navigateTo;
window.navigateTo = function (pageName) {
  _origNavForBackups(pageName);
  if (pageName === 'backups') { showBackupList(); loadBackups(); }
};
