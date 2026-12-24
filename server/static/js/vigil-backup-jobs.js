// @ts-check
// vigil-backup-jobs.js
// Owns: backups another tool makes, which report each run to a URL: the steps that add
//   one, its page, and the command shown once.
// Depends on: vigil-utils.js, vigil-steps.js (stepField), vigil-local-admin.js (smallDialog),
//   vigil-backups.js (backupHeadHtml, backupChip, everyText, at call time).
// API: /api/v1/backups/jobs/ , .../<id>/ , .../<id>/rotate/ ; tools POST to
//   /api/v1/backups/<id>/report

const BACKUP_JOBS_API = '/api/v1/backups/jobs/';
const BACKUP_KINDS = {
  veeam: 'Veeam', restic: 'restic', borg: 'Borg', synology: 'Synology',  // i18n-ignore: product names
  windows_server_backup: 'Windows Server Backup',  // i18n-ignore
  custom: t('Another tool'),
};
const _EVERY = [[60, t('Every hour')], [360, t('Every 6 hours')], [1440, t('Every day')], [10080, t('Every week')], [43200, t('Every 30 days')]];
const _GRACE = [[15, t('15 minutes')], [60, t('An hour')], [240, t('4 hours')], [1440, t('A day')]];

function _choices(options, picked) {
  const all = options.some(([value]) => value === picked) ? options : [...options, [picked, t('{n} minutes', { n: picked })]];
  return all.map(([value, text]) => `<option value="${escAttr(value)}" ${value === picked ? 'selected' : ''}>${escHtml(text)}</option>`).join('');
}

/** The fields of a watched backup, for a new one and for changes. @returns {string} */
function watchFieldsHtml(j) {
  const input = (name, label, hint, more = '') => stepField(label, `<input class="form-control" name="${name}" value="${escAttr(j[name] || '')}" autocomplete="off" maxlength="200" ${more}>`, hint);
  return `${stepField(t('Which tool makes it'), `<select class="form-control" name="tool">${_choices(Object.entries(BACKUP_KINDS), j.tool || 'custom')}</select>`)}
    ${input('covers', t('What it copies'), t('For the people who read the list. Such as D:\\Shares, or the accounting database.'))}
    ${input('goes_to', t('Where the copies go'), t('Such as the NAS in the office, or Backblaze.'))}
    <div class="steps-pair">
      ${stepField(t('How often it should succeed'), `<select class="form-control" name="expected">${_choices(_EVERY, Number(j.expected || 1440))}</select>`)}
      ${stepField(t('Alert when it is later than'), `<select class="form-control" name="grace">${_choices(_GRACE, Number(j.grace || 60))}</select>`)}</div>`;
}

/** The dialog steps after "Watch a backup another tool makes". */
function watchSteps() {
  return [
    { name: t('The backup'), skip: (v) => v.kind !== 'watch',
      html: (v) => stepField(t('Machine'), `<button class="form-control pick-control" type="button" data-pick-host>${escHtml(v.host ? v.host.name : t('Choose a machine'))}</button>`,
        t('The machine that is backed up. Its alerts show there.')) + watchFieldsHtml(v),
      ready: (root, v, redraw) => {
        /** @type {HTMLElement} */ (root.querySelector('[data-pick-host]')).onclick = () => openPicker({ type: 'machine', title: t('Choose a machine'),
          allowAdd: false, onSelect: (item) => { redraw(); v.host = { id: item.key, name: item.name }; redraw(); } });
      },
      check: (v) => (v.host ? '' : t('Choose a machine.')) },
    { name: t('Name'), skip: (v) => v.kind !== 'watch',
      html: (v) => `<p class="steps-lead">${escHtml(t('After this you get one command. Run it at the end of the backup, and Vigil knows how it went.'))}</p>
        ${stepField(t('Name'), `<input class="form-control" name="name" maxlength="120" autocomplete="off" value="${escAttr(v.name)}">`, t('What you will see in the list and in alerts.'))}`,
      check: (v) => (String(v.name).trim() ? '' : t('Give it a name.')) },
  ];
}

/** The request body from the fields. */
function watchBody(v) {
  return { name: String(v.name).trim(), kind: v.tool, covers: v.covers || '', goes_to: v.goes_to || '',
    expected_interval_minutes: Number(v.expected), grace_minutes: Number(v.grace) };
}

/** @returns {Promise<boolean>} */
async function saveWatchedBackup(v) {
  const saved = await apiJson(BACKUP_JOBS_API, { method: 'POST', body: JSON.stringify({ ...watchBody(v), host: v.host.id, enabled: true }) });
  _showBackupToken(saved);
  return true;
}

/** @returns {string} */
function watchedBackupHtml(j) {
  const row = (label, value) => `<dt>${escHtml(label)}</dt><dd class="wrap-any">${value}</dd>`;
  const text = (value) => escHtml(value || t('Not filled in'));
  return `${backupHeadHtml(j.name, t('{tool} makes this backup. Vigil only watches it.', { tool: BACKUP_KINDS[j.kind] || j.kind }), `
      <button class="btn btn-outline btn-sm" type="button" data-job-edit>${escHtml(t('Edit'))}</button>
      <button class="btn btn-outline btn-sm" type="button" data-job-rotate>${escHtml(t('New command'))}</button>
      <button class="btn btn-danger btn-sm" type="button" data-job-delete>${escHtml(t('Delete'))}</button>`)}
    ${j.last_success_at || j.last_report_at ? '' : `<p class="page-note">${escHtml(t('Nothing has reported yet. Run the command you were given at the end of the backup. New command makes another one if you lost it.'))}</p>`}
    <section class="card facts-card"><dl class="facts">${row(t('Now'), backupChip(j.state))}
      ${j.last_message ? row(t('It said'), text(j.last_message)) : ''}${row(t('Machine'), text(j.hostname))}${row(t('Copies'), text(j.covers))}
      ${row(t('To'), text(j.goes_to))}${row(t('Should succeed'), escHtml(everyText(j.expected_interval_minutes)))}
      ${row(t('Last good copy'), escHtml(j.last_success_at ? timeAgo(j.last_success_at) : t('Never')))}</dl></section>`;
}

/** @param {HTMLElement} root @param {any} job @param {(gone: boolean) => void} done */
function wireWatchedBackup(root, job, done) {
  const on = (name, run) => { /** @type {HTMLElement} */ (root.querySelector(`[data-job-${name}]`)).onclick = run; };
  on('edit', () => _editBackupJob(job, () => done(false)));
  on('rotate', async () => {
    if (!await confirmModal(t('Make a new command for {name}? The old one stops working at once.', { name: job.name }))) return;
    const saved = await _sendBackupJob(`${job.id}/rotate/`, 'POST');
    if (saved) _showBackupToken(saved);
  });
  on('delete', async () => {
    if (!await confirmModal(t('Stop watching {name}? Its tool can no longer report. The backups themselves stay.', { name: job.name }), { danger: true, confirmText: t('Delete') })) return;
    if (await _sendBackupJob(`${job.id}/`, 'DELETE')) done(true);
  });
}

/** @param {any} job @param {() => void} done */
function _editBackupJob(job, done) {
  const m = smallDialog('backup-job', job.name, `<form>
    ${stepField(t('Name'), `<input class="form-control" name="name" value="${escAttr(job.name)}" required maxlength="120" autocomplete="off">`)}
    ${watchFieldsHtml({ ...job, tool: job.kind, expected: job.expected_interval_minutes, grace: job.grace_minutes })}
    <label class="form-check"><input type="checkbox" name="enabled" ${job.enabled ? 'checked' : ''}> ${escHtml(t('Watch it'))}</label>
    <div class="confirm-actions"><button class="btn btn-mint btn-sm" type="submit">${escHtml(t('Save'))}</button></div></form>`);
  const form = /** @type {HTMLFormElement} */ (m.modal.querySelector('form'));
  form.onsubmit = async (event) => {
    event.preventDefault();
    const v = Object.fromEntries(new FormData(form));
    if (await _sendBackupJob(`${job.id}/`, 'PATCH', { ...watchBody(v), enabled: 'enabled' in v })) { m.close(); done(); }
  };
  m.open();
}

/** @returns {Promise<any>} the answer, or null when it failed */
async function _sendBackupJob(path, method, body = {}) {
  try {
    return await apiJson(BACKUP_JOBS_API + path, { method, body: JSON.stringify(body) }) || {};
  } catch (e) {
    showToast(t('Not saved: {message}', { message: e.message }), 'error');
    return null;
  }
}

/** The command a backup script ends with. @returns {string} */
function backupReportCommand(url, token) {
  return `curl -fsS -X POST -H 'Authorization: Bearer ${token}' -H 'Content-Type: application/json' `
    + `-d '{"status":"success"}' '${url}'`;
}

function _showBackupToken({ job, token, report_url: url }) {
  const m = smallDialog('backup-job', job.name, `
    <p class="totp-sub">${escHtml(t('This command is shown only now. Run it when the backup has succeeded, and the same with "failure" when it has not. A "message" can say why.'))}</p>
    <textarea class="form-control mono" rows="6" readonly data-backup-command aria-label="${escAttr(t('Command'))}"></textarea>
    <div class="confirm-actions">
      <button class="btn btn-outline btn-sm" type="button" data-backup-copy>${escHtml(t('Copy'))}</button>
      <button class="btn btn-mint btn-sm" type="button" data-la-close>${escHtml(t('Done'))}</button>
    </div>`);
  const command = backupReportCommand(url, token);
  /** @type {HTMLTextAreaElement} */ (m.modal.querySelector('[data-backup-command]')).value = command;
  /** @type {HTMLElement} */ (m.modal.querySelector('[data-backup-copy]')).onclick = () => copyText(command);
  m.open();
}
