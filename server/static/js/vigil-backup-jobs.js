// @ts-check
// vigil-backup-jobs.js
// Owns: the Backups page: jobs whose tool reports each run to a URL, and the
//   token shown once.
// HTML: templates/pages/_backups.html
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, confirmModal, copyText,
//   showLoadFailure, showToast, timeAgo, t), vigil-nav.js (navigateTo, wrapped below), vigil-local-admin.js (smallDialog).
// API: /api/v1/backups/jobs/ , .../<id>/ , .../<id>/rotate/ ; tools POST to
//   /api/v1/backups/<id>/report

const BACKUP_JOBS_API = '/api/v1/backups/jobs/';
const BACKUP_KINDS = {
  veeam: 'Veeam', restic: 'restic', borg: 'Borg', synology: 'Synology',  // i18n-ignore: product names
  windows_server_backup: 'Windows Server Backup',  // i18n-ignore
  custom: t('Other'),
};
const BACKUP_STATES = { ok: t('OK'), waiting: t('waiting for its first report'), late: t('late'),
  failed: t('failed'), off: t('off') };
const BACKUP_CHIPS = { ok: 'ok', late: 'bad', failed: 'bad' };

async function loadBackupJobs() {
  const list = document.getElementById('backup-jobs-list');
  if (!list) return;
  let jobs;
  try {
    jobs = await apiJson(BACKUP_JOBS_API);
  } catch (e) {
    showLoadFailure(list, t('backup jobs'), e, () => loadBackupJobs());
    return;
  }
  list.innerHTML = backupJobsHtml(jobs);
  list.querySelectorAll('[data-backup-job]').forEach((b) => {
    const button = /** @type {HTMLElement} */ (b);
    button.onclick = () => _editBackupJob(jobs.find((j) => j.id === button.dataset.backupJob), []);
  });
}

/** @param {any[]} jobs @returns {string} table rows */
function backupJobsHtml(jobs) {
  if (!jobs.length) return `<tr><td colspan="6" class="muted">${escHtml(t('No backup jobs yet.'))}</td></tr>`;
  return jobs.map((j) => `<tr>
      <td>${escHtml(j.name)}</td>
      <td class="mono">${escHtml(j.hostname)}</td>
      <td>${escHtml(BACKUP_KINDS[j.kind] || j.kind)}</td>
      <td><span class="state-chip ${BACKUP_CHIPS[j.state] || ''}">${escHtml(BACKUP_STATES[j.state] || j.state)}</span>
        ${j.state === 'failed' && j.last_message ? `<div class="cell-sub">${escHtml(j.last_message)}</div>` : ''}</td>
      <td>${escHtml(j.last_success_at ? timeAgo(j.last_success_at) : t('never'))}</td>
      <td><button class="btn btn-sm btn-outline" type="button" data-backup-job="${escAttr(j.id)}">${escHtml(t('Edit'))}</button></td>
    </tr>`).join('');
}

async function addBackupJob() {
  try {
    _editBackupJob(null, await apiJson('/api/v1/hosts/'));
  } catch (e) {
    showToast(t('Failed to load hosts: {message}', { message: e.message }), 'error');
  }
}

/** @param {any} job null for a new one @param {any[]} hosts to choose from, for a new one */
function _editBackupJob(job, hosts) {
  const j = job || { name: '', kind: 'custom', expected_interval_minutes: 1440, grace_minutes: 60, enabled: true };
  const input = (name, label, more) => `<label class="form-group"><span class="form-label">${escHtml(label)}</span>
      <input class="form-control" name="${name}" value="${escAttr(j[name])}" required autocomplete="off" ${more}></label>`;
  const select = (name, label, options) => `<label class="form-group"><span class="form-label">${escHtml(label)}</span>
      <select class="form-control" name="${name}" required>${options.map(([value, text]) => `<option value="${escAttr(value)}" ${value === j[name] ? 'selected' : ''}>${escHtml(text)}</option>`).join('')}</select></label>`;
  const m = smallDialog('backup-job', job ? job.name : t('New backup job'), `<form>
    ${input('name', t('Name'), 'maxlength="120"')}
    ${job ? '' : select('host', t('Host (its alerts show there)'), hosts.map((h) => [h.id, h.hostname]))}
    ${select('kind', t('Tool'), Object.entries(BACKUP_KINDS))}
    ${input('expected_interval_minutes', t('Should succeed every (minutes)'), 'type="number" min="5" max="43200"')}
    ${input('grace_minutes', t('Extra time before it counts as late (minutes)'), 'type="number" min="0" max="43200"')}
    <div class="form-group"><label class="form-check"><input type="checkbox" name="enabled" ${j.enabled ? 'checked' : ''}> ${escHtml(t('On'))}</label></div>
    <div class="confirm-actions">
      ${job ? `<button class="btn btn-danger btn-sm" type="button" data-backup-delete>${escHtml(t('Delete'))}</button>
        <button class="btn btn-outline btn-sm" type="button" data-backup-rotate>${escHtml(t('New token'))}</button>` : ''}
      <button class="btn btn-mint btn-sm" type="submit">${escHtml(t('Save'))}</button>
    </div></form>`);
  const form = /** @type {HTMLFormElement} */ (m.modal.querySelector('form'));
  form.onsubmit = async (event) => {
    event.preventDefault();
    const values = Object.fromEntries(new FormData(form));
    const saved = await _sendBackupJob(job ? `${job.id}/` : '', job ? 'PATCH' : 'POST', { ...values, enabled: 'enabled' in values });
    if (saved && saved.token) _showBackupToken(saved);
    else if (saved) m.close();
  };
  if (job) {
    /** @type {HTMLElement} */ (m.modal.querySelector('[data-backup-delete]')).onclick = async () => {
      if (!await confirmModal(t('Delete the backup job {name}? Its tool can no longer report.', { name: job.name }))) return;
      if (await _sendBackupJob(`${job.id}/`, 'DELETE')) m.close();
    };
    /** @type {HTMLElement} */ (m.modal.querySelector('[data-backup-rotate]')).onclick = async () => {
      if (!await confirmModal(t('Make a new token for {name}? The old one stops working at once.', { name: job.name }))) return;
      const saved = await _sendBackupJob(`${job.id}/rotate/`, 'POST');
      if (saved) _showBackupToken(saved);
    };
  }
  m.open();
}

/** Send a change and reload the list. @returns {Promise<any>} the answer, or null when it failed */
async function _sendBackupJob(path, method, body = {}) {
  try {
    const answer = await apiJson(BACKUP_JOBS_API + path, { method, body: JSON.stringify(body) });
    loadBackupJobs();
    return answer || {};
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
    <p class="totp-sub">${escHtml(t('The token is shown only now. Run this when the backup has succeeded, and the same with "failure" when it has not. A "message" can say why.'))}</p>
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

const _origNavForBackups = navigateTo;
window.navigateTo = function (pageName) {
  _origNavForBackups(pageName);
  if (pageName === 'backups') loadBackupJobs();
};
