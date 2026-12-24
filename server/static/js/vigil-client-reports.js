// @ts-check
// vigil-client-reports.js
// Owns: the Client reports page: who gets a monthly report about which site,
//   looking at one, sending one, and the months sent before.
// HTML: templates/pages/_client_reports.html
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, confirmModal, showLoadFailure,
//   showToast, t), vigil-nav.js (navigateTo, wrapped below), vigil-local-admin.js (smallDialog).
// API: /api/v1/client-reports/ , .../<id>/ , .../<id>/preview.html , .../<id>/send/ ,
//   .../issues/<id>.html

const CLIENT_REPORTS_API = '/api/v1/client-reports/';
/** What the server last answered: {reports, sites, every_host}. @type {any} */
let _clientReports = { reports: [], sites: [], every_host: false };

async function loadClientReports() {
  const list = document.getElementById('client-reports-list');
  if (!list) return;
  try {
    _clientReports = await apiJson(CLIENT_REPORTS_API);
  } catch (e) {
    showLoadFailure(list, t('client reports'), e, () => loadClientReports());
    return;
  }
  list.innerHTML = clientReportsHtml(_clientReports.reports);
}

/** @param {any[]} reports @returns {string} table rows */
function clientReportsHtml(reports) {
  if (!reports.length) return `<tr><td colspan="6" class="muted">${escHtml(t('No client reports yet.'))}</td></tr>`;
  return reports.map((r) => `<tr>
      <td>${escHtml(r.name)}</td>
      <td>${escHtml(r.site || t('Every host'))}</td>
      <td>${escHtml(r.recipients.join(', '))}</td>
      <td>${escHtml(r.enabled ? t('day {day} of the month', { day: r.day_of_month }) : t('off'))}</td>
      <td>${_lastIssueHtml(r.issues[0])}</td>
      <td><button class="btn btn-sm btn-outline" type="button" data-client-report="${escAttr(r.id)}">${escHtml(t('Open'))}</button></td>
    </tr>`).join('');
}

/** @param {any} issue the newest month, if there is one @returns {string} */
function _lastIssueHtml(issue) {
  if (!issue) return `<span class="muted">${escHtml(t('nothing sent yet'))}</span>`;
  const state = issue.sent_at ? t('sent') : t('not sent');
  return `${escHtml(issue.month)} <span class="state-chip ${issue.sent_at ? 'ok' : 'bad'}">${escHtml(state)}</span>
    ${issue.error ? `<div class="cell-sub">${escHtml(issue.error)}</div>` : ''}`;
}

/** The last month that is over, as YYYY-MM. @param {Date} [today] @returns {string} */
function lastFullMonth(today = new Date()) {
  const month = new Date(today.getFullYear(), today.getMonth() - 1, 1);
  return `${month.getFullYear()}-${String(month.getMonth() + 1).padStart(2, '0')}`;
}

/* ── One report ──────────────────────────────────────────────────────── */

/** @param {any} report */
function openClientReport(report) {
  const sent = report.issues.map((issue) => `<tr>
      <td>${escHtml(issue.month)}</td>
      <td class="muted">${escHtml(issue.sent_at ? t('sent') : issue.error || t('not sent'))}</td>
      <td><a class="btn btn-sm btn-outline" href="${CLIENT_REPORTS_API}issues/${escAttr(issue.id)}.html" target="_blank" rel="noopener">${escHtml(t('Open'))}</a></td></tr>`).join('');
  const m = smallDialog('client-report', report.name, `
    <label class="form-group"><span class="form-label">${escHtml(t('Month'))}</span>
      <input class="form-control" type="month" data-month value="${lastFullMonth()}" max="${lastFullMonth()}" required></label>
    <div class="confirm-actions">
      <button class="btn btn-outline btn-sm" type="button" data-look>${escHtml(t('Look at it'))}</button>
      <button class="btn btn-mint btn-sm" type="button" data-send>${escHtml(t('Send it now'))}</button>
    </div>
    ${sent ? `<div class="client-report-sent"><div class="form-label">${escHtml(t('Earlier months, as they were sent'))}</div><table class="hunt-table">${sent}</table></div>` : ''}
    <div class="confirm-actions">
      <button class="btn btn-danger btn-sm" type="button" data-delete>${escHtml(t('Delete'))}</button>
      <button class="btn btn-outline btn-sm" type="button" data-edit>${escHtml(t('Edit'))}</button>
    </div>`);
  /** @param {string} name @param {() => any} act */
  const on = (name, act) => { /** @type {HTMLElement} */ (m.modal.querySelector(`[data-${name}]`)).onclick = act; };
  const month = () => /** @type {HTMLInputElement} */ (m.modal.querySelector('[data-month]')).value || lastFullMonth();

  on('look', () => window.open(`${CLIENT_REPORTS_API}${report.id}/preview.html?month=${encodeURIComponent(month())}`, '_blank', 'noopener'));
  on('send', async () => {
    const to = report.recipients.join(', ');
    if (!await confirmModal(t('Send {month} to {people}?', { month: month(), people: to }))) return;
    if (!await _sendClientReport(`${report.id}/send/`, 'POST', { month: month() })) return;
    showToast(t('Report sent'), 'success');
    m.close();
  });
  on('edit', () => { m.close(); editClientReport(report); });
  on('delete', async () => {
    if (!await confirmModal(t('Delete the report {name} and the months it has sent?', { name: report.name }))) return;
    if (await _sendClientReport(`${report.id}/`, 'DELETE')) m.close();
  });
  m.open();
}

function addClientReport() {
  if (!_clientReports.every_host && !_clientReports.sites.length) {
    showToast(t('You need to be an admin of a site to make a report for it.'), 'error');
    return;
  }
  editClientReport(null);
}

/** @param {any} report null for a new one */
function editClientReport(report) {
  const r = report || { name: '', recipients: [], intro: '', day_of_month: 1, enabled: true };
  const everyHost = _clientReports.every_host ? `<option value="">${escHtml(t('Every host'))}</option>` : '';
  const sites = _clientReports.sites.map((s) => `<option value="${escAttr(s.id)}">${escHtml(s.name)}</option>`).join('');
  const m = smallDialog('client-report', report ? report.name : t('New client report'), `<form>
    <label class="form-group"><span class="form-label">${escHtml(t('Title of the report'))}</span>
      <input class="form-control" name="name" maxlength="120" value="${escAttr(r.name)}" required autocomplete="off"></label>
    ${report ? '' : `<label class="form-group"><span class="form-label">${escHtml(t('Site it is about'))}</span>
      <select class="form-control" name="site_id">${sites}${everyHost}</select></label>`}
    <label class="form-group"><span class="form-label">${escHtml(t('Email addresses, separated by commas'))}</span>
      <textarea class="form-control" name="recipients" rows="2" required>${escHtml(r.recipients.join(', '))}</textarea></label>
    <label class="form-group"><span class="form-label">${escHtml(t('A few words at the top (optional)'))}</span>
      <textarea class="form-control" name="intro" rows="3" maxlength="2000">${escHtml(r.intro)}</textarea></label>
    <label class="form-group"><span class="form-label">${escHtml(t('Day of the month to send it (1 to 28)'))}</span>
      <input class="form-control" name="day_of_month" type="number" min="1" max="28" value="${escAttr(r.day_of_month)}" required></label>
    <div class="form-group"><label class="form-check"><input type="checkbox" name="enabled" ${r.enabled ? 'checked' : ''}> ${escHtml(t('Send it every month'))}</label></div>
    <div class="confirm-actions"><button class="btn btn-mint btn-sm" type="submit">${escHtml(t('Save'))}</button></div></form>`);
  const form = /** @type {HTMLFormElement} */ (m.modal.querySelector('form'));
  form.onsubmit = async (event) => {
    event.preventDefault();
    const saved = await _sendClientReport(report ? `${report.id}/` : '', report ? 'PATCH' : 'POST', clientReportValues(new FormData(form)));
    if (saved) m.close();
  };
  m.open();
}

/** What the form says, as the server wants it. @param {FormData} form @returns {any} */
function clientReportValues(form) {
  const values = Object.fromEntries(form);
  const recipients = String(values.recipients).split(/[\s,;]+/).filter(Boolean);
  const site = 'site_id' in values ? { site_id: values.site_id || null } : {};
  return { ...values, ...site, recipients, enabled: 'enabled' in values };
}

/** Send a change and reload the list. @returns {Promise<any>} the answer, or null when it failed */
async function _sendClientReport(path, method, body = {}) {
  try {
    const answer = await apiJson(CLIENT_REPORTS_API + path, { method, body: JSON.stringify(body) });
    return answer || {};
  } catch (e) {
    showToast(t('It did not work: {message}', { message: e.message }), 'error');
    return null;
  } finally {
    loadClientReports();
  }
}

delegateClick('[data-client-report]', (button) => {
  const report = _clientReports.reports.find((r) => r.id === button.dataset.clientReport);
  if (report) openClientReport(report);
});

const _origNavForClientReports = navigateTo;
window.navigateTo = function (pageName) {
  _origNavForClientReports(pageName);
  if (pageName === 'clientreports') loadClientReports();
};
