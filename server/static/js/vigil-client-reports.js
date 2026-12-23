// @ts-check
// vigil-client-reports.js
// Owns: Client reports, a tab of the Reports page: who gets a monthly report about
//   which site, and a page for each one to look at a month, send it, and see what was sent.
// HTML: templates/pages/_client_reports.html
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, confirmModal, showLoadFailure,
//   showToast, t), vigil-nav.js (navigateTo, wrapped below), vigil-local-admin.js (smallDialog),
//   vigil-table.js (listTable, stateChip), vigil-steps.js (stepField), vigil-pickers.js (openPicker).
// API: /api/v1/client-reports/ , .../<id>/ , .../<id>/preview.html , .../<id>/send/ ,
//   .../issues/<id>.html

const CLIENT_REPORTS_API = '/api/v1/client-reports/';
/** What the server last answered: {reports, sites, every_host}. @type {any} */
let _clientReports = { reports: [], sites: [], every_host: false };

let _clientReportsList = /** @type {any} */ (null);
/** The id of the report whose page is open. @type {string|null} */
let _clientReportOpen = null;

async function loadClientReports() {
  const list = document.getElementById('client-reports-list');
  if (!list) return;
  try {
    _clientReports = await apiJson(CLIENT_REPORTS_API);
  } catch (e) {
    _clientReportsList = null;
    showLoadFailure(list, t('client reports'), e, () => loadClientReports());
    return;
  }
  _clientReportsList = _clientReportsList || listTable(list, { columns: clientReportColumns(), rowKey: (r) => r.id, sortBy: 'name',
    empty: t('No client reports yet.') });
  _clientReportsList.show(clientReportsFound(_clientReports.reports, _clientReportsQuery()));
  _drawClientReport();
}

function _clientReportsQuery() { return /** @type {HTMLInputElement|null} */ (document.getElementById('client-reports-q'))?.value || ''; }

/** @param {any[]} reports @param {string} text @returns {any[]} */
function clientReportsFound(reports, text) {
  const find = text.trim().toLowerCase();
  return reports.filter((r) => [r.name, r.site || '', ...r.recipients].some((word) => word.toLowerCase().includes(find)));
}

/** @param {any} r @returns {string} */
function clientReportWhen(r) { return r.enabled ? t('Day {day} of every month', { day: r.day_of_month }) : t('Only by hand'); }

function clientReportColumns() {
  return [
    { key: 'name', label: t('Report'), sort: (/** @type {any} */ r) => r.name.toLowerCase(),
      html: (/** @type {any} */ r) => `<button class="name-link" type="button" data-client-report="${escAttr(r.id)}">${escHtml(r.name)}</button>` },
    { key: 'site', label: t('Covers'), sort: (/** @type {any} */ r) => r.site || '', html: (/** @type {any} */ r) => escHtml(r.site || t('Every machine')) },
    { key: 'to', label: t('Goes to'), html: (/** @type {any} */ r) => escHtml(r.recipients.join(', ')) },
    { key: 'when', label: t('Sent on'), sort: (/** @type {any} */ r) => (r.enabled ? r.day_of_month : 99), html: (/** @type {any} */ r) => escHtml(clientReportWhen(r)) },
    { key: 'last', label: t('Last month'), sort: (/** @type {any} */ r) => r.issues[0]?.month || '', html: (/** @type {any} */ r) => _lastIssueHtml(r.issues[0]) },
  ];
}

/** @param {any} issue the newest month, if there is one @returns {string} */
function _lastIssueHtml(issue) {
  if (!issue) return `<span class="muted">${escHtml(t('nothing sent yet'))}</span>`;
  return `${escHtml(issue.month)} ${_issueStateHtml(issue)}`;
}

/** @param {any} issue @returns {string} */
function _issueStateHtml(issue) {
  return `${issue.sent_at ? stateChip(t('sent'), 'ok') : stateChip(t('not sent'), 'bad')}
    ${issue.error ? `<div class="cell-sub">${escHtml(issue.error)}</div>` : ''}`;
}

/** The last month that is over, as YYYY-MM. @param {Date} [today] @returns {string} */
function lastFullMonth(today = new Date()) {
  const month = new Date(today.getFullYear(), today.getMonth() - 1, 1);
  return `${month.getFullYear()}-${String(month.getMonth() + 1).padStart(2, '0')}`;
}

/* ── One report ──────────────────────────────────────────────────────── */

/** @param {any} r @returns {string} */
function clientReportHtml(r) {
  const facts = [[t('Covers'), r.site || t('Every machine')], [t('Goes to'), r.recipients.join(', ')], [t('Sent on'), clientReportWhen(r)]];
  const months = r.issues.map((/** @type {any} */ issue) => `<tr>
      <td><a class="name-link" href="${CLIENT_REPORTS_API}issues/${escAttr(issue.id)}.html" target="_blank" rel="noopener">${escHtml(issue.month)}</a></td>
      <td>${_issueStateHtml(issue)}</td></tr>`).join('');
  return `<button class="btn btn-ghost btn-sm back-link" type="button" data-client-report-back>${escHtml(t('Client reports'))}</button>
    <div class="view-head"><h2 class="section-title">${escHtml(r.name)}</h2>
      <span class="chip-line"><button class="btn btn-accent btn-sm" type="button" data-client-report-edit>${escHtml(t('Edit'))}</button>
        <button class="btn btn-rose btn-sm" type="button" data-client-report-delete>${escHtml(t('Delete'))}</button></span></div>
    <div class="fix-about"><div class="facts-card"><h3 class="section-title">${escHtml(t('The report'))}</h3>
        <dl class="facts">${facts.map(([name, value]) => `<dt>${escHtml(name)}</dt><dd class="wrap-any">${escHtml(value)}</dd>`).join('')}</dl></div>
      <div class="facts-card"><h3 class="section-title">${escHtml(t('Look at a month, or send it'))}</h3>
        ${stepField(t('Month'), `<input class="form-control" type="month" id="client-report-month" value="${lastFullMonth()}" max="${lastFullMonth()}">`,
    t('Looking at it sends nothing.'))}
        <div class="confirm-actions"><button class="btn btn-outline btn-sm" type="button" data-client-report-look>${escHtml(t('Look at it'))}</button>
          <button class="btn btn-mint btn-sm" type="button" data-client-report-send>${escHtml(t('Send it now'))}</button></div></div></div>
    <h3 class="section-title">${escHtml(t('Earlier months, as they were sent'))}</h3>
    ${months ? `<div class="table-wrap"><table class="hunt-table table-roomy"><thead><tr><th>${escHtml(t('Month'))}</th><th>${escHtml(t('State'))}</th></tr></thead><tbody>${months}</tbody></table></div>`
    : `<p class="empty-hint">${escHtml(t('Nothing sent yet.'))}</p>`}`;
}

function _openClientReport() { return _clientReports.reports.find((r) => r.id === _clientReportOpen); }

function _drawClientReport() {
  const one = document.getElementById('client-reports-one');
  if (!one) return;
  const report = _openClientReport();
  one.hidden = !report;
  /** @type {HTMLElement} */ (document.getElementById('client-reports-all')).hidden = !!report;
  one.innerHTML = report ? clientReportHtml(report) : '';
}

/** @param {string|null} id null goes back to the list */
function showClientReport(id) {
  _clientReportOpen = id;
  _drawClientReport();
}

/** The month picked on the page. @returns {string} */
function _clientReportMonth() { return /** @type {HTMLInputElement|null} */ (document.getElementById('client-report-month'))?.value || lastFullMonth(); }

delegateClick('[data-client-report]', (el) => showClientReport(String(el.dataset.clientReport)));
delegateClick('[data-client-report-back]', () => showClientReport(null));
delegateClick('[data-client-report-edit]', () => editClientReport(_openClientReport()));
delegateClick('[data-client-report-look]', () => {
  window.open(`${CLIENT_REPORTS_API}${_clientReportOpen}/preview.html?month=${encodeURIComponent(_clientReportMonth())}`, '_blank', 'noopener');
});
delegateClick('[data-client-report-send]', async () => {
  const report = _openClientReport();
  const month = _clientReportMonth();
  if (!await confirmModal(t('Send {month} to {people}?', { month, people: report.recipients.join(', ') }), { confirmText: t('Send') })) return;
  if (await _sendClientReport(`${report.id}/send/`, 'POST', { month })) showToast(t('Report sent'), 'success');
});
delegateClick('[data-client-report-delete]', async () => {
  const report = _openClientReport();
  if (!await confirmModal(t('Delete the report {name} and the months it has sent?', { name: report.name }), { danger: true, confirmText: t('Delete') })) return;
  if (await _sendClientReport(`${report.id}/`, 'DELETE')) showClientReport(null);
});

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
  const places = [..._clientReports.sites.map((s) => ({ key: s.id, name: s.name })), ...(_clientReports.every_host ? [{ key: '', name: t('Every machine') }] : [])];
  const m = smallDialog('client-report', report ? report.name : t('New client report'), `<form>
    ${stepField(t('Title of the report'), `<input class="form-control" name="name" maxlength="120" value="${escAttr(r.name)}" required autocomplete="off">`, t('It is also the subject of the email.'))}
    ${report ? '' : stepField(t('What it is about'), `<button class="form-control pick-control" type="button" data-site-pick>${escHtml(places[0].name)}</button><input type="hidden" name="site_id" value="${escAttr(places[0].key)}">`,
    t('A site, usually one client.'))}
    ${stepField(t('Who gets it'), `<textarea class="form-control" name="recipients" rows="2" required>${escHtml(r.recipients.join(', '))}</textarea>`,
    t('Email addresses, separated by commas. They see each other\'s address.'))}
    ${stepField(t('A few words at the top (optional)'), `<textarea class="form-control" name="intro" rows="3" maxlength="2000">${escHtml(r.intro)}</textarea>`)}
    ${stepField(t('Day of the month'), `<input class="form-control" name="day_of_month" type="number" min="1" max="28" value="${escAttr(r.day_of_month)}" required>`, t('From 1 to 28. The report is about the month before.'))}
    <div class="form-group"><label class="form-check"><input type="checkbox" name="enabled" ${r.enabled ? 'checked' : ''}> ${escHtml(t('Send it every month'))}</label></div>
    <div class="confirm-actions"><button class="btn btn-mint btn-sm" type="submit">${escHtml(t('Save'))}</button></div></form>`);
  const pick = /** @type {HTMLElement|null} */ (m.modal.querySelector('[data-site-pick]'));
  if (pick) pick.onclick = () => openPicker({ type: 'client-report-site', title: t('What it is about'), allowAdd: false, items: places,
    onSelect: (item) => {
      pick.textContent = item.name;
      /** @type {HTMLInputElement} */ (m.modal.querySelector('[name=site_id]')).value = item.key;
    } });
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

document.getElementById('client-reports-q')?.addEventListener('input', () => {
  if (_clientReportsList) _clientReportsList.show(clientReportsFound(_clientReports.reports, _clientReportsQuery()));
});

const _origNavForClientReports = navigateTo;
window.navigateTo = function (pageName) {
  _origNavForClientReports(pageName);
  if (pageName !== 'reports') return;
  _clientReportOpen = null;
  loadClientReports();
};
