// @ts-check
// vigil-client-reports.js
// Owns: Client reports, a tab of the Reports page: who gets a monthly report about
//   which site, and a page for each one to look at a month, send it, and see what was sent.
// HTML: templates/pages/_client_reports.html
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, confirmModal, showLoadFailure,
//   showToast, t), vigil-nav.js (navigateTo, wrapped below), vigil-target.js (chooseMany),
//   vigil-table.js (listTable, stateChip), vigil-steps.js (openSteps, stepField), vigil-pickers.js (openPicker).
// API: /api/v1/client-reports/ , .../<id>/ , .../<id>/preview.html , .../<id>/send/ ,
//   .../issues/<id>.html

const SAMPLE_ADDRESS = 'owner@example.com';   // i18n-ignore
const CLIENT_REPORTS_API = '/api/v1/client-reports/';
/** What the server last answered: {reports, sites, every_host, charts}. @type {any} */
let _clientReports = { reports: [], sites: [], every_host: false, charts: [] };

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

/** The parts a report can have: [name for the server, title, what it says]. @returns {string[][]} */
const clientReportParts = () => [
  ['uptime', t('Availability'), t('How much of the month the machines were online, and which were not.')],
  ['alerts', t('Problems'), t('How many were found and solved, and the critical ones by name.')],
  ['updates', t('Updates'), t('How many machines are up to date, and which are late.')],
  ['vulnerabilities', t('Security problems'), t('Found, fixed and still open in installed software.')],
  ['backups', t('Backups'), t('Every backup, and when it last worked.')],
  ['new_hosts', t('New machines'), t('Machines that were added that month.')],
];

/** What is in it, in one line. @param {any} r @returns {string} */
function clientReportContents(r) {
  const parts = clientReportParts().filter(([key]) => r.sections.includes(key)).map(([, title]) => title);
  return [...parts, ...(r.charts.length ? [tn('{n} chart', '{n} charts', r.charts.length)] : [])].join(', ');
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
  const facts = [[t('Covers'), r.site || t('Every machine')], [t('What is in it'), clientReportContents(r)], [t('Goes to'), r.recipients.join(', ')], [t('Sent on'), clientReportWhen(r)]];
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

/** A chart as the picker names it. @param {any} c @returns {string} */
const _chartKey = (c) => `${c.report}/${c.index}`;

/** What the wizard starts with. @param {any} report null for a new one @param {any[]} places @returns {any} */
function clientReportValues(report, places) {
  return { name: '', intro: '', day_of_month: 1, enabled: true, site_id: places[0]?.key || '', ...report,
    sections: [...(report?.sections || clientReportParts().map(([key]) => key))], charts: [...(report?.charts || [])],
    recipients: (report?.recipients || []).join('\n') };
}

/** One address on each line. Commas and spaces are fine too. @param {string} text @returns {string[]} */
function clientReportAddresses(text) { return [...new Set(text.split(/[\s,;]+/).filter(Boolean))]; }

/** What the server is sent. The site is chosen once, when the report is made. @param {any} v @param {boolean} isNew @returns {any} */
function clientReportBody(v, isNew) {
  return { name: v.name.trim(), intro: v.intro, day_of_month: Number(v.day_of_month), enabled: v.enabled, sections: v.sections,
    charts: v.charts.map((/** @type {any} */ c) => ({ report: c.report, index: c.index, kind: c.kind, title: c.title })),
    recipients: clientReportAddresses(v.recipients), ...(isNew ? { site_id: v.site_id || null } : {}) };
}

/** @param {any} v @returns {string} */
function _clientReportPartsHtml(v) {
  const boxes = clientReportParts().map(([key, title, text]) => `<label class="setting-check"><input type="checkbox" data-client-part="${key}" ${v.sections.includes(key) ? 'checked' : ''}>
    <span><b>${escHtml(title)}</b><span class="field-help">${escHtml(text)}</span></span></label>`).join('');
  return `<div><span class="form-label">${escHtml(t('About their machines'))}</span><div class="check-rows">${boxes}</div></div>
    <div><span class="form-label">${escHtml(t('Charts from your reports (optional)'))}</span>
      <button class="form-control pick-control" type="button" data-client-charts>${escHtml(v.charts.map((/** @type {any} */ c) => c.title).join(', ') || t('Choose reports and charts'))}</button>
      <p class="field-help">${escHtml(t('A chart shows this client’s machines and that month only, whatever the report itself covers.'))}</p></div>`;
}

/** Pick charts by report. One the picker does not know was chosen by somebody else: it stays.
 *  @param {any} v @param {any[]} offered @param {() => void} redraw */
function _chooseClientCharts(v, offered, redraw) {
  const known = new Set(offered.map(_chartKey));
  const all = [...v.charts.filter((/** @type {any} */ c) => !known.has(_chartKey(c))), ...offered];
  chooseMany({ title: t('Choose reports and charts'), find: t('Search by report or chart'), chosen: v.charts.map(_chartKey),
    items: all.map((c) => ({ id: _chartKey(c), name: c.title, meta: c.report_name || '', words: c.report_name || '' })),
    done: (ids) => { v.charts = ids.map((id) => all.find((c) => _chartKey(c) === id)); redraw(); },
    count: (n) => tn('{n} chart chosen', '{n} charts chosen', n), none: t('No charts. Make a report first, in the Reports tab.') });
}

/** @param {any[]} places @param {any} report @returns {any[]} */
function _clientReportSteps(places, report) {
  const placeName = (/** @type {any} */ v) => (report ? report.site || t('Every machine') : places.find((p) => p.key === v.site_id)?.name || '');
  return [
    { name: t('Client'), html: (v) => `${report ? '' : `<div><span class="form-label">${escHtml(t('Which machines it is about'))}</span>
        <button class="form-control pick-control" type="button" data-client-site>${escHtml(placeName(v))}</button>
        <p class="field-help">${escHtml(t('A site, usually one client. This cannot be changed later.'))}</p></div>`}
        ${stepField(t('Title of the report'), `<input class="form-control" name="name" maxlength="120" value="${escAttr(v.name)}" autocomplete="off">`, t('It is also the subject of the email.'))}
        ${stepField(t('A few words at the top (optional)'), `<textarea class="form-control" name="intro" rows="3" maxlength="2000">${escHtml(v.intro)}</textarea>`)}`,
      ready: (root, v, redraw) => {
        const pick = /** @type {HTMLElement|null} */ (root.querySelector('[data-client-site]'));
        if (pick) pick.onclick = () => openPicker({ type: 'client-report-site', title: t('Which machines it is about'), allowAdd: false, items: places,
          onSelect: (item) => { v.site_id = item.key; redraw(); } });
      },
      check: (v) => (v.name.trim() ? '' : t('Give it a title.')) },
    { name: t('What is in it'), html: _clientReportPartsHtml,
      ready: (root, v, redraw) => {
        root.querySelectorAll('[data-client-part]').forEach((node) => {
          const box = /** @type {HTMLInputElement} */ (node);
          box.onchange = () => { v.sections = clientReportParts().map(([key]) => key).filter((key) => (key === box.dataset.clientPart ? box.checked : v.sections.includes(key))); };
        });
        /** @type {HTMLElement} */ (root.querySelector('[data-client-charts]')).onclick = () => _chooseClientCharts(v, _clientReports.charts, redraw);
      },
      check: (v) => (v.sections.length || v.charts.length ? '' : t('Choose at least one part or chart.')) },
    { name: t('Who and when'), html: (v) => `${stepField(t('Email addresses, one per line'), `<textarea class="form-control mono" name="recipients" rows="4" spellcheck="false" placeholder="${escAttr(SAMPLE_ADDRESS)}">${escHtml(v.recipients)}</textarea>`,
        t('Up to 20. They see each other’s address.'))}
        ${stepField(t('Day of the month'), `<input class="form-control" name="day_of_month" type="number" min="1" max="28" value="${escAttr(v.day_of_month)}">`, t('From 1 to 28. The report is about the month before.'))}
        <label class="setting-check"><input type="checkbox" name="enabled" ${v.enabled ? 'checked' : ''}> ${escHtml(t('Send it every month'))}</label>`,
      check: (v) => {
        const wrong = clientReportAddresses(v.recipients).find((one) => !/^[^@\s]+@[^@\s]+$/.test(one));
        if (wrong) return t('{address} is not an email address.', { address: wrong });
        if (!clientReportAddresses(v.recipients).length) return t('Add at least one address.');
        return Number(v.day_of_month) >= 1 && Number(v.day_of_month) <= 28 ? '' : t('The day is between 1 and 28.');
      } },
    { name: t('Check'), html: (v) => {
      const facts = [[t('Title'), v.name], [t('Covers'), placeName(v)], [t('What is in it'), clientReportContents(v)],
        [t('Goes to'), clientReportAddresses(v.recipients).join(', ')], [t('Sent on'), clientReportWhen(v)]];
      return `<dl class="facts">${facts.map(([name, value]) => `<dt>${escHtml(name)}</dt><dd class="wrap-any">${escHtml(value)}</dd>`).join('')}</dl>
        <p class="page-note">${escHtml(t('Saving sends nothing yet. You can look at a month on its page first.'))}</p>`;
    } },
  ];
}

/** @param {any} report null for a new one */
function editClientReport(report) {
  const places = [..._clientReports.sites.map((/** @type {any} */ s) => ({ key: s.id, name: s.name })), ...(_clientReports.every_host ? [{ key: '', name: t('Every machine') }] : [])];
  openSteps('client-report', { title: report ? report.name : t('New client report'), steps: _clientReportSteps(places, report), values: clientReportValues(report, places), finish: t('Save'),
    save: async (v) => {
      const saved = await apiJson(CLIENT_REPORTS_API + (report ? `${report.id}/` : ''), { method: report ? 'PATCH' : 'POST', body: JSON.stringify(clientReportBody(v, !report)) });
      _clientReportOpen = saved.id;
      loadClientReports();
      return true;
    } });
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
