/* VIGIL — Logs page, Reviews tab: an AI model reads the new lines on a schedule.
   Template: templates/pages/_logs.html | Styles: css/vigil/18-logs.css
   Data: /api/v1/logs/reviews/ (administrators of the whole install only)
   The answer is drawn by the same functions as an analysis on the Search tab. */

const logsReviews = {
  providers: /** @type {any[]} */ ([]),
  reviews: /** @type {any[]} */ ([]),
  shown: '',
  watchUntil: 0,
  timer: 0,
};

function _reviewDay(dow) {
  const names = [t('Sunday'), t('Monday'), t('Tuesday'), t('Wednesday'), t('Thursday'), t('Friday'), t('Saturday')];
  return names[Number(dow) % 7];
}

/** A review's crontab as the editor's fields. Anything but a plain hour, day or
 *  week is shown as it is written.
 *  @param {any} r @returns {{every: string, time: string, dow: string, cron: string}} */
function _reviewWhenFields(r) {
  const cron = [r.cron_minute, r.cron_hour, r.cron_dom, r.cron_month, r.cron_dow].map(String);
  const [minute, hour, dom, month, dow] = cron;
  const plain = /^\d{1,2}$/;
  const out = { every: 'custom', time: '02:00', dow: '1', cron: cron.join(' ') };
  if (!plain.test(minute) || dom !== '*' || month !== '*') return out;
  if (hour === '*' && dow === '*') return { ...out, every: 'hour', time: `00:${minute.padStart(2, '0')}` };
  if (!plain.test(hour)) return out;
  const time = `${hour.padStart(2, '0')}:${minute.padStart(2, '0')}`;
  if (dow === '*') return { ...out, every: 'day', time };
  return /^[0-7]$/.test(dow) ? { ...out, every: 'week', time, dow: String(Number(dow) % 7) } : out;
}

/** And back.
 *  @param {{every: string, time: string, dow: string, cron: string}} f @returns {Record<string, string>} */
function _reviewCron(f) {
  const [hh, mm] = (f.time || '02:00').split(':').map((n) => String(Number(n) || 0));
  let parts = f.cron.trim().split(/\s+/);
  if (f.every === 'hour') parts = [mm, '*', '*', '*', '*'];
  if (f.every === 'day') parts = [mm, hh, '*', '*', '*'];
  if (f.every === 'week') parts = [mm, hh, '*', '*', f.dow];
  const [minute = '', hour = '', dom = '', month = '', dow = ''] = parts.length === 5 ? parts : [];
  return { cron_minute: minute, cron_hour: hour, cron_dom: dom, cron_month: month, cron_dow: dow };
}

/** @param {any} r @returns {string} */
function _reviewWhenText(r) {
  const f = _reviewWhenFields(r);
  if (f.every === 'hour') return t('Every hour at :{minute}', { minute: f.time.slice(3) });
  if (f.every === 'day') return t('Every day at {time}', { time: f.time });
  if (f.every === 'week') return t('{day} at {time}', { day: _reviewDay(f.dow), time: f.time });
  return t('cron {expression}', { expression: f.cron });
}

/** @param {string} bar @returns {string} */
function _reviewBarText(bar) {
  if (bar === 'low') return t('Anything it finds');
  if (bar === 'high') return t('Error and worse');
  if (bar === 'critical') return t('Critical only');
  return t('Warning and worse');
}

/** @param {any} r @returns {string} */
function _reviewStateHtml(r) {
  const chip = (cls, text) => `<span class="chip ${cls}">${escHtml(text)}</span>`;
  const failed = r.last_error
    ? ` ${chip('chip-rose', t('Last run failed'))}<div class="logs-meta logs-review-error">${escHtml(r.last_error)}</div>` : '';
  if (r.running) return chip('chip-sky', t('Running'));
  if (!r.enabled) return chip('chip-muted', t('Off')) + failed;
  return (failed ? failed.trim() : chip('chip-mint', t('On')))
    + (r.next_run_at ? `<div class="logs-meta">${escHtml(t('Next: {time}', { time: _logsTime(r.next_run_at) }))}</div>` : '');
}

/** @param {any} r @returns {string} */
function _reviewRowHtml(r) {
  const id = escAttr(r.id);
  const button = (act, cls, label, off) => `<button type="button" class="btn ${cls} btn-xs" data-act="${act}" data-a1="${id}"${off ? ' disabled' : ''}>${escHtml(label)}</button>`;
  return `<tr><td><button type="button" class="name-link" data-act="openLogReview" data-a1="${id}">${escHtml(r.name)}</button><div class="logs-meta">${escHtml(r.provider_name || t('No AI model'))}</div></td>`
    + `<td class="logs-col-scope">${escHtml(_reviewWhenText(r))}</td>`
    + `<td class="logs-col-sources">${escHtml(_reviewBarText(r.min_finding_severity))}</td>`
    + `<td>${_reviewStateHtml(r)}</td>`
    + `<td><div class="logs-rule-actions">${button('runLogReview', 'btn-mint', t('Run now'), r.running)} `
    + `${button('deleteLogReview', 'btn-rose', t('Delete'))}</div></td></tr>`;
}

/** What a run read and found, in a line.
 *  @param {any} result @returns {string} */
function _reviewRunText(result) {
  const found = ((result.analysis || {}).findings || []).length;
  const read = result.lines_read || 0;
  return (found ? tn('{n} finding', '{n} findings', found, { n: found }) : t('Nothing found'))
    + ' · ' + tn('{n} line read', '{n} lines read', read, { n: read })
    + (result.skipped_lines ? ' · ' + tn('{n} line left out', '{n} lines left out',
      result.skipped_lines, { n: result.skipped_lines }) : '');
}

/** @param {any} run @param {boolean} open @returns {string} */
function _reviewRunHtml(run, open) {
  const result = run.result || {};
  return '<div class="logs-review-run">'
    + `<button type="button" class="logs-review-run-head" data-act="toggleLogReviewRun" data-a1="${escAttr(run.id)}" aria-expanded="${open}">`
    + `<span class="logs-review-run-name">${escHtml(run.review_name)}</span>`
    + `<span class="logs-meta">${escHtml(_logsTime(run.created_at))}</span>`
    + `<span class="logs-meta">${escHtml(_reviewRunText(result))}</span>`
    + (result.alert_id ? `<span class="chip chip-rose">${escHtml(t('Alert raised'))}</span>` : '')
    + '</button>'
    + (open ? _logsAnalysisColHtml(run.id, run.provider, result) : '') + '</div>';
}

function _renderLogReviews() {
  const rows = document.getElementById('logs-review-rows');
  const runs = document.getElementById('logs-review-runs');
  if (!rows || !runs) return;
  rows.innerHTML = logsReviews.reviews.map(_reviewRowHtml).join('');
  runs.innerHTML = logsState.reviewRuns.map((r) => _reviewRunHtml(r, r.id === logsReviews.shown)).join('');
  const hide = (id, on) => { const el = document.getElementById(id); if (el) el.hidden = on; };
  const none = logsReviews.reviews.length === 0;
  hide('logs-reviews-table', none);
  hide('logs-reviews-empty', !none);
  hide('logs-reviews-no-ai', logsReviews.providers.length > 0);
  hide('logs-review-new', logsReviews.providers.length === 0);
  hide('logs-review-runs-title', logsState.reviewRuns.length === 0);
}

async function loadLogReviews() {
  if (!document.getElementById('logs-review-rows')) return;
  clearTimeout(logsReviews.timer);
  try {
    const data = await apiJson('/api/v1/logs/reviews/');
    logsReviews.providers = data.providers || [];
    logsReviews.reviews = data.reviews || [];
    logsState.reviewRuns = data.runs || [];
  } catch (e) {
    showToast(e.message, 'error');
    return;
  }
  _renderLogReviews();
  // A run takes minutes: look again while one is under way and the page is open.
  const page = document.getElementById('page-logs');
  const busy = logsReviews.reviews.some((r) => r.running) || Date.now() < logsReviews.watchUntil;
  if (busy && page && page.classList.contains('active')) logsReviews.timer = window.setTimeout(loadLogReviews, 5000);
}

/** @param {string} id */
function toggleLogReviewRun(id) {
  logsReviews.shown = logsReviews.shown === id ? '' : id;
  _renderLogReviews();
}

/** @param {string} id */
async function runLogReview(id) {
  try {
    await apiJson(`/api/v1/logs/reviews/${encodeURIComponent(id)}/run/`, { method: 'POST' });
    showToast(t('The review has started. Its answer appears below when it is ready.'), 'success');
  } catch (e) {
    showToast(e.message, 'error');
  }
  logsReviews.watchUntil = Date.now() + 30000;
  loadLogReviews();
}

/** @param {string} id */
async function deleteLogReview(id) {
  const review = logsReviews.reviews.find((r) => r.id === id);
  const ok = await confirmModal(
    t('Delete the review "{name}" and its past runs? Alerts it raised stay.', { name: review ? review.name : '' }),
    { title: t('Delete review'), confirmText: t('Delete'), danger: true });
  if (!ok) return;
  try {
    await apiJson(`/api/v1/logs/reviews/${encodeURIComponent(id)}/`, { method: 'DELETE' });
  } catch (e) {
    showToast(e.message, 'error');
  }
  loadLogReviews();
}

/* ── Editor ──────────────────────────────────────────────────────────── */

const _reviewEl = (id) => /** @type {HTMLInputElement} */ (document.getElementById(`logs-review-${id}`));

function _reviewModal(open) {
  for (const id of ['overlay', 'modal']) _reviewEl(id).classList.toggle('open', open);
}

/** Show the fields the chosen rhythm needs. */
function changeLogReviewEvery() {
  const every = _reviewEl('every').value;
  _reviewEl('time-group').hidden = every === 'custom';
  _reviewEl('dow-group').hidden = every !== 'week';
  _reviewEl('cron-group').hidden = every !== 'custom';
}

/** The request body for the editor's fields. Filters left open are not sent.
 *  @param {Record<string, any>} f @param {Record<string, any>} [was] the scope it
 *  had: filters this editor does not show are kept @returns {Record<string, any>} */
function _reviewBody(f, was) {
  const scope = { ...(was || {}) };
  for (const key of ['host', 'site', 'tag', 'severity', 'q']) {
    delete scope[key];
    if (f[key]) scope[key] = key === 'host' ? [f[key]] : f[key];
  }
  return { name: f.name.trim(), enabled: f.enabled, provider_id: Number(f.provider) || null,
    focus: f.focus.trim(), min_finding_severity: f.bar, max_lines: Number(f.max) || 0, scope,
    ..._reviewCron({ every: f.every, time: f.time, dow: f.dow, cron: f.cron }) };
}

/** @param {string} [id] a review to edit, or none for a new one */
function openLogReview(id) {
  const r = logsReviews.reviews.find((x) => x.id === id);
  const scope = (r && r.scope) || {};
  _reviewEl('site-group').hidden = !logsState.sites.length;
  _reviewEl('provider').innerHTML = logsReviews.providers
    .map((p) => `<option value="${escAttr(p.id)}">${escHtml(p.name)}</option>`).join('');
  document.getElementById('logs-review-title').textContent = r ? t('Edit review') : t('New review');
  const when = _reviewWhenFields(r || { cron_minute: '0', cron_hour: '2', cron_dom: '*', cron_month: '*', cron_dow: '*' });
  const values = {
    id: r ? r.id : '', name: r ? r.name : '', focus: r ? r.focus : '', bar: r ? r.min_finding_severity : 'medium',
    max: String(r ? r.max_lines : 2000), every: when.every, time: when.time, dow: when.dow, cron: when.cron,
    host: String((scope.host || [''])[0]), site: scope.site || '', tag: scope.tag || '',
    severity: String(scope.severity == null ? '' : scope.severity), q: scope.q || '',
  };
  for (const [key, value] of Object.entries(values)) _reviewEl(key).value = value;
  for (const key of ['host', 'site', 'tag']) setLogsPick(`logs-review-${key}`, values[key]);
  if (r && r.provider_id != null) _reviewEl('provider').value = String(r.provider_id);
  _reviewEl('enabled').checked = r ? !!r.enabled : true;
  document.getElementById('logs-review-error').textContent = '';
  changeLogReviewEvery();
  _reviewModal(true);
  pageDialog(document.getElementById('logs-review-modal'), { finish: '#logs-review-save', anytime: !!r });
  _reviewEl('name').focus();
}

function closeLogReview() {
  _reviewModal(false);
}

/** The first thing the server refused, with the field it is about.
 *  @param {any} e @returns {string} */
function _reviewErrorText(e) {
  if (e.status !== 400) return e.message;
  const [field, message] = Object.entries(_logsFieldErrors(e.body))[0] || ['_form', e.message];
  if (field.startsWith('cron_')) return t('The schedule is not valid: {why}', { why: message });
  if (field === 'name') return t('Give the review a name.');
  if (field === 'provider_id') return t('Choose an AI model.');
  if (field === 'max_lines') return t('Lines per run: between 1 and 10,000.');
  return String(message);
}

/** @param {Event} [ev] */
async function saveLogReview(ev) {
  if (ev && ev.preventDefault) ev.preventDefault();
  /** @type {Record<string, any>} */
  const f = { enabled: _reviewEl('enabled').checked };
  for (const key of ['name', 'focus', 'bar', 'max', 'every', 'time', 'dow', 'cron', 'host', 'site', 'tag',
    'severity', 'q', 'provider']) f[key] = _reviewEl(key).value;
  const id = _reviewEl('id').value;
  const was = logsReviews.reviews.find((r) => r.id === id);
  const save = /** @type {HTMLButtonElement} */ (document.getElementById('logs-review-save'));
  save.disabled = true;
  try {
    await apiJson(id ? `/api/v1/logs/reviews/${encodeURIComponent(id)}/` : '/api/v1/logs/reviews/',
      { method: id ? 'PUT' : 'POST', body: JSON.stringify(_reviewBody(f, was && was.scope)) });
    _reviewModal(false);
    showToast(t('Review saved'), 'success');
    loadLogReviews();
  } catch (e) {
    document.getElementById('logs-review-error').textContent = _reviewErrorText(e);
  } finally {
    save.disabled = false;
  }
}
