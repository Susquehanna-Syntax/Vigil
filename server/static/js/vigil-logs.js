// @ts-check
// vigil-logs.js
// Owns: the Logs page — search with filters and infinite scroll, the line
//   side panel with its context lines, NDJSON export, the selection that
//   feeds the AI stub, and the Rules tab (shipping rules and retention).
// HTML: templates/pages/_logs.html
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, fetchAllHosts,
//   confirmModal, showToast, t, tn), vigil-modal.js (the dialog and panel
//   classes it watches), vigil-nav.js (navigateTo).
//
// SECURITY: every value here came from a monitored host or from a user typing
// a filter. It is written into the DOM through escHtml/escAttr or textContent,
// never raw. The message of a line is the most hostile of them: it is shown
// as text, so markup in a log line stays text.

const LOGS_PAGE_SIZE = 100;
const LOGS_RANGE_MS = { '15m': 15 * 60e3, '1h': 60 * 60e3, '24h': 24 * 60 * 60e3, '7d': 7 * 24 * 60 * 60e3 };

/* ── Pure helpers (tested in jstests/logs.test.mjs) ──────────────────── */

/** The since/until bounds of a time-range preset, as ISO strings.
 *  @param {string} preset @param {number} nowMs @param {{since?: string, until?: string}} [custom]
 *  @returns {{since: string|null, until: string|null}} */
function _logsRangeBounds(preset, nowMs, custom) {
  if (preset === 'custom') {
    return { since: (custom && custom.since) || null, until: (custom && custom.until) || null };
  }
  const span = LOGS_RANGE_MS[/** @type {'15m'} */ (preset)] || LOGS_RANGE_MS['1h'];
  return { since: new Date(nowMs - span).toISOString(), until: null };
}

/** Filter state as the API's query string. Empty filters are left out.
 *  @param {Record<string, any>} state @param {number} nowMs @returns {string} */
function _logsQuery(state, nowMs) {
  const params = new URLSearchParams();
  const bounds = _logsRangeBounds(state.range || '1h', nowMs, state);
  if (bounds.since) params.set('since', bounds.since);
  if (bounds.until) params.set('until', bounds.until);
  if (state.host) params.set('host', String(state.host));
  if (state.site) params.set('site', String(state.site));
  if (state.tag) params.set('tag', String(state.tag));
  for (const source of [].concat(state.source || [])) {
    if (source) params.append('source', String(source));
  }
  if (state.stream) params.set('stream', String(state.stream));
  if (state.severity !== undefined && state.severity !== null && state.severity !== '') {
    params.set('severity', String(state.severity));
  }
  if (state.q) params.set('q', String(state.q));
  return params.toString();
}

/** The URL of one page of search results.
 *  @param {Record<string, any>} state @param {string|null} cursor @param {number} limit @param {number} nowMs */
function _logsPageUrl(state, cursor, limit, nowMs) {
  const params = new URLSearchParams(_logsQuery(state, nowMs));
  if (cursor) params.set('cursor', cursor);
  params.set('limit', String(limit));
  return '/api/v1/logs/?' + params.toString();
}

/** The export link: the same filters as the search, one file. */
function _logsExportUrl(state, nowMs) {
  return '/api/v1/logs/export/?' + _logsQuery(state, nowMs);
}

/** @param {string} id */
function _logsContextUrl(id) {
  return `/api/v1/logs/${encodeURIComponent(id)}/context/`;
}

/** Rows already shown stay where they are; a page adds only what is new.
 *  @param {any[]} rows @param {{entries: any[]}} page @returns {any[]} */
function _logsAppendPage(rows, page) {
  const seen = new Set(rows.map((r) => r.id));
  const out = rows.slice();
  for (const entry of (page.entries || [])) {
    if (!seen.has(entry.id)) { seen.add(entry.id); out.push(entry); }
  }
  return out;
}

/** @param {{next?: string|null}} page @returns {string|null} */
function _logsNextCursor(page) {
  return page.next || null;
}

/** The syslog name of a severity 0-7; the chip shows the name. Spelled out
 *  so each word is one translatable string.
 *  @param {number} level */
function _logsSevName(level) {
  switch (level) {
    case 0: return t('emerg');
    case 1: return t('alert');
    case 2: return t('crit');
    case 3: return t('err');
    case 4: return t('warning');
    case 5: return t('notice');
    case 7: return t('debug');
    default: return t('info');
  }
}

/** The chip for a syslog severity: errors rose, warnings lemon, debug muted.
 *  @param {number} sev @returns {{label: string, cls: string}} */
function _logsSevChip(sev) {
  const level = Number.isInteger(sev) && sev >= 0 && sev <= 7 ? sev : 6;
  const label = _logsSevName(level);
  if (level <= 3) return { label, cls: 'chip-rose' };
  if (level === 4) return { label, cls: 'chip-lemon' };
  if (level === 7) return { label, cls: 'chip-muted' };
  return { label, cls: 'chip' };
}

/** Ids from the anchor to the target, inclusive, in display order.
 *  @param {string[]} order @param {string} anchorId @param {string} targetId @returns {string[]} */
function _logsSelectRange(order, anchorId, targetId) {
  const to = order.indexOf(targetId);
  if (to < 0) return [];
  const from = order.indexOf(anchorId);
  if (from < 0) return [targetId];
  const lo = Math.min(from, to);
  const hi = Math.max(from, to);
  return order.slice(lo, hi + 1);
}

/** The name a line is filed under. Vigil's own lines have no host. */
function _logsHostLabel(entry) {
  if (entry.source === 'vigil') return t('Vigil');
  return entry.hostname || '—';
}

/** @param {string} iso */
function _logsTime(iso) {
  const when = new Date(iso);
  return Number.isNaN(when.getTime()) ? '—' : when.toLocaleString();
}

/** One result row. Every value is escaped; the message is text, never markup.
 *  @param {any} entry @param {boolean} picked @returns {string} */
function _logsRowHtml(entry, picked) {
  const chip = _logsSevChip(entry.severity);
  return `<tr class="logs-row${picked ? ' is-selected' : ''}" data-act="openLogLine" data-a1="${escAttr(entry.id)}">`
    + `<td class="logs-col-pick"><input type="checkbox" aria-label="${escAttr(t('Select line'))}"`
    + ` data-act="pickLogLine" data-a1="${escAttr(entry.id)}" data-a2="$event"${picked ? ' checked' : ''}></td>`
    + `<td><button type="button" class="logs-open mono" data-act="openLogLine" data-a1="${escAttr(entry.id)}">${escHtml(_logsTime(entry.ts))}</button></td>`
    + `<td class="logs-col-host">${escHtml(_logsHostLabel(entry))}</td>`
    + `<td class="logs-col-source">${escHtml(entry.source || '')}`
    + `<div class="logs-meta">${escHtml(entry.stream || '')}</div></td>`
    + `<td><span class="chip ${chip.cls}">${escHtml(chip.label)}</span></td>`
    + `<td><div class="logs-message">${escHtml(entry.message || '')}</div></td>`
    + '</tr>';
}

/** A 400 body, {field: message | [message]}, as one message per field.
 *  A message that is not about a field lands under _form.
 *  @param {Record<string, any>} body @returns {Record<string, string>} */
function _logsFieldErrors(body) {
  /** @type {Record<string, string>} */
  const out = {};
  for (const [key, value] of Object.entries(body || {})) {
    const first = Array.isArray(value) ? value.find((v) => typeof v === 'string') : value;
    if (typeof first !== 'string' || !first) continue;
    const name = key === 'detail' || key === 'non_field_errors' ? '_form' : key;
    out[name] = first;
  }
  return out;
}

/** The POST/PUT body of a rule from the form's values. The site is sent only
 *  for a site rule: the server takes the row's site from the writer otherwise.
 *  @param {Record<string, any>} form @returns {Record<string, any>} */
function _logsRuleBody(form) {
  const lines = (text) => String(text || '').split('\n').map((s) => s.trim()).filter(Boolean);
  const body = {
    name: String(form.name || '').trim(),
    enabled: !!form.enabled,
    scope: form.scope,
    target_tags: form.scope === 'tags'
      ? String(form.tags || '').split(',').map((s) => s.trim()).filter(Boolean) : [],
    target_host: form.scope === 'host' && form.host ? form.host : null,
    sources: [].concat(form.sources || []),
    streams: lines(form.streams),
    min_severity: Number(form.min_severity),
    exclude_patterns: lines(form.exclude_patterns),
    max_lines_per_minute: Number(form.max_lines_per_minute),
  };
  if (form.scope === 'site') body.site_id = form.site || null;
  return body;
}

/* ── Page state ──────────────────────────────────────────────────────── */

const logsState = {
  reviewRuns: /** @type {any[]} */ ([]),   // the Reviews tab's runs, for their draft buttons
  seq: 0,
  visited: false,
  rows: /** @type {any[]} */ ([]),
  byId: /** @type {Map<string, any>} */ (new Map()),
  next: /** @type {string|null} */ (null),
  loading: false,
  selected: /** @type {Set<string>} */ (new Set()),
  anchor: /** @type {string|null} */ (null),
  // The search on screen: what its next page and its export ask for, whatever
  // has been typed into the filters since.
  query: /** @type {Record<string, any>} */ ({}),
  queryAt: 0,
  aiOn: false,
  providers: /** @type {Array<{id: number, name: string, model?: string}>} */ ([]),
  analyses: /** @type {any[]} */ ([]),
  // The lines the open panel asks about, its columns, and their answers by key.
  analysisScope: /** @type {{ids: string[]} | {filter: Record<string, any>} | null} */ (null),
  analysisCols: /** @type {Array<{key: string, name: string}>} */ ([]),
  analysis: /** @type {Record<string, any>} */ ({}),
  analysisSeq: 0,
  filtersLoaded: false,
  sitesOn: false,
  rules: /** @type {Map<string, any>} */ (new Map()),
};

/** The filter bar as state. A custom range is typed as local time and goes
 *  out as the instant it names.
 *  @returns {Record<string, any>} */
function readLogsFilters() {
  const val = (id) => /** @type {HTMLInputElement} */ (document.getElementById(id)).value;
  const custom = val('logs-range') === 'custom';
  const local = (id) => (val(id) ? new Date(val(id)).toISOString() : null);
  return {
    range: val('logs-range') || '1h',
    since: custom ? local('logs-since') : null,
    until: custom ? local('logs-until') : null,
    host: val('logs-host'),
    site: val('logs-site'),
    tag: val('logs-tag').trim(),
    source: val('logs-source') ? [val('logs-source')] : [],
    stream: val('logs-stream').trim(),
    severity: val('logs-severity'),
    q: val('logs-q').trim(),
  };
}

function _logsSetStatus(text) {
  const el = document.getElementById('logs-status');
  if (el) el.textContent = text || '';
}

function _logsRenderRows() {
  const body = document.getElementById('logs-rows');
  if (!body) return;
  body.innerHTML = logsState.rows.map((e) => _logsRowHtml(e, logsState.selected.has(e.id))).join('');
  const empty = document.getElementById('logs-empty');
  if (empty) empty.hidden = logsState.rows.length > 0 || logsState.loading;
  const more = document.getElementById('logs-more');
  if (more) more.hidden = !logsState.next;
  _logsRenderSelection();
}

function _logsRenderSelection() {
  const count = logsState.selected.size;
  const bar = document.getElementById('logs-selection');
  if (bar) bar.hidden = count === 0;
  const label = document.getElementById('logs-selection-count');
  if (label) label.textContent = tn('{n} line selected', '{n} lines selected', count, { n: count });
  const analyse = document.getElementById('logs-analyse-btn');
  if (analyse) analyse.hidden = !logsState.aiOn || count === 0;
  const results = document.getElementById('logs-analyse-results');
  if (results) results.hidden = !logsState.aiOn || logsState.rows.length === 0;
}

/** @param {{entries: any[], next: string|null}} page */
function _logsAcceptPage(page) {
  logsState.rows = _logsAppendPage(logsState.rows, page);
  for (const entry of logsState.rows) logsState.byId.set(entry.id, entry);
  logsState.next = _logsNextCursor(page);
  _logsRenderRows();
}

/** Search from the first page for the filters now on screen. An answer that
 *  arrives after the filters changed again is dropped, not drawn over.
 *  @returns {Promise<void>} */
async function runLogsSearch() {
  const seq = ++logsState.seq;
  logsState.loading = true;
  logsState.rows = [];
  logsState.byId = new Map();
  logsState.next = null;
  logsState.selected = new Set();
  logsState.anchor = null;
  logsState.query = readLogsFilters();
  logsState.queryAt = Date.now();
  _logsRenderRows();
  _logsSetStatus(t('Searching…'));
  try {
    const page = await apiJson(_logsPageUrl(logsState.query, null, LOGS_PAGE_SIZE, logsState.queryAt));
    if (seq !== logsState.seq) return;
    _logsAcceptPage(page);
    _logsSetStatus('');
  } catch (e) {
    if (seq !== logsState.seq) return;
    _logsSetStatus(t('Could not load log lines.'));
    showToast(e.message, 'error');
  } finally {
    if (seq === logsState.seq) { logsState.loading = false; _logsRenderRows(); }
  }
}

/** The next page for the same filters, when the list reaches its end.
 *  @returns {Promise<void>} */
async function loadMoreLogs() {
  if (logsState.loading || !logsState.next) return;
  const seq = logsState.seq;
  logsState.loading = true;
  try {
    const page = await apiJson(_logsPageUrl(logsState.query, logsState.next, LOGS_PAGE_SIZE, logsState.queryAt));
    if (seq === logsState.seq) _logsAcceptPage(page);
  } catch (e) {
    if (seq === logsState.seq) showToast(e.message, 'error');
  } finally {
    if (seq === logsState.seq) { logsState.loading = false; _logsRenderRows(); }
  }
}

function submitLogsFilters(ev) {
  if (ev && ev.preventDefault) ev.preventDefault();
  runLogsSearch();
}

function changeLogsRange(sel) {
  const custom = document.getElementById('logs-custom');
  if (custom) custom.hidden = sel.value !== 'custom';
  if (sel.value !== 'custom') runLogsSearch();
}

function resetLogsFilters() {
  for (const id of ['logs-host', 'logs-site', 'logs-tag', 'logs-source', 'logs-stream', 'logs-severity', 'logs-q']) {
    const el = /** @type {HTMLInputElement} */ (document.getElementById(id));
    if (el) el.value = '';
  }
  const range = /** @type {HTMLSelectElement} */ (document.getElementById('logs-range'));
  if (range) range.value = '1h';
  const custom = document.getElementById('logs-custom');
  if (custom) custom.hidden = true;
  runLogsSearch();
}

/** Save the search on screen as a file, and say so when it was cut short.
 *  @returns {Promise<void>} */
async function exportLogs() {
  const btn = /** @type {HTMLButtonElement|null} */ (document.getElementById('logs-export-btn'));
  if (btn) btn.disabled = true;
  try {
    const res = await fetch(_logsExportUrl(logsState.query, logsState.queryAt), { credentials: 'same-origin' });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(body.detail || t('Could not export the lines.'));
    }
    const url = URL.createObjectURL(await res.blob());
    const link = document.createElement('a');
    link.href = url;
    link.download = 'vigil-logs.ndjson';
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    if (res.headers.get('X-Logs-Truncated')) {
      showToast(t('The export reached its size limit and holds only the newest lines. Narrow the search for the rest.'), 'warning');
    }
  } catch (e) {
    showToast(e.message, 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

/* ── Selection ───────────────────────────────────────────────────────── */

/** A checkbox click. Shift extends the selection from the last line picked.
 *  @param {string} id @param {MouseEvent} [ev] */
function pickLogLine(id, ev) {
  const order = logsState.rows.map((e) => e.id);
  const range = ev && ev.shiftKey && logsState.anchor
    ? _logsSelectRange(order, logsState.anchor, id) : [id];
  const on = !logsState.selected.has(id);
  for (const pid of range) {
    if (on) logsState.selected.add(pid); else logsState.selected.delete(pid);
  }
  logsState.anchor = id;
  _logsMarkPicked();
}

/** Show the selection on the rows already there. Drawing them again would
 *  take the keyboard's place in the list away. */
function _logsMarkPicked() {
  for (const el of document.querySelectorAll('#logs-rows .logs-row')) {
    const row = /** @type {HTMLElement} */ (el);
    const on = logsState.selected.has(row.dataset.a1 || '');
    row.classList.toggle('is-selected', on);
    const box = /** @type {HTMLInputElement|null} */ (row.querySelector('input[type="checkbox"]'));
    if (box) box.checked = on;
  }
  _logsRenderSelection();
}

function clearLogsSelection() {
  logsState.selected = new Set();
  logsState.anchor = null;
  _logsMarkPicked();
}

/** The search on screen as an analysis filter: the same names the search URL
 *  carries, with the time range as the instants it meant.
 *  @param {Record<string, any>} state @param {number} nowMs @returns {Record<string, any>} */
function _logsAnalyseFilter(state, nowMs) {
  /** @type {Record<string, any>} */
  const filter = {};
  for (const [key, value] of new URLSearchParams(_logsQuery(state, nowMs))) {
    if (key === 'source') filter.source = [...(filter.source || []), value];
    else filter[key] = value;
  }
  return filter;
}

/** The analyse request body for one provider. The question travels only when
 *  there is one, so the prompt stays a clean log read by default.
 *  @param {{ids: string[]} | {filter: Record<string, any>}} scope
 *  @param {number} providerId @param {string} [question] @returns {Record<string, any>} */
function _logsAnalyseBody(scope, providerId, question) {
  /** @type {Record<string, any>} */
  const body = { ...scope, provider_id: providerId };
  const asked = String(question == null ? '' : question).trim().slice(0, 1000);
  if (asked) body.question = asked;
  return body;
}

/** A finding's severity in words and its chip colour.
 *  @param {string} severity @returns {{label: string, cls: string}} */
function _logsFindingChip(severity) {
  if (severity === 'critical') return { label: t('critical'), cls: 'chip-rose' };
  if (severity === 'error') return { label: t('error'), cls: 'chip-rose' };
  if (severity === 'warning') return { label: t('warning'), cls: 'chip-lemon' };
  return { label: t('info'), cls: '' };
}

/** How many of a finding's lines get a link before the rest are counted. */
const LOGS_CITED_SHOWN = 12;

/** The findings, escaped: the model's prose is as untrusted as the log text
 *  it was written about. Cited lines are links to the line itself.
 *  @param {Array<{title?: string, severity?: string, evidence?: string[], explanation?: string}>|null|undefined} findings
 *  @param {Record<string, {hostname: string|null, ts: string}>} [lines] */
function _logsFindingsHtml(findings, lines) {
  if (!Array.isArray(findings)) return '';
  return findings.map((f) => {
    const chip = _logsFindingChip(f.severity || '');
    const cited = f.evidence || [];
    const refs = cited.slice(0, LOGS_CITED_SHOWN).map((id) => {
      const entry = (lines || {})[id];
      const label = entry ? `${_logsHostLabel(entry)} · ${_logsTime(entry.ts)}` : t('Line {id}', { id: String(id).slice(0, 8) });
      return `<button type="button" class="logs-finding-ref" `
        + `data-act="openCitedLine" data-a1="${escAttr(id)}">${escHtml(label)}</button>`;
    }).join('');
    const more = cited.length - LOGS_CITED_SHOWN;
    return '<div class="logs-finding">'
      + `<div class="logs-finding-title"><span class="chip ${chip.cls}">${escHtml(chip.label)}</span> ${escHtml(f.title || '')}</div>`
      + `<div class="logs-finding-text">${escHtml(f.explanation || '')}</div>`
      + (refs ? `<div class="logs-finding-refs">${refs}${more > 0
        ? `<span class="logs-meta">${escHtml(tn('and {n} more line', 'and {n} more lines', more, { n: more }))}</span>` : ''}</div>` : '')
      + '</div>';
  }).join('');
}

/** The buttons that hand a draft to its real editor. `key` is the run in
 *  `logsState.analysis` the draft came back on.
 *  @param {string} key @param {{task_yaml?: string|null, alert_rule?: object|null}|null|undefined} drafts */
function _logsDraftButtonsHtml(key, drafts) {
  const button = (act, label) => `<button type="button" class="btn btn-outline btn-sm" `
    + `data-act="${act}" data-a1="${escAttr(key)}">${escHtml(label)}</button>`;
  return (drafts && drafts.task_yaml ? button('logsOpenTaskDraft', t('Open draft task')) : '')
    + (drafts && drafts.alert_rule ? button('logsOpenRuleDraft', t('Open draft alert rule')) : '');
}

/** One provider's answer. Model prose and draft errors arrive as text; the
 *  drafts never render here, they only open editors.
 *  @param {string} key @param {any} run */
function _logsAnalysisBodyHtml(key, run) {
  if (run.error) return `<div class="logs-analysis-error">${escHtml(run.error)}</div>`;
  const analysis = run.analysis || {};
  const rejected = run.rejected || {};
  const buttons = _logsDraftButtonsHtml(key, analysis);
  const note = (text) => `<div class="logs-meta">${escHtml(text)}</div>`;
  return `<p class="logs-analysis-summary">${escHtml(analysis.summary || '')}</p>`
    + _logsFindingsHtml(analysis.findings, run.lines)
    + (buttons ? `<div class="logs-analysis-drafts">${buttons}</div>`
      + note(t('Drafts open in their editor. Nothing is saved or run until you do it.')) : '')
    + (rejected.task ? note(t('The suggested task was left out: {why}', { why: rejected.task })) : '')
    + (rejected.rule ? note(t('The suggested alert rule was left out: {why}', { why: rejected.rule })) : '')
    + (run.dropped_lines
      ? note(tn('{n} older line did not fit and was not read.',
        '{n} older lines did not fit and were not read.', run.dropped_lines, { n: run.dropped_lines }))
      : '');
}

/** @param {string} key @param {string} name @param {any} run */
function _logsAnalysisColHtml(key, name, run) {
  const took = run && run.elapsed_ms != null
    ? t('{n} s', { n: (run.elapsed_ms / 1000).toFixed(1) }) : '';
  return '<div class="logs-analysis-col">'
    + `<div class="logs-analysis-name"><span>${escHtml(name)}</span><span class="logs-meta">${escHtml(took)}</span></div>`
    + (run ? _logsAnalysisBodyHtml(key, run) : loadingHtml(t('Reading the lines…')))
    + '</div>';
}

function _logsRenderAnalysis() {
  const cols = document.getElementById('logs-analysis-cols');
  if (!cols) return;
  cols.innerHTML = logsState.analysisCols
    .map((c) => _logsAnalysisColHtml(c.key, c.name, logsState.analysis[c.key])).join('');
}

/** Open the panel on some lines. Nothing is sent until its button is pressed:
 *  which model reads the lines, and the question, are chosen first.
 *  @param {{ids: string[]} | {filter: Record<string, any>}} scope @param {string} about */
function _logsOpenAnalysis(scope, about) {
  const panel = document.getElementById('logs-analysis');
  if (!panel || !logsState.providers.length) return;
  logsState.analysisSeq++;
  logsState.analysisScope = scope;
  logsState.analysis = {};
  logsState.analysisCols = [];
  _logsRenderAnalysis();
  _logsAnalysisBusy(false);
  document.getElementById('logs-analysis-about').textContent = about;
  const past = /** @type {HTMLSelectElement|null} */ (document.getElementById('logs-analysis-past'));
  if (past) past.value = '';
  panel.hidden = false;
  panel.scrollIntoView({ block: 'nearest' });
  document.getElementById('logs-analysis-question').focus();
}

function analyseLogsSelection() {
  const ids = [...logsState.selected];
  _logsOpenAnalysis({ ids }, tn('{n} selected line', '{n} selected lines', ids.length, { n: ids.length }));
}

function analyseLogsResults() {
  _logsOpenAnalysis({ filter: _logsAnalyseFilter(logsState.query, logsState.queryAt) },
    t('The newest lines of the search on screen, at most 2,000'));
}

function _logsAnalysisBusy(busy) {
  const run = /** @type {HTMLButtonElement|null} */ (document.getElementById('logs-analysis-run'));
  if (run) run.disabled = busy;
}

/** One request per chosen provider, all in flight at once, so a slow local
 *  model only holds up its own column. An answer to an earlier question is
 *  dropped, not drawn over the current one.
 *  @param {Event} [ev] @returns {Promise<void>} */
async function runLogsAnalysis(ev) {
  if (ev && ev.preventDefault) ev.preventDefault();
  const scope = logsState.analysisScope;
  if (!scope) { showToast(t('Select some lines first.'), 'info'); return; }
  const val = (id) => /** @type {HTMLInputElement} */ (document.getElementById(id)).value;
  const picked = val('logs-analysis-provider');
  const asked = logsState.providers.filter((p) => !picked || String(p.id) === picked);
  const question = val('logs-analysis-question');
  const seq = ++logsState.analysisSeq;
  logsState.analysis = {};
  logsState.analysisCols = asked.map((p) => ({ key: String(p.id), name: p.name }));
  _logsAnalysisBusy(true);
  _logsRenderAnalysis();
  await Promise.all(asked.map(async (p) => {
    let run;
    try {
      run = await apiJson('/api/v1/logs/analyse/', {
        method: 'POST', body: JSON.stringify(_logsAnalyseBody(scope, p.id, question)),
      });
    } catch (e) {
      run = { error: e.message };
    }
    if (seq !== logsState.analysisSeq) return;
    logsState.analysis[String(p.id)] = run;
    _logsRenderAnalysis();
  }));
  if (seq === logsState.analysisSeq) _logsAnalysisBusy(false);
  loadLogsAnalyses();
}

function closeLogsAnalysis() {
  logsState.analysisSeq++;
  logsState.analysisScope = null;
  const panel = document.getElementById('logs-analysis');
  if (panel) panel.hidden = true;
}

/** An earlier analysis in the list of them: when, who answered, and what was
 *  asked or else how the answer began.
 *  @param {any} row @returns {string} */
function _logsPastLabel(row) {
  const about = (row.scope && row.scope.question)
    || (row.result && row.result.analysis && row.result.analysis.summary) || '';
  return `${_logsTime(row.created_at)} · ${row.provider} · ${String(about).slice(0, 60)}`;
}

/** Who may be asked, and what the caller asked before. Without an answer the
 *  analyse buttons stay hidden; the lines themselves do not depend on it.
 *  @returns {Promise<void>} */
async function loadLogsAnalyses() {
  let data;
  try {
    data = await apiJson('/api/v1/logs/analyses/');
  } catch (e) {
    return; // state-ok: the analyse buttons stay as they were
  }
  logsState.providers = data.providers || [];
  logsState.analyses = data.analyses || [];
  logsState.aiOn = logsState.providers.length > 0;
  const pick = /** @type {HTMLSelectElement|null} */ (document.getElementById('logs-analysis-provider'));
  if (pick) {
    const before = pick.value;
    pick.innerHTML = (logsState.providers.length > 1
      ? `<option value="">${escHtml(t('Every model, side by side'))}</option>` : '')
      + logsState.providers.map((p) => `<option value="${escAttr(p.id)}">${escHtml(p.name)}</option>`).join('');
    if (logsState.providers.some((p) => String(p.id) === before)) pick.value = before;
  }
  const past = /** @type {HTMLSelectElement|null} */ (document.getElementById('logs-analysis-past'));
  if (past) {
    past.hidden = logsState.analyses.length === 0;
    past.innerHTML = `<option value="">${escHtml(t('Earlier analyses'))}</option>`
      + logsState.analyses.map((r) => `<option value="${escAttr(r.id)}">${escHtml(_logsPastLabel(r))}</option>`).join('');
  }
  _logsRenderSelection();
}

/** @param {string} id */
function openPastAnalysis(id) {
  const row = logsState.analyses.find((r) => r.id === id);
  if (!row) return;
  logsState.analysisSeq++;
  _logsAnalysisBusy(false);
  logsState.analysis = { [row.id]: row.result };
  logsState.analysisCols = [{ key: row.id, name: `${row.provider} · ${_logsTime(row.created_at)}` }];
  const asked = /** @type {HTMLInputElement} */ (document.getElementById('logs-analysis-question'));
  asked.value = (row.scope && row.scope.question) || '';
  _logsRenderAnalysis();
}

/** A line a finding cites. It may be past the page on screen, or gone: an
 *  analysis outlives the lines it read.
 *  @param {string} id @returns {Promise<void>} */
async function openCitedLine(id) {
  if (!logsState.byId.has(id)) {
    try {
      const page = await apiJson(_logsContextUrl(id));
      const entry = page.entries.find((e) => e.id === id);
      if (entry) logsState.byId.set(id, entry);
    } catch (e) {
      showToast(e.status === 404 ? t('That line is no longer kept.') : e.message, 'info');
      return;
    }
  }
  openLogLine(id);
}

/** The answer a draft button belongs to: on the Search tab, or a review's run.
 *  @param {string} key */
function _logsRun(key) {
  const run = logsState.reviewRuns.find((r) => r.id === key);
  return logsState.analysis[key] || (run && run.result);
}

/** @param {string} key */
function logsOpenTaskDraft(key) {
  const run = _logsRun(key);
  const yaml = run && run.analysis && run.analysis.task_yaml;
  if (yaml) openTaskModal({ yaml });
}

/** The server sends a draft without an id, and none is passed on: the editor
 *  must make a new rule, never open one that exists.
 *  @param {string} key */
function logsOpenRuleDraft(key) {
  const run = _logsRun(key);
  const rule = run && run.analysis && run.analysis.alert_rule;
  if (rule) openRuleForm({ ...rule, id: undefined });
}

/* ── Side panel and context ──────────────────────────────────────────── */

function _logsPanelToggle(open) {
  const panel = document.getElementById('logs-detail-panel');
  const overlay = document.getElementById('logs-detail-overlay');
  if (panel) panel.classList.toggle('open', open);
  if (overlay) overlay.classList.toggle('open', open);
}

/** @param {string} id */
function openLogLine(id) {
  const entry = logsState.byId.get(id);
  const body = document.getElementById('logs-detail-body');
  if (!entry || !body) return;
  const fields = entry.fields && Object.keys(entry.fields).length
    ? JSON.stringify(entry.fields, null, 2) : '';
  body.innerHTML = '<dl>'
    + `<dt>${escHtml(t('Time'))}</dt><dd>${escHtml(_logsTime(entry.ts))}</dd>`
    + `<dt>${escHtml(t('Received'))}</dt><dd>${escHtml(_logsTime(entry.received_at))}</dd>`
    + `<dt>${escHtml(t('Host'))}</dt><dd>${escHtml(_logsHostLabel(entry))}</dd>`
    + `<dt>${escHtml(t('Source'))}</dt><dd>${escHtml(entry.source || '')}</dd>`
    + `<dt>${escHtml(t('Stream'))}</dt><dd>${escHtml(entry.stream || '—')}</dd>`
    + `<dt>${escHtml(t('Severity'))}</dt><dd>${escHtml(_logsSevChip(entry.severity).label)}</dd>`
    + '</dl>'
    + `<pre class="logs-detail-message" id="logs-detail-message"></pre>`
    + (fields ? `<div class="form-label">${escHtml(t('Fields'))}</div>`
      + '<pre class="logs-detail-message" id="logs-detail-fields"></pre>' : '')
    + `<div><button type="button" class="btn btn-outline btn-sm" data-act="showLogContext" data-a1="${escAttr(id)}">${escHtml(t('Show context'))}</button></div>`
    + '<div id="logs-detail-context"></div>';
  // textContent: the message and the fields are the host's own words.
  body.querySelector('#logs-detail-message').textContent = entry.message || '';
  const fieldBox = body.querySelector('#logs-detail-fields');
  if (fieldBox) fieldBox.textContent = fields;
  _logsPanelToggle(true);
}

function closeLogDetail() {
  _logsPanelToggle(false);
}

/** The lines from the same host and stream around the one clicked.
 *  @param {string} id */
async function showLogContext(id) {
  const box = document.getElementById('logs-detail-context');
  if (!box) return;
  showLoading(box, t('Loading context…'));
  try {
    const page = await apiJson(_logsContextUrl(id));
    box.innerHTML = `<div class="form-label">${escHtml(t('Context'))}</div>`
      + '<div class="logs-context-list" id="logs-context-list"></div>';
    const list = box.querySelector('#logs-context-list');
    for (const entry of page.entries || []) {
      const row = document.createElement('div');
      row.className = 'logs-context-line' + (entry.id === page.anchor ? ' is-anchor' : '');
      const when = document.createElement('span');
      when.className = 'logs-meta';
      when.textContent = _logsTime(entry.ts);
      const text = document.createElement('span');
      text.className = 'logs-message';
      text.textContent = entry.message || '';
      row.append(when, text);
      list?.appendChild(row);
    }
  } catch (e) {
    box.textContent = e.message || t('Could not load context.');
  }
}

/* ── Pickers, sites and AI: read once per visit ──────────────────────── */

async function _logsFillFilters() {
  if (logsState.filtersLoaded) return;
  logsState.filtersLoaded = true;
  const hosts = await fetchAllHosts();
  const hostSel = /** @type {HTMLSelectElement|null} */ (document.getElementById('logs-host'));
  const ruleHost = /** @type {HTMLSelectElement|null} */ (document.getElementById('logs-rule-host'));
  const tags = new Set();
  const options = hosts.map((h) => {
    const opt = document.createElement('option');
    opt.value = h.id;
    opt.textContent = h.hostname;
    return opt;
  });
  for (const h of hosts) for (const tag of (h.tags || [])) tags.add(String(tag));
  for (const sel of [hostSel, ruleHost]) {
    if (!sel) continue;
    if (sel === ruleHost) {
      const blank = document.createElement('option');
      blank.value = '';
      blank.textContent = t('Choose a host…');
      sel.appendChild(blank);
    }
    for (const opt of options) sel.appendChild(opt.cloneNode(true));
  }
  fillLiveHosts(hosts);
  const tagList = document.getElementById('logs-tag-list');
  if (tagList) {
    tagList.innerHTML = [...tags].sort().map((tag) => `<option value="${escAttr(tag)}"></option>`).join('');
  }
  await _logsFillSites();
  await loadLogsAnalyses();
  // The rules may have been drawn before the host names were known.
  renderLogRules();
}

/** Sites exist only where the sites app is installed. Without it the site
 *  filter and the rule's site choice stay hidden. */
async function _logsFillSites() {
  let sites = [];
  try {
    const rows = await apiJson('/api/v1/sites/');
    sites = Array.isArray(rows) ? rows : (rows.results || []);
    logsState.sitesOn = true;
  } catch (e) {
    logsState.sitesOn = false;
  }
  const group = document.getElementById('logs-site-group');
  if (group) group.hidden = !logsState.sitesOn;
  const scopeSite = /** @type {HTMLOptionElement|null} */ (document.getElementById('logs-rule-scope-site'));
  if (scopeSite) scopeSite.hidden = !logsState.sitesOn;
  for (const id of ['logs-site', 'logs-rule-site']) {
    const sel = document.getElementById(id);
    if (!sel) continue;
    for (const s of sites) {
      const opt = document.createElement('option');
      opt.value = s.id;
      opt.textContent = s.name;
      sel.appendChild(opt);
    }
  }
}

/* ── Rules tab ───────────────────────────────────────────────────────── */

/** Who a rule applies to, in words. */
function _logsScopeText(rule) {
  if (rule.scope === 'tags') return t('Tags: {tags}', { tags: (rule.target_tags || []).join(', ') });
  if (rule.scope === 'host') {
    const opt = /** @type {HTMLSelectElement|null} */ (document.getElementById('logs-rule-host'));
    const found = opt ? [...opt.options].find((o) => o.value === rule.target_host) : null;
    return found ? found.textContent : t('One host');
  }
  if (rule.scope === 'site') return t('One site');
  return t('Every host');
}

async function loadLogRules() {
  try {
    const body = await apiJson('/api/v1/logs/rules/');
    logsState.rules = new Map((body.rules || []).map((r) => [r.id, r]));
    renderLogRules();
  } catch (e) {
    showToast(e.message, 'error');
  }
}

function renderLogRules() {
  const body = document.getElementById('logs-rule-rows');
  if (!body) return;
  const rules = [...logsState.rules.values()];
  body.innerHTML = rules.map((r) => {
    const chip = _logsSevChip(r.min_severity);
    const sources = (r.sources || []).length ? r.sources.join(', ') : t('All sources');
    const state = r.enabled ? `<span class="chip chip-mint">${escHtml(t('On'))}</span>`
      : `<span class="chip chip-muted">${escHtml(t('Off'))}</span>`;
    return '<tr>'
      + `<td>${escHtml(r.name)}</td>`
      + `<td class="logs-col-scope">${escHtml(_logsScopeText(r))}</td>`
      + `<td class="logs-col-sources">${escHtml(sources)}</td>`
      + `<td><span class="chip ${chip.cls}">${escHtml(chip.label)}</span></td>`
      + `<td>${state}</td>`
      + '<td><div class="logs-rule-actions">'
      + `<button type="button" class="btn btn-outline btn-xs" data-act="openLogRule" data-a1="${escAttr(r.id)}">${escHtml(t('Edit'))}</button> `
      + `<button type="button" class="btn btn-rose btn-xs" data-act="deleteLogRule" data-a1="${escAttr(r.id)}">${escHtml(t('Delete'))}</button>`
      + '</div></td></tr>';
  }).join('');
  const empty = document.getElementById('logs-rules-empty');
  if (empty) empty.hidden = rules.length > 0;
}

/** Show each field's own message beside it; a message that is not about a
 *  field goes under the form.
 *  @param {Record<string, any>} errors */
function _logsShowRuleErrors(errors) {
  const form = document.getElementById('logs-rule-form');
  if (!form) return;
  for (const el of form.querySelectorAll('[data-field-error]')) el.textContent = '';
  const formError = document.getElementById('logs-rule-error');
  if (formError) formError.textContent = '';
  for (const [field, message] of Object.entries(errors)) {
    if (field === '_form') {
      if (formError) formError.textContent = message;
      continue;
    }
    const slot = form.querySelector(`[data-field-error="${field}"]`);
    if (slot) slot.textContent = message; else if (formError) formError.textContent = message;
  }
}

function _logsRuleModal(open) {
  for (const id of ['logs-rule-overlay', 'logs-rule-modal']) {
    const el = document.getElementById(id);
    if (el) el.classList.toggle('open', open);
  }
}

/** @param {string} [id] a rule to edit, or none for a new one */
function openLogRule(id) {
  const form = /** @type {HTMLFormElement|null} */ (document.getElementById('logs-rule-form'));
  if (!form) return;
  const rule = id ? logsState.rules.get(id) : null;
  const val = (name, value) => { const el = /** @type {HTMLInputElement} */ (document.getElementById(name)); if (el) el.value = value; };
  const check = (name, value) => { const el = /** @type {HTMLInputElement} */ (document.getElementById(name)); if (el) el.checked = value; };
  document.getElementById('logs-rule-title').textContent = rule ? t('Edit shipping rule') : t('New shipping rule');
  val('logs-rule-id', rule ? rule.id : '');
  val('logs-rule-name', rule ? rule.name : '');
  check('logs-rule-enabled', rule ? !!rule.enabled : true);
  val('logs-rule-scope', rule ? rule.scope : 'all');
  val('logs-rule-site', rule && rule.site_id ? rule.site_id : '');
  val('logs-rule-tags', rule ? (rule.target_tags || []).join(', ') : '');
  val('logs-rule-host', rule && rule.target_host ? rule.target_host : '');
  val('logs-rule-streams', rule ? (rule.streams || []).join('\n') : '');
  val('logs-rule-min', String(rule ? rule.min_severity : 6));
  val('logs-rule-exclude', rule ? (rule.exclude_patterns || []).join('\n') : '');
  val('logs-rule-rate', String(rule ? rule.max_lines_per_minute : 600));
  for (const box of form.querySelectorAll('input[name="logs-rule-source"]')) {
    const input = /** @type {HTMLInputElement} */ (box);
    input.checked = !!rule && (rule.sources || []).includes(input.value);
  }
  _logsShowRuleErrors({});
  changeLogRuleScope(/** @type {HTMLSelectElement} */ (document.getElementById('logs-rule-scope')));
  _logsRuleModal(true);
}

function closeLogRule() {
  _logsRuleModal(false);
}

/** Show only the target field the chosen scope needs.
 *  @param {HTMLSelectElement} sel */
function changeLogRuleScope(sel) {
  const scope = sel.value;
  const show = (id, on) => { const el = document.getElementById(id); if (el) el.hidden = !on; };
  show('logs-rule-site-group', scope === 'site' && logsState.sitesOn);
  show('logs-rule-tags-group', scope === 'tags');
  show('logs-rule-host-group', scope === 'host');
}

/** Read the rule form into the shape the API takes.
 *  @returns {Record<string, any>} */
function _logsReadRuleForm() {
  const val = (id) => /** @type {HTMLInputElement} */ (document.getElementById(id)).value;
  const sources = [...document.querySelectorAll('input[name="logs-rule-source"]')]
    .filter((box) => /** @type {HTMLInputElement} */ (box).checked)
    .map((box) => /** @type {HTMLInputElement} */ (box).value);
  return {
    name: val('logs-rule-name'),
    enabled: /** @type {HTMLInputElement} */ (document.getElementById('logs-rule-enabled')).checked,
    scope: val('logs-rule-scope'),
    site: val('logs-rule-site'),
    tags: val('logs-rule-tags'),
    host: val('logs-rule-host'),
    sources,
    streams: val('logs-rule-streams'),
    min_severity: val('logs-rule-min'),
    exclude_patterns: val('logs-rule-exclude'),
    max_lines_per_minute: val('logs-rule-rate'),
  };
}

/** @param {SubmitEvent|Event} [ev] */
async function saveLogRule(ev) {
  if (ev && ev.preventDefault) ev.preventDefault();
  const id = /** @type {HTMLInputElement} */ (document.getElementById('logs-rule-id')).value;
  const url = id ? `/api/v1/logs/rules/${encodeURIComponent(id)}/` : '/api/v1/logs/rules/';
  const save = /** @type {HTMLButtonElement|null} */ (document.getElementById('logs-rule-save'));
  if (save) save.disabled = true;
  try {
    await apiJson(url, { method: id ? 'PUT' : 'POST', body: JSON.stringify(_logsRuleBody(_logsReadRuleForm())) });
    _logsRuleModal(false);
    showToast(t('Rule saved'), 'success');
    loadLogRules();
  } catch (e) {
    _logsShowRuleErrors(e.status === 400 ? _logsFieldErrors(e.body) : { _form: e.message });
  } finally {
    if (save) save.disabled = false;
  }
}

/** @param {string} id */
async function deleteLogRule(id) {
  const rule = logsState.rules.get(id);
  const ok = await confirmModal(
    t('Delete the rule "{name}"? Lines it already kept stay where they are.', { name: rule ? rule.name : '' }),
    { title: t('Delete rule'), confirmText: t('Delete'), danger: true });
  if (!ok) return;
  try {
    await apiJson(`/api/v1/logs/rules/${encodeURIComponent(id)}/`, { method: 'DELETE' });
    loadLogRules();
  } catch (e) {
    showToast(e.message, 'error');
  }
}

/* ── Retention ───────────────────────────────────────────────────────── */

async function loadLogRetention() {
  try {
    const body = await apiJson('/api/v1/logs/retention/');
    const input = /** @type {HTMLInputElement} */ (document.getElementById('logs-retention-days'));
    if (input) input.value = String(body.days);
  } catch (e) {
    showToast(e.message, 'error');
  }
}

/** Only an administrator of the whole install gets the button; the server
 *  refuses anyone else, and that reason lands beside the field.
 *  @param {Event} [ev] */
async function saveLogRetention(ev) {
  if (ev && ev.preventDefault) ev.preventDefault();
  const input = /** @type {HTMLInputElement} */ (document.getElementById('logs-retention-days'));
  const error = document.getElementById('logs-retention-error');
  if (error) error.textContent = '';
  try {
    const body = await apiJson('/api/v1/logs/retention/', { method: 'PUT', body: JSON.stringify({ days: Number(input.value) }) });
    input.value = String(body.days);
    showToast(t('Retention saved'), 'success');
  } catch (e) {
    /** @type {Record<string, string>} */
    const fields = e.status === 400 ? _logsFieldErrors(e.body) : { _form: e.message };
    if (error) error.textContent = fields.days || fields._form || t('Could not save retention.');
  }
}

/* ── Page entry, infinite scroll and navigation ──────────────────────── */

/** Opening the page: fill the pickers once, read the Rules tab when this user
 *  has it, and search on the first visit. */
function loadLogsPage() {
  _logsFillFilters();
  if (document.getElementById('logs-rule-rows')) loadLogRules();
  if (document.getElementById('logs-retention-form')) loadLogRetention();
  loadLogReviews();
  if (!logsState.visited) {
    logsState.visited = true;
    runLogsSearch();
  }
}

// Infinite scroll: the sentinel under the table asks for the next page as it
// comes into view. Where observers are missing, the Load more button serves.
if (typeof IntersectionObserver === 'function') {
  const sentinel = document.getElementById('logs-sentinel');
  if (sentinel) {
    // The list scrolls in its own box, which can end below the fold: watch
    // that box, not the window.
    logsState.observer = new IntersectionObserver((entries) => {
      const page = document.getElementById('page-logs');
      if (page && page.classList.contains('active') && entries.some((e) => e.isIntersecting)) loadMoreLogs();
    }, { root: sentinel.parentElement, rootMargin: '200px' });
    logsState.observer.observe(sentinel);
  }
}

// The page's entry is wired through navigateTo, which vigil-nav.js owns; a
// script loaded without it (a unit test) has no page to open.
if (typeof navigateTo === 'function') {
  const _logsNavigateTo = navigateTo;
  window.navigateTo = function (page) {
    _logsNavigateTo(page);
    if (page === 'logs') loadLogsPage();
  };
}
