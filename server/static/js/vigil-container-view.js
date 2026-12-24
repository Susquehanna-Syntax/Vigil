// @ts-check
// vigil-container-view.js
// Owns: one container in full, in place of the Containers page's list: its
//   settings, environment, storage, network, live log and usage.
// HTML: templates/pages/_containers.html (#ctr-view)
// Depends on: vigil-containers.js (the open channel _ctrLive, _ctrUnlock,
//   _ctrCanAct, _ctrStateBadge, CTR_OPS, containersHostId), vigil-utils.js (escHtml,
//   escAttr, formatBytes, delegateClick, showToast, totpPrompt, tok, termHtml,
//   termPlain, termNewState, t, tn), Chart.js.
// API: the docker channel's inspect, logs and stats (apps/remote/docker_ws.py).
//
// Everything the host says is data: it goes through escHtml or textContent.

const CV_MASKED = '•••';
const CV_LOG_MAX = 5000;
const CV_POINTS = 150;   // five minutes, a sample every two seconds

/** The open container. A name outlives an update, an id does not.
 *  @type {{live: any, name: string, tab: string, info: any, shown: any[]|null, id: string, state: string, stopLog: (() => void)|null,
 *  lines: string[], fresh: string[], ansi: any, drawing: boolean, hits: number, now: number, last: any, points: any[], charts: any[]}|null} */
let _cv = null;
/** How logs are shown; kept from one container to the next. */
const cvLog = { follow: true, timestamps: false, wrap: false, tail: 100 };

const _cvEl = (id) => document.getElementById(id);

/** @param {string} name @param {string} [tab] */
function openContainerView(name, tab = 'overview') {
  if (!_ctrLive || !_ctrLive.rows) return;
  closeContainerView();
  _cv = { live: _ctrLive, name, tab: '', info: null, shown: null, id: '', state: '', stopLog: null,
    lines: [], fresh: [], ansi: termNewState(), drawing: false, hits: 0, now: -1, last: null, points: [], charts: [] };
  _cvEl('page-containers').classList.add('is-viewing');
  _cvEl('ctr-view').hidden = false;
  _cvEl('cv-name').textContent = name;
  _cvEl('cv-title').textContent = name;
  _cvEl('cv-log').replaceChildren();
  /** @type {HTMLInputElement} */ (_cvEl('cv-log-q')).value = '';
  _cvDrawInfo();
  paintContainerView();
  _cvTab(tab);
  _cvEl('cv-title').focus();
}

function closeContainerView() {
  const view = _cv;
  if (!view) return;
  _cv = null;
  if (view.stopLog) view.stopLog();
  view.charts.forEach((chart) => chart.destroy());
  // Shown values and log lines do not stay in the page behind the list.
  for (const id of ['cv-env', 'cv-log', 'cv-charts']) _cvEl(id).replaceChildren();
  _cvEl('page-containers').classList.remove('is-viewing');
  _cvEl('ctr-view').hidden = true;
}

function _cvRow() {
  return [..._cv.live.rows.values()].find((c) => c.name === _cv.name) || null;
}

/** The head, from the live rows. Called whenever they change. */
function paintContainerView() {
  if (!_cv) return;
  const c = _cvRow();
  const doing = c && _cv.live.busy.get(c.name);
  _ctrSetHtml(_cvEl('cv-state'), doing ? `<span class="ctr-state partial">${escHtml(CTR_OPS[doing.op].doing())}</span>` : c ? _ctrStateBadge(c) + _ctrHealthBadge(c) : `<span class="ctr-state stopped">${escHtml(t('not on this host any more'))}</span>`);
  _cvEl('cv-image').textContent = c ? c.image : '';
  _ctrSetHtml(_cvEl('cv-actions'), c ? _cvActionsHtml(c) : '');
  if (c && (c.id !== _cv.id || c.state !== _cv.state)) {
    if (c.id !== _cv.id) _cv.shown = null;   // made again, perhaps with other values
    _cv.id = c.id;
    _cv.state = c.state;
    _cvInspect();
  }
}

function _cvActionsHtml(c) {
  const target = `data-host="${escAttr(containersHostId)}" data-name="${escAttr(c.name)}"`;
  const busy = _cv.live.busy.has(c.name) ? 'disabled' : '';
  const button = (attrs, label) => `<button class="btn btn-sm btn-outline" type="button" ${attrs} ${target} ${busy}>${escHtml(label)}</button>`;
  let html = '';
  if (_ctrCanAct()) {
    if (c.state === 'paused') html += button('data-ctr-op="unpause"', t('Unpause'));
    else if (c.state === 'running') html += button('data-ctr-act="Restart container"', t('Restart')) + button('data-ctr-act="Stop container"', t('Stop'));
    else html += button('data-ctr-act="Start container"', t('Start'));
  }
  if (c.state === 'running') html += button('data-ctr-shell', t('Shell'));
  return html;
}

async function _cvInspect() {
  const view = _cv;
  let info;
  try {
    info = await view.live.channel.request('inspect', { kind: 'container', ref: view.name });
  } catch (e) {
    if (_cv === view && !view.info) _cvEl('cv-overview').textContent = e.message;
    return;
  }
  if (_cv !== view) return;
  view.info = info;
  _cvDrawInfo();
}

function _cvDrawInfo() {
  const { info, shown } = _cv;
  _cvEl('cv-overview').innerHTML = info ? cvOverviewHtml(info) : escHtml(t('Asking the host…'));
  _cvEl('cv-storage').innerHTML = info ? cvStorageHtml(info) : '';
  _cvEl('cv-network').innerHTML = info ? cvNetworkHtml(info) : '';
  _cvEl('cv-env').innerHTML = info ? cvEnvHtml(shown || info.env, !!shown) : '';
  const reveal = _cvEl('cv-reveal');
  if (reveal) reveal.textContent = shown ? t('Hide values') : t('Show values');
}

/** @param {string[]} heads @param {string[][]} rows cells as HTML @param {string} none */
function _cvTable(heads, rows, none) {
  if (!rows.length) return `<p class="cv-lead">${escHtml(none)}</p>`;
  return `<div class="table-wrap"><table class="hunt-table table-roomy"><thead><tr>${heads.map((h) => `<th>${escHtml(h)}</th>`).join('')}</tr></thead>
    <tbody>${rows.map((cells) => `<tr>${cells.map((cell) => `<td>${cell}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
}

const _cvHead = (text) => `<h3 class="cv-section">${escHtml(text)}</h3>`;

function _cvWhen(iso) {
  const at = new Date(iso);
  return !iso || at.getFullYear() < 1971 ? '—' : at.toLocaleString();   // the engine writes "never" as year 1
}

/** @param {any} info @returns {string} */
function cvOverviewHtml(info) {
  const spec = info.spec || {};
  const state = spec.State || {};
  const config = spec.Config || {};
  const words = (list) => (list || []).map((w) => (/\s/.test(w) ? JSON.stringify(w) : w)).join(' ');
  const restart = info.restart_policy || 'no';
  const facts = [
    [t('Image'), info.image], [t('Image ID'), spec.Image], [t('Container ID'), info.id],
    [t('Created'), _cvWhen(info.created)], [t('Started'), _cvWhen(state.StartedAt)],
    [t('Stopped'), state.Running ? '' : _cvWhen(state.FinishedAt)],
    [t('Exit code'), state.Running ? '' : String(state.ExitCode ?? '')],
    [t('Restarts by itself'), restart === 'no' ? t('never') : restart], [t('Restarted'), spec.RestartCount ? tn('{n} time', '{n} times', spec.RestartCount) : ''],
    [t('Entrypoint'), words(config.Entrypoint)], [t('Command'), words(config.Cmd)],
    [t('Working folder'), config.WorkingDir], [t('User'), config.User],
    [t('Stack'), info.stack], [t('Service'), info.service],
  ];
  const checks = ((state.Health || {}).Log || []).slice(-5).reverse();
  const labels = Object.entries(info.labels || {}).sort(([a], [b]) => a.localeCompare(b));
  return `<dl class="cv-facts">${facts.filter(([, value]) => value).map(([name, value]) => `<dt>${escHtml(name)}</dt><dd>${escHtml(value)}</dd>`).join('')}</dl>`
    + (checks.length ? _cvHead(t('Last health checks')) + _cvTable([t('When'), t('Result'), t('Output')], checks.map((check) => [
      escHtml(_cvWhen(check.Start)), `<span class="state-chip ${check.ExitCode === 0 ? 'ok' : 'bad'}">${escHtml(check.ExitCode === 0 ? t('passed') : t('failed'))}</span>`,
      `<span class="mono">${escHtml(String(check.Output || '').trim().slice(0, 500))}</span>`]), '') : '')
    + _cvHead(t('Labels')) + _cvTable([t('Name'), t('Value')], labels.map(([name, value]) => [`<span class="mono">${escHtml(name)}</span>`, `<span class="mono">${escHtml(value)}</span>`]), t('No labels.'));
}

/** @param {{name: string, value: string}[]} env @param {boolean} shown @returns {string} */
function cvEnvHtml(env, shown) {
  return _cvTable([t('Name'), t('Value'), ''], (env || []).map((entry, i) => [
    `<span class="mono">${escHtml(entry.name)}</span>`, `<span class="mono">${escHtml(shown ? entry.value : CV_MASKED)}</span>`,
    shown ? `<button class="btn btn-sm btn-outline" type="button" data-cv-copy="${i}" aria-label="${escAttr(t('Copy {name}', { name: entry.name }))}">${escHtml(t('Copy'))}</button>` : '']),
  t('No environment variables.'));
}

/** @param {any} info @returns {string} */
function cvStorageHtml(info) {
  return _cvTable([t('In the container'), t('From'), t('Kind'), t('Access')], (info.mounts || []).map((m) => [
    `<span class="mono">${escHtml(m.Destination)}</span>`,
    `<span class="mono">${escHtml(m.Name || m.Source)}</span>${m.Name ? `<div class="cell-sub mono">${escHtml(m.Source)}</div>` : ''}`,
    escHtml(m.Type), escHtml(m.RW ? t('read and write') : t('read only'))]), t('Nothing is mounted: what it writes goes when it is removed.'));
}

/** @param {any} info @returns {string} */
function cvNetworkHtml(info) {
  const ports = Object.entries(info.ports || {}).flatMap(([inside, bound]) => (bound && bound.length ? bound : [null])
    .map((b) => [`<span class="mono">${escHtml(inside)}</span>`, b ? `<span class="mono">${escHtml(`${b.HostIp || '0.0.0.0'}:${b.HostPort}`)}</span>` : escHtml(t('not published'))]));
  const networks = Object.entries((info.spec && info.spec.NetworkSettings && info.spec.NetworkSettings.Networks) || {});
  return _cvHead(t('Networks')) + _cvTable([t('Name'), t('Address'), t('Gateway'), t('Also known as')], networks.map(([name, n]) => [
    escHtml(name), `<span class="mono">${escHtml(n.IPAddress || '—')}</span>`, `<span class="mono">${escHtml(n.Gateway || '—')}</span>`,
    `<span class="mono">${escHtml((n.Aliases || []).join(', ') || '—')}</span>`]), t('It is on no network.'))
    + _cvHead(t('Ports')) + _cvTable([t('In the container'), t('On the host')], ports, t('No ports.'));
}

/* ── Tabs ─────────────────────────────────────────────────────────────── */

function _cvTab(tab) {
  if (!_cv) return;
  _cv.tab = tab;
  document.querySelectorAll('[data-cv-tab]').forEach((el) => {
    const on = /** @type {HTMLElement} */ (el).dataset.cvTab === tab;
    el.classList.toggle('is-on', on);
    el.setAttribute('aria-selected', String(on));
  });
  document.querySelectorAll('[data-cv-panel]').forEach((el) => {
    /** @type {HTMLElement} */ (el).hidden = /** @type {HTMLElement} */ (el).dataset.cvPanel !== tab;
  });
  if (tab === 'logs' && !_cv.stopLog) _cvReadLog();
  if (tab === 'usage') _cvDrawCharts();
}

async function _cvReveal() {
  const view = _cv;
  if (view.shown) {
    view.shown = null;
    _cvDrawInfo();
    return;
  }
  const totp = await totpPrompt(t('This shows the environment values of {name}, passwords included.', { name: view.name }), { title: t('Show values'), confirmText: t('Show') });
  if (!totp || _cv !== view) return;
  const id = view.id;
  try {
    const info = await view.live.channel.request('inspect', { kind: 'container', ref: view.name, reveal_env: true, totp: totp.trim() });
    if (_cv !== view || view.id !== id) return;
    // A host that does not accept the signature answers with masks.
    if (info.env.length && info.env.every((entry) => entry.value === CV_MASKED)) throw new Error(t('the host did not accept the request'));
    view.shown = info.env;
    _cvDrawInfo();
  } catch (e) {
    showToast(t('Not shown: {message}', { message: e.message === 'forbidden' ? t('the code was wrong, or you are not an administrator of this host') : e.message }), 'error');
  }
}

/* ── Log ──────────────────────────────────────────────────────────────── */

function _cvLogNote(text, again = false) {
  const note = _cvEl('cv-log-note');
  note.textContent = text;
  note.hidden = !text;
  _cvEl('cv-log-start').hidden = !again;
}

async function _cvReadLog() {
  const view = _cv;
  if (view.stopLog) view.stopLog();
  view.stopLog = null;
  if (!await _ctrUnlock(view.live)) {
    if (_cv === view) _cvLogNote(t('Reading logs takes a two-factor code.'), true);
    return;
  }
  if (_cv !== view || view.stopLog) return;
  Object.assign(view, { lines: [], fresh: [], ansi: termNewState(), now: -1 });
  _cvEl('cv-log').replaceChildren();
  _cvLogNote('');
  let stop = () => {};
  const ended = (error) => {
    if (_cv !== view || view.stopLog !== stop) return;
    stop();
    view.stopLog = null;
    _cvLogNote({ forbidden: t('Only an administrator of this host may read its logs.'), locked: t('The connection was renewed. Read the logs again to go on.') }[error]
      || t('The log ended: {reason}', { reason: error }), true);
  };
  // Times are always asked for, so showing them does not read the log again.
  stop = view.live.channel.stream('logs', { target: view.name, tail: cvLog.tail, follow: true, timestamps: true },
    (row) => { if (_cv === view && view.stopLog === stop) _cvTake(row); }, ended);
  view.stopLog = stop;
}

function _cvTake(row) {
  if (row.dropped) {
    _cvLogNote(t('The container writes faster than this page may read. Some lines are missing.'));
    return;
  }
  _cv.fresh.push(row.line);
  if (_cv.drawing) return;
  _cv.drawing = true;
  const view = _cv;
  requestAnimationFrame(() => {
    view.drawing = false;
    if (_cv === view) _cvDrawFresh();
  });
}

function _cvLineEl(line) {
  const el = document.createElement('div');
  el.innerHTML = termHtml(line, { timestamps: cvLog.timestamps ? 'time' : 'off' }, _cv.ansi) || ' ';
  return el;
}

function _cvDrawFresh() {
  const box = _cvEl('cv-log');
  const fresh = _cv.fresh.splice(0).slice(-CV_LOG_MAX);
  _cv.lines.push(...fresh);
  box.append(...fresh.map(_cvLineEl));
  const over = _cv.lines.length - CV_LOG_MAX;
  if (over > 0) {
    _cv.lines.splice(0, over);
    for (let i = 0; i < over; i += 1) box.firstElementChild.remove();
    _cv.now = Math.max(-1, _cv.now - over);
  }
  _cvFind(0);
  if (cvLog.follow) box.scrollTop = box.scrollHeight;
}

function _cvRedrawLog() {
  _cv.ansi = termNewState();
  _cvEl('cv-log').replaceChildren(..._cv.lines.map(_cvLineEl));
  _cvFind(0);
}

/** Which of *lines* hold *query*, whatever the case. @param {string[]} lines @param {string} query @returns {number[]} */
function cvMatches(lines, query) {
  const wanted = query.trim().toLowerCase();
  if (!wanted) return [];
  return lines.flatMap((line, i) => (termPlain(line, { timestamps: 'off' }).toLowerCase().includes(wanted) ? [i] : []));
}

/** Mark the matches; *step* moves to the next (1) or the one before (-1). */
function _cvFind(step) {
  const query = /** @type {HTMLInputElement} */ (_cvEl('cv-log-q')).value;
  const box = _cvEl('cv-log');
  if (!query.trim() && !_cv.hits) return;
  const hits = cvMatches(_cv.lines, query);
  _cv.hits = hits.length;
  if (step > 0) _cv.now = hits.find((i) => i > _cv.now) ?? hits[0] ?? -1;
  if (step < 0) _cv.now = [...hits].reverse().find((i) => i < _cv.now) ?? hits[hits.length - 1] ?? -1;
  if (!hits.includes(_cv.now)) _cv.now = -1;
  const marked = new Set(hits);
  [...box.children].forEach((el, i) => {
    el.classList.toggle('is-hit', marked.has(i));
    el.classList.toggle('is-now', i === _cv.now);
  });
  _cvEl('cv-log-hits').textContent = !query.trim() ? '' : _cv.now >= 0 ? `${hits.indexOf(_cv.now) + 1} / ${hits.length}` : tn('{n} line', '{n} lines', hits.length);
  if (step && _cv.now >= 0) {
    _cvLogOption('follow', false);   // or the next line would scroll the match away
    // The box alone: scrollIntoView would move the page too.
    const line = /** @type {HTMLElement} */ (box.children[_cv.now]);
    box.scrollTop += line.getBoundingClientRect().top - box.getBoundingClientRect().top - box.clientHeight / 2;
  }
}

function _cvLogOption(name, on) {
  cvLog[name] = on;
  document.querySelector(`[data-cv-log="${name}"]`).setAttribute('aria-pressed', String(on));
}

/** The log as it is kept here, as plain text. @param {string[]} lines @param {boolean} timestamps @returns {string} */
function cvLogText(lines, timestamps) {
  return lines.map((line) => termPlain(line, { timestamps: timestamps ? '' : 'off' })).join('\n') + '\n';
}

function _cvDownload() {
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([cvLogText(_cv.lines, cvLog.timestamps)], { type: 'text/plain' }));
  link.download = `${_cv.name}.log`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

/* ── Usage ────────────────────────────────────────────────────────────── */

/** @type {{title: () => string, show: (v: number) => string, lines: [string, string, () => string][]}[]} */
const CV_CHARTS = [
  { title: () => t('CPU'), show: (v) => `${v.toFixed(1)}%`, lines: [['cpu', '--mint', () => t('CPU')]] },
  { title: () => t('Memory'), show: formatBytes, lines: [['mem', '--sky', () => t('Memory')]] },
  { title: () => t('Network'), show: (v) => `${formatBytes(v)}/s`, lines: [['rx', '--mint', () => t('received')], ['tx', '--peach', () => t('sent')]] },
  { title: () => t('Disk'), show: (v) => `${formatBytes(v)}/s`, lines: [['read', '--mint', () => t('read')], ['write', '--peach', () => t('written')]] },
];

/** One sample as a chart point: the engine's running totals become rates.
 *  @param {any} ev @param {any} last the sample before, with its time @param {number} at ms */
function cvPoint(ev, last, at) {
  const rate = (key) => {
    const passed = last ? (at - last.at) / 1000 : 0;
    // A total that went down is a container that started again.
    return passed > 0 && last.ev[key] <= ev[key] ? (ev[key] - last.ev[key]) / passed : null;
  };
  return { x: at, cpu: ev.cpu_percent ?? null, mem: ev.mem_usage_bytes ?? null,
    rx: rate('net_rx_bytes'), tx: rate('net_tx_bytes'), read: rate('blk_read_bytes'), write: rate('blk_write_bytes') };
}

function onContainerViewStats(ev) {
  if (!_cv || ev.id !== _cv.id) return;
  const at = Date.now();
  _cv.points.push(cvPoint(ev, _cv.last, at));
  if (_cv.points.length > CV_POINTS) _cv.points.splice(0, _cv.points.length - CV_POINTS);
  _cv.last = { ev, at };
  if (_cv.tab === 'usage') _cvDrawCharts();
}

function _cvDrawCharts() {
  const box = _cvEl('cv-charts');
  if (!_cv.charts.length) _cv.charts = CV_CHARTS.map((kind) => _cvNewChart(box, kind));
  const newest = _cv.points[_cv.points.length - 1];
  CV_CHARTS.forEach((kind, i) => {
    const chart = _cv.charts[i];
    kind.lines.forEach(([key], n) => { chart.data.datasets[n].data = _cv.points.map((p) => ({ x: p.x, y: p[key] })); });
    chart.update('none');
    box.children[i].querySelector('span').innerHTML = !newest ? escHtml(t('waiting…'))
      : kind.lines.filter(([key]) => newest[key] !== null).map(([key, colour, says]) => (kind.lines.length > 1
        ? `<i class="cv-key is${colour}"></i>${escHtml(`${kind.show(newest[key])} ${says()}`)}` : escHtml(kind.show(newest[key])))).join(' ');
  });
}

function _cvNewChart(box, kind) {
  const card = document.createElement('div');
  card.className = 'cv-chart';
  card.innerHTML = `<h3>${escHtml(kind.title())}<span></span></h3><div><canvas role="img" aria-label="${escAttr(kind.title())}"></canvas></div>`;
  box.appendChild(card);
  return new Chart(card.querySelector('canvas').getContext('2d'), {
    type: 'line',
    data: { datasets: kind.lines.map(([, colour, says]) => ({ label: says(), data: [], borderColor: tok(colour), borderWidth: 1.5, pointRadius: 0, fill: false, spanGaps: false })) },
    options: {
      responsive: true, maintainAspectRatio: false, animation: false, interaction: { intersect: false, mode: 'index' },
      scales: {
        x: { type: 'linear', ticks: { color: tok('--text-3'), maxTicksLimit: 5, callback: (v) => new Date(Number(v)).toLocaleTimeString() }, grid: { display: false } },
        y: { beginAtZero: true, ticks: { color: tok('--text-3'), maxTicksLimit: 5, callback: (v) => kind.show(Number(v)) }, grid: { color: tok('--border') } },
      },
      plugins: { legend: { display: false }, tooltip: { callbacks: {
        title: (items) => (items.length ? new Date(items[0].parsed.x).toLocaleTimeString() : ''),
        label: (item) => `${item.dataset.label}: ${kind.show(item.parsed.y)}` } } },
    },
  });
}

/* ── Buttons ──────────────────────────────────────────────────────────── */

function _cvBack() {
  const name = _cv && _cv.name;
  closeContainerView();
  _ctrRedraw();
  const row = [...document.querySelectorAll('[data-ctr-open]')].find((el) => /** @type {HTMLElement} */ (el).dataset.ctrOpen === name);
  if (row) /** @type {HTMLElement} */ (row).focus();
}

delegateClick('[data-ctr-open]', (btn) => openContainerView(btn.dataset.ctrOpen));
delegateClick('[data-cv-back]', _cvBack);
delegateClick('[data-cv-tab]', (btn) => _cvTab(btn.dataset.cvTab));
delegateClick('[data-cv-reveal]', () => { if (_cv && _cv.info) _cvReveal(); });
delegateClick('[data-cv-copy]', (btn) => copyText(_cv.shown[Number(btn.dataset.cvCopy)].value));
delegateClick('[data-cv-read]', () => _cvReadLog());
delegateClick('[data-cv-hit]', (btn) => _cvFind(Number(btn.dataset.cvHit)));
delegateClick('[data-cv-download]', _cvDownload);
delegateClick('[data-cv-log]', (btn) => {
  const name = btn.dataset.cvLog;
  _cvLogOption(name, !cvLog[name]);
  const box = _cvEl('cv-log');
  if (name === 'timestamps') _cvRedrawLog();
  if (name === 'wrap') box.classList.toggle('is-wrapped', cvLog.wrap);
  if (cvLog.follow) box.scrollTop = box.scrollHeight;
});
document.addEventListener('input', (ev) => {
  if (_cv && /** @type {HTMLElement} */ (ev.target).id === 'cv-log-q') { _cv.now = -1; _cvFind(0); }
});
document.addEventListener('change', (ev) => {
  const el = /** @type {HTMLSelectElement} */ (ev.target);
  if (!_cv || el.id !== 'cv-log-tail') return;
  cvLog.tail = Number(el.value);
  _cvReadLog();
});
document.addEventListener('keydown', (ev) => {
  if (!_cv || document.querySelector('.modal.open')) return;
  if (ev.key === 'Enter' && /** @type {HTMLElement} */ (ev.target).id === 'cv-log-q') _cvFind(ev.shiftKey ? -1 : 1);
  if (ev.key === 'Escape' && !/^(INPUT|SELECT)$/.test(/** @type {HTMLElement} */ (ev.target).tagName)) _cvBack();
});
