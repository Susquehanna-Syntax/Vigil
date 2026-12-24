/* VIGIL — Logs page, Live tab: one host's log as it is written.
   Template: templates/pages/_logs.html | Styles: css/vigil/18-logs.css .logs-live-*
   Data: WebSocket /ws/logtail/<host id>/ (apps/remote/log_ws.py)
   Nothing shown here is stored, on the server or in the browser. */

/** Lines kept on screen: older ones make way, so a tail left open all morning
 *  does not slow the page down. */
const LOGS_LIVE_KEEP = 2000;

const logsLive = {
  ws: /** @type {WebSocket|null} */ (null),
  hosts: /** @type {any[]} */ ([]),
  running: false,
  count: 0,
  missed: 0,
};

/** The logs a host of this kind can have, and what may be named in each.
 *  @param {string} os @returns {Array<{value: string, label: string}>} */
function _liveSources(os) {
  const name = String(os || '').toLowerCase();
  const containers = { value: 'container', label: t('A container') };
  const files = { value: 'syslog', label: t('A file in /var/log') };
  if (name.includes('windows')) return [{ value: 'eventlog', label: t('Windows event log') }, containers];
  if (name.includes('darwin') || name.includes('mac')) return [files, containers];
  return [{ value: 'journald', label: t('System journal') }, files, containers];
}

/** What the name field holds for each log.
 *  @param {string} source @returns {{label: string, hint: string}} */
function _liveNameField(source) {
  if (source === 'syslog') return { label: t('File'), hint: t('All system logs, or a name like auth.log') };
  if (source === 'eventlog') return { label: t('Channel'), hint: t('All, or a name like System') };
  if (source === 'container') return { label: t('Container'), hint: t('The container name') };
  return { label: t('Service or program'), hint: t('All, or a name like nginx') };
}

/** Why this host cannot be followed now, or "".
 *  @param {any} host @returns {string} */
function _liveHostRefusal(host) {
  if (host.status !== 'online') return t('Offline');
  return host.live_logs ? '' : t('Needs agent 2027.1');
}

/** Why a tail ended, in words. A code this page does not know is the agent's
 *  own trouble.
 *  @param {string} code @returns {string} */
function _liveEndText(code) {
  switch (code) {
    case 'offline': return t('This host is offline.');
    case 'agent_unsupported': return t('Live logs need agent 2027.1 on this host, with log reading switched on.');
    case 'forbidden': return t('You may not follow logs live on this host.');
    case 'signed_out': return t('You have been signed out.');
    case 'bad_request': return t('Vigil did not understand this request. Check the fields and start again.');
    case 'host_busy': return t('Five people are already following logs on this host. Try again when one has stopped.');
    case 'user_busy': return t('You are already following 20 logs. Stop one first.');
    case 'no_agent': return t('The agent did not answer. Try again in a moment.');
    case 'agent_left': return t('The agent disconnected.');
    case 'time_limit': return t('Stopped after 30 minutes. Start again to keep following.');
    case 'too_slow': return t('This page could not keep up with the log. Filter it and start again.');
    case 'no_journal': return t('This host has no system journal. Follow a file instead.');
    case 'no_file': return t('That log file was not found under /var/log, or may not be read.');
    case 'no_event_log': return t('This host has no Windows event log.');
    case 'no_channel': return t('Only the Application, System and Security channels can be followed.');
    case 'security_log_off': return t('The Security log is switched off on this host. Set allow_security_log: true in its agent.yml.');
    case 'no_container_name': return t('Name the container to follow.');
    case 'no_docker': return t('Docker did not answer on this host.');
    case 'container_not_running': return t('No running container has that name.');
    case 'log_gone': return t('The log can no longer be read.');
    default: return t('The log stopped unexpectedly.');
  }
}

/** @param {any} line @returns {string} */
function _liveLineHtml(line) {
  const chip = _logsSevChip(line.severity);
  const when = new Date(line.ts || '');
  const time = line.ts && !Number.isNaN(when.getTime()) ? when.toLocaleTimeString() : '';
  return `<div class="logs-live-line"><span class="logs-live-time">${escHtml(time)}</span>`
    + `<span class="logs-live-stream">${escHtml(line.stream || '')}</span>`
    + `<span><span class="chip ${chip.cls}">${escHtml(chip.label)}</span></span>`
    + `<span class="logs-live-text">${escHtml(line.message || '')}</span></div>`;
}

/** The start frame for the fields on screen.
 *  @param {{source: string, stream: string, severity: string, grep: string}} fields */
function _liveStartFrame(fields) {
  return { op: 'start', source: fields.source, stream: fields.stream.trim().slice(0, 200),
    min_severity: fields.severity === '' ? null : Number(fields.severity),
    grep: fields.grep.trim().slice(0, 200) };
}

function _liveVal(id) {
  const el = /** @type {HTMLInputElement|null} */ (document.getElementById(id));
  return el ? el.value : '';
}

/** @param {any[]} hosts */
function fillLiveHosts(hosts) {
  logsLive.hosts = hosts;
  if (document.getElementById('logs-live-source')) pickLiveHost();
}

/** Choose the machine to follow. One that cannot be followed says why. */
function chooseLiveHost() {
  const items = logsLive.hosts.map((h) => ({ key: h.id, name: h.hostname, meta: (h.tags || []).join(', '), raw: h }));
  items.sort((a, b) => Number(!!_liveHostRefusal(a.raw)) - Number(!!_liveHostRefusal(b.raw)));
  openPicker({ type: 'live', title: t('Choose a machine'), allowAdd: false, items, ineligible: (item) => _liveHostRefusal(item.raw),
    onSelect: (item) => {
      /** @type {HTMLInputElement} */ (document.getElementById('logs-live-host')).value = String(item.key);
      /** @type {HTMLElement} */ (document.getElementById('logs-live-pick')).textContent = item.name;
      pickLiveHost();
    } });
}

/** Another host may keep other logs. */
function pickLiveHost() {
  const host = logsLive.hosts.find((h) => String(h.id) === _liveVal('logs-live-host'));
  const sel = /** @type {HTMLSelectElement|null} */ (document.getElementById('logs-live-source'));
  if (!sel) return;
  const before = sel.value;
  const sources = _liveSources(host ? host.os : '');
  sel.innerHTML = sources.map((s) => `<option value="${escAttr(s.value)}">${escHtml(s.label)}</option>`).join('');
  sel.value = sources.some((s) => s.value === before) ? before : sources[0].value;
  pickLiveSource();
}

function pickLiveSource() {
  const field = _liveNameField(_liveVal('logs-live-source'));
  const label = document.getElementById('logs-live-stream-label');
  if (label) label.textContent = field.label;
  const input = /** @type {HTMLInputElement|null} */ (document.getElementById('logs-live-stream'));
  if (input) input.placeholder = field.hint;
}

/** @param {string} text @param {'live'|'error'|''} [kind] */
function _liveStatus(text, kind) {
  const el = document.getElementById('logs-live-status');
  if (!el) return;
  el.textContent = text;
  el.className = 'logs-live-status' + (kind ? ` is-${kind}` : '');
}

function _liveButtons() {
  const start = document.getElementById('logs-live-start');
  const stop = document.getElementById('logs-live-stop');
  if (start) start.hidden = logsLive.running;
  if (stop) stop.hidden = !logsLive.running;
}

function clearLiveLog() {
  logsLive.count = 0;
  logsLive.missed = 0;
  const out = document.getElementById('logs-live-out');
  if (out) out.innerHTML = '';
  if (logsLive.running) _liveProgress();
}

function _liveProgress() {
  const lines = tn('Live. {n} line so far.', 'Live. {n} lines so far.', logsLive.count, { n: logsLive.count });
  const missed = logsLive.missed ? ' ' + tn('{n} line was skipped because the log is too busy; filter it to see every line.',
    '{n} lines were skipped because the log is too busy; filter it to see every line.', logsLive.missed, { n: logsLive.missed }) : '';
  _liveStatus(lines + missed, 'live');
}

/** Add lines below, and stay at the newest one unless the reader scrolled up.
 *  @param {any[]} lines */
function _liveAppend(lines) {
  const out = document.getElementById('logs-live-out');
  if (!out) return;
  const atEnd = out.scrollHeight - out.scrollTop - out.clientHeight < 40;
  out.insertAdjacentHTML('beforeend', lines.map(_liveLineHtml).join(''));
  while (out.childElementCount > LOGS_LIVE_KEEP && out.firstElementChild) out.firstElementChild.remove();
  if (atEnd) out.scrollTop = out.scrollHeight;
  logsLive.count += lines.length;
}

/** @param {any} frame */
function _liveFrame(frame) {
  if (frame.done) { _liveEnd(_liveEndText(frame.done), frame.done === 'time_limit' ? '' : 'error'); return; }
  if (frame.ok) { _liveProgress(); return; }
  if (frame.dropped) logsLive.missed += frame.dropped;
  if (frame.lines) _liveAppend(frame.lines);
  _liveProgress();
}

/** @param {string} text @param {'error'|''} [kind] */
function _liveEnd(text, kind) {
  const ws = logsLive.ws;
  logsLive.ws = null;
  logsLive.running = false;
  if (ws) ws.close();
  _liveStatus(text, kind);
  _liveButtons();
}

function stopLiveLog() {
  if (logsLive.running) _liveEnd(t('Stopped.'));
}

/** @param {Event} [ev] */
function startLiveLog(ev) {
  if (ev && ev.preventDefault) ev.preventDefault();
  const host = _liveVal('logs-live-host');
  if (!host) { _liveStatus(t('Choose a host first.'), 'error'); return; }
  const frame = _liveStartFrame({ source: _liveVal('logs-live-source'), stream: _liveVal('logs-live-stream'),
    severity: _liveVal('logs-live-severity'), grep: _liveVal('logs-live-grep') });
  if (frame.source === 'container' && !frame.stream) { _liveStatus(_liveEndText('no_container_name'), 'error'); return; }
  stopLiveLog();
  clearLiveLog();
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ws = new WebSocket(`${proto}//${location.host}/ws/logtail/${encodeURIComponent(host)}/`);
  logsLive.ws = ws;
  logsLive.running = true;
  _liveButtons();
  _liveStatus(t('Waiting for the host…'));
  ws.onopen = () => ws.send(JSON.stringify(frame));
  ws.onmessage = (ev2) => {
    if (logsLive.ws !== ws) return;   // an earlier tail's last words
    const page = document.getElementById('page-logs');
    if (page && !page.classList.contains('active')) { _liveEnd(t('Stopped when you left the page.')); return; }
    _liveFrame(JSON.parse(ev2.data));
  };
  ws.onclose = () => { if (logsLive.ws === ws) _liveEnd(t('The connection closed.'), 'error'); };
}
