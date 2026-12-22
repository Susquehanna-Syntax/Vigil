// @ts-check
// vigil-files.js
// Owns: the Files page: the live look through one host's folders, sending a
//   file to hosts, fetching one back, and the list of transfers.
// HTML: templates/pages/_files.html
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, formatBytes, getCsrf,
//   startRemoteSession, showLoadFailure, showToast, timeAgo, totpPrompt, t, tn),
//   vigil-pickers.js (openPicker), vigil-local-admin.js (smallDialog),
//   vigil-nav.js (navigateTo, wrapped below).
// API: GET /api/v1/files/ , POST /api/v1/files/staged/ , …/push/ , …/pull/ ,
//   GET /api/v1/files/uploads/<id>/download/ , and a "files" remote session.
//
// Everything a host says (names, paths, errors) is data: escaped or set as text.

const FILES_API = '/api/v1/files/';
const TRANSFER_STATES = { waiting: ['warn', t('on its way')], done: ['ok', t('done')],
  failed: ['bad', t('failed')], expired: ['', t('expired')] };
const FILES_POLL_MS = 4000;
const SAMPLE_PATH = '/var/log/syslog';

/** @type {{hosts: any[], transfers: any[], max_fetch_bytes?: number}} */
let _files = { hosts: [], transfers: [] };
/** The open host. @type {{host: any, ws: WebSocket, path: string, nextId: number, asked: Map<number, any>}|null} */
let _filesOpen = null;
let _filesTimer = 0;

async function loadFiles() {
  const list = document.getElementById('files-transfer-list');
  if (!list) return;
  clearTimeout(_filesTimer);
  const before = new Set(_files.transfers.filter((x) => x.state === 'waiting').map((x) => x.id));
  try {
    _files = await apiJson(FILES_API);
  } catch (e) {
    showLoadFailure(list, t('transfers'), e, () => loadFiles());
    return;
  }
  list.innerHTML = transfersHtml(_files.transfers);
  const waiting = _files.transfers.filter((x) => x.state === 'waiting').length;
  document.getElementById('files-waiting').textContent = waiting ? `(${waiting})` : '';
  _files.transfers.filter((x) => before.has(x.id) && x.state === 'done').forEach((x) => showToast(
    x.direction === 'pull' ? t('{name} is ready under Transfers', { name: x.name }) : t('{name} is on {host}', { name: x.name, host: x.host }), 'success'));
  if (waiting && document.getElementById('page-files').classList.contains('active')) _filesTimer = window.setTimeout(loadFiles, FILES_POLL_MS);
}

/** @param {any[]} transfers @returns {string} table rows */
function transfersHtml(transfers) {
  if (!transfers.length) return `<tr><td colspan="6" class="muted">${escHtml(t('No transfers yet.'))}</td></tr>`;
  return transfers.map((x) => {
    const [chip, says] = TRANSFER_STATES[x.state] || ['', x.state];
    return `<tr>
      <td>${escHtml(x.name)}<div class="cell-sub mono">${escHtml(x.path)}</div></td>
      <td>${escHtml(x.direction === 'pull' ? t('from {host}', { host: x.host }) : t('to {host}', { host: x.host }))}</td>
      <td>${escHtml(x.size === null ? '—' : formatBytes(x.size))}</td>
      <td><span class="state-chip ${chip}">${escHtml(says)}</span>${x.detail ? `<div class="cell-sub">${escHtml(x.detail)}</div>` : ''}</td>
      <td>${escHtml(timeAgo(x.created_at))}</td>
      <td>${x.upload_id ? `<a class="btn btn-sm btn-outline" href="${FILES_API}uploads/${escAttr(encodeURIComponent(x.upload_id))}/download/">${escHtml(t('Download'))}</a>` : ''}</td>
    </tr>`;
  }).join('');
}

/* ── Browse ───────────────────────────────────────────────────────────── */

function pickFilesHost() {
  openPicker({
    type: 'files-host', title: t('Open a host'), allowAdd: false,
    items: _files.hosts.map((h) => ({ key: h.id, name: h.hostname, meta: h.why ? '' : t('online'), raw: h })),
    ineligible: (item) => item.raw.why,
    onSelect: (item) => _openFilesHost(item.raw),
  });
}

async function _openFilesHost(host) {
  const totp = await totpPrompt(t('Look through the files of {host}.', { host: host.hostname }), { title: t('Open a host'), confirmText: t('Open') });
  if (!totp) return;
  const started = await startRemoteSession({ host: host.id, kind: 'files', totp: totp.trim() });
  if (!started) return;
  closeFilesHost();
  const ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}${started.ws}`);
  const open = { host, ws, path: '/', nextId: 1, asked: new Map() };
  _filesOpen = open;
  document.getElementById('files-start').hidden = true;
  document.getElementById('files-open').hidden = false;
  document.getElementById('files-host').textContent = host.hostname;
  document.getElementById('files-send-here').hidden = !host.send;
  document.getElementById('files-crumbs').replaceChildren();
  document.getElementById('files-list').replaceChildren();
  _filesNote(t('Connecting…'));
  ws.onmessage = (event) => _filesMessage(open, event.data);
  ws.onclose = () => {
    open.asked.forEach((ask) => ask.reject(new Error(t('The connection closed.'))));
    open.asked.clear();
    if (_filesOpen === open) _filesNote(t('The connection closed. Choose the host again to go on.'));
  };
}

function closeFilesHost() {
  const open = _filesOpen;
  _filesOpen = null;
  if (open) open.ws.close();
  document.getElementById('files-start').hidden = false;
  document.getElementById('files-open').hidden = true;
}

function _filesNote(text) {
  const note = document.getElementById('files-note');
  note.textContent = text;
  note.hidden = !text;
}

/** One frame: the session's own state, or the answer to something asked. */
function _filesMessage(open, raw) {
  let frame;
  try { frame = JSON.parse(raw); } catch { return; /* state-ok: not a frame of ours */ }
  if (frame.t === 'status') {
    if (frame.state === 'open') _listFiles('/');
    if (frame.state === 'closed' && _filesOpen === open) _filesNote(frame.reason || t('The connection closed.'));
    return;
  }
  const ask = open.asked.get(frame.id);
  if (!ask) return;
  open.asked.delete(frame.id);
  if (frame.ok) ask.resolve(frame.data);
  else ask.reject(new Error(frame.error || t('The host refused.')));
}

/** @returns {Promise<any>} */
function _askFiles(op, path) {
  const open = _filesOpen;
  if (!open || open.ws.readyState !== 1) return Promise.reject(new Error(t('The connection closed. Choose the host again to go on.')));
  const id = open.nextId++;
  return new Promise((resolve, reject) => {
    open.asked.set(id, { resolve, reject });
    open.ws.send(JSON.stringify({ id, op, path, limit: 500 }));
  });
}

async function _listFiles(path) {
  const open = _filesOpen;
  let data;
  try {
    data = await _askFiles('list', path);
  } catch (e) {
    if (_filesOpen === open) _filesNote(e.message);
    return;
  }
  if (_filesOpen !== open) return;  // another host was opened meanwhile
  open.path = data.path;
  _filesNote(data.truncated ? t('Only the first {n} entries are shown.', { n: data.entries.length }) : '');
  const crumbs = document.getElementById('files-crumbs');
  crumbs.innerHTML = crumbsHtml(data.path);
  crumbs.querySelectorAll('[data-files-open]').forEach(_wireFilesOpen);
  const list = document.getElementById('files-list');
  list.innerHTML = filesHtml(data.path, data.entries, open.host.fetch);
  list.querySelectorAll('[data-files-open]').forEach(_wireFilesOpen);
  list.querySelectorAll('[data-files-fetch]').forEach((b) => {
    const button = /** @type {HTMLButtonElement} */ (b);
    button.onclick = () => _fetchOpenFile(button);
  });
}

function _wireFilesOpen(b) {
  b.onclick = () => _listFiles(b.dataset.filesOpen);
}

function _filesJoin(folder, name) {
  return `${folder === '/' ? '' : folder}/${name}`;
}

/** @param {string} path @returns {string} */
function crumbsHtml(path) {
  let at = '';
  const parts = path.split('/').filter(Boolean).map((name) => {
    at += `/${name}`;
    return `<button type="button" data-files-open="${escAttr(at)}">${escHtml(name)}</button>`;
  });
  return [`<button type="button" data-files-open="/">/</button>`, ...parts].join('<span aria-hidden="true">›</span>');
}

const _FILE_ICONS = {
  dir: '<path d="M3 6a2 2 0 012-2h4l2 3h8a2 2 0 012 2v9a2 2 0 01-2 2H5a2 2 0 01-2-2z"/>',
  link: '<path d="M10 14a4 4 0 006 .5l3-3a4 4 0 00-6-6l-1 1"/><path d="M14 10a4 4 0 00-6-.5l-3 3a4 4 0 006 6l1-1"/>',
  file: '<path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/><polyline points="14 2 14 8 20 8"/>',
};

/** Folders first. @param {string} folder @param {any[]} entries @param {boolean} mayFetch @returns {string} */
function filesHtml(folder, entries, mayFetch) {
  if (!entries.length) return `<tr><td colspan="5" class="muted">${escHtml(t('This folder is empty.'))}</td></tr>`;
  const sorted = [...entries].sort((a, b) => Number(b.type === 'dir') - Number(a.type === 'dir'));
  return sorted.map((entry) => {
    const path = escAttr(_filesJoin(folder, entry.name));
    const icon = `<svg viewBox="0 0 24 24" class="files-icon ${entry.type === 'dir' ? 'is-dir' : ''}" aria-hidden="true">${_FILE_ICONS[entry.type] || _FILE_ICONS.file}</svg>`;
    const name = entry.type === 'file' ? `<span class="files-name">${icon}${escHtml(entry.name)}</span>`
      : `<button type="button" class="files-name" data-files-open="${path}">${icon}${escHtml(entry.name)}</button>`;
    return `<tr><td>${name}</td>
      <td>${escHtml(entry.type === 'file' ? formatBytes(entry.size) : '')}</td>
      <td>${escHtml(new Date(entry.mtime * 1000).toLocaleString())}</td>
      <td class="mono">${escHtml(Number(entry.mode).toString(8).padStart(4, '0'))}</td>
      <td>${entry.type === 'file' && mayFetch ? `<button type="button" class="btn btn-sm btn-outline" data-files-fetch="${path}">${escHtml(t('Fetch'))}</button>` : ''}</td></tr>`;
  }).join('');
}

/** @param {HTMLButtonElement} button */
async function _fetchOpenFile(button) {
  button.disabled = true;
  try {
    await _askFiles('send', button.dataset.filesFetch);
    showToast(t('Fetching it. You can download it under Transfers when it is here.'), 'success');
    loadFiles();
  } catch (e) {
    showToast(e.message, 'error');
  }
  button.disabled = false;
}

/* ── Send and fetch ───────────────────────────────────────────────────── */

function sendFileHere() {
  if (_filesOpen) openSendFile(_filesOpen.host.id, _filesOpen.path);
}

/** @param {string} [hostId] ticked to start with @param {string} [folder] */
function openSendFile(hostId, folder = '/tmp') {
  const hosts = _files.hosts.filter((h) => h.send);
  const m = smallDialog('files-send', t('Send a file'), `<form>
    <label class="form-group"><span class="form-label">${escHtml(t('File'))}</span><input class="form-control" type="file" name="file" required></label>
    <label class="form-group"><span class="form-label">${escHtml(t('Folder on the host'))}</span><input class="form-control mono" name="folder" value="${escAttr(folder)}" pattern="/.*" required></label>
    <div class="form-group"><span class="form-label">${escHtml(t('Hosts'))}</span>
      <input type="search" class="form-control" data-files-filter placeholder="${escAttr(t('Filter hosts'))}" aria-label="${escAttr(t('Filter hosts'))}">
      <div class="files-hosts">${hosts.map((h) => `<label class="form-check"><input type="checkbox" name="hosts" value="${escAttr(h.id)}" ${h.id === hostId ? 'checked' : ''}> <span>${escHtml(h.hostname)}</span></label>`).join('')
        || escHtml(t('No host can take files yet. They need agent 2027.1.'))}</div></div>
    <details class="files-more"><summary>${escHtml(t('Owner and permissions'))}</summary>
      <label class="form-group"><span class="form-label">${escHtml(t('Mode'))}</span><input class="form-control mono" name="mode" placeholder="0644" pattern="0?[0-7]{3,4}"></label>
      <label class="form-group"><span class="form-label">${escHtml(t('Owner'))}</span><input class="form-control mono" name="owner" autocomplete="off"></label>
      <label class="form-group"><span class="form-label">${escHtml(t('Group'))}</span><input class="form-control mono" name="group" autocomplete="off"></label></details>
    <div class="confirm-actions"><button class="btn btn-mint btn-sm" type="submit">${escHtml(t('Send'))}</button></div></form>`);
  const form = /** @type {HTMLFormElement} */ (m.modal.querySelector('form'));
  const filter = /** @type {HTMLInputElement} */ (form.querySelector('[data-files-filter]'));
  filter.oninput = () => form.querySelectorAll('.files-hosts label').forEach((label) => {
    /** @type {HTMLElement} */ (label).hidden = !label.textContent.toLowerCase().includes(filter.value.trim().toLowerCase());
  });
  form.onsubmit = (event) => { event.preventDefault(); _sendFile(m, form); };
  m.open();
}

async function _sendFile(m, form) {
  const values = new FormData(form);
  const hosts = values.getAll('hosts');
  const file = /** @type {File} */ (values.get('file'));
  if (!hosts.length) { showToast(t('Tick at least one host.'), 'error'); return; }
  const submit = /** @type {HTMLButtonElement} */ (form.querySelector('[type=submit]'));
  submit.disabled = true;
  submit.textContent = t('Uploading…');
  try {
    const body = new FormData();
    body.append('file', file);
    // The code is asked for after the upload: it would run out during a long one.
    const staged = await apiJson(`${FILES_API}staged/`, { method: 'POST', body, headers: { 'X-CSRFToken': getCsrf() } });
    const totp = await totpPrompt(tn('{name} goes to {n} host.', '{name} goes to {n} hosts.', hosts.length, { name: staged.name }), { title: t('Send a file'), confirmText: t('Send') });
    if (totp) {
      const folder = String(values.get('folder')).replace(/\/+$/, '');
      await apiJson(`${FILES_API}push/`, { method: 'POST', body: JSON.stringify({
        staged_id: staged.id, host_ids: hosts, dest_path: `${folder}/${staged.name}`,
        mode: values.get('mode'), owner: values.get('owner'), group: values.get('group'), totp: totp.trim() }) });
      m.close();
      _showTransfers();
    }
  } catch (e) {
    showToast(t('Not sent: {message}', { message: e.message }), 'error');
  }
  submit.disabled = false;
  submit.textContent = t('Send');
}

function openFetchFile() {
  const hosts = _files.hosts.filter((h) => h.fetch);
  const m = smallDialog('files-fetch', t('Fetch a file'), `<form>
    <label class="form-group"><span class="form-label">${escHtml(t('Host'))}</span><select class="form-control" name="host_id" required>${hosts.map((h) => `<option value="${escAttr(h.id)}">${escHtml(h.hostname)}</option>`).join('')}</select></label>
    <label class="form-group"><span class="form-label">${escHtml(t('Path on the host'))}</span><input class="form-control mono" name="path" placeholder="${SAMPLE_PATH}" pattern="/.*" required></label>
    <div class="detail-sub-line">${escHtml(t('Up to {size}. The host sends it at its next check-in.', { size: formatBytes(_files.max_fetch_bytes) }))}</div>
    <div class="confirm-actions"><button class="btn btn-mint btn-sm" type="submit">${escHtml(t('Fetch'))}</button></div></form>`);
  const form = /** @type {HTMLFormElement} */ (m.modal.querySelector('form'));
  form.onsubmit = async (event) => {
    event.preventDefault();
    const values = Object.fromEntries(new FormData(form));
    const totp = await totpPrompt(t('Fetch {path}.', { path: String(values.path) }), { title: t('Fetch a file'), confirmText: t('Fetch') });
    if (!totp) return;
    try {
      await apiJson(`${FILES_API}pull/`, { method: 'POST', body: JSON.stringify({ ...values, totp_code: totp.trim() }) });
    } catch (e) {
      showToast(t('Not fetched: {message}', { message: e.message }), 'error');
      return;
    }
    m.close();
    _showTransfers();
  };
  m.open();
}

function _showTransfers() {
  /** @type {HTMLElement} */ (document.querySelector('[data-tab="files-transfers"]')).click();
  loadFiles();
}

const _origNavForFiles = navigateTo;
window.navigateTo = function (pageName) {
  _origNavForFiles(pageName);
  if (pageName === 'files') loadFiles();
  else if (_filesOpen) closeFilesHost();  // an open host holds one of the user's three sessions
};
