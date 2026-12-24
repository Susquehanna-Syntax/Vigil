// @ts-check
// vigil-rustdesk.js
// Owns: the Remote control page: asking for a RustDesk session, following it, and the sessions so far.
// HTML: templates/pages/_remote.html
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, copyText, confirmModal, showToast,
//   showLoadFailure, timeAgo, totpPrompt, t), vigil-pickers.js (openPicker), vigil-nav.js.
// API: /api/v1/remote/rustdesk/sessions/ , /<id>/ , /<id>/end/
//
// The password comes once, in the answer that starts a session. It is kept in
// this page's memory while that session lasts and nowhere else.

const RUSTDESK_API = '/api/v1/remote/rustdesk/sessions/';
const RUSTDESK_POLL_MS = 3000;
/* What each state means for the technician: chip, short, and what happens next. */
const RUSTDESK_STATES = {
  requested: ['warn', t('Asking'), t('Reaching the computer…')],
  consent_pending: ['warn', t('Waiting for the person'), t('The person at the computer is being asked. They have a minute to allow it.')],
  consented: ['ok', t('Allowed'), t('They agreed. Connect now, with this ID and password in your RustDesk client.')],
  connected: ['ok', t('Connected'), t('You are connected. They can end it at any time.')],
  ended: ['', t('Ended'), ''],
  refused: ['bad', t('Refused'), ''],
  expired: ['', t('No answer'), ''],
  failed: ['bad', t('Failed'), ''],
};
const RUSTDESK_LIVE = ['requested', 'consent_pending', 'consented', 'connected'];

/** @type {{page: any, mine: any, password: string, timer: number}} */
const rustdeskState = { page: { hosts: [], sessions: [], not_ready: '', relay: '' }, mine: null, password: '', timer: 0 };

/** @param {any} session @returns {boolean} */
function rustdeskLive(session) { return RUSTDESK_LIVE.includes(session.state); }

/** @param {any[]} sessions @returns {string} */
function rustdeskRowsHtml(sessions) {
  if (!sessions.length) return `<tr><td colspan="5" class="muted">${escHtml(t('No sessions yet.'))}</td></tr>`;
  return sessions.map((s) => {
    const [chip, name] = RUSTDESK_STATES[s.state] || ['', s.state];
    return `<tr><td>${escHtml(s.hostname)}</td><td>${escHtml(s.username || '—')}</td>
      <td><span class="state-chip ${chip}">${escHtml(name)}</span>${s.end_reason ? `<div class="cell-sub">${escHtml(s.end_reason)}</div>` : ''}</td>
      <td>${escHtml(timeAgo(s.created_at))}</td>
      <td>${rustdeskLive(s) ? `<button class="btn btn-sm btn-outline" type="button" data-act="endRustdesk" data-a1="${escAttr(s.id)}">${escHtml(t('End'))}</button>` : ''}</td></tr>`;
  }).join('');
}

/** What the top of the page shows: this technician's session, or how to start one.
 * @param {any} mine @param {string} password @param {any} page @returns {string} */
function rustdeskNowHtml(mine, password, page) {
  if (!mine) {
    return page.not_ready ? `<div class="empty-state"><div class="empty-state-title">${escHtml(t('Not set up yet'))}</div>
        <div class="empty-state-desc">${escHtml(page.not_ready)}</div></div>`
      : `<div class="empty-state"><div class="empty-state-title">${escHtml(t('Help someone at their computer'))}</div>
        <div class="empty-state-desc">${escHtml(t('They are asked first, see a notice while you are connected, and can end it. It needs your two-factor code.'))}</div>
        <button class="btn btn-accent files-start-btn" type="button" data-act="pickRustdeskHost">${escHtml(t('Choose a computer'))}</button></div>`;
  }
  const [chip, name, next] = RUSTDESK_STATES[mine.state] || ['', mine.state, ''];
  const live = rustdeskLive(mine);
  const secret = (label, value) => `<div><div class="form-label">${escHtml(label)}</div>
    <div class="rustdesk-secret"><span class="mono">${escHtml(value)}</span><button class="btn btn-sm btn-outline" type="button" data-copy="${escAttr(value)}">${escHtml(t('Copy'))}</button></div></div>`;
  return `<div class="stack-card"><div class="stack-card-head"><span class="stack-card-name">${escHtml(mine.hostname)}</span><span class="state-chip ${chip}">${escHtml(name)}</span></div>
    <p>${escHtml(next || mine.end_reason)}</p>
    ${live && password ? `<div class="rustdesk-secrets">${secret(t('ID'), mine.session_id)}${secret(t('Password'), password)}</div>
      <p class="muted">${escHtml(t('Both work for this session only. Your client must use the relay {relay} and its key.', { relay: page.relay }))}</p>` : ''}
    <div class="files-actions">${live ? `<button class="btn btn-sm btn-outline" type="button" data-act="endRustdesk" data-a1="${escAttr(mine.id)}">${escHtml(t('End session'))}</button>`
    : `<button class="btn btn-sm btn-accent" type="button" data-act="startRustdesk" data-a1="${escAttr(mine.host)}" data-a2="${escAttr(mine.hostname)}">${escHtml(t('Ask again'))}</button>
       <button class="btn btn-sm btn-outline" type="button" data-act="closeRustdesk">${escHtml(t('Done'))}</button>`}</div></div>`;
}

function _rustdeskDraw() {
  const now = document.getElementById('rustdesk-now');
  const rows = document.getElementById('rustdesk-sessions');
  if (!now || !rows) return;
  now.innerHTML = rustdeskNowHtml(rustdeskState.mine, rustdeskState.password, rustdeskState.page);
  rows.innerHTML = rustdeskRowsHtml(rustdeskState.page.sessions);
}

async function loadRustdesk() {
  const rows = document.getElementById('rustdesk-sessions');
  if (!rows) return;
  try {
    rustdeskState.page = await apiJson(RUSTDESK_API);
    _rustdeskDraw();
  } catch (e) {
    showLoadFailure(rows, t('sessions'), e, loadRustdesk);
  }
}

function pickRustdeskHost() {
  openPicker({
    type: 'rustdesk-host', title: t('Choose a computer'), allowAdd: false,
    items: rustdeskState.page.hosts.map((h) => ({ key: h.id, name: h.hostname, meta: h.why ? '' : t('online'), raw: h })),
    ineligible: (item) => item.raw.why,
    onSelect: (item) => startRustdesk(item.raw.id, item.raw.hostname),
  });
}

/** @param {string} hostId @param {string} hostname */
async function startRustdesk(hostId, hostname) {
  const totp = await totpPrompt(t('Ask to see and use the screen of {host}.', { host: hostname }), { title: t('Remote control'), confirmText: t('Ask') });
  if (!totp) return;
  try {
    const { password, ...session } = await apiJson(RUSTDESK_API, { method: 'POST', body: JSON.stringify({ host: hostId, totp: totp.trim() }) });
    rustdeskState.mine = session;
    rustdeskState.password = password;
  } catch (e) {
    showToast(e.message, 'error');
    return;
  }
  await loadRustdesk();
  _rustdeskFollow();
}

/** Ask how the session is doing until it is over. */
function _rustdeskFollow() {
  clearTimeout(rustdeskState.timer);
  if (rustdeskState.mine && rustdeskLive(rustdeskState.mine)) rustdeskState.timer = window.setTimeout(pollRustdesk, RUSTDESK_POLL_MS);
}

async function pollRustdesk() {
  const { mine } = rustdeskState;
  if (!mine) return;
  try {
    const now = await apiJson(`${RUSTDESK_API}${mine.id}/`);
    if (rustdeskState.mine !== mine) return;
    rustdeskState.mine = now;
    if (!rustdeskLive(now)) rustdeskState.password = '';
    // Drawn again only for news: a redraw takes the focus and any selected text.
    if (now.state !== mine.state) await loadRustdesk();
  } catch (e) { /* state-ok: asked again in three seconds */ }
  _rustdeskFollow();
}

/** @param {string} id */
async function endRustdesk(id) {
  if (!await confirmModal(t('End this session? RustDesk stops on that computer.'), { confirmText: t('End session') })) return;
  try {
    const ended = await apiJson(`${RUSTDESK_API}${id}/end/`, { method: 'POST' });
    if (rustdeskState.mine && rustdeskState.mine.id === id) {
      rustdeskState.mine = ended;
      rustdeskState.password = '';
    }
  } catch (e) { showToast(e.message, 'error'); }
  loadRustdesk();
}

function closeRustdesk() {
  rustdeskState.mine = null;
  rustdeskState.password = '';
  _rustdeskDraw();
}

document.addEventListener('click', async (ev) => {
  const button = /** @type {HTMLElement|null} */ (/** @type {HTMLElement} */ (ev.target).closest?.('#rustdesk-now [data-copy]'));
  if (button && await copyText(button.dataset.copy || '')) showToast(t('Copied'), 'success');
});

const _origNavForRustdesk = navigateTo;
window.navigateTo = function (pageName) {
  _origNavForRustdesk(pageName);
  if (pageName === 'remote') loadRustdesk();
};
