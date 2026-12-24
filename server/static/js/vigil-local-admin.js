// @ts-check
// vigil-local-admin.js
// Owns: the Passwords and Rotation policies tabs of the Credentials page: every
//   host's local admin password (when it changed, Reveal, Rotate) and the policies.
// HTML: templates/pages/_access.html (#access-passwords, #access-rotation)
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, timeAgo, totpPrompt,
//   confirmModal, mountModal, copyText, showLoadFailure, showToast, t),
//   vigil-nav.js (navigateTo, wrapped below).
//
// SECURITY: a password exists only in the reveal response. It goes into its own
// dialog as an input's value and is never written into the page or stored.
//
// API: GET /api/v1/local-admin/hosts/ , POST …/hosts/<id>/reveal/ , …/hosts/<id>/rotate/
//      /api/v1/local-admin/policies/ , /api/v1/local-admin/policies/<id>/

const LOCAL_ADMIN_API = '/api/v1/local-admin';
/** @type {any[]} the hosts on the page, as the server last listed them */
let _localAdminHosts = [];

function _localAdminWhen(p) {
  if (p.state === 'pending') return t('being set');
  if (p.state === 'unconfirmed') return t('sent {when}, the host did not confirm it', { when: timeAgo(p.created_at) });
  if (p.state === 'previous') return t('replaced, set {when}', { when: timeAgo(p.set_at || p.created_at) });
  return t('set {when}', { when: timeAgo(p.set_at) });
}

async function localAdminReveal(hostId, passwordId) {
  const code = await totpPrompt(t('The password is replaced within 8 hours of being shown, if a policy covers this host.'),
    { title: t('Show local admin password'), confirmText: t('Show password') });
  if (!code) return;
  let shown;
  try {
    shown = await apiJson(`${LOCAL_ADMIN_API}/hosts/${hostId}/reveal/`, {
      method: 'POST', body: JSON.stringify({ password_id: Number(passwordId), totp: code.trim() }),
    });
  } catch (e) {
    showToast(t('Reveal failed: {message}', { message: e.message }), 'error');
    return;
  }
  const m = smallDialog('local-admin-password', shown.account, `
    <div class="form-group"><input type="text" class="form-control mono" data-la-password readonly aria-label="${escAttr(t('Password'))}"></div>
    <div class="confirm-actions">
      <button class="btn btn-outline btn-sm" type="button" data-la-copy>${escHtml(t('Copy'))}</button>
      <button class="btn btn-mint btn-sm" type="button" data-la-close>${escHtml(t('Done'))}</button>
    </div>`, loadLocalAdminPage);
  const field = /** @type {HTMLInputElement} */ (m.modal.querySelector('[data-la-password]'));
  field.value = shown.password;
  /** @type {HTMLButtonElement} */ (m.modal.querySelector('[data-la-copy]')).onclick = () => copyText(shown.password);
  m.open();
  field.select();
}

async function localAdminRotate(hostId) {
  const code = await totpPrompt(t('The host gets a new local admin password at its next check-in.'),
    { title: t('Change local admin password'), confirmText: t('Rotate') });
  if (!code) return;
  try {
    await apiJson(`${LOCAL_ADMIN_API}/hosts/${hostId}/rotate/`, { method: 'POST', body: JSON.stringify({ totp: code.trim() }) });
    showToast(t('New password queued. It applies at the next check-in'), 'success');
  } catch (e) {
    showToast(t('Rotate failed: {message}', { message: e.message }), 'error');
  }
  loadLocalAdminPage();
}

/** A small dialog with a title and a close button. Closing it empties it. */
function smallDialog(id, title, html, onClose = () => {}) {
  const m = mountModal(id, { variant: 'm-pop' });
  m.setBody(`<div class="modal-title"><span></span>
      <button class="modal-close" type="button" data-la-close aria-label="${escAttr(t('Close'))}">
        <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button></div>${html}`);
  m.modal.querySelector('.modal-title span').textContent = title;
  const close = () => { m.close(); m.setBody(''); onClose(); };
  m.modal.querySelectorAll('[data-la-close]').forEach((b) => { /** @type {HTMLElement} */ (b).onclick = close; });
  m.overlay.onclick = close;
  return m;
}

/* ── Credentials page ─────────────────────────────────────────────────────────── */

/** Policies and key sets reach hosts of every site, so only install admins change them. */
function isInstallAdmin() {
  return document.getElementById('page-access')?.dataset.installAdmin === '1';
}

async function loadLocalAdminPage() {
  const hostRows = document.getElementById('local-admin-hosts');
  const list = document.getElementById('local-admin-policies');
  if (!hostRows || !list) return;
  let hosts, answer;
  try {
    [hosts, answer] = await Promise.all([apiJson(`${LOCAL_ADMIN_API}/hosts/`), apiJson(`${LOCAL_ADMIN_API}/policies/`)]);
  } catch (e) {
    showLoadFailure(list, t('local admin passwords'), e, () => loadLocalAdminPage());
    return;
  }
  _localAdminHosts = hosts;
  _drawLocalAdminHosts();
  list.innerHTML = localAdminPoliciesHtml(answer.policies, isInstallAdmin());
  list.querySelectorAll('[data-la-edit]').forEach((b) => {
    const button = /** @type {HTMLElement} */ (b);
    button.onclick = () => editLocalAdminPolicy(answer.policies.find((p) => String(p.id) === button.dataset.laEdit));
  });
}

function _drawLocalAdminHosts() {
  const box = /** @type {HTMLInputElement|null} */ (document.getElementById('local-admin-filter'));
  const wanted = (box ? box.value : '').trim().toLowerCase();
  document.getElementById('local-admin-hosts').innerHTML = localAdminHostsHtml(
    _localAdminHosts.filter((h) => `${h.hostname} ${h.policy || ''}`.toLowerCase().includes(wanted)), wanted !== '');
}
document.getElementById('local-admin-filter')?.addEventListener('input', _drawLocalAdminHosts);

/** One row per password that may be in use, or one that says why there is none. @param {any[]} hosts @param {boolean} [filtered] @returns {string} */
function localAdminHostsHtml(hosts, filtered) {
  if (!hosts.length) return `<tr><td colspan="6" class="muted">${escHtml(filtered ? t('No host matches.') : t('No host is covered yet. Add a rotation policy.'))}</td></tr>`;
  return hosts.map((h) => {
    const inUse = h.passwords.filter((p) => p.state !== 'previous');
    const host = escAttr(String(h.host));
    const mayRotate = h.policy && !h.refusal && !inUse.some((p) => p.state === 'pending');
    return (inUse.length ? inUse : [null]).map((p, i) => `<tr>
      <td>${i ? '' : `<span class="mono">${escHtml(h.hostname)}</span><div class="cell-sub">${escHtml(h.policy || t('no policy'))}</div>`}</td>
      <td class="mono">${escHtml(p ? p.account : '—')}</td>
      <td>${escHtml(p ? _localAdminWhen(p) : (h.refusal || t('not set yet')))}</td>
      <td>${escHtml(p && p.rotation_due ? new Date(p.rotation_due).toLocaleDateString() : '—')}</td>
      <td>${escHtml(p && p.revealed_at ? t('{when} to {who}', { when: timeAgo(p.revealed_at), who: p.revealed_by || t('a deleted user') }) : t('never'))}</td>
      <td>${h.passwords.length > inUse.length && !i ? `<button class="btn btn-sm btn-outline" type="button" data-act="localAdminEarlier" data-a1="${host}">${escHtml(t('Earlier'))}</button>` : ''}
        ${mayRotate && !i ? `<button class="btn btn-sm btn-outline" type="button" data-act="localAdminRotate" data-a1="${host}">${escHtml(t('Rotate'))}</button>` : ''}
        ${p ? _localAdminRevealButton(h, p) : ''}</td>
    </tr>`).join('');
  }).join('');
}

/** @param {any[]} policies @param {boolean} mayEdit @returns {string} */
function localAdminPoliciesHtml(policies, mayEdit) {
  return policies.map((p) => `<tr>
      <td>${escHtml(p.name)}</td>
      <td>${escHtml(t('tagged {tag}', { tag: p.tag }))}</td>
      <td>${escHtml(tn('{count} day', '{count} days', p.rotate_days, { count: p.rotate_days }))}</td>
      <td><span class="state-chip ${p.enabled ? 'ok' : ''}">${escHtml(p.enabled ? t('On') : t('Off'))}</span></td>
      <td>${mayEdit ? `<button class="btn btn-sm btn-outline" type="button" data-la-edit="${escAttr(String(p.id))}">${escHtml(t('Edit'))}</button>` : ''}</td>
    </tr>`).join('') || `<tr><td colspan="5" class="muted">${escHtml(t('No policies yet.'))}</td></tr>`;
}

/** The replaced passwords of one host: for a machine restored from an old image. */
function localAdminEarlier(hostId) {
  const h = _localAdminHosts.find((x) => String(x.host) === hostId);
  if (!h) return;
  smallDialog('local-admin-earlier', h.hostname, h.passwords.filter((p) => p.state === 'previous').map((p) => `<div class="escrow-key-row">
      <span class="mono">${escHtml(p.account)}</span><span class="escrow-key-meta">${escHtml(_localAdminWhen(p))}</span>
      ${_localAdminRevealButton(h, p)}</div>`).join('')).open();
}

function _localAdminRevealButton(h, p) {
  return `<button class="btn btn-sm btn-outline" type="button" data-act="localAdminReveal" data-a1="${escAttr(String(h.host))}" data-a2="${escAttr(String(p.id))}">${escHtml(t('Reveal'))}</button>`;
}

/** @param {any} [policy] undefined for a new one */
async function editLocalAdminPolicy(policy) {
  let p = policy;
  try {
    p = p || (await apiJson(`${LOCAL_ADMIN_API}/policies/`)).defaults;
  } catch (e) {
    showToast(t('Could not load the policies: {message}', { message: e.message }), 'error');
    return;
  }
  const field = (name, label, type = 'text', extra = '') => `<label class="form-group"><span class="form-label">${escHtml(label)}</span>
      <input class="form-control" name="${name}" type="${type}" value="${escAttr(String(p[name]))}" required ${extra}></label>`;
  const check = (name, label) => `<div class="form-group"><label class="form-check"><input type="checkbox" name="${name}" ${p[name] ? 'checked' : ''}> ${escHtml(label)}</label></div>`;
  const m = smallDialog('local-admin-policy', p.id ? p.name : t('New policy'), `<form>
    ${field('name', t('Name'))}${field('tag', t('Hosts with this tag'))}
    ${field('windows_account', t('Account on Windows'))}${field('linux_account', t('Account on Linux'))}
    ${field('rotate_days', t('Change every (days)'), 'number', 'min="1" max="365"')}
    ${field('length', t('Password length'), 'number', 'min="14" max="64"')}
    ${check('create_if_missing', t('Create the account where it is missing'))}${check('enabled', t('On'))}
    <div class="detail-sub-line">${escHtml(t('Only hosts whose agent.yml says allow_local_admin: true are changed.'))}</div>
    <div class="confirm-actions">
      ${p.id ? `<button class="btn btn-danger btn-sm" type="button" data-la-delete>${escHtml(t('Delete'))}</button>` : ''}
      <button class="btn btn-mint btn-sm" type="submit">${escHtml(t('Save'))}</button>
    </div></form>`);
  const url = p.id ? `${LOCAL_ADMIN_API}/policies/${p.id}/` : `${LOCAL_ADMIN_API}/policies/`;
  const send = async (method, body) => {
    try {
      await apiJson(url, { method, ...(body ? { body: JSON.stringify(body) } : {}) });
    } catch (e) {
      showToast(t('Not saved: {message}', { message: e.message }), 'error');
      return;
    }
    m.close();
    loadLocalAdminPage();
  };
  const form = /** @type {HTMLFormElement} */ (m.modal.querySelector('form'));
  form.onsubmit = (event) => {
    event.preventDefault();
    const values = Object.fromEntries(new FormData(form));
    send(p.id ? 'PATCH' : 'POST', { ...values, create_if_missing: 'create_if_missing' in values, enabled: 'enabled' in values });
  };
  const remove = /** @type {HTMLElement|null} */ (m.modal.querySelector('[data-la-delete]'));
  if (remove) {
    remove.onclick = async () => {
      if (await confirmModal(t('Its hosts keep the passwords they have, and those stay readable here. They are no longer changed.'),
        { title: t('Delete this policy?'), danger: true, confirmText: t('Delete') })) send('DELETE');
    };
  }
  m.open();
}

const _origNavForLocalAdmin = navigateTo;
window.navigateTo = function (pageName) {
  _origNavForLocalAdmin(pageName);
  if (pageName === 'access') loadLocalAdminPage();
};
