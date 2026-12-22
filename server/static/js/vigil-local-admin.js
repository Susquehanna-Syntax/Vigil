// @ts-check
// vigil-local-admin.js
// Owns: the host drawer's Local admin card (the password Vigil sets on this
//   host's admin account: when it changed, Reveal, Rotate now) and the dialog
//   for the policies behind it.
// HTML: templates/base.html (#detail-local-admin-section).
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, timeAgo, totpPrompt,
//   confirmModal, mountModal, copyText, showToast, t).
//
// SECURITY: a password exists only in the reveal response. It goes into its own
// dialog as an input's value and is never written into the card or stored.
//
// API: GET /api/v1/local-admin/hosts/<id>/ , POST …/reveal/ , POST …/rotate/
//      /api/v1/local-admin/policies/ , /api/v1/local-admin/policies/<id>/

const LOCAL_ADMIN_API = '/api/v1/local-admin';

/** Fill (or hide) the drawer's Local admin section for one host. */
async function loadLocalAdmin(hostId) {
  if (!hostId) return;  // the policies were opened from the Policies page
  const section = document.getElementById('detail-local-admin-section');
  const body = document.getElementById('detail-local-admin-body');
  if (!section || !body) return;
  section.hidden = true;
  body.replaceChildren();
  let data;
  try {
    data = await apiJson(`${LOCAL_ADMIN_API}/hosts/${hostId}/`);
  } catch {
    return;  // state-ok: only admins may see this card; for others it is not there.
  }
  const panel = document.getElementById('detail-panel');
  if (panel && panel.dataset.hostId !== String(hostId)) return;  // the drawer moved on
  body.innerHTML = localAdminCardHtml(data);
  section.hidden = false;
}

function _localAdminWhen(p) {
  if (p.state === 'pending') return t('being set');
  if (p.state === 'unconfirmed') return t('sent {when}, the host did not confirm it', { when: timeAgo(p.created_at) });
  if (p.state === 'previous') return t('replaced, set {when}', { when: timeAgo(p.set_at || p.created_at) });
  const due = p.rotation_due ? t('next change {when}', { when: new Date(p.rotation_due).toLocaleString() }) : '';
  return [t('set {when}', { when: timeAgo(p.set_at) }), due].filter(Boolean).join(' · ');
}

/** @param {any} data @returns {string} */
function localAdminCardHtml(data) {
  const host = escAttr(String(data.host));
  const passwords = data.passwords || [];
  const row = (p) => `<div class="escrow-key-row">
      <span class="mono">${escHtml(p.account)}</span>
      <span class="escrow-key-meta">${escHtml(_localAdminWhen(p))}${p.revealed_at
        ? `<br>${escHtml(t('shown to {who} {when}', { who: p.revealed_by || t('a deleted user'), when: timeAgo(p.revealed_at) }))}` : ''}</span>
      <button class="btn btn-sm btn-outline" type="button" data-act="localAdminReveal" data-a1="${host}" data-a2="${escAttr(String(p.id))}">${escHtml(t('Reveal'))}</button>
    </div>`;
  const old = passwords.filter((p) => p.state === 'previous');
  const why = data.refusal || (data.policy ? '' : t('No policy covers this host.'));
  const pending = passwords.some((p) => p.state === 'pending');
  return `<div class="escrow-card">
    ${data.policy ? `<div class="detail-sub-line">${escHtml(t('Policy: {name}', { name: data.policy }))}</div>` : ''}
    ${why ? `<div class="detail-sub-line">${escHtml(why)}</div>` : ''}
    ${passwords.filter((p) => p.state !== 'previous').map(row).join('')}
    ${old.length ? `<details><summary class="detail-sub-line">${escHtml(t('Earlier passwords'))}</summary>${old.map(row).join('')}</details>` : ''}
    <div class="escrow-key-row">
      ${why || pending ? '' : `<button class="btn btn-sm btn-mint" type="button" data-act="localAdminRotate" data-a1="${host}">${escHtml(t('Rotate now'))}</button>`}
      <button class="btn btn-sm btn-outline" type="button" data-act="openLocalAdminPolicies" data-a1="${host}">${escHtml(t('Policies'))}</button>
    </div>
  </div>`;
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
    </div>`, () => loadLocalAdmin(hostId));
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
  loadLocalAdmin(hostId);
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

/* ── Policies ─────────────────────────────────────────────────────────── */

async function openLocalAdminPolicies(hostId) {
  let policies, defaults;
  try {
    ({ policies, defaults } = await apiJson(`${LOCAL_ADMIN_API}/policies/`));
  } catch (e) {
    showToast(t('Could not load the policies: {message}', { message: e.message }), 'error');
    return;
  }
  const rows = policies.map((p) => `<div class="escrow-key-row">
      <span>${escHtml(p.name)}</span>
      <span class="escrow-key-meta">${escHtml(p.enabled
        ? t('hosts tagged {tag}, every {days} day(s)', { tag: p.tag, days: p.rotate_days }) : t('off'))}</span>
      <button class="btn btn-sm btn-outline" type="button" data-la-edit="${escAttr(String(p.id))}">${escHtml(t('Edit'))}</button>
    </div>`).join('');
  const m = smallDialog('local-admin-policies', t('Local admin policies'), `
    ${rows || `<div class="detail-sub-line">${escHtml(t('No policies yet. A policy picks hosts by tag and gives each one its own admin password.'))}</div>`}
    <div class="confirm-actions"><button class="btn btn-mint btn-sm" type="button" data-la-edit="">${escHtml(t('New policy'))}</button></div>`,
  () => loadLocalAdmin(hostId));
  m.modal.querySelectorAll('[data-la-edit]').forEach((b) => {
    const button = /** @type {HTMLElement} */ (b);
    button.onclick = () => _editLocalAdminPolicy(hostId, policies.find((p) => String(p.id) === button.dataset.laEdit) || defaults);
  });
  m.open();
}

/** @param {any} p a policy, or the defaults (no id) for a new one */
function _editLocalAdminPolicy(hostId, p) {
  const field = (name, label, type = 'text', extra = '') => `<label class="form-group"><span class="form-label">${escHtml(label)}</span>
      <input class="form-control" name="${name}" type="${type}" value="${escAttr(String(p[name]))}" required ${extra}></label>`;
  const check = (name, label) => `<div class="form-group"><label class="form-check"><input type="checkbox" name="${name}" ${p[name] ? 'checked' : ''}> ${escHtml(label)}</label></div>`;
  const m = smallDialog('local-admin-policies', p.id ? p.name : t('New policy'), `<form>
    ${field('name', t('Name'))}${field('tag', t('Hosts with this tag'))}
    ${field('windows_account', t('Account on Windows'))}${field('linux_account', t('Account on Linux'))}
    ${field('rotate_days', t('Change every (days)'), 'number', 'min="1" max="365"')}
    ${field('length', t('Password length'), 'number', 'min="14" max="64"')}
    ${check('create_if_missing', t('Create the account where it is missing'))}${check('enabled', t('On'))}
    <div class="detail-sub-line">${escHtml(t('Only hosts whose agent.yml says allow_local_admin: true are changed.'))}</div>
    <div class="confirm-actions">
      ${p.id ? `<button class="btn btn-danger btn-sm" type="button" data-la-delete>${escHtml(t('Delete'))}</button>` : ''}
      <button class="btn btn-mint btn-sm" type="submit">${escHtml(t('Save'))}</button>
    </div></form>`, () => loadLocalAdmin(hostId));
  const url = p.id ? `${LOCAL_ADMIN_API}/policies/${p.id}/` : `${LOCAL_ADMIN_API}/policies/`;
  const send = async (method, body) => {
    try {
      await apiJson(url, { method, ...(body ? { body: JSON.stringify(body) } : {}) });
    } catch (e) {
      showToast(t('Not saved: {message}', { message: e.message }), 'error');
      return;
    }
    openLocalAdminPolicies(hostId);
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
