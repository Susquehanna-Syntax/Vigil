// @ts-check
// vigil-local-admin.js
// Owns: the passwords of the Credentials page: the accounts whose password Vigil
//   changes, a page for each with its machines, and who looked at one.
//   Adding or changing an account is in vigil-local-admin-edit.js.
// HTML: templates/pages/_access.html (#access-all, #access-one)
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, timeAgo, totpPrompt,
//   confirmModal, mountModal, copyText, showLoadFailure, showToast, t),
//   vigil-target.js (loadTargets, targetText), vigil-nav.js (navigateTo, wrapped below).
//
// SECURITY: a password exists only in the reveal response. It goes into its own
// dialog as an input's value and is never written into the page or stored.
//
// API: /api/v1/local-admin/: hosts/, hosts/<id>/reveal/, hosts/<id>/rotate/,
//      policies/, policies/<id>/, policies/<id>/rotate/

const LOCAL_ADMIN_API = '/api/v1/local-admin';
/** Rows drawn at once. The rest is found by typing. */
const LOCAL_ADMIN_SHOWN = 100;
/** `rows` has one entry for each account of each host, as the server lists them.
 *  @type {{rows: any[], policies: any[], defaults: any, choices: TargetChoices|null, open: number|null}} */
const localAdmin = { rows: [], policies: [], defaults: {}, choices: null, open: null };

/* ── Looking one up and changing it ──────────────────────────────────── */

function _localAdminWhen(p) {
  if (p.state === 'pending') return t('Being set');
  if (p.state === 'unconfirmed') return t('Sent {when}, the machine did not confirm it', { when: timeAgo(p.created_at) });
  if (p.state === 'previous') return t('Replaced, set {when}', { when: timeAgo(p.set_at || p.created_at) });
  return t('Set {when}', { when: timeAgo(p.set_at) });
}

async function localAdminReveal(hostId, passwordId) {
  const code = await totpPrompt(t('That you looked is recorded.'),
    { title: t('Look up a password'), confirmText: t('Show password') });
  if (!code) return;
  let shown;
  try {
    shown = await apiJson(`${LOCAL_ADMIN_API}/hosts/${hostId}/reveal/`, {
      method: 'POST', body: JSON.stringify({ password_id: Number(passwordId), totp: code.trim() }),
    });
  } catch (e) {
    showToast(t('Could not show it: {message}', { message: e.message }), 'error');
    return;
  }
  const m = smallDialog('local-admin-password', shown.account, `
    <div class="form-group"><input type="text" class="form-control mono" data-la-password readonly aria-label="${escAttr(t('Password'))}"></div>
    ${shown.rotation_due ? `<p class="field-help">${escHtml(t('It works until {when}. Then Vigil sets a new one.', { when: _localAdminDate(shown.rotation_due) }))}</p>` : ''}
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

/** With a capital, as the start of a cell. */
function _sentence(text) { return text ? text[0].toUpperCase() + text.slice(1) : ''; }

function _localAdminDate(value) { return new Date(value).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }); }

/** A new password now: for one machine, or for every machine of a policy. */
async function _localAdminChange(path, body, reason, said) {
  const code = await totpPrompt(reason, { title: t('Change now'), confirmText: t('Change now') });
  if (!code) return;
  try {
    const answer = await apiJson(LOCAL_ADMIN_API + path, { method: 'POST', body: JSON.stringify({ ...body, totp: code.trim() }) });
    const [text, kind] = said(answer);
    showToast(text, kind);
  } catch (e) {
    showToast(t('Not changed: {message}', { message: e.message }), 'error');
  }
  loadLocalAdminPage();
}

function localAdminRotate(hostId, account) {
  return _localAdminChange(`/hosts/${hostId}/rotate/`, { account }, t('This machine gets a new password at its next check-in.'),
    () => [t('A new password is on its way'), 'success']);
}

function localAdminRotateAll(policy) {
  return _localAdminChange(`/policies/${policy.id}/rotate/`, {}, policy.proven_at
    ? t('Every machine of this account gets a new password at its next check-in.')
    : t('One machine is tried first. The others follow once it has confirmed.'),
  ({ queued }) => (queued ? [tn('{n} machine gets a new password', '{n} machines get a new password', queued), 'success']
    : [t('No machine can take a new password right now'), 'error']));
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

/** Policies and key sets reach hosts of every site, so only install admins change them. */
function isInstallAdmin() {
  return document.getElementById('page-access')?.dataset.installAdmin === '1';
}

/* ── The page ────────────────────────────────────────────────────────── */

async function loadLocalAdminPage() {
  const list = document.getElementById('local-admin-policies');
  if (!list) return;
  try {
    const [rows, answer, choices] = await Promise.all([
      apiJson(`${LOCAL_ADMIN_API}/hosts/`), apiJson(`${LOCAL_ADMIN_API}/policies/`), loadTargets()]);
    Object.assign(localAdmin, { rows, policies: answer.policies, defaults: answer.defaults, choices });
  } catch (e) {
    showLoadFailure(list, t('local admin passwords'), e, () => loadLocalAdminPage());
    return;
  }
  drawLocalAdmin();
}

function drawLocalAdmin() {
  const el = (/** @type {string} */ id) => /** @type {HTMLElement} */ (document.getElementById(id));
  const typed = (/** @type {string} */ id) => /** @type {HTMLInputElement|null} */ (document.getElementById(id))?.value || '';
  const policy = localAdmin.policies.find((p) => p.id === localAdmin.open);
  el('access-all').hidden = !!policy;
  el('access-one').hidden = !policy;
  if (policy) {
    const at = typed('local-admin-one-filter');
    el('access-one').innerHTML = localAdminPolicyPageHtml(policy, localAdmin.rows, isInstallAdmin(), targetText(policy, localAdmin.choices));
    const draw = () => {
      el('local-admin-one-rows').innerHTML = localAdminRowsHtml(
        localAdminFound(localAdmin.rows.filter((r) => r.policy_id === policy.id), typed('local-admin-one-filter')), policy);
    };
    /** @type {HTMLInputElement} */ (el('local-admin-one-filter')).value = at;
    el('local-admin-one-filter').oninput = draw;
    draw();
    return;
  }
  el('local-admin-policies').innerHTML = localAdminPoliciesHtml(localAdmin.policies, localAdmin.rows, (p) => targetText(p, null));
  el('local-admin-hosts').innerHTML = localAdminRowsHtml(localAdminFound(localAdmin.rows, typed('local-admin-filter')));
  el('local-admin-seen').innerHTML = localAdminSeenHtml(localAdmin.rows);
}
document.getElementById('local-admin-filter')?.addEventListener('input', drawLocalAdmin);

function localAdminFound(rows, text) {
  const wanted = text.trim().toLowerCase();
  return rows.filter((r) => `${r.hostname} ${r.account} ${r.policy || ''}`.toLowerCase().includes(wanted));
}

/** The names a policy looks after. @returns {string} */
function localAdminNames(p) {
  const { windows_account: windows, linux_account: linux } = p;
  if (windows === linux) return windows;
  if (!windows || !linux) return windows ? t('{account} on Windows', { account: windows }) : t('{account} on Linux', { account: linux });
  return t('{windows} on Windows, {linux} on Linux', { windows, linux });
}

/** How a policy is doing, from its machines. @returns {{text: string, chip: string, failed: boolean}} */
function localAdminState(p, rows) {
  const mine = rows.filter((r) => r.policy_id === p.id);
  const has = (r, state) => r.passwords.some((/** @type {any} */ x) => x.state === state);
  const failed = mine.filter((r) => has(r, 'unconfirmed')).length;
  const set = mine.filter((r) => has(r, 'current')).length;
  if (!p.enabled) return { text: t('Off'), chip: '', failed: false };
  if (!p.proven_at && failed) return { text: t('The first machine failed'), chip: 'bad', failed: true };
  if (failed) return { text: tn('{n} machine did not confirm', '{n} machines did not confirm', failed), chip: 'warn', failed: false };
  if (!mine.length) return { text: t('No machine yet'), chip: '', failed: false };
  if (!set && mine.every((r) => r.refusal)) return { text: t('No machine allows it yet'), chip: 'warn', failed: false };
  if (!p.proven_at) return { text: t('Trying one machine first'), chip: 'warn', failed: false };
  if (set < mine.length) return { text: t('{set} of {all} set', { set, all: mine.length }), chip: 'warn', failed: false };
  return { text: t('All set'), chip: 'ok', failed: false };
}

/** @param {any[]} policies @param {any[]} rows @param {(p: any) => string} where @returns {string} */
function localAdminPoliciesHtml(policies, rows, where) {
  return policies.map((p) => {
    const state = localAdminState(p, rows);
    return `<tr>
      <td><button class="name-link" type="button" data-la-open="${escAttr(String(p.id))}">${escHtml(p.name)}</button><div class="cell-sub">${escHtml(localAdminNames(p))}</div></td>
      <td>${escHtml(where(p))}</td>
      <td>${escHtml(p.same_everywhere ? t('The same everywhere') : t('One for each machine'))}</td>
      <td>${escHtml(tn('Every day', 'Every {n} days', p.rotate_days))}</td>
      <td><span class="state-chip ${state.chip}">${escHtml(state.text)}</span></td></tr>`;
  }).join('') || `<tr><td colspan="5" class="muted">${escHtml(t('Vigil looks after no account yet. Add an account sets up the first one.'))}</td></tr>`;
}

/** The accounts of machines, with what can be done about each password.
 *  @param {any[]} rows @param {any} [policy] the page it is on @returns {string} */
function localAdminRowsHtml(rows, policy) {
  if (!rows.length) return `<tr><td colspan="5" class="muted">${escHtml(t('No machine to show.'))}</td></tr>`;
  const more = rows.length - LOCAL_ADMIN_SHOWN;
  return rows.slice(0, LOCAL_ADMIN_SHOWN).map((r) => {
    const inUse = r.passwords.filter((/** @type {any} */ p) => p.state !== 'previous');
    const shared = (policy || localAdmin.policies.find((p) => p.id === r.policy_id) || {}).same_everywhere;
    const mayChange = r.policy && !shared && !r.refusal && !inUse.some((/** @type {any} */ p) => p.state === 'pending');
    const host = escAttr(String(r.host));
    return (inUse.length ? inUse : [null]).map((/** @type {any} */ p, /** @type {number} */ i) => `<tr>
      <td>${i ? '' : `<b>${escHtml(r.hostname)}</b><div class="cell-sub">${escHtml(r.account)}</div>`}</td>
      <td>${escHtml(p ? _localAdminWhen(p) : (_sentence(r.refusal) || t('Not set yet')))}${p && p.problem ? `<div class="cell-sub wrap-any">${escHtml(p.problem)}</div>` : ''}</td>
      <td>${escHtml(p && p.rotation_due ? new Date(p.rotation_due).toLocaleDateString() : r.policy ? '—' : t('Not changed anymore'))}</td>
      <td>${escHtml(p && p.revealed_at ? t('{when} by {who}', { when: timeAgo(p.revealed_at), who: p.revealed_by || t('a deleted user') }) : t('Never'))}</td>
      <td class="row-actions">${r.passwords.length > inUse.length && !i ? `<button class="btn btn-sm btn-outline" type="button" data-la-earlier="${host}" data-la-account="${escAttr(r.account)}">${escHtml(t('Earlier'))}</button>` : ''}
        ${mayChange && !i ? `<button class="btn btn-sm btn-lemon" type="button" data-la-rotate="${host}" data-la-account="${escAttr(r.account)}">${escHtml(t('Change now'))}</button>` : ''}
        ${p ? _localAdminRevealButton(r, p) : ''}</td></tr>`).join('');
  }).join('') + (more > 0 ? `<tr><td colspan="5" class="muted">${escHtml(t('{n} more. Type to narrow it down.', { n: more }))}</td></tr>` : '');
}

/** Who looked at a password last, the newest first. @returns {string} */
function localAdminSeenHtml(rows) {
  return rows.flatMap((r) => r.passwords.filter((/** @type {any} */ p) => p.revealed_at).map((/** @type {any} */ p) => ({ ...p, hostname: r.hostname })))
    .sort((a, b) => String(b.revealed_at).localeCompare(String(a.revealed_at))).slice(0, LOCAL_ADMIN_SHOWN)
    .map((p) => `<tr><td>${escHtml(p.revealed_by || t('A deleted user'))}</td>
      <td>${escHtml(t('{account} on {machine}', { account: p.account, machine: p.hostname }))}</td><td>${escHtml(_localAdminDate(p.revealed_at))}</td></tr>`).join('')
    || `<tr><td colspan="3" class="muted">${escHtml(t('Nobody has looked at a password yet.'))}</td></tr>`;
}

/** One account's own page. @returns {string} */
function localAdminPolicyPageHtml(p, rows, mayEdit, where) {
  const state = localAdminState(p, rows);
  const row = (/** @type {string} */ label, /** @type {string} */ value) => `<dt>${escHtml(label)}</dt><dd class="wrap-any">${value}</dd>`;
  return `<button class="name-link back-link" type="button" data-la-back>${escHtml(t('Credentials'))}</button>
    <div class="page-header"><div><div class="page-title">${escHtml(p.name)}<span>.</span></div><div class="page-sub">${escHtml(localAdminNames(p))}</div></div>
      <div class="right">${mayEdit ? `<button class="btn btn-lemon btn-sm" type="button" data-la-all>${escHtml(t('Change now'))}</button>
        <button class="btn btn-outline btn-sm" type="button" data-la-edit>${escHtml(t('Edit'))}</button>
        <button class="btn btn-danger btn-sm" type="button" data-la-delete>${escHtml(t('Delete'))}</button>` : ''}</div></div>
    ${state.failed ? `<p class="page-note">${escHtml(t('Vigil tried one machine first and it failed, so no other machine was touched. See below what it said, put it right, then choose Change now.'))}</p>` : ''}
    <section class="card facts-card"><dl class="facts">${row(t('Now'), `<span class="state-chip ${state.chip}">${escHtml(state.text)}</span>`)}
      ${row(t('Machines'), escHtml(where))}
      ${row(t('Password'), escHtml(p.same_everywhere ? t('The same on every machine') : t('A different one on every machine')))}
      ${row(t('Changes'), escHtml(tn('Every day', 'Every {n} days', p.rotate_days)))}
      ${row(t('After a look'), escHtml(p.change_after_reveal ? t('Changed within 8 hours') : t('Stays until its next change')))}
      ${row(t('If it is missing'), escHtml(p.create_if_missing ? t('Created as an admin') : t('The machine is left alone')))}</dl></section>
    <div class="view-head"><h2 class="section-title">${escHtml(t('Machines'))}</h2>
      <input type="search" class="form-control" id="local-admin-one-filter" placeholder="${escAttr(t('Search machines'))}" aria-label="${escAttr(t('Search machines'))}"></div>
    <div class="table-wrap"><table class="hunt-table table-roomy"><thead><tr>${[t('Machine'), t('Password'), t('Next change'), t('Last looked up'), ''].map((h) => `<th>${escHtml(h)}</th>`).join('')}</tr></thead>
      <tbody id="local-admin-one-rows"></tbody></table></div>`;
}

/** The replaced passwords of one account: for a machine restored from an old image. */
function localAdminEarlier(hostId, account) {
  const r = localAdmin.rows.find((x) => String(x.host) === hostId && x.account === account);
  if (!r) return;
  smallDialog('local-admin-earlier', t('{account} on {machine}', { account, machine: r.hostname }), `
    <p class="field-help">${escHtml(t('For a machine that was put back to an earlier state.'))}</p>
    ${r.passwords.filter((/** @type {any} */ p) => p.state === 'previous').map((/** @type {any} */ p) => `<div class="escrow-key-row">
      <span class="escrow-key-meta">${escHtml(_localAdminWhen(p))}</span>${_localAdminRevealButton(r, p)}</div>`).join('')}`).open();
}

function _localAdminRevealButton(r, p) {
  if (p.shared && !isInstallAdmin()) return `<span class="cell-sub">${escHtml(t('Opens other machines too, so only an install admin can look it up'))}</span>`;
  return `<button class="btn btn-sm btn-outline" type="button" data-la-reveal="${escAttr(String(r.host))}" data-la-id="${escAttr(String(p.id))}">${escHtml(t('Look up'))}</button>`;
}

async function deleteLocalAdmin(policy) {
  if (!await confirmModal(t('Its machines keep the passwords they have, and those stay readable here. Vigil no longer changes them.'),
    { title: t('Stop looking after {name}?', { name: policy.name }), danger: true, confirmText: t('Delete') })) return;
  try {
    await apiJson(`${LOCAL_ADMIN_API}/policies/${policy.id}/`, { method: 'DELETE' });
  } catch (e) {
    showToast(t('Not deleted: {message}', { message: e.message }), 'error');
    return;
  }
  showLocalAdmin(null);
  loadLocalAdminPage();
}

function showLocalAdmin(id) {
  localAdmin.open = id;
  drawLocalAdmin();
  window.scrollTo(0, 0);
}
const _openPolicy = () => localAdmin.policies.find((p) => p.id === localAdmin.open);
delegateClick('[data-la-open]', (el) => showLocalAdmin(Number(el.dataset.laOpen)));
delegateClick('[data-la-back]', () => showLocalAdmin(null));
delegateClick('[data-la-all]', () => localAdminRotateAll(_openPolicy()));
delegateClick('[data-la-edit]', () => editLocalAdmin(_openPolicy()));
delegateClick('[data-la-delete]', () => deleteLocalAdmin(_openPolicy()));
delegateClick('[data-la-reveal]', (el) => localAdminReveal(el.dataset.laReveal, el.dataset.laId));
delegateClick('[data-la-rotate]', (el) => localAdminRotate(el.dataset.laRotate, el.dataset.laAccount));
delegateClick('[data-la-earlier]', (el) => localAdminEarlier(el.dataset.laEarlier, el.dataset.laAccount));

const _origNavForLocalAdmin = navigateTo;
window.navigateTo = function (pageName) {
  _origNavForLocalAdmin(pageName);
  if (pageName !== 'access') return;
  localAdmin.open = null;
  loadLocalAdminPage();
};
