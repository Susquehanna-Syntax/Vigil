// @ts-check
// vigil-ssh-keys.js
// Owns: the SSH keys dialog on the Policies page: sets of public keys, the user
//   and hosts each one is for, and how far each host has got.
// HTML: opened from templates/pages/_policies.html (data-act="openSshKeys").
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, totpPrompt, showToast,
//   t), vigil-local-admin.js (smallDialog).
// API: /api/v1/ssh-keys/ , /api/v1/ssh-keys/<id>/

const SSH_KEYS_API = '/api/v1/ssh-keys/';
const SSH_STATES = { applied: t('in place'), waiting: t('on its way'), failed: t('failed'),
  removing: t('being removed'), refused: t('refused') };

async function openSshKeys() {
  let data;
  try {
    data = await apiJson(SSH_KEYS_API);
  } catch (e) {
    showToast(t('Could not load the SSH keys: {message}', { message: e.message }), 'error');
    return;
  }
  const m = smallDialog('ssh-keys', t('SSH keys'), sshKeysHtml(data));
  m.modal.querySelectorAll('[data-ssh-edit]').forEach((b) => {
    const button = /** @type {HTMLElement} */ (b);
    button.onclick = () => _editSshKeySet(data.sets.find((s) => s.id === button.dataset.sshEdit));
  });
  m.open();
}

/** @param {any} data @returns {string} */
function sshKeysHtml(data) {
  const left = new Map(data.placements.map((p) => [p.set_id, { id: p.set_id, name: p.set_name, gone: true }]));
  data.sets.forEach((s) => left.set(s.id, s));
  const blocks = [...left.values()].map((s) => {
    const hosts = data.placements.filter((p) => p.set_id === s.id);
    const done = hosts.filter((p) => p.state === 'applied').length;
    const what = s.gone ? t('deleted, its keys are being removed')
      : [s.enabled ? '' : t('off'), t('{count} key(s) for {user} on hosts tagged {tag}', { count: s.keys.length, user: s.user, tag: s.tag }),
        t('in place on {done} of {all}', { done, all: hosts.length })].filter(Boolean).join(' · ');
    return `<div class="escrow-key-row"><span>${escHtml(s.name)}</span><span class="escrow-key-meta">${escHtml(what)}</span>
        ${s.gone ? '' : `<button class="btn btn-sm btn-outline" type="button" data-ssh-edit="${escAttr(s.id)}">${escHtml(t('Edit'))}</button>`}</div>
      ${hosts.length > done ? `<details open><summary class="detail-sub-line">${escHtml(t('Not in place yet'))}</summary>
        ${hosts.filter((p) => p.state !== 'applied').map((p) => `<div class="detail-sub-line"><span class="mono">${escHtml(p.hostname)}</span>
          ${escHtml([SSH_STATES[p.state] || p.state, p.detail].filter(Boolean).join(': '))}</div>`).join('')}</details>` : ''}`;
  });
  return `${blocks.join('') || `<div class="detail-sub-line">${escHtml(t('No key sets yet. A set lets its keys log in as one user on every host with a tag, and takes them away again when you remove them here.'))}</div>`}
    <div class="confirm-actions"><button class="btn btn-mint btn-sm" type="button" data-ssh-edit="">${escHtml(t('New key set'))}</button></div>`;
}

/** @param {any} set undefined for a new one */
function _editSshKeySet(set) {
  const s = set || { name: '', tag: '', user: '', keys_text: '', exclusive: false, enabled: true, keys: [] };
  const field = (name, label) => `<label class="form-group"><span class="form-label">${escHtml(label)}</span>
      <input class="form-control" name="${name}" value="${escAttr(s[name])}" required autocomplete="off"></label>`;
  const check = (name, label) => `<div class="form-group"><label class="form-check"><input type="checkbox" name="${name}" ${s[name] ? 'checked' : ''}> ${escHtml(label)}</label></div>`;
  const m = smallDialog('ssh-keys', set ? s.name : t('New key set'), `<form>
    ${field('name', t('Name'))}${field('tag', t('Hosts with this tag'))}${field('user', t('User on the host'))}
    <label class="form-group"><span class="form-label">${escHtml(t('Public keys, one per line'))}</span>
      <textarea class="form-control mono" name="keys_text" rows="6" required spellcheck="false">${escHtml(s.keys_text)}</textarea></label>
    ${s.keys.map((k) => `<div class="detail-sub-line"><span class="mono">${escHtml(k.fingerprint)}</span> ${escHtml(k.comment)}</div>`).join('')}
    ${check('exclusive', t('Remove every other key of this user'))}${check('enabled', t('On'))}
    <div class="detail-sub-line">${escHtml(t('Turning a set off or deleting it removes its keys from the hosts. A host in managed mode needs ssh_keys_apply in its allowlist.'))}</div>
    <div class="confirm-actions">
      ${set ? `<button class="btn btn-danger btn-sm" type="button" data-ssh-delete>${escHtml(t('Delete'))}</button>` : ''}
      <button class="btn btn-mint btn-sm" type="submit">${escHtml(t('Save'))}</button>
    </div></form>`);
  const form = /** @type {HTMLFormElement} */ (m.modal.querySelector('form'));
  form.onsubmit = (event) => {
    event.preventDefault();
    const values = Object.fromEntries(new FormData(form));
    _sendSshKeySet(set, set ? 'PATCH' : 'POST', { ...values, exclusive: 'exclusive' in values, enabled: 'enabled' in values },
      t('These keys can log in as {user} on every host tagged {tag}.', { user: String(values.user), tag: String(values.tag) }));
  };
  const remove = /** @type {HTMLElement|null} */ (m.modal.querySelector('[data-ssh-delete]'));
  if (remove) remove.onclick = () => _sendSshKeySet(set, 'DELETE', {}, t('Its keys are removed from every host.'));
  m.open();
}

async function _sendSshKeySet(set, method, body, says) {
  const code = await totpPrompt(says, { title: t('Change SSH keys'), confirmText: method === 'DELETE' ? t('Delete') : t('Save') });
  if (!code) return;
  try {
    await apiJson(set ? `${SSH_KEYS_API}${set.id}/` : SSH_KEYS_API, { method, body: JSON.stringify({ ...body, totp: code.trim() }) });
  } catch (e) {
    showToast(t('Not saved: {message}', { message: e.message }), 'error');
    return;
  }
  openSshKeys();
}
