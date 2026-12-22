// @ts-check
// vigil-ssh-keys.js
// Owns: the SSH keys tab of the Credentials page: sets of public keys, the user
//   and hosts each one is for, and how far each host has got.
// HTML: templates/pages/_access.html (#access-ssh)
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, totpPrompt, showToast,
//   t), vigil-local-admin.js (smallDialog, isInstallAdmin).
// API: /api/v1/ssh-keys/ , /api/v1/ssh-keys/<id>/

const SSH_KEYS_API = '/api/v1/ssh-keys/';
const SSH_STATES = { applied: t('in place'), waiting: t('on its way'), failed: t('failed'),
  removing: t('being removed'), refused: t('refused') };

async function loadSshKeys() {
  const list = document.getElementById('ssh-key-sets');
  if (!list) return;
  let data;
  try {
    data = await apiJson(SSH_KEYS_API);
  } catch (e) {
    showLoadFailure(list, t('SSH keys'), e, () => loadSshKeys());
    return;
  }
  list.innerHTML = sshKeysHtml(data, isInstallAdmin());
  list.querySelectorAll('[data-ssh-edit]').forEach((b) => {
    const button = /** @type {HTMLElement} */ (b);
    button.onclick = () => editSshKeySet(data.sets.find((s) => s.id === button.dataset.sshEdit));
  });
}

/** @param {any} data @param {boolean} mayEdit @returns {string} */
function sshKeysHtml(data, mayEdit) {
  const left = new Map(data.placements.map((p) => [p.set_id, { id: p.set_id, name: p.set_name, gone: true }]));
  data.sets.forEach((s) => left.set(s.id, s));
  const blocks = [...left.values()].map((s) => {
    const hosts = data.placements.filter((p) => p.set_id === s.id);
    const done = hosts.filter((p) => p.state === 'applied').length;
    const what = s.gone ? t('Deleted. Its keys are being removed from the hosts.')
      : t('{count} key(s) log in as {user} on hosts tagged {tag}', { count: s.keys.length, user: s.user, tag: s.tag });
    const chip = s.gone || s.enabled === false ? ['', s.gone ? t('removing') : t('Off')]
      : [done === hosts.length ? 'ok' : 'warn', t('in place on {done} of {all}', { done, all: hosts.length })];
    return `<div class="stack-card">
      <div class="stack-card-head"><span class="stack-card-name">${escHtml(s.name)}</span>
        <span><span class="state-chip ${chip[0]}">${escHtml(chip[1])}</span>
        ${s.gone || !mayEdit ? '' : `<button class="btn btn-sm btn-outline" type="button" data-ssh-edit="${escAttr(s.id)}">${escHtml(t('Edit'))}</button>`}</span></div>
      <p>${escHtml(what)}</p>
      ${hosts.length > done ? `<ul>${hosts.filter((p) => p.state !== 'applied').map((p) => `<li><span class="mono">${escHtml(p.hostname)}</span>
          ${escHtml([SSH_STATES[p.state] || p.state, p.detail].filter(Boolean).join(': '))}</li>`).join('')}</ul>` : ''}</div>`;
  });
  return blocks.join('') || `<p class="muted">${escHtml(t('No key sets yet.'))}</p>`;
}

/** @param {any} set undefined for a new one */
function editSshKeySet(set) {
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
    _sendSshKeySet(m, set, set ? 'PATCH' : 'POST', { ...values, exclusive: 'exclusive' in values, enabled: 'enabled' in values },
      t('These keys can log in as {user} on every host tagged {tag}.', { user: String(values.user), tag: String(values.tag) }));
  };
  const remove = /** @type {HTMLElement|null} */ (m.modal.querySelector('[data-ssh-delete]'));
  if (remove) remove.onclick = () => _sendSshKeySet(m, set, 'DELETE', {}, t('Its keys are removed from every host.'));
  m.open();
}

async function _sendSshKeySet(m, set, method, body, says) {
  const code = await totpPrompt(says, { title: t('Change SSH keys'), confirmText: method === 'DELETE' ? t('Delete') : t('Save') });
  if (!code) return;
  try {
    await apiJson(set ? `${SSH_KEYS_API}${set.id}/` : SSH_KEYS_API, { method, body: JSON.stringify({ ...body, totp: code.trim() }) });
  } catch (e) {
    showToast(t('Not saved: {message}', { message: e.message }), 'error');
    return;
  }
  m.close();
  loadSshKeys();
}

const _origNavForSshKeys = navigateTo;
window.navigateTo = function (pageName) {
  _origNavForSshKeys(pageName);
  if (pageName === 'access') loadSshKeys();
};
