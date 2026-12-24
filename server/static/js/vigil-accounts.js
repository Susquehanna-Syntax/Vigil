// @ts-check
// vigil-accounts.js
// Owns: the Accounts page: where each local account exists, who is an admin, and
//   which SSH keys open it. A row per name; opening one lists its hosts.
// HTML: templates/pages/_accounts.html
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, loadingHtml,
//   showLoadFailure, totpPrompt, showToast, t, tn), vigil-nav.js (navigateTo).
// API: GET /api/v1/accounts/local/ ; POST /api/v1/accounts/local/<host>/<name>/<action>/

/** @type {{groups: any[], open: Set<string>, seq: number, timer: any}} */
const accountsState = { groups: [], open: new Set(), seq: 0, timer: 0 };

/** @param {any[]} groups @param {Set<string>} open names whose hosts are shown @returns {string} */
function accountsHtml(groups, open) {
  if (!groups.length) {
    return `<tr><td colspan="4" class="muted">${escHtml(t('No accounts to show. Hosts report theirs once an hour, from agent 2027.1.'))}</td></tr>`;
  }
  return groups.map((group) => {
    const admins = group.hosts.filter((h) => h.admin).length;
    const names = group.hosts.slice(0, 3).map((h) => h.hostname).join(', ');
    const keys = new Set(group.hosts.flatMap((h) => h.keys.map((k) => k.fingerprint))).size;
    const isOpen = open.has(group.name);
    return `<tr>
      <td><button class="btn btn-sm btn-ghost mono" type="button" aria-expanded="${isOpen}" data-act="accountToggle" data-a1="${escAttr(group.name)}">${isOpen ? '▾' : '▸'} ${escHtml(group.name)}</button></td>
      <td>${admins ? `<span class="state-chip warn">${escHtml(t('Admin on {admins} of {all}', { admins, all: group.hosts.length }))}</span>` : '—'}</td>
      <td>${escHtml(tn('{count} host', '{count} hosts', group.hosts.length, { count: group.hosts.length }))}
        <div class="cell-sub">${escHtml(names)}${group.hosts.length > 3 ? '…' : ''}</div></td>
      <td>${keys || '—'}</td>
    </tr>${isOpen ? `<tr class="accounts-open"><td colspan="4">${accountHostsHtml(group.hosts)}</td></tr>` : ''}`;
  }).join('');
}

/** One name's hosts, each with its keys and what can be done there. @param {any[]} hosts @returns {string} */
function accountHostsHtml(hosts) {
  return hosts.map((h) => {
    const chips = [
      h.admin ? ['warn', t('Admin')] : null,
      h.disabled === true ? ['', t('Disabled')] : null,
      h.managed ? ['ok', t('Managed by Vigil')] : null,
    ].filter(Boolean).map((c) => `<span class="state-chip ${c[0]}">${escHtml(c[1])}</span>`).join(' ');
    const keys = h.keys.map((k) => `<li><span class="mono">${escHtml(k.fingerprint)}</span>
        ${k.managed ? `<span class="state-chip ok">${escHtml(k.set_names.length ? t('Placed by Vigil: {sets}', { sets: k.set_names.join(', ') }) : t('Placed by Vigil'))}</span>` : ''}
        <div class="cell-sub">${escHtml(k.comment)}</div></li>`).join('');
    const act = (name, label, kind) => `<button class="btn btn-sm ${kind}" type="button" data-act="${name}" data-a1="${escAttr(h.host)}" data-a2="${escAttr(h.name)}">${escHtml(label)}</button>`;
    const buttons = !h.can_manage || h.protected ? '' : [
      h.disabled === true ? act('accountEnable', t('Enable'), 'btn-outline') : act('accountDisable', t('Disable'), 'btn-outline'),
      h.can_delete ? act('accountDelete', t('Delete'), 'btn-ghost') : '',
    ].join(' ');
    return `<div class="stack-card">
      <div class="stack-card-head"><span class="stack-card-name">${escHtml(h.hostname)} ${chips}</span><span>${buttons}</span></div>
      <p class="muted">${escHtml([t('ID {id}', { id: h.uid }), h.shell, h.last_login ? t('last login {when}', { when: timeAgo(h.last_login) }) : ''].filter(Boolean).join(' · '))}</p>
      ${keys ? `<ul class="accounts-keys">${keys}</ul>` : ''}
      ${h.keys_unreadable ? `<p class="muted">${escHtml(t("This account's SSH keys could not be read safely, so they are not listed."))}</p>` : ''}</div>`;
  }).join('');
}

function drawAccounts() {
  const rows = document.getElementById('accounts-rows');
  if (rows) rows.innerHTML = accountsHtml(accountsState.groups, accountsState.open);
}

function accountToggle(name) {
  if (!accountsState.open.delete(name)) accountsState.open.add(name);
  drawAccounts();
}

async function loadAccounts() {
  const rows = document.getElementById('accounts-rows');
  if (!rows) return;
  const query = /** @type {HTMLInputElement|null} */ (document.getElementById('accounts-q'))?.value.trim();
  const admins = /** @type {HTMLInputElement|null} */ (document.getElementById('accounts-admins'))?.checked;
  const params = new URLSearchParams();
  if (query) params.set('q', query);
  if (admins) params.set('admin', '1');
  const seq = ++accountsState.seq;
  if (!accountsState.groups.length) rows.innerHTML = `<tr><td colspan="4">${loadingHtml(t('Loading accounts…'))}</td></tr>`;
  try {
    const body = await apiJson(`/api/v1/accounts/local/?${params}`);
    if (seq !== accountsState.seq) return;      // a newer search has been sent
    accountsState.groups = body.results;
    drawAccounts();
  } catch (error) {
    if (seq !== accountsState.seq) return;
    rows.innerHTML = '<tr><td colspan="4"></td></tr>';
    showLoadFailure(rows.querySelector('td'), t('accounts'), error, loadAccounts);
  }
}

document.getElementById('accounts-q')?.addEventListener('input', () => {
  clearTimeout(accountsState.timer);
  accountsState.timer = setTimeout(loadAccounts, 250);
});
document.getElementById('accounts-admins')?.addEventListener('change', loadAccounts);

/** @param {string} hostId @param {string} name @param {'disable'|'enable'|'delete'} action */
async function changeAccount(hostId, name, action) {
  const row = accountsState.groups.flatMap((g) => g.hosts).find((h) => h.host === hostId && h.name === name);
  const host = row ? row.hostname : '';
  const [title, reason, button] = {
    disable: [t('Disable account'), t('{name} can no longer log in to {host}, by password or SSH key. Sessions already open stay open.', { name, host }), t('Disable')],
    enable: [t('Enable account'), t('{name} can log in to {host} again.', { name, host }), t('Enable')],
    delete: [t('Delete account'), t('{name} is removed from {host}. Its files stay on the host. This cannot be undone.', { name, host }), t('Delete')],
  }[action];
  const code = await totpPrompt(`${reason} ${t('Enter your two-factor code to confirm.')}`, { title, confirmText: button });
  if (!code) return;
  try {
    await apiJson(`/api/v1/accounts/local/${encodeURIComponent(hostId)}/${encodeURIComponent(name)}/${action}/`, {
      method: 'POST', body: JSON.stringify({ totp: code.trim() }),
    });
    showToast(t('Sent to {host}. This page shows the change after its next report, within an hour.', { host }), 'success');
  } catch (error) {
    showToast(t('Account change failed: {message}', { message: error.message }), 'error');
  }
}

function accountDisable(hostId, name) { return changeAccount(hostId, name, 'disable'); }
function accountEnable(hostId, name) { return changeAccount(hostId, name, 'enable'); }
function accountDelete(hostId, name) { return changeAccount(hostId, name, 'delete'); }

const _origNavForAccounts = navigateTo;
window.navigateTo = function(pageName) {
  _origNavForAccounts(pageName);
  if (pageName === 'accounts') loadAccounts();
};
