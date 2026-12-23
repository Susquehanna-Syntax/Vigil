// @ts-check
// vigil-accounts.js
// Owns: the Accounts page: every local account on the fleet, a page for each one,
//   and turning accounts off or on, or deleting them, on many machines at once.
// HTML: templates/pages/_accounts.html
// Depends on: vigil-utils.js, vigil-table.js (listTable), vigil-nav.js (navigateTo),
//   vigil-host-cards.js (openHostPage), vigil-local-admin.js (isInstallAdmin),
//   vigil-local-admin-edit.js (editLocalAdmin).
// API: GET /api/v1/accounts/local/ ; POST /api/v1/accounts/local/change/

/** An account nobody has used for this many days is worth a look. */
const ACCOUNT_IDLE_DAYS = 180;

/** `open` is the name of the account whose page is shown.
 *  @type {{groups: any[], filter: string, open: string|null, list: any, one: any}} */
const accountsState = { groups: [], filter: '', open: null, list: null, one: null };

/* ── What is known about an account ──────────────────────────────────── */

/** The fingerprints that let someone in with this account. */
function accountKeys(group) { return new Set(group.hosts.flatMap((h) => h.keys.map((k) => k.fingerprint))); }

/** The newest sign-in on any machine, or 0 when no machine knows of one. */
function accountLastUsed(group) { return Math.max(0, ...group.hosts.map((h) => (h.last_login ? Date.parse(h.last_login) : 0))); }

/** Why someone should look at this account, or an empty string. */
function accountOddity(group, now = Date.now()) {
  const on = group.hosts.filter((h) => h.disabled !== true && !h.protected);
  const admins = on.filter((h) => h.admin).length;
  if (admins && admins < group.hosts.length) return t('Admin on some machines, not on others');
  const last = accountLastUsed(group);
  if (on.length && last && now - last > ACCOUNT_IDLE_DAYS * 86400000) return t('Nobody has signed in with it for {days} days', { days: Math.floor((now - last) / 86400000) });
  return '';
}

/** The line under an account's name. */
function accountNote(group) {
  if (group.hosts.every((h) => h.disabled === true)) return t('Turned off');
  if (group.hosts.some((h) => h.managed)) return t('Vigil looks after its password');
  return accountOddity(group);
}

const ACCOUNT_FILTERS = {
  odd: (group) => !!accountOddity(group),
  admin: (group) => group.hosts.some((h) => h.admin),
  keys: (group) => accountKeys(group).size > 0,
};

/** @param {any[]} groups @param {string} text @param {string} filter @returns {any[]} */
function accountsFound(groups, text, filter) {
  const find = text.trim().toLowerCase();
  return groups.filter((g) => (!filter || ACCOUNT_FILTERS[filter](g))
    && (!find || g.name.toLowerCase().includes(find) || g.hosts.some((h) => h.hostname.toLowerCase().includes(find))));
}

/** May this person change this account on this machine? The server decides again. */
function accountMayChange(h) { return h.can_manage && !h.protected; }

/* ── The two tables ──────────────────────────────────────────────────── */

function _stateChip(text, kind = '') { return `<span class="state-chip ${kind}">${escHtml(text)}</span>`; }

function accountColumns() {
  const admins = (g) => g.hosts.filter((h) => h.admin).length;
  return [
    { key: 'name', label: t('Account'), sort: (g) => g.name,
      html: (g) => `<button class="name-link" type="button" data-account-open="${escAttr(g.name)}">${escHtml(g.name)}</button><div class="cell-sub">${escHtml(accountNote(g))}</div>` },
    { key: 'hosts', label: t('On'), sort: (g) => g.hosts.length, html: (g) => escHtml(tn('{n} machine', '{n} machines', g.hosts.length)) },
    { key: 'admin', label: t('Admin on'), sort: admins,
      html: (g) => (!admins(g) ? '—' : admins(g) === g.hosts.length ? _stateChip(t('All of them')) : _stateChip(t('{admins} of {all}', { admins: admins(g), all: g.hosts.length }), 'warn')) },
    { key: 'used', label: t('Last sign-in'), sort: accountLastUsed, html: (g) => escHtml(timeAgo(accountLastUsed(g)) || '—') },
    { key: 'keys', label: t('SSH keys'), sort: (g) => accountKeys(g).size, html: (g) => String(accountKeys(g).size || '—') },
  ];
}

function accountHostColumns() {
  return [
    { key: 'name', label: t('Machine'), sort: (h) => h.hostname,
      html: (h) => `<button class="name-link" type="button" data-account-host="${escAttr(h.host)}">${escHtml(h.hostname)}</button><div class="cell-sub">${escHtml(h.managed ? t('Vigil looks after its password') : h.protected ? t('Vigil never changes this account') : '')}</div>` },
    { key: 'admin', label: t('Role'), sort: (h) => (h.admin ? 0 : 1), html: (h) => (h.admin ? _stateChip(t('Admin'), 'warn') : escHtml(t('User'))) },
    { key: 'state', label: t('Can sign in'), sort: (h) => (h.disabled === true ? 1 : 0),
      html: (h) => (h.disabled === true ? _stateChip(t('Turned off')) : h.disabled === false ? escHtml(t('Yes')) : '—') },
    { key: 'used', label: t('Last sign-in'), sort: (h) => (h.last_login ? Date.parse(h.last_login) : 0), html: (h) => escHtml(timeAgo(h.last_login) || '—') },
    { key: 'keys', label: t('SSH keys'), sort: (h) => h.keys.length,
      html: (h) => (h.keys_unreadable ? escHtml(t('Could not be read safely')) : String(h.keys.length || '—')) },
  ];
}

/** Every SSH key of one account, with where it works. */
function accountKeysHtml(group) {
  const keys = new Map();
  for (const h of group.hosts) {
    for (const k of h.keys) {
      const one = keys.get(k.fingerprint) || { ...k, hosts: [], sets: new Set() };
      one.hosts.push(h.hostname);
      one.managed = one.managed || k.managed;
      k.set_names.forEach((name) => one.sets.add(name));
      keys.set(k.fingerprint, one);
    }
  }
  if (!keys.size) return '';
  const rows = [...keys.values()].map((k) => `<tr>
      <td><b>${escHtml(k.comment || t('No name'))}</b><div class="cell-sub mono wrap-any">${escHtml(k.fingerprint)}</div></td>
      <td class="wrap-any">${escHtml(k.hosts.slice(0, 3).join(', '))}${k.hosts.length > 3 ? ` ${escHtml(t('and {n} more', { n: k.hosts.length - 3 }))}` : ''}</td>
      <td>${escHtml(!k.managed ? t('Someone, by hand') : k.sets.size ? t('Vigil: {sets}', { sets: [...k.sets].join(', ') }) : t('Vigil'))}</td></tr>`).join('');
  return `<h3 class="section-title">${escHtml(t('SSH keys that let people in'))}</h3>
    <div class="table-wrap"><table class="hunt-table table-roomy"><thead><tr><th>${escHtml(t('Key'))}</th><th>${escHtml(t('Works on'))}</th><th>${escHtml(t('Put there by'))}</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

/* ── The page ────────────────────────────────────────────────────────── */

function _accountsEl(id) { return /** @type {HTMLElement} */ (document.getElementById(id)); }
function _accountsTyped(id) { return /** @type {HTMLInputElement|null} */ (document.getElementById(id))?.value || ''; }

/** The machines of the ticked accounts that this person may change. */
function _changeable(groups) { return groups.flatMap((g) => g.hosts).filter(accountMayChange); }

function drawAccounts() {
  const { groups, filter, open } = accountsState;
  const group = groups.find((g) => g.name === open);
  _accountsEl('accounts-all').hidden = !!group;
  _accountsEl('accounts-one').hidden = !group;
  if (group) { drawAccount(group); return; }
  const odd = groups.filter(ACCOUNT_FILTERS.odd).length;
  _accountsEl('accounts-sum').textContent = [t('Who can sign in on your machines, and who is an admin there.'),
    odd ? tn('{n} account is worth a look.', '{n} accounts are worth a look.', odd) : ''].filter(Boolean).join(' ');
  document.querySelectorAll('[data-accounts-filter]').forEach((el) => {
    el.setAttribute('aria-pressed', String(/** @type {HTMLElement} */ (el).dataset.accountsFilter === filter));
  });
  accountsState.list ||= listTable(_accountsEl('accounts-list'), {
    columns: accountColumns(), rowKey: (g) => g.name, sortBy: 'name',
    empty: t('No accounts found. Machines report theirs once an hour, from agent 2027.1.'),
    canPick: (g) => g.hosts.some(accountMayChange), picked: (n) => tn('{n} account selected', '{n} accounts selected', n),
    actions: [
      { key: 'off', label: t('Turn off'), kind: 'btn-rose', run: (rows) => changeAccounts('disable', _changeable(rows)) },
      { key: 'on', label: t('Turn on'), kind: 'btn-outline', run: (rows) => changeAccounts('enable', _changeable(rows)) },
    ],
  });
  accountsState.list.show(accountsFound(groups, _accountsTyped('accounts-q'), filter));
}

/** One account's own page. */
function drawAccount(group) {
  const typed = _accountsTyped('accounts-hosts-q');
  _accountsEl('accounts-one').innerHTML = accountPageHtml(group, isInstallAdmin());
  const search = /** @type {HTMLInputElement} */ (_accountsEl('accounts-hosts-q'));
  const table = listTable(_accountsEl('accounts-hosts'), {
    columns: accountHostColumns(), rowKey: (h) => h.host, sortBy: 'name', empty: t('No machine has that name.'),
    canPick: accountMayChange, picked: (n) => tn('{n} machine selected', '{n} machines selected', n),
    actions: [
      { key: 'off', label: t('Turn off here'), kind: 'btn-rose', run: (rows) => changeAccounts('disable', rows) },
      { key: 'on', label: t('Turn on here'), kind: 'btn-outline', run: (rows) => changeAccounts('enable', rows) },
      { key: 'delete', label: t('Delete here'), kind: 'btn-ghost', run: (rows) => changeAccounts('delete', rows) },
    ],
  });
  const show = () => table.show(group.hosts.filter((h) => h.hostname.toLowerCase().includes(search.value.trim().toLowerCase())));
  search.value = typed;
  search.oninput = show;
  show();
}

/** @param {any} group @param {boolean} mayRotate @returns {string} */
function accountPageHtml(group, mayRotate) {
  const may = group.hosts.filter(accountMayChange);
  const off = may.length > 0 && may.every((h) => h.disabled === true);
  const rotate = mayRotate && !group.hosts.some((h) => h.managed);
  return `<button class="name-link back-link" type="button" data-account-back>${escHtml(t('Accounts'))}</button>
    <div class="page-header"><div><div class="page-title">${escHtml(group.name)}<span>.</span></div>
      <div class="page-sub">${escHtml([tn('On {n} machine', 'On {n} machines', group.hosts.length), accountNote(group)].filter(Boolean).join('. '))}</div></div>
      <div class="right">
        ${rotate ? `<button class="btn btn-lemon btn-sm" type="button" data-account-rotate>${escHtml(t('Let Vigil change its password'))}</button>` : ''}
        ${may.length ? `<button class="btn btn-sm ${off ? 'btn-mint' : 'btn-rose'}" type="button" data-account-all="${off ? 'enable' : 'disable'}">${escHtml(off ? t('Turn on everywhere') : t('Turn off everywhere'))}</button>` : ''}
      </div></div>
    <div class="view-head"><p>${escHtml(t('Tick machines to change this account only there.'))}</p>
      <input type="search" class="form-control" id="accounts-hosts-q" placeholder="${escAttr(t('Search machines'))}" aria-label="${escAttr(t('Search machines'))}" autocomplete="off"></div>
    <div id="accounts-hosts"></div>
    ${accountKeysHtml(group)}`;
}

async function loadAccounts() {
  if (!accountsState.groups.length) showLoading(document.getElementById('accounts-list'), t('Loading accounts…'));
  try {
    accountsState.groups = (await apiJson('/api/v1/accounts/local/')).results;
  } catch (error) {
    accountsState.list = null;
    const place = _accountsEl('accounts-list');
    place.replaceWith(place.cloneNode(false));   // lets go of the table's listeners
    showLoadFailure(_accountsEl('accounts-list'), t('accounts'), error, loadAccounts);
    return;
  }
  drawAccounts();
}

function showAccount(name) {
  accountsState.open = name;
  drawAccounts();
  window.scrollTo(0, 0);
}
const _openAccount = () => accountsState.groups.find((g) => g.name === accountsState.open);

/* ── Changing accounts ───────────────────────────────────────────────── */

/** What the confirmation says. @param {'disable'|'enable'|'delete'} action @param {any[]} rows */
function accountChangeText(action, rows) {
  const names = [...new Set(rows.map((h) => h.name))];
  const who = names.length === 1 ? names[0] : tn('{n} account', '{n} accounts', names.length);
  const where = rows.length === 1 ? rows[0].hostname : tn('{n} machine', '{n} machines', new Set(rows.map((h) => h.host)).size);
  return {
    disable: { title: t('Turn off {who}?', { who }), button: t('Turn off'),
      text: t('Nobody can sign in with it on {where} anymore, by password or SSH key. Sessions already open stay open. Files stay, and you can turn it back on. Vigil never turns off the last admin of a machine.', { where }) },
    enable: { title: t('Turn on {who}?', { who }), button: t('Turn on'), text: t('It can sign in on {where} again.', { where }) },
    delete: { title: t('Delete {who}?', { who }), button: t('Delete'),
      text: t('It is removed from {where}. Its files stay there. This cannot be undone.', { where }) },
  }[action];
}

/** What happened, as a message and its colour. @param {{queued: number, skipped: any[]}} answer */
function accountChangeSaid({ queued, skipped }) {
  const sent = queued ? tn('Sent for {n} account. The page shows it after the next hourly report.', 'Sent for {n} accounts. The page shows it after the next hourly report.', queued) : '';
  const left = skipped.length ? t('Left alone: {list}', { list: skipped.slice(0, 3).map((s) => `${s.name}@${s.hostname} (${s.reason})`).join('; ')
    + (skipped.length > 3 ? ` ${t('and {n} more', { n: skipped.length - 3 })}` : '') }) : '';
  return [[sent, left].filter(Boolean).join(' '), queued && !skipped.length ? 'success' : 'error'];
}

/** @param {'disable'|'enable'|'delete'} action @param {any[]} rows one per account and machine */
async function changeAccounts(action, rows) {
  if (!rows.length) return;
  const { title, text, button } = accountChangeText(action, rows);
  const code = await totpPrompt(text, { title, confirmText: button });
  if (!code) return;
  const body = { action, accounts: rows.map((h) => ({ host: h.host, name: h.name })), totp: code.trim() };
  try {
    const [said, kind] = accountChangeSaid(await apiJson('/api/v1/accounts/local/change/', { method: 'POST', body: JSON.stringify(body) }));
    showToast(said, kind);
  } catch (error) {
    const left = error.body?.skipped?.length ? accountChangeSaid({ queued: 0, skipped: error.body.skipped })[0] : error.message;
    showToast(t('Nothing was changed. {reason}', { reason: left }), 'error');
  }
}

document.getElementById('accounts-q')?.addEventListener('input', drawAccounts);
delegateClick('[data-accounts-filter]', (el) => { accountsState.filter = el.dataset.accountsFilter; drawAccounts(); });
delegateClick('[data-account-open]', (el) => showAccount(el.dataset.accountOpen));
delegateClick('[data-account-back]', () => showAccount(null));
delegateClick('[data-account-host]', (el) => openHostPage(el.dataset.accountHost));
delegateClick('[data-account-all]', (el) => changeAccounts(el.dataset.accountAll, _changeable([_openAccount()])));
delegateClick('[data-account-rotate]', () => editLocalAdmin(undefined, accountToRotate(_openAccount())));

/** What the password dialog starts from: this account, on the systems it exists on. */
function accountToRotate(group) {
  const on = (system) => (group.hosts.some((h) => (h.system === 'windows') === (system === 'windows')) ? group.name : '');
  return { name: group.name, windows_account: on('windows'), linux_account: on('linux'),
    target: 'hosts', target_hosts: group.hosts.filter((h) => !h.protected).map((h) => h.host) };
}

const _origNavForAccounts = navigateTo;
window.navigateTo = function (pageName) {
  _origNavForAccounts(pageName);
  if (pageName !== 'accounts') return;
  accountsState.open = null;
  loadAccounts();
};
