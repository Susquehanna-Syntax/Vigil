// @ts-check
// vigil-statuspages.js
// Owns: the Status pages: the list, and a page for each one where you choose what
//   it shows, under which names, and whether anybody can see it.
// HTML: templates/pages/_statuspages.html
// Depends on: vigil-utils.js, vigil-table.js (listTable, stateChip), vigil-steps.js (choiceTiles,
//   stepField), vigil-target.js (loadTargets, chooseMachines), vigil-pickers.js (openPicker),
//   vigil-sitepick.js (sitePickChoose), vigil-nav.js (navigateTo).
// API: /api/v1/status-pages/ , .../<id>/ , .../hosts/ , .../devices/

const STATUS_API = '/api/v1/status-pages/';

/** `open` is the page being looked at, with the changes that are not saved yet;
 *  `saved` is that page as text, to know whether there are any.
 *  @type {{pages: any[], from: any, devices: any[], open: any, saved: string, list: any}} */
const statusPages = { pages: [], from: { hosts: [], sites: [], tags: [] }, devices: [], open: null, saved: '', list: null };

/* ── What a page shows ───────────────────────────────────────────────── */

/** @param {any} p @returns {boolean} whether it takes in every machine, new ones too */
function statusShowsAll(p) { return !p.chosen_only && !p.host_ids.length; }

/** @param {any} p @returns {string} */
function statusShowsText(p) {
  const machines = statusShowsAll(p) ? t('Every machine') : p.host_ids.length ? tn('{n} machine', '{n} machines', p.host_ids.length) : '';
  const devices = p.device_ids.length ? tn('{n} device', '{n} devices', p.device_ids.length) : '';
  return [machines, devices].filter(Boolean).join(', ') || t('Nothing yet');
}

/** @param {any} p @returns {string} the address somebody outside opens */
function statusUrl(p) { return window.location.origin + p.url; }

/** The machines and devices with a row of their own: the chosen ones, or on a page of
 *  every machine the ones that go by another name.
 *  @param {any} p @returns {{kind: string, id: string, name: string, label: string, state: string}[]} */
function statusRows(p) {
  const hosts = new Map(statusPages.from.hosts.map((/** @type {any} */ h) => [String(h.id), h]));
  const devices = new Map(statusPages.devices.map((d) => [String(d.id), d]));
  const shown = p.all ? Object.keys(p.host_labels) : p.host_ids;
  return [
    ...shown.filter((/** @type {string} */ id) => hosts.has(id)).map((/** @type {string} */ id) => ({ kind: 'host', id, name: hosts.get(id).hostname,
      label: p.host_labels[id] || '', state: hosts.get(id).up ? 'up' : 'down' })),
    ...p.device_ids.filter((/** @type {string} */ id) => devices.has(id)).map((/** @type {string} */ id) => ({ kind: 'device', id, name: devices.get(id).name,
      label: p.device_labels[id] || '', state: devices.get(id).state || 'none' })),
  ].sort((a, b) => a.name.localeCompare(b.name));
}

/* ── The list ────────────────────────────────────────────────────────── */

function statusColumns() {
  return [
    { key: 'title', label: t('Page'), sort: (/** @type {any} */ p) => p.title.toLowerCase(),
      html: (/** @type {any} */ p) => `<button class="name-link" type="button" data-status-open="${escAttr(p.id)}">${escHtml(p.title)}</button>` },
    { key: 'shows', label: t('Shows'), html: (/** @type {any} */ p) => escHtml(statusShowsText(p)) },
    { key: 'state', label: t('Who can see it'), sort: (/** @type {any} */ p) => Number(p.enabled),
      html: (/** @type {any} */ p) => (p.enabled ? stateChip(t('Anyone with the link'), 'ok') : stateChip(t('Nobody'))) },
    { key: 'url', label: t('Link'), html: (/** @type {any} */ p) => (p.enabled ? `<a href="${escAttr(statusUrl(p))}" target="_blank" rel="noopener">${escHtml(t('Look at it'))}</a>` : '—') },
  ];
}

async function loadStatusPages() {
  const place = document.getElementById('status-list');
  if (!place) return;
  try {
    const [pages, from] = await Promise.all([apiJson(STATUS_API), loadTargets()]);
    Object.assign(statusPages, { pages, from });
  } catch (e) {
    statusPages.list = null;
    showLoadFailure(place, t('status pages'), e, () => loadStatusPages());
    return;
  }
  try { statusPages.devices = await apiJson(`${STATUS_API}devices/`); } catch (e) { statusPages.devices = []; /* state-ok: a page works without devices */ }
  statusPages.list = statusPages.list || listTable(place, { columns: statusColumns(), rowKey: (p) => p.id, sortBy: 'title',
    empty: t('No status pages yet. Make one to show a client or your team how the machines are doing.') });
  statusPages.list.show(statusPages.pages);
}

/* ── One page ────────────────────────────────────────────────────────── */

/** @param {any} row @returns {string} */
function statusRowHtml(row) {
  const state = { up: [t('Up'), 'ok'], down: [t('Down'), 'bad'], none: [t('No checks'), ''] }[/** @type {'up'} */ (row.state)];
  return `<tr><td>${escHtml(row.name)}${row.kind === 'device' ? `<div class="cell-sub">${escHtml(t('Device'))}</div>` : ''}</td>
    <td><input class="form-control" data-status-label="${row.kind}" data-id="${escAttr(row.id)}" maxlength="120" value="${escAttr(row.label)}" placeholder="${escAttr(row.name)}"
      aria-label="${escAttr(t('Name shown for {name}', { name: row.name }))}" autocomplete="off"></td>
    <td>${stateChip(state[0], state[1])}</td>
    <td class="row-actions"><button class="btn btn-ghost btn-sm" type="button" data-status-drop="${row.kind}" data-id="${escAttr(row.id)}" aria-label="${escAttr(t('Remove {name}', { name: row.name }))}">×</button></td></tr>`;
}

/** @param {any} p @returns {string} */
function statusPageHtml(p) {
  const rows = statusRows(p);
  const table = rows.length ? `<div class="table-wrap"><table class="hunt-table table-roomy"><thead><tr><th>${escHtml(t('Machine or device'))}</th><th>${escHtml(t('Name shown'))}</th><th>${escHtml(t('Now'))}</th><th></th></tr></thead>
    <tbody>${rows.map(statusRowHtml).join('')}</tbody></table></div>` : '';
  return `<button class="btn btn-ghost btn-sm back-link" type="button" data-status-back>${escHtml(t('Status pages'))}</button>
    <div class="page-header"><div><div class="page-title">${escHtml(p.title)}</div>
        <div class="page-sub">${p.live ? `<a href="${escAttr(statusUrl(p))}" target="_blank" rel="noopener">${escHtml(statusUrl(p))}</a>` : escHtml(t('Nobody can see this page yet.'))}</div></div>
      <div class="right"><button class="btn btn-mint btn-sm" type="button" data-status-save>${escHtml(t('Save'))}</button></div></div>
    <div class="fix-about"><div class="facts-card"><h3 class="section-title">${escHtml(t('The page'))}</h3>
        ${stepField(t('Title'), `<input class="form-control" name="title" maxlength="200" value="${escAttr(p.title)}" autocomplete="off">`, t('Everyone who opens the page sees it.'))}
        <div class="form-group"><label class="form-check"><input type="checkbox" name="enabled" ${p.enabled ? 'checked' : ''}> ${escHtml(t('Anyone with the link can see it, without signing in'))}</label></div>
        ${p.is_primary ? '' : `<div class="form-group"><label class="form-check"><input type="checkbox" name="hide_badge" ${p.hide_badge ? 'checked' : ''}> ${escHtml(t('Hide the "Powered by Vigil" badge'))} <span class="chip chip-muted">${escHtml(t('Business'))}</span></label></div>`}</div>
      <div class="facts-card"><h3 class="section-title">${escHtml(t('Its link'))}</h3>
        <p class="field-help">${escHtml(t('If the link got to somebody it should not, make a new one. The old one stops working at once.'))}</p>
        <div class="confirm-actions"><button class="btn btn-lemon btn-sm" type="button" data-status-rotate>${escHtml(t('New link'))}</button>
          <button class="btn btn-rose btn-sm" type="button" data-status-delete>${escHtml(t('Delete the page'))}</button></div></div></div>
    <h3 class="section-title">${escHtml(t('What it shows'))}</h3>
    ${choiceTiles('shows', p.all ? 'all' : 'some', [
    { value: 'all', title: t('Every machine'), text: t('Also ones that join later.') },
    { value: 'some', title: t('Only what you choose'), text: t('Nothing appears by itself.') }])}
    <div class="view-head status-tools"><p class="field-help">${escHtml(p.all ? t('Give a machine another name if visitors should not see the real one.') : t('Visitors see the name you type, or the real name if you leave it empty.'))}</p>
      <span class="chip-line"><button class="btn btn-accent btn-sm" type="button" data-status-machines>${escHtml(p.all ? t('Rename a machine') : t('Choose machines'))}</button>
        <button class="btn btn-outline btn-sm" type="button" data-status-devices>${escHtml(t('Add a device'))}</button></span></div>
    ${table || (p.all ? '' : `<p class="empty-hint">${escHtml(t('Nothing chosen yet.'))}</p>`)}`;
}

/** @param {any} p a page as the server sends it */
function openStatusPage(p) {
  const known = new Set(statusPages.from.hosts.map((/** @type {any} */ h) => String(h.id)));
  const devices = new Set(statusPages.devices.map((d) => String(d.id)));
  // A machine that is gone is let go here, but that never turns the page into one of every machine.
  statusPages.open = { ...JSON.parse(JSON.stringify(p)), all: statusShowsAll(p), live: p.enabled,
    host_ids: p.host_ids.filter((/** @type {string} */ id) => known.has(id)), device_ids: p.device_ids.filter((/** @type {string} */ id) => devices.has(id)) };
  statusPages.saved = JSON.stringify(statusBody(statusPages.open));
  _statusDraw();
}

function _statusDraw() {
  const one = document.getElementById('status-one');
  if (!one) return;
  one.hidden = !statusPages.open;
  /** @type {HTMLElement} */ (document.getElementById('status-all')).hidden = !!statusPages.open;
  one.innerHTML = statusPages.open ? statusPageHtml(statusPages.open) : '';
}

/** What is sent when the page is saved. @param {any} p @returns {any} */
function statusBody(p) {
  const named = (/** @type {Record<string, string>} */ labels, /** @type {string[]|null} */ ids) => Object.fromEntries(
    Object.entries(labels).filter(([id, label]) => label.trim() && (!ids || ids.includes(id))).map(([id, label]) => [id, label.trim()]));
  return { title: p.title.trim(), enabled: p.enabled, chosen_only: !p.all, host_ids: p.all ? [] : p.host_ids, host_labels: named(p.host_labels, p.all ? null : p.host_ids),
    device_ids: p.device_ids, device_labels: named(p.device_labels, p.device_ids), ...(p.is_primary ? {} : { hide_badge: !!p.hide_badge }) };
}

/** What keeps the page from being saved, or "". @param {any} p @returns {string} */
function statusMissing(p) {
  if (!p.title.trim()) return t('Give the page a title.');
  if (p.enabled && !p.all && !p.host_ids.length && !p.device_ids.length) return t('Choose at least one machine or device before others can see it.');
  return '';
}

async function _statusSave() {
  const p = statusPages.open;
  const missing = statusMissing(p);
  if (missing) { showToast(missing, 'error'); return; }
  const body = statusBody(p);
  // The badge is a paid setting, so it is only sent when it changes.
  if (body.hide_badge === JSON.parse(statusPages.saved).hide_badge) delete body.hide_badge;
  try {
    const saved = await apiJson(`${STATUS_API}${p.id}/`, { method: 'PATCH', body: JSON.stringify(body) });
    showToast(t('Status page saved'), 'success');
    await loadStatusPages();
    openStatusPage(saved);
  } catch (e) { showToast(e.message, 'error'); }
}

/** @returns {Promise<boolean>} whether what is open may go */
async function _statusMayLeave() {
  const p = statusPages.open;
  if (!p || JSON.stringify(statusBody(p)) === statusPages.saved) return true;
  return confirmModal(t('Leave without saving?'), { confirmText: t('Leave') });
}

function _statusPickMachines() {
  const p = statusPages.open;
  if (!p.all) {
    // A site's page can only show that site's machines.
    const from = { ...statusPages.from, hosts: statusPages.from.hosts.filter((/** @type {any} */ h) => !p.site_id || h.site_id === p.site_id) };
    chooseMachines(from, p.host_ids, (ids) => { p.host_ids = ids; _statusDraw(); });
    return;
  }
  openPicker({ type: 'status-machine', title: t('Rename a machine'), allowAdd: false,
    items: statusPages.from.hosts.filter((/** @type {any} */ h) => !(h.id in p.host_labels)).map((/** @type {any} */ h) => ({ key: h.id, name: h.hostname, meta: (h.tags || []).join(', ') })),
    onSelect: (item) => { p.host_labels[item.key] = ''; _statusDraw(); _statusFocus('host', item.key); } });
}

function _statusPickDevice() {
  const p = statusPages.open;
  openPicker({ type: 'status-device', title: t('Add a device'), allowAdd: false,
    items: statusPages.devices.filter((d) => !p.device_ids.includes(String(d.id))).map((d) => ({ key: String(d.id), name: d.name, meta: d.state || t('No checks') })),
    onSelect: (item) => { p.device_ids.push(item.key); _statusDraw(); _statusFocus('device', item.key); } });
}

/** @param {string} kind @param {string} id */
function _statusFocus(kind, id) {
  /** @type {HTMLElement|null} */ (document.querySelector(`[data-status-label="${kind}"][data-id="${id}"]`))?.focus();
}

/** @param {string} kind host or device @param {string} id */
function _statusDrop(kind, id) {
  const p = statusPages.open;
  if (kind === 'host') {
    p.host_ids = p.host_ids.filter((/** @type {string} */ one) => one !== id);
    delete p.host_labels[id];
  } else {
    p.device_ids = p.device_ids.filter((/** @type {string} */ one) => one !== id);
    delete p.device_labels[id];
  }
  _statusDraw();
}

/* ── Wiring ──────────────────────────────────────────────────────────── */

async function newStatusPage() {
  const site = await sitePickChoose(t('New status page'));
  if (site === false) return;
  try {
    // It starts with nothing on it, so nothing is shown that nobody chose.
    const made = await apiJson(STATUS_API, { method: 'POST', body: JSON.stringify({ chosen_only: true, ...(site === undefined ? {} : { site_id: site }) }) });
    await loadStatusPages();
    openStatusPage(made);
  } catch (e) { showToast(e.message, 'error'); }
}

delegateClick('[data-status-open]', (el) => {
  const page = statusPages.pages.find((p) => p.id === el.dataset.statusOpen);
  if (page) openStatusPage(page);
});
delegateClick('[data-status-back]', async () => {
  if (!await _statusMayLeave()) return;
  statusPages.open = null;
  _statusDraw();
});
delegateClick('[data-status-save]', _statusSave);
delegateClick('[data-status-machines]', _statusPickMachines);
delegateClick('[data-status-devices]', _statusPickDevice);
delegateClick('[data-status-drop]', (el) => _statusDrop(String(el.dataset.statusDrop), String(el.dataset.id)));
delegateClick('[data-status-rotate]', async () => {
  const p = statusPages.open;
  if (!await confirmModal(t('Make a new link? The old one stops working at once.'), { confirmText: t('New link') })) return;
  try {
    const changed = await apiJson(`${STATUS_API}${p.id}/`, { method: 'PATCH', body: JSON.stringify({ rotate_token: true }) });
    // Only the address changed, so what is not saved yet stays.
    Object.assign(p, { url: changed.url, token: changed.token });
    _statusDraw();
    showToast(t('The page has a new link'), 'success');
    loadStatusPages();
  } catch (e) { showToast(e.message, 'error'); }
});
delegateClick('[data-status-delete]', async () => {
  const p = statusPages.open;
  if (!await confirmModal(t('Delete {name}? Its link stops working.', { name: p.title }), { danger: true, confirmText: t('Delete') })) return;
  try {
    await apiJson(`${STATUS_API}${p.id}/`, { method: 'DELETE' });
    statusPages.open = null;
    _statusDraw();
    loadStatusPages();
  } catch (e) { showToast(e.message, 'error'); }
});

document.getElementById('status-one')?.addEventListener('input', (ev) => {
  const el = /** @type {HTMLInputElement} */ (ev.target);
  const p = statusPages.open;
  if (el.dataset.statusLabel) p[`${el.dataset.statusLabel}_labels`][String(el.dataset.id)] = el.value;
  else if (el.name === 'title') p.title = el.value;
  else if (el.name === 'enabled' || el.name === 'hide_badge') p[el.name] = el.checked;
  else if (el.name === 'shows') { p.all = el.value === 'all'; _statusDraw(); }
});

const _origNavForStatus = navigateTo;
window.navigateTo = function (pageName) {
  _origNavForStatus(pageName);
  if (pageName === 'statuspages') loadStatusPages();
};
