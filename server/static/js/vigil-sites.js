// @ts-check
// vigil-sites.js
// Owns: Settings → Sites pane — list/create/rename/delete sites and assign
//   hosts. Reads are open; writes are Business-gated (402 upgrade body).
// HTML: templates/pages/_settings.html (data-pane="sites")
// Depends on: vigil-utils.js (apiJson, showToast, confirmModal, escHtml, mountModal),
//   vigil-cards.js (thingCard), vigil-target.js (chooseMany),
//   vigil-branding.js (vigilHasFeature, vigilHasRoute — issue #79 gating)

/** One row of /api/v1/sites/. */
/** @typedef {{id: string, name: string, slug?: string, description?: string|null, is_global?: boolean, host_count?: number}} Site */
/** A row of /api/v1/hosts/, as far as the machines dialog reads it. */
/** @typedef {{id: string, hostname: string, status: string, site?: string|null, site_name?: string|null, tags?: string[]}} SiteHostRow */

let _sitesLicensed = false;
/** @type {Site[]} */
let _sites = [];

/** @param {string} s @returns {string} */
function _slugify(s) {
  return (s || '').toLowerCase().trim()
    .replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
}

async function loadSites() {
  const list = /** @type {HTMLElement} */ (document.getElementById('sites-list'));
  if (!list) return;
  _sitesLicensed = vigilHasFeature('sites');
  const note = document.getElementById('ns-note');
  const createBtn = /** @type {HTMLButtonElement|null} */ (document.getElementById('ns-create'));
  if (createBtn) createBtn.disabled = !_sitesLicensed;
  ['ns-name', 'ns-slug', 'ns-description'].forEach((/** @type {string} */ id) => {
    const el = /** @type {HTMLInputElement|null} */ (document.getElementById(id));
    if (el) el.disabled = !_sitesLicensed;
  });
  if (note) note.textContent = _sitesLicensed
    ? '' : t('Sites is a Business feature — Free installs use the single default site.');

  if (!vigilHasRoute('sites')) {
    // Issue #79: the endpoint only exists with Business. Community shows the
    // local default site as the one row it is, and asks the server nothing.
    _sites = [{ id: '', name: t('Global'), description: t('Every host belongs to the one default site.'), is_global: true }];
    drawSites();
    return;
  }

  try {
    _sites = await apiJson('/api/v1/sites/');
    drawSites();
  } catch (e) {
    list.innerHTML = `<p class="muted">${escHtml(t('Could not load sites: {message}', { message: e.message }))}</p>`;
  }
}

async function createSite() {
  if (!vigilHasRoute('sites')) return;   // issue #79: the endpoint is Business-only
  const name = /** @type {HTMLInputElement} */ (document.getElementById('ns-name')).value.trim();
  let slug = /** @type {HTMLInputElement} */ (document.getElementById('ns-slug')).value.trim();
  const description = /** @type {HTMLInputElement} */ (document.getElementById('ns-description')).value.trim();
  const note = /** @type {HTMLElement} */ (document.getElementById('ns-note'));
  if (!slug) slug = _slugify(name);
  if (!name || !slug) { note.textContent = t('Name is required.'); return; }
  try {
    await apiJson('/api/v1/sites/', {
      method: 'POST', body: JSON.stringify({ name, slug, description }),
    });
    showToast(t('Created {name}', { name }), 'success');
    /** @type {HTMLInputElement} */ (document.getElementById('ns-name')).value = '';
    /** @type {HTMLInputElement} */ (document.getElementById('ns-slug')).value = '';
    /** @type {HTMLInputElement} */ (document.getElementById('ns-description')).value = '';
    note.textContent = '';
    loadSites();
  } catch (e) {
    note.textContent = e.message;   // 402 upgrade body or validation error
  }
}

/** @param {Site|undefined} site @returns {void} */
function editSite(site) {
  if (!site) return;
  if (!vigilHasRoute('sites')) return;   // issue #79: the endpoint is Business-only
  const m = mountModal('site-edit');
  m.setBody(`
    <div class="modal-title"><span>${escHtml(t('Edit site'))}</span>
      <button class="modal-close" id="se-x"><svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
    </div>
    <div class="setting-row"><label>${escHtml(t('Name'))}</label><input type="text" class="form-control" id="se-name"></div>
    <div class="setting-row"><label>${escHtml(t('Description'))}</label><input type="text" class="form-control" id="se-description"></div>
    <p class="muted" id="se-note"></p>
    <div class="confirm-actions"><button class="btn btn-outline btn-sm" id="se-cancel">${escHtml(t('Cancel'))}</button><button class="btn btn-mint btn-sm" id="se-save">${escHtml(t('Save'))}</button></div>`);
  /** @type {HTMLInputElement} */ (m.modal.querySelector('#se-name')).value = site.name;
  /** @type {HTMLInputElement} */ (m.modal.querySelector('#se-description')).value = site.description || '';
  const close = () => m.close();
  /** @type {HTMLElement} */ (m.modal.querySelector('#se-x')).onclick = close;
  /** @type {HTMLElement} */ (m.modal.querySelector('#se-cancel')).onclick = close;
  /** @type {HTMLElement} */ (m.modal.querySelector('#se-save')).onclick = async () => {
    const body = {
      name: /** @type {HTMLInputElement} */ (m.modal.querySelector('#se-name')).value.trim(),
      description: /** @type {HTMLInputElement} */ (m.modal.querySelector('#se-description')).value.trim(),
    };
    try {
      await apiJson(`/api/v1/sites/${site.id}/`, { method: 'PATCH', body: JSON.stringify(body) });
      showToast(t('Site updated'), 'success');
      close();
      loadSites();
    } catch (e) {
      /** @type {HTMLElement} */ (m.modal.querySelector('#se-note')).textContent = e.message;
    }
  };
  requestAnimationFrame(m.open);
}

/** @param {Site|undefined} site @returns {Promise<void>} */
async function deleteSite(site) {
  if (!vigilHasRoute('sites')) return;   // issue #79: the endpoint is Business-only
  if (!site || site.is_global) return;
  const ok = await confirmModal(t('Delete site "{name}"? Its hosts return to Global.', { name: site.name }), { danger: true });
  if (!ok) return;
  try {
    await apiJson(`/api/v1/sites/${site.id}/`, { method: 'DELETE' });
    showToast(t('Deleted {name}', { name: site.name }), 'success');
    loadSites();
  } catch (e) {
    showToast(e.message, 'error');
  }
}

/** @param {Site|undefined} site @returns {Promise<void>} */
async function assignHosts(site) {
  if (!vigilHasRoute('sites')) return;   // issue #79: the endpoint is Business-only
  if (!site) return;

  /** @type {SiteHostRow[]} */
  let hosts;
  try { hosts = await apiJson('/api/v1/hosts/'); }
  catch (e) { showToast(t('Could not load hosts'), 'error'); return; }
  const before = hosts.filter((h) => h.site === site.id).map((h) => h.id);
  chooseMany({
    title: t('Machines in {site}', { site: site.name }), find: t('Search by name, tag or site'),
    items: hosts.map((h) => ({ id: h.id, name: h.hostname, meta: h.site_name || t('Global'), words: `${(h.tags || []).join(' ')} ${h.status}` })),
    chosen: before, done: (ids) => _saveSiteHosts(site, before, ids),
    count: (n) => t('{machines}. One you untick returns to Global.', { machines: tn('{n} machine chosen', '{n} machines chosen', n) }),
    none: t('No machine matches.'),
  });
}

/** A machine is in exactly one site. @param {Site} site @param {string[]} before @param {string[]} after */
async function _saveSiteHosts(site, before, after) {
  if (!vigilHasRoute('sites')) return;   // issue #79: the endpoint is Business-only
  const moves = [...after.filter((id) => !before.includes(id)).map((id) => ({ id, method: 'PUT' })),
    ...before.filter((id) => !after.includes(id)).map((id) => ({ id, method: 'DELETE' }))];
  if (!moves.length) return;
  /** @type {string[]} */
  const failed = [];
  for (const { id, method } of moves) {
    try { await apiJson(`/api/v1/sites/${site.id}/hosts/${id}/`, { method }); }
    catch (e) { failed.push(e.message); }
  }
  if (failed.length) showToast(t('{ok} applied, {failed} failed: {reason}', { ok: moves.length - failed.length, failed: failed.length, reason: failed[0] }), 'error');
  else showToast(t('Updated {name}', { name: site.name }), 'success');
  loadSites();
}

/** One site: its name opens it. @param {Site} s @returns {string} */
function siteCard(s) {
  const id = escAttr(s.id);
  const global = s.is_global ? ` <span class="site-badge">${escHtml(t('global'))}</span>` : '';
  const text = escHtml([tn('{n} machine', '{n} machines', s.host_count || 0), s.description].filter(Boolean).join(' · '));
  if (!_sitesLicensed) return `<div class="bl-card"><b>${escHtml(s.name)}</b>${global}<div class="muted-note bl-desc-line">${text}</div></div>`;
  return thingCard({ name: s.name, open: `data-site-edit="${id}"`, chips: global, text, actions: [
    { attrs: `data-site-hosts="${id}"`, label: t('Machines') },
    { attrs: `data-site-edit="${id}"`, label: t('Edit'), menu: true },
    ...(s.is_global ? [] : [{ attrs: `data-site-delete="${id}"`, label: t('Delete'), menu: true, danger: true }]),
  ] });
}

function drawSites() {
  const text = /** @type {HTMLInputElement|null} */ (document.getElementById('sites-q'))?.value || '';
  const words = text.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const found = _sites.filter((s) => words.every((w) => `${s.name} ${s.description || ''}`.toLowerCase().includes(w)));
  document.getElementById('sites-list').innerHTML = found.map(siteCard).join('')
    || `<p class="empty-hint">${escHtml(_sites.length ? t('No site matches.') : t('No sites yet.'))}</p>`;
}

const _siteOf = (/** @type {string|undefined} */ id) => _sites.find((s) => String(s.id) === id);
delegateClick('[data-site-edit]', (el) => editSite(_siteOf(el.dataset.siteEdit)));
delegateClick('[data-site-hosts]', (el) => assignHosts(_siteOf(el.dataset.siteHosts)));
delegateClick('[data-site-delete]', (el) => deleteSite(_siteOf(el.dataset.siteDelete)));

document.addEventListener('DOMContentLoaded', () => {
  const nm = /** @type {HTMLInputElement|null} */ (document.getElementById('ns-name'));
  const sl = /** @type {HTMLInputElement|null} */ (document.getElementById('ns-slug'));
  // Auto-fill slug from name until the user edits the slug directly.
  if (nm && sl) {
    let slugEdited = false;
    sl.addEventListener('input', () => { slugEdited = true; });
    nm.addEventListener('input', () => { if (!slugEdited) sl.value = _slugify(nm.value); });
  }
  document.getElementById('sites-q')?.addEventListener('input', drawSites);
  if (document.getElementById('sites-list')) loadSites();
});
