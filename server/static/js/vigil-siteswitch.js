// @ts-check
// vigil-siteswitch.js
// Owns: the Your sites page and its place in the sidebar. Someone in more than one
//   site picks which of them every page shows. The choice is saved on their
//   profile, so it follows them to another browser. It is a view, not a permission.
//   Hidden for anyone with one site, and on Community.
// HTML: templates/pages/_siteswitch.html
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, showToast, t, tn)
// API: /api/v1/scope/selection/

/** @typedef {{id: string, name: string, is_global: boolean}} SiteSwitchSite */
/** Whether the switcher is for this account, its sites, and the ones shown (none: all).
 *  @typedef {{enabled: boolean, all: boolean, sites: SiteSwitchSite[], selected: string[]}} SiteSwitchState */

/** From how many sites the page has a search. */
const SITE_SEARCH_FROM = 8;

/** @type {SiteSwitchState|null} */
let _siteSwitch = null;

async function siteSwitchInit() {
  const btn = /** @type {HTMLButtonElement|null} */ (document.getElementById('site-switch'));
  if (!btn) return;
  try {
    _siteSwitch = await apiJson('/api/v1/scope/selection/');
  } catch (e) {
    return; // state-ok: not a list — the switcher stays hidden for Community, or an account it does not apply to
  }
  if (!_siteSwitch.enabled) return;
  _siteSwitchLabel();
  drawSiteSwitch();
  btn.hidden = false;
}

/** @param {SiteSwitchSite} site */
const _siteName = (site) => (site.is_global ? t('Global (unassigned hosts)') : site.name);

/** The ids of the sites shown now. @param {SiteSwitchState} state @returns {Set<string>} */
function sitesShown(state) {
  return new Set(state.selected.length ? state.selected : state.sites.map((s) => s.id));
}

function _siteSwitchLabel() {
  const shown = sitesShown(_siteSwitch);
  const all = shown.size === _siteSwitch.sites.length;
  const names = _siteSwitch.sites.filter((s) => shown.has(s.id)).map(_siteName);
  const text = all ? t('All my sites') : names.length === 1 ? names[0] : tn('{n} site', '{n} sites', names.length);
  const btn = /** @type {HTMLButtonElement} */ (document.getElementById('site-switch'));
  btn.dataset.tip = text;
  btn.setAttribute('aria-label', t('Sites shown: {sites}. Change', { sites: text }));
  btn.classList.toggle('site-switch-narrowed', !all);
  const count = /** @type {HTMLElement} */ (document.getElementById('site-switch-count'));
  count.textContent = String(shown.size);
  count.hidden = all;
}

/** One line of the page: the site shown now, or a button to go to it.
 *  @param {string} id @param {string} name @param {boolean} here @returns {string} */
function siteRowHtml(id, name, here) {
  return `<div class="sq-switch-row"><span class="sq-switch-name">${escHtml(name)}</span>${here
    ? `<span class="sq-switch-here">${escHtml(t('Showing now'))}</span>`
    : `<button class="btn btn-outline btn-sm" type="button" data-site-show="${escAttr(id)}" aria-label="${escAttr(t('Switch to {name}', { name }))}">${escHtml(t('Switch'))}</button>`}</div>`;
}

/** @param {SiteSwitchState} state @param {boolean} several tick more than one @returns {string} */
function siteSwitchHtml(state, several) {
  const shown = sitesShown(state);
  const all = shown.size === state.sites.length;
  const find = state.sites.length < SITE_SEARCH_FROM ? '' : `<input class="form-control" type="search" data-sq-find="#site-switch-list"
      placeholder="${escAttr(t('Find a site'))}" aria-label="${escAttr(t('Find a site'))}" autocomplete="off">`;
  const rows = several
    ? state.sites.map((s) => `<label class="sq-switch-row"><input type="checkbox" value="${escAttr(s.id)}"${shown.has(s.id) ? ' checked' : ''}>
        <span class="sq-switch-name">${escHtml(_siteName(s))}</span></label>`)
    : [siteRowHtml('', t('All my sites'), all),
      ...state.sites.map((s) => siteRowHtml(s.id, _siteName(s), !all && shown.size === 1 && shown.has(s.id)))];
  const buttons = several
    ? `<button class="btn btn-ghost btn-sm" type="button" data-site-one>${escHtml(t('Cancel'))}</button>
       <button class="btn btn-mint btn-sm" type="button" data-site-apply>${escHtml(t('Show these'))}</button>`
    : `<button class="btn btn-ghost btn-sm" type="button" data-site-several>${escHtml(t('Show several'))}</button>`;
  const some = !several && !all && shown.size > 1
    ? `<p class="field-help">${escHtml(t('Showing now: {sites}', { sites: state.sites.filter((s) => shown.has(s.id)).map(_siteName).join(', ') }))}</p>` : '';
  return `<div class="sq-switch-tools">${find}${buttons}</div>${some}<div class="sq-switch-list" id="site-switch-list">${rows.join('')}</div>`;
}

function drawSiteSwitch(several = false) {
  const place = document.getElementById('site-switch-page');
  if (!place) return;
  place.innerHTML = siteSwitchHtml(_siteSwitch, several);
  const click = (/** @type {string} */ sel, /** @type {(el: HTMLElement) => void} */ run) => place.querySelectorAll(sel).forEach((node) => {
    const el = /** @type {HTMLElement} */ (node);
    el.onclick = () => run(el);
  });
  click('[data-site-show]', (el) => saveSiteSwitch(el.dataset.siteShow ? { selected: [el.dataset.siteShow] } : { all: true }));
  click('[data-site-several]', () => drawSiteSwitch(true));
  click('[data-site-one]', () => drawSiteSwitch());
  click('[data-site-apply]', () => {
    const boxes = /** @type {HTMLInputElement[]} */ ([...place.querySelectorAll('input[type=checkbox]')]);
    const ids = boxes.filter((b) => b.checked).map((b) => b.value);
    if (!ids.length) showToast(t('Choose at least one site.'), 'error');
    else saveSiteSwitch(ids.length === boxes.length ? { all: true } : { selected: ids });
  });
}

/** @param {{all?: boolean, selected?: string[]}} body */
async function saveSiteSwitch(body) {
  try {
    await apiJson('/api/v1/scope/selection/', { method: 'PUT', body: JSON.stringify(body) });
  } catch (e) {
    showToast(e.message || t('Could not change the sites shown'), 'error');
    return;
  }
  // Every list was drawn for the old choice. Start over, from the dashboard.
  window.location.assign('/');
}

document.addEventListener('DOMContentLoaded', siteSwitchInit);
