// @ts-check
// vigil-target.js
// Owns: the control that says which machines something applies to: all of them, a
//   site, tags, or machines picked by hand. One control for every feature, in a
//   form or a step of openSteps(). The server's half is apps/hosts/targets.py, and
//   the field names are the same: target, target_site, target_tags, target_hosts.
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, mountModal, t, tn),
//   vigil-pickers.js (openPicker), vigil-branding.js (vigilHasRoute).
//
// API: GET /api/v1/status-pages/hosts/ , /api/v1/sites/

/** How many rows a long list draws. The rest is reached by typing. */
const TARGET_SHOWN = 60;
/** @typedef {{hosts: any[], sites: any[], tags: string[]}} TargetChoices */

/** What there is to choose from. @returns {Promise<TargetChoices>} */
async function loadTargets() {
  const [hosts, sites] = await Promise.all([
    apiJson('/api/v1/status-pages/hosts/'), vigilHasRoute('sites') ? apiJson('/api/v1/sites/') : []]);
  const tags = new Set(hosts.flatMap((/** @type {any} */ h) => h.tags || []));
  return { hosts, sites: (sites.results || sites).filter((/** @type {any} */ s) => !s.is_global),
    tags: [...tags].sort((a, b) => a.localeCompare(b)) };
}

/** The machines a choice takes in now. @param {any} v @param {TargetChoices} from @returns {any[]} */
function targetHosts(v, from) {
  if (v.target === 'all') return from.hosts;
  if (v.target === 'site') return from.hosts.filter((h) => v.target_site && h.site_id === v.target_site);
  if (v.target === 'hosts') return from.hosts.filter((h) => v.target_hosts.includes(h.id));
  const wanted = v.target_tags.map((/** @type {string} */ tag) => tag.toLowerCase());
  return from.hosts.filter((h) => (h.tags || []).some((/** @type {string} */ tag) => wanted.includes(tag.toLowerCase())));
}

/** The choice in words. With `from` it also says how many machines that is. @returns {string} */
function targetText(v, from) {
  const count = from ? targetHosts(v, from).length : 0;
  const many = from ? ` (${tn('{n} machine', '{n} machines', count)})` : '';
  if (v.target === 'all') return t('Every machine') + many;
  if (v.target === 'site') {
    const site = from && from.sites.find((s) => s.id === v.target_site);
    return (site ? t('Every machine of {site}', { site: site.name }) : t('Every machine of one site')) + many;
  }
  if (v.target === 'tags') return t('Tagged {tags}', { tags: v.target_tags.join(t(' or ')) }) + many;
  return tn('{n} machine picked by hand', '{n} machines picked by hand', v.target_hosts.length);
}

/** @param {any} v @returns {string} what is still missing, or "" */
function targetMissing(v) {
  if (v.target === 'site' && !v.target_site) return t('Choose a site.');
  if (v.target === 'tags' && !v.target_tags.length) return t('Choose at least one tag.');
  if (v.target === 'hosts' && !v.target_hosts.length) return t('Choose at least one machine.');
  return '';
}

/** @param {any} v @param {TargetChoices} from @returns {string} */
function targetHtml(v, from) {
  const site = from.sites.find((s) => s.id === v.target_site);
  const none = (/** @type {string} */ text) => `<p class="field-help">${escHtml(text)}</p>`;
  const more = {
    all: () => '',
    site: () => `<button class="form-control pick-control" type="button" data-target-site>${escHtml(site ? site.name : t('Choose a site'))}</button>`,
    tags: () => (from.tags.length ? `<div class="tag-choices">${from.tags.map((tag) => `<button class="tag-choice" type="button" data-target-tag="${escAttr(tag)}"
      aria-pressed="${v.target_tags.includes(tag)}">${escHtml(tag)}</button>`).join('')}</div>` : none(t('No machine has a tag yet.'))),
    hosts: () => `<button class="form-control pick-control" type="button" data-target-hosts>${escHtml(v.target_hosts.length
      ? tn('{n} machine chosen', '{n} machines chosen', v.target_hosts.length) : t('Choose machines'))}</button>`,
  };
  return `${choiceTiles('target', v.target, [
    { value: 'all', title: t('Every machine'), text: t('Also ones that join later.') },
    ...(from.sites.length ? [{ value: 'site', title: t('A site'), text: t('Every machine of one site.') }] : []),
    { value: 'tags', title: t('Tags'), text: t('Every machine with one of the tags.') },
    { value: 'hosts', title: t('Specific machines'), text: t('Only the ones you pick.') },
  ])}${more[v.target]()}
  <p class="field-help" role="status">${escHtml(targetMissing(v) || t('Applies to: {machines}', { machines: targetText(v, from) }))}</p>`;
}

/** Wire up what targetHtml() drew. @param {HTMLElement} root @param {any} v @param {TargetChoices} from @param {() => void} redraw */
function targetReady(root, v, from, redraw) {
  const click = (/** @type {string} */ sel, /** @type {(el: HTMLElement) => void} */ run) => root.querySelectorAll(sel).forEach((node) => {
    const el = /** @type {HTMLElement} */ (node);
    el.onclick = () => run(el);
  });
  root.querySelectorAll('[name=target]').forEach((el) => { /** @type {HTMLElement} */ (el).onchange = redraw; });
  click('[data-target-tag]', (el) => {
    const tag = String(el.dataset.targetTag);
    v.target_tags = v.target_tags.includes(tag) ? v.target_tags.filter((/** @type {string} */ one) => one !== tag) : [...v.target_tags, tag];
    redraw();
  });
  click('[data-target-site]', () => openPicker({ type: 'site', title: t('Choose a site'), allowAdd: false,
    items: from.sites.map((s) => ({ key: s.id, name: s.name, meta: tn('{n} machine', '{n} machines', from.hosts.filter((h) => h.site_id === s.id).length) })),
    onSelect: (item) => { v.target_site = item.key; redraw(); } }));
  click('[data-target-hosts]', () => chooseMachines(from, v.target_hosts, (ids) => { v.target_hosts = ids; redraw(); }));
}

/* ── Several machines at once ────────────────────────────────────────── */

/** @param {TargetChoices} from @param {string[]} chosen @param {(ids: string[]) => void} done */
function chooseMachines(from, chosen, done) {
  const have = new Set(chosen);
  const m = mountModal('choose-machines', { wide: true, variant: 'm-pop' });
  m.setBody(`<div class="modal-title"><span>${escHtml(t('Choose machines'))}</span>
      <button class="modal-close" type="button" data-machines-close aria-label="${escAttr(t('Close'))}">
        <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button></div>
    <input type="search" class="form-control" data-machines-find placeholder="${escAttr(t('Search by name, tag or site'))}" aria-label="${escAttr(t('Search by name, tag or site'))}">
    <div class="machines-bar"><span role="status"></span><button class="btn btn-outline btn-sm" type="button" data-machines-all></button></div>
    <div class="machines-list"></div>
    <div class="confirm-actions"><button class="btn btn-outline btn-sm" type="button" data-machines-none>${escHtml(t('Clear'))}</button>
      <button class="btn btn-mint btn-sm" type="button" data-machines-done>${escHtml(t('Use these'))}</button></div>`);
  const el = (/** @type {string} */ sel) => /** @type {HTMLElement} */ (m.modal.querySelector(sel));
  const find = /** @type {HTMLInputElement} */ (el('[data-machines-find]'));
  const matches = () => machinesFound(from, find.value);
  const draw = () => {
    const found = matches();
    el('.machines-list').innerHTML = machinesHtml(from, found, have);
    el('.machines-bar span').textContent = tn('{n} machine chosen', '{n} machines chosen', have.size);
    el('[data-machines-all]').textContent = tn('Add the {n} match', 'Add all {n} matches', found.length);
    el('.machines-list').querySelectorAll('input').forEach((box) => {
      box.onchange = () => { if (box.checked) have.add(box.value); else have.delete(box.value); draw(); };
    });
  };
  find.oninput = draw;
  el('[data-machines-all]').onclick = () => { matches().forEach((h) => have.add(h.id)); draw(); };
  el('[data-machines-none]').onclick = () => { have.clear(); draw(); };
  el('[data-machines-close]').onclick = m.close;
  el('[data-machines-done]').onclick = () => { m.close(); done([...have]); };
  m.overlay.onclick = null;
  draw();
  m.open();
  find.focus();
}

/** Make *button* a field that holds several machines.
 *  @param {HTMLElement} button @param {any[]} hosts @param {string[]} chosen
 *  @returns {() => string[]} the ids chosen so far */
function machinesField(button, hosts, chosen) {
  let ids = chosen;
  const show = () => {
    button.textContent = ids.length ? tn('{n} machine chosen', '{n} machines chosen', ids.length) : t('Choose machines');
  };
  button.onclick = () => chooseMachines({ hosts, sites: [], tags: [] }, ids, (next) => { ids = next; show(); });
  show();
  return () => ids;
}

/** @param {TargetChoices} from @param {string} text @returns {any[]} */
function machinesFound(from, text) {
  const words = text.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const site = new Map(from.sites.map((s) => [s.id, s.name]));
  return from.hosts.filter((h) => {
    const all = [h.hostname, ...(h.tags || []), site.get(h.site_id) || ''].join(' ').toLowerCase();
    return words.every((w) => all.includes(w));
  });
}

/** @returns {string} */
function machinesHtml(from, found, have) {
  if (!found.length) return `<p class="empty-hint">${escHtml(t('No machine matches.'))}</p>`;
  const site = new Map(from.sites.map((/** @type {any} */ s) => [s.id, s.name]));
  return found.slice(0, TARGET_SHOWN).map((/** @type {any} */ h) => `<label class="machine-choice">
      <input type="checkbox" value="${escAttr(h.id)}" ${have.has(h.id) ? 'checked' : ''}>
      <span>${escHtml(h.hostname)}</span><small>${escHtml(site.get(h.site_id) || (h.tags || []).join(', '))}</small></label>`).join('')
    + (found.length > TARGET_SHOWN ? `<p class="empty-hint">${escHtml(t('{n} more. Type to narrow it down.', { n: found.length - TARGET_SHOWN }))}</p>` : '');
}
