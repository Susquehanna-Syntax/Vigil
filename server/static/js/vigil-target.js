// @ts-check
// vigil-target.js
// Owns: the control that says which machines something applies to: all of them, a
//   site, tags, or machines picked by hand; and chooseMany(), a long list to search
//   and tick, with chooseMachines() and chooseTags() on top of it. One control for every feature, in a
//   form or a step of openSteps(). The server's half is apps/hosts/targets.py, and
//   the field names are the same: target, target_site, target_tags, target_hosts.
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, mountModal, t, tn),
//   vigil-pickers.js (openPicker), vigil-branding.js (vigilHasRoute).
//
// API: GET /api/v1/status-pages/hosts/ , /api/v1/sites/

/** How many rows a long list draws. The rest is reached by typing. */
const TARGET_SHOWN = 60;
/** @typedef {{hosts: any[], sites: any[]}} TargetChoices */
/** Something to tick in a long list; `words` is found by the search but not shown.
 *  @typedef {{id: string, name: string, meta: string, words?: string}} Choice */

/** What there is to choose from. @returns {Promise<TargetChoices>} */
async function loadTargets() {
  const [hosts, sites] = await Promise.all([
    apiJson('/api/v1/status-pages/hosts/'), vigilHasRoute('sites') ? apiJson('/api/v1/sites/') : []]);
  return { hosts, sites: (sites.results || sites).filter((/** @type {any} */ s) => !s.is_global) };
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
  const more = {
    all: () => '',
    site: () => `<button class="form-control pick-control" type="button" data-target-site>${escHtml(site ? site.name : t('Choose a site'))}</button>`,
    tags: () => `<button class="form-control pick-control" type="button" data-target-tags>${escHtml(v.target_tags.join(', ') || t('Choose tags'))}</button>`,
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
  click('[data-target-tags]', () => chooseTags(tagsOfHosts(from.hosts), v.target_tags, (tags) => { v.target_tags = tags; redraw(); }));
  click('[data-target-site]', () => openPicker({ type: 'site', title: t('Choose a site'), allowAdd: false,
    items: from.sites.map((s) => ({ key: s.id, name: s.name, meta: tn('{n} machine', '{n} machines', from.hosts.filter((h) => h.site_id === s.id).length) })),
    onSelect: (item) => { v.target_site = item.key; redraw(); } }));
  click('[data-target-hosts]', () => chooseMachines(from, v.target_hosts, (ids) => { v.target_hosts = ids; redraw(); }));
}

/* ── Several things at once ──────────────────────────────────────────── */

/** A long list to search and tick. `chosen` and what `done` gets are ids. With `add`,
 *  something typed that is not there can be ticked too; it answers whether that is allowed.
 *  @param {{title: string, find: string, items: Choice[], chosen: string[], done: (ids: string[]) => void,
 *    count: (n: number) => string, none: string, add?: (typed: string) => boolean}} opts */
function chooseMany({ title, find: findText, items, chosen, done, count, none, add }) {
  const have = new Set(chosen);
  const m = mountModal('choose-many', { wide: true, variant: 'm-pop' });
  m.setBody(`<div class="modal-title"><span>${escHtml(title)}</span>
      <button class="modal-close" type="button" data-many-close aria-label="${escAttr(t('Close'))}">
        <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button></div>
    <input type="search" class="form-control" data-many-find placeholder="${escAttr(findText)}" aria-label="${escAttr(findText)}" autocomplete="off">
    <div class="many-bar"><span role="status"></span><button class="btn btn-outline btn-sm" type="button" data-many-all></button></div>
    <div class="many-list"></div>
    <div class="confirm-actions"><button class="btn btn-outline btn-sm" type="button" data-many-none>${escHtml(t('Clear'))}</button>
      <button class="btn btn-mint btn-sm" type="button" data-many-done>${escHtml(t('Use these'))}</button></div>`);
  const el = (/** @type {string} */ sel) => /** @type {HTMLElement} */ (m.modal.querySelector(sel));
  const find = /** @type {HTMLInputElement} */ (el('[data-many-find]'));
  const draw = () => {
    const found = manyFound(items, find.value);
    const typed = find.value.trim();
    const fresh = add && typed && !items.some((i) => i.name.toLowerCase() === typed.toLowerCase()) && add(typed);
    el('.many-list').innerHTML = manyHtml(fresh ? [{ id: typed, name: t('New: {name}', { name: typed }), meta: '' }, ...found] : found, have, none);
    el('.many-bar span').textContent = count(have.size);
    el('[data-many-all]').textContent = tn('Add the {n} match', 'Add all {n} matches', found.length);
    el('.many-list').querySelectorAll('input').forEach((box) => {
      box.onchange = () => {
        if (box.checked) have.add(box.value); else have.delete(box.value);
        if (fresh && box.value === typed) { items = [{ id: typed, name: typed, meta: '' }, ...items]; find.value = ''; find.focus(); }
        draw();
      };
    });
  };
  find.oninput = draw;
  // Enter ticks the only thing left, so a name can be typed and taken.
  find.onkeydown = (ev) => {
    const boxes = el('.many-list').querySelectorAll('input');
    if (ev.key === 'Enter' && boxes.length === 1) { ev.preventDefault(); boxes[0].click(); }
  };
  el('[data-many-all]').onclick = () => { manyFound(items, find.value).forEach((i) => have.add(i.id)); draw(); };
  el('[data-many-none]').onclick = () => { have.clear(); draw(); };
  el('[data-many-close]').onclick = m.close;
  el('[data-many-done]').onclick = () => { m.close(); done([...have]); };
  m.overlay.onclick = null;
  draw();
  m.open();
  find.focus();
}

/** @param {Choice[]} items @param {string} text @returns {Choice[]} those with every word in them */
function manyFound(items, text) {
  const words = text.trim().toLowerCase().split(/\s+/).filter(Boolean);
  return items.filter((i) => { const all = `${i.name} ${i.meta} ${i.words || ''}`.toLowerCase(); return words.every((w) => all.includes(w)); });
}

/** @param {Choice[]} found @param {Set<string>} have @param {string} none @returns {string} */
function manyHtml(found, have, none) {
  if (!found.length) return `<p class="empty-hint">${escHtml(none)}</p>`;
  return found.slice(0, TARGET_SHOWN).map((i) => `<label class="many-choice">
      <input type="checkbox" value="${escAttr(i.id)}" ${have.has(i.id) ? 'checked' : ''}>
      <span>${escHtml(i.name)}</span><small>${escHtml(i.meta)}</small></label>`).join('')
    + (found.length > TARGET_SHOWN ? `<p class="empty-hint">${escHtml(t('{n} more. Type to narrow it down.', { n: found.length - TARGET_SHOWN }))}</p>` : '');
}

/** @param {TargetChoices} from @returns {Choice[]} */
function machineChoices(from) {
  const site = new Map(from.sites.map((s) => [s.id, s.name]));
  return from.hosts.map((h) => ({ id: h.id, name: h.hostname, meta: site.get(h.site_id) || (h.tags || []).join(', '), words: (h.tags || []).join(' ') }));
}

/** @param {TargetChoices} from @param {string[]} chosen @param {(ids: string[]) => void} done */
function chooseMachines(from, chosen, done) {
  chooseMany({ title: t('Choose machines'), find: t('Search by name, tag or site'), items: machineChoices(from), chosen, done,
    count: (n) => tn('{n} machine chosen', '{n} machines chosen', n), none: t('No machine matches.') });
}

/** Make *button* a field that holds several machines.
 *  @param {HTMLElement} button @param {any[]} hosts @param {string[]} chosen
 *  @returns {() => string[]} the ids chosen so far */
function machinesField(button, hosts, chosen) {
  return manyField(button, chosen, (ids) => (ids.length ? tn('{n} machine chosen', '{n} machines chosen', ids.length) : t('Choose machines')),
    (now, done) => chooseMachines({ hosts, sites: [] }, now, done));
}

/** Make *button* a field that holds several things.
 *  @param {HTMLElement} button @param {string[]} chosen ids @param {(ids: string[]) => string} text what the button says
 *  @param {(now: string[], done: (ids: string[]) => void) => void} choose opens the list
 *  @returns {() => string[]} the ids chosen so far */
function manyField(button, chosen, text, choose) {
  let ids = chosen;
  const show = () => { button.textContent = text(ids); };
  button.onclick = () => choose(ids, (next) => { ids = next; show(); });
  show();
  return () => ids;
}

/** Tags Vigil sets itself, from a machine's inventory. Nobody makes one by hand. */
const RESERVED_TAG = /^(os|os_family|pkg|arch|agent):/i;

/** @param {any[]} hosts @returns {{name: string, count: number}[]} the tags machines have, with how many have each */
function tagsOfHosts(hosts) {
  const seen = new Map();
  hosts.forEach((h) => (h.tags || []).forEach((/** @type {string} */ tag) => {
    const one = seen.get(tag.toLowerCase()) || { name: tag, count: 0 };
    one.count += 1;
    seen.set(tag.toLowerCase(), one);
  }));
  return [...seen.values()].sort((a, b) => a.name.localeCompare(b.name));
}

/** @param {{name: string, count: number}[]} tags @param {string[]} chosen @param {(tags: string[]) => void} done @param {string} [title] */
function chooseTags(tags, chosen, done, title) {
  // A chosen tag is named as the list names it, and stays in the list when no machine has it now.
  const known = new Map(tags.map((one) => [one.name.toLowerCase(), one.name]));
  const now = chosen.map((tag) => known.get(tag.toLowerCase()) || tag);
  const items = [...now.filter((tag) => !known.has(tag.toLowerCase())).map((name) => ({ name, count: 0 })), ...tags];
  chooseMany({ title: title || t('Choose tags'), find: t('Search tags, or type a new one'), chosen: now, done,
    items: items.map((one) => ({ id: one.name, name: one.name, meta: tn('{n} machine', '{n} machines', one.count) })),
    count: (n) => tn('{n} tag chosen', '{n} tags chosen', n), none: t('No tag matches.'),
    add: (typed) => !typed.includes(',') && !RESERVED_TAG.test(typed) });
}
