// @ts-check
/* Wave management — the Deployments › Waves panel.
 *
 * Built to the same shape as playbooks and automations: a toolbar with search
 * and a New button, a list of cards, and an editor in steps. Nothing here edits a
 * host's tags. A wave only chooses which tags it matches; tags stay owned by
 * the host, so there is exactly one place a host's membership is decided.
 */

/** @type {any[]} */
let _allWaves = [];
/** @type {any[]} */
let _waveGroups = [];

/* ── List ─────────────────────────────────────────────────────────────── */

function _filterWaves() {
  const q = (/** @type {HTMLInputElement} */ (document.getElementById('wave-search'))?.value || '').trim().toLowerCase();
  if (!q) return _allWaves;
  return _allWaves.filter(w =>
    (w.name || '').toLowerCase().includes(q) ||
    (w.tags || []).some(t => (t || '').toLowerCase().includes(q)));
}

/** @param {any} waveRow @returns {string} */
function _waveCard(waveRow) {
  const tags = (waveRow.tags || []).length
    ? waveRow.tags.map(tg => `<span class="chip">${escHtml(tg)}</span>`).join(' ')
    : `<span class="rose-note">${escHtml(t('no tags — matches nothing'))}</span>`;

  // Matching vs actually-patched. They differ when an earlier wave already
  // claimed a host, and that difference is the thing operators trip over.
  const overlap = waveRow.host_count - waveRow.exclusive_host_count;
  const hosts = waveRow.host_count === 0 ? t('No machine matches')
    : tn('{n} machine', '{n} machines', waveRow.exclusive_host_count)
      + (overlap > 0 ? ` (${tn('{n} more is in an earlier wave', '{n} more are in an earlier wave', overlap)})` : '');
  const wait = waveRow.validation_hours
    ? tn('waits {n} hour before the next wave', 'waits {n} hours before the next wave', waveRow.validation_hours) : t('the next wave follows at once');

  return thingCard({ name: `${waveRow.order}. ${waveRow.name}`, open: `data-wave-edit="${escAttr(waveRow.id)}"`,
    chips: stateChip(waveRow.enabled ? t('On') : t('Off'), waveRow.enabled ? 'ok' : '')
      + (waveRow.group_tags || []).map(tg => ` <span class="chip chip-muted">${escHtml(tg)}</span>`).join(''),
    text: escHtml(`${hosts} · ${wait}`), body: `<div class="wave-card-tags">${tags}</div>`,
    actions: [{ attrs: `data-wave-edit="${escAttr(waveRow.id)}"`, label: t('Edit'), menu: true },
      { attrs: `data-wave-switch="${escAttr(waveRow.id)}"`, label: waveRow.enabled ? t('Switch off') : t('Switch on'), menu: true },
      { attrs: `data-wave-del="${escAttr(waveRow.id)}"`, label: t('Delete'), menu: true, danger: true }] });
}

/** @returns {void} */
function _renderWaves() {
  const box = document.getElementById('waves-list');
  if (!box) return;
  const items = _filterWaves();
  if (!items.length) {
    const searching = _allWaves.length > 0;
    box.innerHTML = `<div class="empty-block">
      <h4>${searching ? escHtml(t('No waves match that search')) : escHtml(t('No waves yet'))}</h4>
      <p>${searching
        ? escHtml(t('Clear the search to see them all.'))
        : escHtml(t('A wave is a group of machines, matched by tag, that patch together. Create a small first wave of spare machines, then a wider one — a bad update shows up on the spares before it reaches everything.'))}</p>
    </div>`;
    return;
  }
  box.innerHTML = items.map(_waveCard).join('');
}

/** @returns {Promise<void>} */
async function loadWaves() {
  const box = document.getElementById('waves-list');
  if (!box) return;
  box.innerHTML = loadingHtml();
  try {
    const [waves, groups] = await Promise.all([
      apiJson('/api/v1/waves/'),
      apiJson('/api/v1/wave-groups/').catch(() => ({ groups: [] })),
    ]);
    _allWaves = waves;
    _waveGroups = (groups && groups.groups) || [];
    _renderWaves();
  } catch (e) {
    box.innerHTML = `<div class="empty-block"><h4>${escHtml(t("Couldn't load waves"))}</h4><p>${escHtml(e.message)}</p></div>`;
  }
}

/* ── Editor ───────────────────────────────────────────────────────────── */

/** What the editor starts with. @param {any} w none for a new wave @returns {any} */
function waveValues(w) {
  // A new wave goes to the end of the order rather than colliding with 1.
  const last = _allWaves.reduce((m, x) => Math.max(m, x.order), 0);
  return { name: '', order: last + 1, validation_hours: 24, enabled: true, site_id: undefined, ...w,
    tags: [...(w?.tags || [])], group_tags: [...(w?.group_tags || [])] };
}

/** @param {any} v @param {boolean} isNew @returns {any} what the server is sent */
function waveBody(v, isNew) {
  const body = { name: v.name.trim(), order: Number(v.order), validation_hours: Number(v.validation_hours), tags: v.tags, group_tags: v.group_tags, enabled: v.enabled };
  return isNew && v.site_id !== undefined ? { ...body, site_id: v.site_id } : body;
}

/** @param {any} v @returns {string} */
function waveSentence(v) {
  const wait = Number(v.validation_hours) ? tn('Then it waits {n} hour, so that a bad update can show itself.', 'Then it waits {n} hours, so that a bad update can show itself.', Number(v.validation_hours))
    : t('The next wave follows at once.');
  return `${t('Number {order} in line: every machine tagged {tags}.', { order: v.order, tags: v.tags.join(t(' or ')) })} ${wait}`;
}

/** @param {any} from @param {any} w @returns {any[]} */
function _waveSteps(from, w) {
  const whole = (/** @type {any} */ value, /** @type {number} */ min, /** @type {number} */ max) => /^\d+$/.test(String(value)) && Number(value) >= min && Number(value) <= max;
  return [
    { name: t('Machines'), html: (v) => `<p class="steps-lead">${escHtml(t('A wave takes in every machine with one of its tags. Tag a machine on its own page to move it.'))}</p>
        <button class="form-control pick-control" type="button" data-wave-tags>${escHtml(v.tags.join(', ') || t('Choose tags'))}</button>
        <p class="field-help" role="status">${escHtml(v.tags.length ? tn('{n} machine has one of these tags now.', '{n} machines have one of these tags now.', targetHosts({ target: 'tags', target_tags: v.tags }, from).length) : t('Choose at least one tag.'))}</p>`,
      ready: (root, v, redraw) => {
        /** @type {HTMLElement} */ (root.querySelector('[data-wave-tags]')).onclick = () => chooseTags(tagsOfHosts(from.hosts), v.tags, (tags) => { v.tags = tags; redraw(); });
      },
      check: (v) => (v.tags.length ? '' : t('Choose at least one tag.')) },
    { name: t('Order'), html: (v) => `<div class="steps-pair">
        ${stepField(t('Number in line'), `<input class="form-control" type="number" name="order" min="1" value="${escAttr(v.order)}">`, t('Lower numbers go first.'))}
        ${stepField(t('Hours to wait afterwards'), `<input class="form-control" type="number" name="validation_hours" min="0" max="720" value="${escAttr(v.validation_hours)}">`, t('Before the next wave starts. 0 goes on at once.'))}</div>
        <div><span class="form-label">${escHtml(t('Wave groups (optional)'))}</span>
        <button class="form-control pick-control" type="button" data-wave-groups>${escHtml(v.group_tags.join(', ') || t('In no group'))}</button>
        <p class="field-help">${escHtml(t('A rollout can walk one group only. Use groups for machines that should not be updated together, such as servers and workstations. A wave can be in several.'))}</p></div>`,
      ready: (root, v, redraw) => {
        /** @type {HTMLElement} */ (root.querySelector('[data-wave-groups]')).onclick = () => chooseWaveGroups(_waveGroups, v.group_tags, (tags) => { v.group_tags = tags; redraw(); }, true);
      },
      check: (v) => (!whole(v.order, 1, 32767) ? t('The number in line starts at 1.') : whole(v.validation_hours, 0, 720) ? '' : t('Wait between 0 and 720 hours.')) },
    { name: t('Finish'), html: (v) => `${stepField(t('Name'), `<input class="form-control" name="name" maxlength="120" value="${escAttr(v.name)}" autocomplete="off" placeholder="${escAttr(t('Canary, Broad, Rest of fleet…'))}">`)}
        <label class="form-group" data-site hidden><span class="form-label">${escHtml(t('Site'))}</span><select class="form-control" data-site-pick></select>
          <span class="field-help">${escHtml(t('A site’s rollouts use its own waves when it has any. This cannot be changed later.'))}</span></label>
        <label class="setting-check"><input type="checkbox" name="enabled" ${v.enabled ? 'checked' : ''}> ${escHtml(t('Switched on. A wave that is off is skipped.'))}</label>
        <p class="page-note">${escHtml(waveSentence(v))}</p>`,
      ready: (root, v) => {
        const field = /** @type {HTMLElement} */ (root.querySelector('[data-site]'));
        const select = /** @type {HTMLSelectElement} */ (field.querySelector('select'));
        sitePickFill(select, field, v.site_id === undefined ? null : v.site_id, { editing: !!w }).then(() => {
          select.disabled = !!w;
          const picked = () => { v.site_id = sitePickValue(select, field); };
          if (!w) { picked(); select.onchange = picked; }
        });
      },
      check: (v) => (String(v.name).trim() ? '' : t('Give it a name.')) },
  ];
}

/** Pick wave groups, in the order they are ticked. @param {any[]} groups rows of /api/v1/wave-groups/
 *  @param {string[]} chosen @param {(tags: string[]) => void} done @param {boolean} canAdd */
function chooseWaveGroups(groups, chosen, done, canAdd) {
  const gone = chosen.filter((tag) => !groups.some((g) => g.tag === tag)).map((tag) => ({ id: tag, name: tag, meta: '' }));
  chooseMany({ title: t('Choose wave groups'), find: canAdd ? t('Search groups, or type a new one') : t('Search groups'), chosen, done,
    items: [...gone, ...groups.map((g) => ({ id: g.tag, name: g.tag, meta: tn('{n} wave', '{n} waves', g.enabled_waves) }))],
    count: (n) => tn('{n} group chosen', '{n} groups chosen', n), none: canAdd ? t('No groups yet. Type a name to make one.') : t('No group matches.'),
    add: canAdd ? (typed) => !typed.includes(',') : undefined });
}

/** @param {any=} waveId none for a new one @returns {Promise<void>} */
async function openWaveEditor(waveId) {
  const w = waveId ? _allWaves.find(x => x.id === waveId) : null;
  let from;
  try { from = await loadTargets(); } catch (e) { showToast(e.message, 'error'); return; }
  openSteps('wave-steps', { title: w ? t('Edit {name}', { name: w.name }) : t('New wave'), steps: _waveSteps(from, w), values: waveValues(w), finish: t('Save'),
    save: async (v) => {
      await apiJson(w ? `/api/v1/waves/${w.id}/` : '/api/v1/waves/', { method: w ? 'PATCH' : 'POST', body: JSON.stringify(waveBody(v, !w)) });
      showToast(w ? t('Wave updated') : t('Wave created'), 'success');
      loadWaves();
      return true;
    } });
}

/** @param {number} waveId */
async function switchWave(waveId) {
  const w = _allWaves.find(x => x.id === waveId);
  if (!w) return;
  try {
    await apiJson(`/api/v1/waves/${waveId}/`, { method: 'PATCH', body: JSON.stringify({ enabled: !w.enabled }) });
    loadWaves();
  } catch (e) { showToast(e.message, 'error'); }
}

/** @param {any=} waveId @returns {Promise<void>} */
async function deleteWave(waveId) {
  const w = _allWaves.find(x => x.id === waveId);
  if (!w || !await confirmModal(t('Delete the wave {name}? Rollouts that are finished keep their history.', { name: w.name }), { confirmText: t('Delete') })) return;
  try {
    await apiJson(`/api/v1/waves/${waveId}/`, { method: 'DELETE' });
    showToast(t('Wave deleted'), 'success');
    await loadWaves();
  } catch (e) {
    showToast(e.message || t('Could not delete the wave'), 'error');
  }
}

/* ── Wiring ───────────────────────────────────────────────────────────── */

document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('wave-search')?.addEventListener('input', _renderWaves);
  document.getElementById('wave-new-btn')?.addEventListener('click', () => openWaveEditor(null));
  document.querySelector('.sub-tab[data-subtab="wave-panel"]')?.addEventListener('click', loadWaves);
});

/* The ids are server integers. */
delegateClick('[data-wave-edit]', (el) => openWaveEditor(Number(el.dataset.waveEdit)));
delegateClick('[data-wave-switch]', (el) => switchWave(Number(el.dataset.waveSwitch)));
delegateClick('[data-wave-del]', (el) => deleteWave(Number(el.dataset.waveDel)));
