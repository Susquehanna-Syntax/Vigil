/* Images, volumes and networks on the Containers page: what the live channel
   adds to the last snapshot, removing (one or several), pruning with a preview,
   and pulling. The tables are drawn by vigil-containers.js.

   Deleting a volume loses data, so the server keeps that a task, live or not:
   it asks for a code each time and waits a minute before the host may run it. */

/** Per kind: its built-in task, that task's input, and the live op ('' when a
 *  live host needs the task as well). Task names are looked up, never read. */
const CTR_REMOVE = {
  images: { task: 'Remove image', input: 'image', op: 'remove_image' },  // i18n-ignore
  volumes: { task: 'Remove volume', input: 'volume', op: '' },  // i18n-ignore
  networks: { task: 'Remove network', input: 'network', op: 'remove_network' },  // i18n-ignore
};
const CTR_PRUNE_TASKS = {
  dangling: 'Prune dangling images',  // i18n-ignore
  unused: 'Prune unused images',  // i18n-ignore
  volumes: 'Prune unused volumes',  // i18n-ignore
  networks: 'Prune unused networks',  // i18n-ignore
  build_cache: 'Prune build cache',  // i18n-ignore
};
/** How many names of a kind the prune preview spells out. */
const CTR_PRUNE_NAMES = 6;
/** The engine sends events in bursts; one read answers a whole burst. */
const CTR_RESOURCE_MS = 500;

/** What is ticked, as "kind:reference", and how many removals are still to go. */
const ctrPickedResources = new Set();
let _ctrRemoving = 0;

function _ctrOnResourceTab() { return !!CTR_REMOVE[ctrState.tab]; }

/* ── Live rows over the snapshot ─────────────────────────────────────── */

/** *body* (the snapshot, or null) with whatever the channel has read laid over
 *  it. A live list carries no volume sizes, so those last measured stay. */
function ctrWithLive(body) {
  const live = _ctrLive;
  if (!live || !live.up) return body;
  const merged = { images: null, volumes: null, networks: null, usage: null, ...body, ...live.resources };
  if (live.usage) merged.usage = live.usage;
  if (merged.volumes) {
    const sizes = new Map([...((body && body.volumes) || []), ...((live.usage && live.usage.volumes) || [])]
      .map(v => [v.name, v.size]));
    merged.volumes = merged.volumes.map(v => ({ ...v, size: v.size ?? sizes.get(v.name) ?? null }));
  }
  return merged;
}

/** *row* with its figures as numbers. A live answer comes from the host as it
 *  is, unlike a snapshot, and a figure goes into the page as markup. */
function ctrFigures(row, names) {
  const figures = names.map(name => [name, Number.isFinite(row[name]) ? row[name] : null]);
  return { ...row, ...Object.fromEntries(figures) };
}
const CTR_USAGE_FIGURES = ['images_size', 'images_reclaimable', 'containers_size', 'volumes_size', 'volumes_reclaimable',
  'build_cache_size', 'build_cache_reclaimable', 'build_cache_count'];

/** Something changed on the host: read the lists again, now if they are on
 *  screen and otherwise when somebody opens them. */
function ctrResourcesChanged(live) {
  live.resourcesFresh = false;
  if (!_ctrOnResourceTab()) return;
  live.resourceTimer ||= setTimeout(() => {
    live.resourceTimer = null;
    if (_ctrOnResourceTab()) ctrReadResources(live);
  }, CTR_RESOURCE_MS);
}

/** Read the three lists over the channel, unless what is shown is current. */
async function ctrReadResources(live) {
  if (_ctrLive !== live || !live.up || live.resourcesFresh || live.resourcesReading) return;
  live.resourcesFresh = true;
  live.resourcesReading = true;
  await Promise.all(Object.keys(CTR_REMOVE).map(async (kind) => {
    try {
      live.resources[kind] = (await live.channel.request(kind, {})).map(row => ctrFigures(row, ['size', 'shared_size']));
      if (_ctrLive === live) ctrShowDocker(ctrState.docker);
    } catch (e) {
      // The snapshot stays up, so say once that it is not live.
      if (_ctrLive !== live || !live.up || live.said.has('')) return;
      live.said.set('', e.message);
      showToast(t('Showing the last report: {message}', { message: e.message }), 'error');
    }
  }));
  live.resourcesReading = false;
  if (!live.resourcesFresh) ctrResourcesChanged(live);   // it changed while we read
}

/** Measure disk use over the channel. The engine walks every volume for it, so
 *  this only ever runs because somebody asked. */
async function _ctrMeasure(live) {
  live.measuring = true;
  _renderStorageStrip();
  try {
    const answer = ctrFigures(await live.channel.request('df', {}), CTR_USAGE_FIGURES);
    live.usage = { ...answer, volumes: (answer.volumes || []).map(v => ctrFigures(v, ['size'])), read_at: new Date().toISOString() };
  } catch (e) {
    showToast(t('Could not measure storage: {message}', { message: e.message }), 'error');
  }
  live.measuring = false;
  if (_ctrLive === live) ctrShowDocker(ctrState.docker);
}

/* ── Rows: a box to tick and a Remove button ─────────────────────────── */

function _ctrRef(kind, item) { return kind === 'images' ? item.tags[0] || item.id : item.name; }

/** Why this one cannot be removed, or ''. The engine refuses it as well. */
function _ctrKeepReason(kind, item) {
  if (kind === 'networks' && item.builtin) return t("The engine's own network cannot be removed");
  if (_ctrUsed(kind, item)) return t('In use by a container');
  return ctrState.canChange === false ? t('You may not change this host') : '';
}

function ctrResourcePick(kind, item) {
  if (_ctrKeepReason(kind, item)) return '';
  const ref = _ctrRef(kind, item);
  return `<input type="checkbox" class="ctr-pick" data-ctr-res-pick="${escAttr(`${kind}:${ref}`)}"${ctrPickedResources.has(`${kind}:${ref}`) ? ' checked' : ''} aria-label="${escAttr(t('Select {name}', { name: ref }))}">`;
}

function ctrResourceRemoveButton(kind, item) {
  if (kind === 'networks' && item.builtin) return `<span class="ctr-unused">${t('engine')}</span>`;
  const why = _ctrKeepReason(kind, item);
  return `<button class="btn btn-xs btn-outline${kind === 'volumes' ? ' ctr-danger' : ''}" type="button"
      data-ctr-res-remove="${kind}" data-ctr-value="${escAttr(_ctrRef(kind, item))}"${why ? ` disabled title="${escAttr(why)}"` : ''}>${kind === 'volumes' ? t('Remove…') : t('Remove')}</button>`;
}

/** The ticked rows that are on screen: a filter never hides what is removed. */
function _ctrPickedRefs() {
  const kind = ctrState.tab;
  if (!_ctrOnResourceTab()) return [];
  return (((ctrState.docker || {})[kind]) || [])
    .filter(item => _ctrResourceMatches(kind, item) && !_ctrKeepReason(kind, item))
    .map(item => _ctrRef(kind, item))
    .filter(ref => ctrPickedResources.has(`${kind}:${ref}`));
}

function ctrDrawResourceBulk() {
  const bar = document.getElementById('ctr-res-bulk');
  if (!bar) return;
  const picked = _ctrPickedRefs().length;
  bar.hidden = !picked && !_ctrRemoving;
  document.getElementById('ctr-res-bulk-count').textContent = _ctrRemoving
    ? t('{n} to go', { n: _ctrRemoving }) : t('{n} selected', { n: picked });
  for (const button of bar.querySelectorAll('button')) button.disabled = _ctrRemoving > 0;
}

/* ── Remove ──────────────────────────────────────────────────────────── */

/** Remove *refs* of one kind: over the channel where that is allowed, else as
 *  one task, whose dialog says what it does and asks for the code. */
async function ctrRemoveResources(kind, refs) {
  const { task, input, op } = CTR_REMOVE[kind];
  const live = _ctrLive;
  if (!op || !live || !live.up) {
    await openBuiltinTask(task, containersHostId, { [input]: refs.join(',') });
    return;
  }
  const question = refs.length === 1 ? t('Remove {name} from this host?', { name: refs[0] })
    : t('Remove {n} selected {kind} from this host?', { n: refs.length, kind: ctrKindName(kind) });
  if (!await confirmModal(question, { danger: true, confirmText: t('Remove') })) return;
  if (!await _ctrUnlock(live) || _ctrLive !== live) return;

  const waiting = [...refs];
  const failed = [];
  _ctrRemoving = refs.length;
  ctrDrawResourceBulk();
  const work = async () => {
    for (let ref = waiting.shift(); ref !== undefined; ref = waiting.shift()) {
      try {
        if (_ctrLive !== live) throw new Error(t('the live connection was lost'));
        await ctrChange(live, op, { [input]: ref });
        ctrPickedResources.delete(`${kind}:${ref}`);
      } catch (e) { failed.push(t('{name}: {error}', { name: ref, error: e.message })); }
      _ctrRemoving -= 1;
      ctrDrawResourceBulk();
    }
  };
  await Promise.all(Array.from({ length: CTR_BULK_AT_ONCE }, work));
  if (failed.length) showToast(failed.join('\n'), 'error');
  else showToast(t('Removed {n}', { n: refs.length }), 'success');
  if (_ctrLive === live) ctrResourcesChanged(live);
}

/* ── Prune ───────────────────────────────────────────────────────────── */

/** What pruning *choice* would remove, by the lists on screen. Sizes are what
 *  is known: layers shared with a kept image free nothing, and a volume counts
 *  once it has been measured. */
function ctrPrunePreview(choice) {
  const { images, volumes, networks, usage } = ctrState.docker || {};
  const part = (items, name, size) => ({ count: items.length, unmeasured: false, names: items.map(name),
    size: items.reduce((sum, item) => sum + Math.max(0, size(item)), 0) });
  const unused = (images || []).filter(i => !i.used_by.length && (choice.images === 'unused' || i.dangling));
  const loose = (volumes || []).filter(v => !v.used_by.length);
  // The engine only spares a network a container is on right now: one whose
  // containers are all stopped goes, and they need it back to start again.
  const idle = (networks || []).filter(n => !n.builtin
    && n.containers.every(c => ['exited', 'created', 'dead'].includes(c.state)));
  return {
    images: part(choice.images ? unused : [], i => i.tags[0] || i.short_id, i => i.size - (i.shared_size || 0)),
    volumes: { ...part(choice.volumes ? loose : [], v => v.name, v => v.size || 0),
      unmeasured: !!choice.volumes && loose.some(v => v.size === null || v.size === undefined) },
    networks: { ...part(choice.networks ? idle : [], n => n.name, () => 0),
      stopped: !!choice.networks && idle.some(n => n.containers.length > 0) },
    build_cache: { count: choice.build_cache && usage ? usage.build_cache_count || 0 : 0, names: [],
      size: choice.build_cache && usage ? usage.build_cache_reclaimable : 0,
      unmeasured: !!choice.build_cache && !usage },
  };
}

/** The preview as a list: one line for each kind that was chosen. */
function _ctrPreviewHtml(choice, preview) {
  const line = (label, part, note) => {
    const more = part.names.length - CTR_PRUNE_NAMES;
    const names = part.names.slice(0, CTR_PRUNE_NAMES).join(', ') + (more > 0 ? ` ${t('and {n} more', { n: more })}` : '');
    return `<li><span class="ctr-prune-kind">${escHtml(label)}</span>
      <span class="ctr-prune-size">${escHtml(String(part.count))}${part.size ? ` · ${escHtml(_bytes(part.size))}` : ''}</span>
      ${names ? `<span class="ctr-prune-names">${escHtml(names)}</span>` : ''}${note ? `<span class="ctr-prune-names">${escHtml(note)}</span>` : ''}</li>`;
  };
  const lines = [
    choice.images && line(t('Images'), preview.images, ''),
    choice.volumes && line(t('Volumes'), preview.volumes, preview.volumes.unmeasured ? t('Some sizes are not measured yet') : ''),
    choice.networks && line(t('Networks'), preview.networks, preview.networks.stopped ? t('A stopped container cannot start again without its network') : ''),
    choice.build_cache && line(t('Build cache'), preview.build_cache, preview.build_cache.unmeasured ? t('Not measured yet') : ''),
  ].filter(Boolean);
  if (!lines.length) return `<p class="ctr-prune-total">${escHtml(t('Choose what to remove.'))}</p>`;
  const total = Object.values(preview).reduce((sum, part) => sum + part.size, 0);
  return `<ul class="ctr-prune-list">${lines.join('')}</ul>
    <p class="ctr-prune-total">${escHtml(t('Frees about {size}', { size: _bytes(total) }))}</p>`;
}

/** @param {{images?: string, volumes?: boolean, networks?: boolean, build_cache?: boolean}} first what to tick to begin with */
function openPruneDialog(first) {
  const m = mountModal('ctr-prune', { wide: true });
  const box = (id, on, label) => `<label class="ctr-prune-choice"><input type="checkbox" id="${id}"${on ? ' checked' : ''}> ${escHtml(label)}</label>`;
  m.setBody(`<div class="modal-title"><span>${escHtml(t('Prune this host'))}</span>
      <button class="modal-close" type="button" data-prune-close aria-label="${escAttr(t('Close'))}">×</button></div>
    <div class="ctr-prune-choices">
      <div class="form-group"><label class="form-label" for="ctr-prune-images">${escHtml(t('Images'))}</label>
        <select class="form-control" id="ctr-prune-images">
          <option value="">${escHtml(t('Keep them all'))}</option>
          <option value="dangling"${first.images === 'dangling' ? ' selected' : ''}>${escHtml(t('Remove untagged ones'))}</option>
          <option value="unused"${first.images === 'unused' ? ' selected' : ''}>${escHtml(t('Remove all that no container uses'))}</option>
        </select></div>
      ${box('ctr-prune-volumes', first.volumes, t('Volumes no container uses, with everything in them'))}
      ${box('ctr-prune-networks', first.networks, t('Networks no running container is on'))}
      ${box('ctr-prune-cache', first.build_cache, t('Build cache no build is using'))}
    </div>
    <div id="ctr-prune-preview" aria-live="polite"></div>
    <div class="confirm-actions"><button class="btn btn-outline btn-sm" type="button" data-prune-close>${escHtml(t('Cancel'))}</button>
      <button class="btn btn-rose btn-sm" type="button" id="ctr-prune-ok">${escHtml(t('Prune'))}</button></div>`);
  const field = (id) => /** @type {any} */ (m.modal.querySelector(`#${id}`));
  const chosen = () => ({ images: field('ctr-prune-images').value, volumes: field('ctr-prune-volumes').checked,
    networks: field('ctr-prune-networks').checked, build_cache: field('ctr-prune-cache').checked });
  const draw = () => {
    const choice = chosen();
    const preview = ctrPrunePreview(choice);
    field('ctr-prune-preview').innerHTML = _ctrPreviewHtml(choice, preview);
    // An unmeasured cache may hold something, so it can still be pruned.
    field('ctr-prune-ok').disabled = !Object.values(preview).some(part => part.count || part.unmeasured);
  };
  for (const id of ['ctr-prune-images', 'ctr-prune-volumes', 'ctr-prune-networks', 'ctr-prune-cache']) field(id).onchange = draw;
  for (const button of m.modal.querySelectorAll('[data-prune-close]')) /** @type {HTMLElement} */ (button).onclick = m.close;
  field('ctr-prune-ok').onclick = () => { const choice = chosen(); m.close(); ctrPrune(choice); };
  draw();
  m.open();
}

/** Prune what was chosen. Without a channel that is one task; with one, all but
 *  the volumes goes through it and the volumes' task opens last. */
async function ctrPrune(choice) {
  const kinds = [choice.images, choice.volumes && 'volumes', choice.networks && 'networks',
    choice.build_cache && 'build_cache'].filter(Boolean);
  const live = _ctrLive;
  if (!live || !live.up) {
    if (kinds.length === 1) await openBuiltinTask(CTR_PRUNE_TASKS[kinds[0]], containersHostId, {});
    else {
      await openBuiltinTask('Prune selected Docker resources', containersHostId,  // i18n-ignore: a task's name
        { image: choice.images || 'none', volumes: !!choice.volumes, networks: !!choice.networks, build_cache: !!choice.build_cache });
    }
    return;
  }
  const now = kinds.filter(kind => kind !== 'volumes');
  if (now.length) {
    if (!await _ctrUnlock(live) || _ctrLive !== live) return;
    let removed = 0;
    let freed = 0;
    const failed = [];
    for (const kind of now) {
      const args = kind === 'dangling' ? { kind: 'images' } : kind === 'unused' ? { kind: 'images', all: true } : { kind };
      try {
        const answer = await ctrChange(live, 'prune', args);
        removed += answer.removed || 0;
        freed += answer.space_reclaimed || 0;
      } catch (e) { failed.push(e.message); }
    }
    if (failed.length) showToast(failed.join('\n'), 'error');
    if (failed.length < now.length) showToast(t('Removed {n}, freed {size}', { n: removed, size: _bytes(freed) }), 'success');
    // Those figures were taken before this.
    if (_ctrLive === live) { live.usage = null; ctrResourcesChanged(live); }
  }
  if (choice.volumes) await openBuiltinTask(CTR_PRUNE_TASKS.volumes, containersHostId, {});
}

/* ── Pull ────────────────────────────────────────────────────────────── */

async function ctrPullImage() {
  const image = ((await promptModal(t('Image to pull'), { placeholder: 'nginx:latest', confirmText: t('Pull') })) || '').trim();  // i18n-ignore: an example
  if (!image) return;
  const live = _ctrLive;
  if (!live || !live.up) {
    await openBuiltinTask('Pull container image', containersHostId, { image });  // i18n-ignore: a task's name
    return;
  }
  if (!await _ctrUnlock(live) || _ctrLive !== live) return;
  showToast(t('Pulling {image}…', { image }), 'info');
  try {
    await ctrChange(live, 'pull', { image });
    showToast(t('Pulled {image}', { image }), 'success');
    if (_ctrLive === live) ctrResourcesChanged(live);
  } catch (e) { showToast(t('{name}: {error}', { name: image, error: e.message }), 'error'); }
}

/* ── Clicks ──────────────────────────────────────────────────────────── */

delegateClick('[data-ctr-res-remove]', (el) => ctrRemoveResources(el.dataset.ctrResRemove, [el.dataset.ctrValue]));
delegateClick('[data-ctr-res-pick]', (el) => {
  const box = /** @type {HTMLInputElement} */ (el);
  if (box.checked) ctrPickedResources.add(box.dataset.ctrResPick);
  else ctrPickedResources.delete(box.dataset.ctrResPick);
  ctrDrawResourceBulk();
});
delegateClick('#ctr-res-bulk-remove', () => {
  const refs = _ctrPickedRefs();
  if (refs.length) ctrRemoveResources(ctrState.tab, refs);
});
delegateClick('#ctr-res-bulk-clear', () => { ctrPickedResources.clear(); _renderCtrPanel(); });
delegateClick('[data-ctr-pull]', () => { if (containersHostId) ctrPullImage(); });
delegateClick('[data-ctr-prune]', () => {
  if (!containersHostId) return;
  openPruneDialog(ctrState.tab === 'volumes' ? { volumes: true } : ctrState.tab === 'networks' ? { networks: true } : { images: 'dangling' });
});
delegateClick('[data-ctr-measure]', () => {
  if (_ctrLive && _ctrLive.up) _ctrMeasure(_ctrLive);
  else openBuiltinTask('Measure container storage', containersHostId, {});  // i18n-ignore: a task's name
});
