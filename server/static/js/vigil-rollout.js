// @ts-check
// vigil-rollout.js
// Owns: staged rollout UI on the Tasks page (Rollouts tab) — the wave
//   progression view, start/halt/resume actions, and the TOTP confirmations.
// Depends on: vigil-utils.js (apiJson, showToast, navigateTo, el)
// API: /api/v1/rollouts/ (GET list, POST start),
//      /api/v1/rollouts/<id>/ (GET), <id>/halt/, <id>/resume/,
//      <id>/skip-validation/ (POST, TOTP), /api/v1/rollouts/batch/<batch>/halt/
//      (POST, TOTP), /api/v1/wave-groups/ (GET).
// The server's beat task (tasks.advance_rollouts, every 5 min) advances the
// state machine; this page only reads and sends operator actions.
// The look lives in .rlt-* classes in static/css/vigil/12-playbooks-apps-stacks.css.

const WAVE_STATUS_COLOR = {
  passed: 'var(--mint)',
  running: 'var(--sky)',
  validating: 'var(--sky)',
  halted: 'var(--rose)',
  pending: 'var(--text-3)',
};

const ROLLOUT_STATE_COLOR = {
  pending: 'var(--text-3)',
  running: 'var(--sky)',
  validating: 'var(--sky)',
  halted: 'var(--rose)',
  completed: 'var(--mint)',
  cancelled: 'var(--text-3)',
};

const _rolloutState = {
  items: [],
  pollTimer: null,
};

const RLT_ACTIVE = ['pending', 'running', 'validating'];

function _waveDot(status) {
  const color = WAVE_STATUS_COLOR[status] || 'var(--text-3)';
  return `<span class="rlt-wave-dot" data-css="background:${color};box-shadow:0 0 6px ${status === 'pending' ? 'none' : color};"></span>`;
}

function _fmtTs(ts) {
  if (!ts) return '—';
  return new Date(ts).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

/* The wave rows: six cells always, so the columns line up with the next card.
   An empty slot renders an empty <span>; `''` collapsed to nothing and
   everything after the gap shifted. */
function _waveProgress(r) {
  return (r.waves || []).map(wave => {
    const color = WAVE_STATUS_COLOR[wave.status] || 'var(--text-3)';
    const count = wave.tasks_total
      ? t('{done}/{total} reported', { done: wave.tasks_done + wave.tasks_failed, total: wave.tasks_total })
      : (wave.hosts ? t('queued') : t('no hosts'));
    const validation = wave.validation_hours
      ? ' · ' + t('validation {hours}h', { hours: wave.validation_hours }) : '';
    // A wave that dispatched anything is worth opening: the counts say how many
    // failed, never which machines or why.
    const openable = wave.tasks_total > 0;
    const failed = wave.tasks_failed
      ? `<span class="chip rlt-chip-failed">${escHtml(t('{n} failed', { n: wave.tasks_failed }))}</span>`
      : '<span></span>';
    return `<div class="rlt-wave">
      ${_waveDot(wave.status)}
      <span class="rlt-wave-name" data-css="color:${color};">${escHtml(wave.name)}</span>
      <span class="rlt-wave-count">${escHtml(tn('{n} host', '{n} hosts', wave.hosts))} · ${escHtml(count)}${escHtml(validation)}</span>
      <span class="rlt-wave-failed">${failed}</span>
      <span class="rlt-wave-tags">${(wave.tags || []).map(escHtml).join(', ')}</span>
      <span class="rlt-wave-act">${openable ? `<button class="btn btn-sky btn-xs" data-wave-hosts data-rollout="${escAttr(r.id)}" data-wave="${escAttr(wave.id)}">${escHtml(t('Machines'))}</button>` : '<span></span>'}</span>
    </div>`;
  }).join('');
}

/* Every machine in one wave, and for a failure the output that explains it.
   Without this, acting on a halted rollout meant matching hosts up by hand in
   the run history. */
async function openWaveHosts(rolloutId, waveId) {
  const rollout = (_rolloutState.items || []).find(r => String(r.id) === String(rolloutId));
  const wave = ((rollout || {}).waves || []).find(w => String(w.id) === String(waveId));
  const waveName = wave ? wave.name : t('Wave');
  const m = mountModal('wave-hosts', { xwide: true });
  m.setBody(`<div class="modal-title"><span>${escHtml(t('Wave:'))} ${escHtml(waveName)}</span>
      <button class="modal-close" id="wh-x" aria-label="${escAttr(t('Close'))}">
        <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button></div>
    <div id="wh-body">${loadingHtml()}</div>`);
  /** @type {HTMLElement} */ (m.modal.querySelector('#wh-x')).onclick = m.close;
  m.open();

  let data;
  try {
    data = await apiJson(`/api/v1/rollouts/${rolloutId}/waves/${waveId}/hosts/`);
  } catch (e) {
    showLoadFailure(document.getElementById('wh-body'), t('this wave\'s hosts'), e,
      () => openWaveHosts(rolloutId, waveId));
    return;
  }

  const rows = (data.hosts || []).map((h) => {
    const stateColor = h.failed ? 'var(--rose)'
      : (h.state === 'completed' ? 'var(--mint)' : 'var(--text-3)');
    const output = (h.output || '').trim();
    return `<tr>
      <td><strong>${escHtml(h.hostname)}</strong>
        <div class="muted-note">${escHtml(h.ip_address || '')}</div></td>
      <td class="rlt-host-state" data-css="color:${stateColor};">${escHtml(h.state)}</td>
      <td>${h.completed_at ? escHtml(new Date(h.completed_at).toLocaleString()) : '—' /* i18n-ignore */}</td>
      <td>${output
        ? `<pre class="rlt-host-output">${escHtml(output)}</pre>`
        : `<span class="muted-note">${escHtml(t('no output'))}</span>`}</td>
    </tr>`;
  }).join('');

  document.getElementById('wh-body').innerHTML = `
    <div class="muted-note rlt-summary-below">
      ${escHtml(tn('{n} machine', '{n} machines', data.total))} ·
      <span class="rlt-failed-count" data-css="color:${data.failed ? 'var(--rose)' : 'var(--mint)'};">${escHtml(t('{n} failed', { n: data.failed }))}</span>
    </div>
    <div class="rlt-hosts-scroll">
      <table class="vuln-table">
        <thead><tr><th>${escHtml(t('Machine'))}</th><th>${escHtml(t('State'))}</th><th>${escHtml(t('Finished'))}</th><th>${escHtml(t('Output'))}</th></tr></thead>
        <tbody>${rows || `<tr><td colspan="4" class="muted-note">${escHtml(t('Nothing dispatched in this wave.'))}</td></tr>`}</tbody>
      </table>
    </div>`;
}

function _rolloutCard(r) {
  const color = ROLLOUT_STATE_COLOR[r.state] || 'var(--text-3)';
  const active = r.state === 'running' || r.state === 'validating';
  /** @type {CardAction[]} */
  const actions = [{ attrs: `data-rlt-open="${escAttr(r.id)}"`, label: t('Details'), menu: true }];
  if (r.playbook || r.definition) actions.push({ attrs: `data-rlt-again="${escAttr(r.id)}"`, label: t('Start it again'), menu: true });
  if (active) actions.unshift({ attrs: `data-rlt="${escAttr(r.id)}" data-rlt-act="halt"`, label: t('Halt now') });
  else if (r.state === 'halted') actions.unshift({ attrs: `data-rlt="${escAttr(r.id)}" data-rlt-act="resume"`, label: t('Resume'), kind: 'btn-mint' });
  const reason = r.halted_reason
    ? `<div class="rlt-halted">
        <strong>${escHtml(t('Halted:'))}</strong> ${escHtml(r.halted_reason)}
        ${r.halted_by_name ? `<span class="rlt-halted-by">${escHtml(t('by {name}', { name: r.halted_by_name }))}</span>` : ''}
       </div>`
    : '';
  return `<div class="def-card rlt-card">
    <div class="rlt-body">
      <div class="rlt-head">
        <button class="name-link" type="button" data-rlt-open="${escAttr(r.id)}">${escHtml(rolloutName(r))}</button>${r.action_kind === 'playbook' ? ` <span class="chip">${escHtml(t('playbook'))}</span>` : ''}
        <span class="rlt-state" data-css="color:${color};">${escHtml(r.state)}</span>
        ${r.current_wave_name ? `<span class="rlt-wave-count">${escHtml(t('wave:'))} ${escHtml(r.current_wave_name)}</span>` : ''}
        <span class="rlt-head-meta">${escHtml(r.created_by_name || '')} · ${escHtml(t('started'))} ${_fmtTs(r.started_at)}</span>
      </div>
      ${reason}
      <div class="rlt-waves">${_waveProgress(r)}</div>
      <div class="rlt-gate">
        <span class="rlt-gate-text">
          ${escHtml(t('gate: halt above {pct}% · min {min} results', { pct: r.failure_threshold_pct, min: r.min_results_before_halt }))}
          ${r.resumed_by_name ? ` · ${escHtml(t('resumed by {name}', { name: r.resumed_by_name }))}` : ''}
        </span>
        ${moreActions(rolloutName(r), actions)}
      </div>
    </div>
  </div>`;
}

/** @param {any} r @returns {string} what is being rolled out */
function rolloutName(r) { return r.target_name || r.definition_name || r.playbook_name || t('(deleted)'); }

async function refreshRollouts() {
  const box = document.getElementById('rollout-list');
  if (!box) return;
  try {
    const items = await apiJson('/api/v1/rollouts/');
    _rolloutState.items = items;
    _renderRollouts();
  } catch (e) {
    showLoadFailure(box, 'rollouts', e, () => refreshRollouts());
  }
  _scheduleRolloutPolling();
}

// Search filters what is already loaded rather than refetching — the list is
// small and a round-trip per keystroke would fight the 5s poll.
function _filterRollouts() {
  const q = (/** @type {HTMLInputElement} */ (document.getElementById('rollout-search'))?.value || '').trim().toLowerCase();
  if (!q) return _rolloutState.items;
  return _rolloutState.items.filter(r =>
    (r.target_name || r.definition_name || r.playbook_name || '').toLowerCase().includes(q) ||
    (r.state || '').toLowerCase().includes(q) ||
    (r.current_wave_name || '').toLowerCase().includes(q) ||
    (r.waves || []).some(w => (w.name || '').toLowerCase().includes(q) ||
                              (w.tags || []).some(t => (t || '').toLowerCase().includes(q))));
}

// Rollouts started together share a batch id, so they are one entry in the
// list — a card with a lane per group, `1 2 | 1 2 | 1 2 3`. Members are taken
// from the unfiltered list: a search that matches one lane shows the whole
// batch, because one lane alone would hide what that group ran beside.
function _groupRollouts(items) {
  const members = new Map();
  for (const r of _rolloutState.items) {
    if (!r.batch) continue;
    if (!members.has(r.batch)) members.set(r.batch, []);
    members.get(r.batch).push(r);
  }
  const entries = new Map();
  for (const r of items) {
    if (!r.batch) { entries.set(r.id, [r]); continue; }
    if (!entries.has(r.batch)) entries.set(r.batch, members.get(r.batch));
  }
  return [...entries.values()];
}

// One card, a column per group. The card itself is not openable — a batch has
// N rollouts to open, so each lane head carries its own data-rlt-open.
function _batchCard(rs) {
  const batch = rs[0].batch;
  const anyActive = rs.some(r => RLT_ACTIVE.includes(r.state));
  const overall = anyActive
    ? (rs.find(r => r.state === 'running' || r.state === 'validating') || rs[0]).state
    : (rs.some(r => r.state === 'halted') ? 'halted'
      : (rs.every(r => r.state === 'completed') ? 'completed' : rs[0].state));
  // Same skeleton as _rolloutCard (def-card > rlt-body > head, then content):
  // def-card is a flex row, so anything outside rlt-body sits beside it.
  return `<div class="def-card rlt-card rlt-batch">
    <div class="rlt-body">
      <div class="rlt-head">
        <strong>${escHtml(rs[0].target_name || rs[0].definition_name || rs[0].playbook_name || '(deleted)')}</strong>${rs[0].action_kind === 'playbook' ? ` <span class="chip">${escHtml(t('playbook'))}</span>` : ''}
        <span class="chip chip-muted">${escHtml(tn('parallel · {n} group', 'parallel · {n} groups', rs.length))}</span>
        <span class="rlt-state" data-css="color:${ROLLOUT_STATE_COLOR[overall] || 'var(--text-3)'};">${escHtml(overall)}</span>
        <span class="rlt-head-meta">${escHtml(rs[0].created_by_name || '')} · ${escHtml(t('started'))} ${_fmtTs(rs[0].started_at)}</span>
        ${anyActive ? `<button class="btn btn-ghost btn-xs" data-rlt-batch="${escAttr(batch)}" data-rlt-act="halt-batch" title="${escAttr(t('Stop every group now'))}">${escHtml(t('Halt all'))}</button>` : ''}
      </div>
      <div class="rlt-lanes">${rs.map(_batchLane).join('')}</div>
    </div>
  </div>`;
}

function _batchLane(r) {
  const actions = r.state === 'halted'
    ? `<button class="btn btn-ghost btn-xs" data-rlt="${escAttr(r.id)}" data-rlt-act="resume" title="${escAttr(t('Clear the halt and continue from this wave'))}">${escHtml(t('Resume'))}</button>`
    : (RLT_ACTIVE.includes(r.state)
      ? `<button class="btn btn-ghost btn-xs" data-rlt="${escAttr(r.id)}" data-rlt-act="halt" title="${escAttr(t('Stop this group now'))}">${escHtml(t('Halt'))}</button>`
      : '');
  return `<div class="rlt-lane">
    <div class="rlt-lane-head">
      <button class="name-link" type="button" data-rlt-open="${escAttr(r.id)}">${escHtml(r.wave_group_tag || t('Ungrouped'))}</button>
      <span class="rlt-state" data-css="color:${ROLLOUT_STATE_COLOR[r.state] || 'var(--text-3)'};">${escHtml(r.state)}</span>
      ${r.current_wave_name ? `<span class="rlt-wave-count">${escHtml(r.current_wave_name)}</span>` : ''}
      ${actions}
    </div>
    <div class="rlt-lane-body">${_waveProgress(r)}</div>
  </div>`;
}

function _renderRollouts() {
  const box = document.getElementById('rollout-list');
  if (!box) return;
  const items = _filterRollouts();
  if (!items.length) {
    box.innerHTML = `<div class="empty-state rlt-empty-compact">
      <div class="empty-state-title">${_rolloutState.items.length ? escHtml(t('No rollouts match that search')) : escHtml(t('No rollouts yet'))}</div>
      <div class="rlt-empty-note">${_rolloutState.items.length ? escHtml(t('Clear the search to see them all.')) : escHtml(t('Start one from a task definition — it fans out wave by wave and halts itself on failure.'))}</div>
    </div>`;
  } else {
    box.innerHTML = _groupRollouts(items)
      .map(group => (group.length > 1 ? _batchCard(group) : _rolloutCard(group[0])))
      .join('');
  }
  _bindWaveHostButtons(box);
}

/* Delegated so it survives every re-render of the list, which happens on a
   5-second poll while the tab is visible. */
function _bindWaveHostButtons(/** @type {HTMLElement} */ box) {
  if (box.dataset.waveHostsBound) return;
  box.dataset.waveHostsBound = '1';
  box.addEventListener('click', (ev) => {
    const btn = /** @type {HTMLButtonElement|null} */ (/** @type {HTMLElement} */ (ev.target).closest('[data-wave-hosts]'));
    if (!btn || !box.contains(btn)) return;
    ev.stopPropagation();
    openWaveHosts(btn.dataset.rollout, btn.dataset.wave);
  });
}

function _rolloutsTabVisible() {
  // Rollouts moved from the Tasks page into Deployments (Playbooks / Automation
  // / Rollouts / History) — this is a sub-tab now, not a tab.
  const tab = document.querySelector('.sub-tab[data-subtab="rollout-panel"]');
  return !!(tab && tab.classList.contains('active'));
}

function _anyRolloutActive() {
  return _rolloutState.items.some(r => r.state === 'running' || r.state === 'validating');
}

function _scheduleRolloutPolling() {
  // Poll while the tab is visible and a rollout is moving; the server advances
  // waves on its own 5-minute beat, so this only refreshes the read-out.
  if (_rolloutState.pollTimer) { clearPollingInterval(_rolloutState.pollTimer); _rolloutState.pollTimer = null; }
  if (_rolloutsTabVisible() && _anyRolloutActive()) {
    _rolloutState.pollTimer = pollingInterval(refreshRollouts, 5000);
  }
}

/* ── Starting one ────────────────────────────────────────────────────── */

/** @param {any} [from] a rollout to start again @returns {any} */
function rolloutValues(from) {
  return { kind: from?.playbook ? 'playbook' : 'task', id: from?.playbook || from?.definition || '', name: from?.target_name || '',
    declared: [], inputs: {}, inputsWrong: '', which: from?.wave_group_tag ? 'groups' : 'every', groups: from?.wave_group_tag ? [from.wave_group_tag] : [],
    threshold: from?.failure_threshold_pct ?? 10, min: from?.min_results_before_halt ?? 3 };
}

/** What the server is sent. It wants a playbook or a task, never both; and one group as an
 *  ordinary rollout, several as a parallel batch. @param {any} v @returns {any} */
function rolloutBody(v) {
  const picked = v.which === 'groups' ? v.groups : [];
  return {
    ...(v.kind === 'playbook' ? { playbook_id: v.id } : { definition_id: v.id }),
    failure_threshold_pct: Number(v.threshold), min_results_before_halt: Number(v.min),
    ...(v.declared.length ? { inputs: v.inputs } : {}),
    ...(picked.length === 1 ? { wave_group_tag: picked[0] } : picked.length > 1 ? { wave_group_tags: picked } : {}),
  };
}

/** The waves a choice walks, in order, each once. @param {any} v @param {any[]} waves @returns {any[]} */
function rolloutWaves(v, waves) {
  return waves.filter((w) => w.enabled && (v.which === 'every' || (w.group_tags || []).some((/** @type {string} */ g) => v.groups.includes(g))));
}

/** @param {any} v @param {any[]} waves @returns {string} */
function _rolloutWavesHtml(v, waves) {
  const walked = rolloutWaves(v, waves);
  const list = walked.map((w) => `<li><b>${escHtml(`${w.order}. ${w.name}`)}</b><div class="cell-sub">${escHtml([
    tn('{n} machine', '{n} machines', w.exclusive_host_count), w.validation_hours ? tn('then waits {n} hour', 'then waits {n} hours', w.validation_hours) : ''].filter(Boolean).join(', '))}</div></li>`).join('');
  return `${choiceTiles('which', v.which, [{ value: 'every', title: t('Every wave'), text: t('All waves that are on, in their order.') },
    { value: 'groups', title: t('Wave groups'), text: t('One group, or several side by side.') }])}
    ${v.which === 'groups' ? `<button class="form-control pick-control" type="button" data-rollout-groups>${escHtml(v.groups.join(', ') || t('Choose wave groups'))}</button>` : ''}
    ${v.which === 'groups' && v.groups.length > 1 ? `<p class="field-help">${escHtml(t('The groups run side by side. A machine in more than one of them goes with the first one you chose.'))}</p>` : ''}
    ${list ? `<ol class="plain-list">${list}</ol>` : `<p class="page-note">${escHtml(v.which === 'groups' ? t('Choose a group to see its waves.') : t('There are no waves yet. Make one in Deployments, under Waves.'))}</p>`}`;
}

/** @param {any} v @param {any[]} waves @returns {string} */
function rolloutSentence(v, waves) {
  const walked = rolloutWaves(v, waves);
  return t('{name} runs on {machines} now. Each later wave waits for the one before it. It stops when more than {pct}% of a wave fails.', {
    name: v.name, pct: v.threshold, machines: walked[0] ? t('{count} of the wave {wave}', { wave: walked[0].name, count: tn('{n} machine', '{n} machines', walked[0].exclusive_host_count) }) : t('nothing') });
}

/** @param {any[]} waves @param {any[]} groups @returns {any[]} */
function _rolloutSteps(waves, groups) {
  const number = (/** @type {any} */ value, /** @type {number} */ min, /** @type {number} */ max) => /^\d+$/.test(String(value)) && Number(value) >= min && Number(value) <= max;
  return [
    { name: t('What'), html: (v) => `<p class="steps-lead">${escHtml(t('A rollout puts one task or playbook on your machines a wave at a time, so that a problem shows itself on a few of them first.'))}</p>
        <button class="form-control pick-control" type="button" data-rollout-pick>${escHtml(v.name || t('Choose a task or playbook'))}</button>
        <div class="inputs-form" data-rollout-inputs ${v.declared.length ? '' : 'hidden'}></div>`,
      ready: (root, v, redraw) => {
        /** @type {HTMLElement} */ (root.querySelector('[data-rollout-pick]')).onclick = () => openPicker({ type: 'rollout_target', title: t('Choose a task or playbook'), allowAdd: false,
          onSelect: async (item) => {
            const [kind, id] = String(item.key).split(':');
            Object.assign(v, { kind, id, name: item.name, declared: [], inputs: {}, inputsWrong: '' });
            // Without its form the rollout can still be started; the server says what is missing.
            try { v.declared = await declaredInputs(kind, id); } catch (e) { showToast(e.message, 'error'); }
            redraw();
          } });
        if (v.declared.length) inputsInStep(/** @type {HTMLElement} */ (root.querySelector('[data-rollout-inputs]')), v.declared, v);
      },
      check: (v) => (v.id ? v.inputsWrong : t('Choose a task or playbook.')) },
    { name: t('Waves'), html: (v) => _rolloutWavesHtml(v, waves),
      ready: (root, v, redraw) => {
        root.querySelectorAll('[name=which]').forEach((el) => { /** @type {HTMLElement} */ (el).onchange = redraw; });
        const pick = /** @type {HTMLElement|null} */ (root.querySelector('[data-rollout-groups]'));
        if (pick) pick.onclick = () => chooseWaveGroups(groups, v.groups, (tags) => { v.groups = tags; redraw(); }, false);
      },
      check: (v) => (v.which === 'groups' && !v.groups.length ? t('Choose at least one group.') : rolloutWaves(v, waves).length ? '' : t('There is no wave to run it on.')) },
    { name: t('When to stop'), html: (v) => `<div class="steps-pair">
        ${stepField(t('Stop when more than this % fails'), `<input class="form-control" type="number" name="threshold" min="0" max="100" value="${escAttr(v.threshold)}">`, t('Of one wave’s machines. 0 stops at the first failure.'))}
        ${stepField(t('After at least this many results'), `<input class="form-control" type="number" name="min" min="1" value="${escAttr(v.min)}">`, t('Without this, one failure in a wave of one machine would be 100%.'))}</div>
        <p class="page-note">${escHtml(rolloutSentence(v, waves))}</p>`,
      check: (v) => (!number(v.threshold, 0, 100) ? t('The percentage is between 0 and 100.') : number(v.min, 1, 100000) ? '' : t('Wait for at least 1 result.')) },
  ];
}

/** @param {any} [from] a rollout to start again */
async function openRolloutStart(from) {
  const v = rolloutValues(from);
  let waves, groups;
  try {
    [waves, groups, v.declared] = await Promise.all([apiJson('/api/v1/waves/'), apiJson('/api/v1/wave-groups/'), v.id ? declaredInputs(v.kind, v.id) : []]);
  } catch (e) { showToast(e.message, 'error'); return; }
  // A group with no wave that is on cannot start anything.
  openSteps('rollout-steps', { title: t('New rollout'), steps: _rolloutSteps(waves, groups.groups.filter((/** @type {any} */ g) => g.enabled_waves > 0)), values: v, finish: t('Start rollout'), save: startRollout });
}

/** @param {any} v @returns {Promise<boolean>} */
async function startRollout(v) {
  const totp = await totpPrompt(t('Wave 1 starts as soon as you confirm.'), { title: t('Start rollout'), confirmText: t('Start rollout') });
  if (!totp) return false;
  const r = await apiJson('/api/v1/rollouts/', { method: 'POST', body: JSON.stringify({ ...rolloutBody(v), totp }) });
  showToast(r.batch ? t('Started {n} rollouts in parallel', { n: r.rollouts.length }) : t('Rollout started'), 'success');
  refreshRollouts();
  return true;
}

/* ── Halt / resume (confirmed with TOTP) ─────────────────────────────── */

async function promptRolloutAction(/** @type {HTMLElement|null} */ btn, /** @type {string} */ kind) {
  const rolloutId = btn ? btn.dataset.rlt : null;
  const batch = btn ? btn.dataset.rltBatch : null;
  const card = btn ? btn.closest('.rlt-batch') : null;
  const lane = btn ? btn.closest('.rlt-lane') : null;
  const r = _rolloutState.items.find(x => x.id === rolloutId);
  // Inside a lane the group's own name reads better than the shared target.
  const name = lane && lane.querySelector('.name-link')
    ? lane.querySelector('.name-link').textContent
    : (r ? (r.target_name || r.definition_name || r.playbook_name) : t('the rollout'));
  const lanes = card ? card.querySelectorAll('.rlt-lane').length : 0;
  const batchName = (card && card.querySelector('strong')?.textContent) || t('the rollout');
  const title = kind === 'halt' ? t('Halt rollout')
    : kind === 'resume' ? t('Resume rollout')
    : kind === 'halt-batch' ? t('Halt every group')
    : t('Skip the validation window');
  const message = kind === 'halt'
    ? t('Stop {name} now? The current wave keeps running; nothing new is dispatched.', { name })
    : kind === 'resume'
      ? t('Restart {name} at its current wave? Failed tasks on the wave are re-queued and the gate re-evaluates.', { name })
      : kind === 'halt-batch'
        ? t('Stop all {lanes} groups of {batch} now? Every group keeps its current wave; nothing new is dispatched.', { lanes, batch: batchName })
        : t("End this wave's validation window for {name} and move to the next wave now? The window exists so a slow failure has time to show up, so only do this if you have checked the wave yourself. The failure gate still applies.", { name });
  const totp = await totpPrompt(message, { title, confirmText: title });
  if (!totp) return;
  try {
    let note;
    if (kind === 'halt-batch') {
      // One request, one code: TOTP codes are single-use, so halting a batch
      // group by group would need a fresh code per group.
      const res = await apiJson(`/api/v1/rollouts/batch/${encodeURIComponent(batch)}/halt/`, {
        method: 'POST',
        body: JSON.stringify({ totp }),
      });
      note = t('Halted {n} rollouts', { n: res.halted });
    } else {
      await apiJson(`/api/v1/rollouts/${rolloutId}/${kind}/`, {
        method: 'POST',
        body: JSON.stringify({ totp }),
      });
      note = kind === 'halt' ? t('Rollout halted')
        : kind === 'resume' ? t('Rollout resumed')
        : t('Validation window skipped — moving to the next wave');
    }
    closeRolloutDetail();
    showToast(note, 'success');
    refreshRollouts();
  } catch (e) {
    const msg = e.message || t('Request failed');
    if (/TOTP|two-factor/i.test(msg)) {
      showToast(t('TOTP code rejected — check your authenticator'), 'error');
    } else if (/admin|permission/i.test(msg)) {
      showToast(t('Halting a rollout requires an admin account'), 'error');
    } else {
      showToast(t('Action failed: {msg}', { msg }), 'error');
    }
  }
}

/* ── Wiring ──────────────────────────────────────────────────────────── */

// Refresh when the Rollouts sub-tab opens, and on navigation to Deployments.
// Both live on the playbooks page now — the sidebar entry is labelled
// "Deployments" but its data-page is still `playbooks`.
document.getElementById('rollout-search')?.addEventListener('input', _renderRollouts);

document.querySelectorAll('.sub-tab[data-subtab]').forEach((/** @type {HTMLElement} */ tab) => {
  tab.addEventListener('click', () => {
    if (tab.dataset.subtab === 'rollout-panel') refreshRollouts();
  });
});
const _origNavigateForRollouts = navigateTo;
window.navigateTo = function (pageName) {
  _origNavigateForRollouts(pageName);
  if (pageName === 'playbooks' && _rolloutsTabVisible()) refreshRollouts();
};
document.addEventListener('DOMContentLoaded', () => {
  if (_rolloutsTabVisible()) refreshRollouts();
});


/* ── Detail ───────────────────────────────────────────────────────────── */

function _detailRow(label, value) {
  if (value === null || value === undefined || value === '') return '';
  return `<div class="rlt-detail-row">
    <span class="rlt-detail-label">${escHtml(label)}</span>
    <span class="rlt-detail-value">${escHtml(String(value))}</span>
  </div>`;
}

async function openRolloutDetail(rolloutId) {
  const r = _rolloutState.items.find(x => String(x.id) === String(rolloutId));
  if (!r) return;
  const modal = document.getElementById('rollout-detail-modal');
  if (!modal) return;

  document.getElementById('rollout-detail-title').textContent =
    r.target_name || r.definition_name || r.playbook_name || t('Rollout');

  const gate = t('halts above {pct}% failures, once at least {n} have reported', {
    pct: r.failure_threshold_pct,
    n: tn('{n} host', '{n} hosts', r.min_results_before_halt),
  });

  document.getElementById('rollout-detail-body').innerHTML = `
    ${r.halted_reason ? `<div class="rlt-detail-halted">
        <strong>${escHtml(t('Halted:'))}</strong> ${escHtml(r.halted_reason)}</div>` : ''}
    <div class="rlt-detail-waves">${_waveProgress(r)}</div>
    ${_detailRow(t('What is rolling out'), (r.target_name || '') + ` ${r.action_kind === 'playbook' ? t('(playbook)') : t('(task)')}`)}
    ${_detailRow(t('State'), r.state)}
    ${r.batch && r.wave_group_tag ? _detailRow(t('Wave group'), r.wave_group_tag) : ''}
    ${_detailRow(t('Current wave'), r.current_wave_name)}
    ${_detailRow(t('Failure gate'), gate)}
    ${_detailRow(t('Started'), _fmtTs(r.started_at))}
    ${_detailRow(t('This wave started'), _fmtTs(r.wave_started_at))}
    ${_detailRow(t('Finished'), _fmtTs(r.finished_at))}
    ${_detailRow(t('Started by'), r.created_by_name)}
    ${_detailRow(t('Halted by'), r.halted_by_name)}
    ${_detailRow(t('Resumed by'), r.resumed_by_name)}`;

  // Which actions apply depends entirely on state, so build them per open
  // rather than showing greyed buttons that cannot do anything.
  const acts = [];
  if (r.state === 'validating') {
    acts.push(`<button class="btn btn-accent btn-sm" data-rlt="${escAttr(r.id)}"
      data-rlt-act="skip-validation">${escHtml(t('Skip validation, continue now'))}</button>`);
  }
  if (r.state === 'running' || r.state === 'validating') {
    acts.push(`<button class="btn btn-ghost btn-sm rlt-act-halt" data-rlt="${escAttr(r.id)}"
      data-rlt-act="halt">${escHtml(t('Halt now'))}</button>`);
  }
  if (r.state === 'halted') {
    acts.push(`<button class="btn btn-mint btn-sm" data-rlt="${escAttr(r.id)}"
      data-rlt-act="resume">${escHtml(t('Resume from this wave'))}</button>`);
  }
  const hint = r.state === 'validating'
    ? t("Skipping ends this wave's validation window now. The failure gate still applies — a wave that failed will not advance.")
    : r.state === 'halted'
      ? t('Resuming re-queues the failed hosts on this wave and re-checks the gate.')
      : r.state === 'running'
        ? t('This wave is still reporting. Halting stops the rollout where it is.')
        : t('This rollout has finished — nothing left to do.');
  document.getElementById('rollout-detail-actions').innerHTML =
    `<div class="confirm-hint rlt-detail-hint">${escHtml(hint)}</div>` + acts.join(' ');

  document.getElementById('rollout-detail-overlay').classList.add('open');
  modal.classList.add('open');
}

function closeRolloutDetail() {
  document.getElementById('rollout-detail-overlay')?.classList.remove('open');
  document.getElementById('rollout-detail-modal')?.classList.remove('open');
}

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' &&
      document.getElementById('rollout-detail-modal')?.classList.contains('open')) {
    closeRolloutDetail();
  }
});


/* promptRolloutAction reads which rollout off the button itself. */
delegateClick('[data-rlt-act]', (el) => {
  promptRolloutAction(el, el.dataset.rltAct);
});
delegateClick('[data-rlt-open]', (el) => openRolloutDetail(el.dataset.rltOpen));
delegateClick('[data-rlt-again]', (el) => openRolloutStart(_rolloutState.items.find((r) => String(r.id) === el.dataset.rltAgain)));
