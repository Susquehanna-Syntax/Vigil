// @ts-check
// vigil-containers.js
// Owns: the Containers page — one host's containers grouped by compose stack,
//   their lifecycle buttons (restart/stop/start, update, roll back, logs), the
//   live log viewer, and the host picker. Vigil-managed stacks on the same
//   page are vigil-stacks.js's (#managed-stacks).
// HTML: templates/pages/_containers.html
// Depends on: vigil-utils.js (escHtml, escAttr, apiJson, showToast, getCsrf,
//   pollingInterval, totpPrompt), vigil-deploy.js (openBuiltinTask,
//   openUpdateContainer), vigil-stacks.js (renderManagedStacks),
//   vigil-host-cards.js (getPins), vigil-monitor.js (monitorHostId, to follow
//   the host already on screen).
// API: GET /api/v1/hosts/{id}/containers/, /api/v1/hosts/{id}/stacks/,
//      /api/v1/hosts/{id}/docker/ (images, volumes, networks, storage — 14.3),
//      /api/v1/hosts/docker-summary/ (the host picker),
//      POST /api/v1/stacks/adopt/, POST /api/v1/hosts/{id}/containers/{name}/logs/,
//      GET /api/v1/stacks/update-runs/?host= (the Updates tab),
//      GET /api/v1/hosts/{id}/docker/live/ and vigil-docker-live.js (live rows)

let containersHostId = null;
/** The page's state beyond the host: the open tab, the filter bar, and what
 *  was last fetched (so typing in the filter redraws without refetching).
 *  `containers` and `stacks` are the raw rows of /hosts/{id}/containers/ and
 *  /hosts/{id}/stacks/ for the selected host, `runs` the rows of
 *  /stacks/update-runs/?host=; `docker` is the whole /hosts/{id}/docker/ payload. */
/** @type {{tab: string, q: string, chip: string,
 *  hosts: {id: string, hostname: string, containers: number|null, running: number|null, engine?: string}[]|null,
 *  raw: {hostId: any, containers: any[], stacks: any[], runs: any[]}|null,
 *  docker: any}} */
/** canChange: whether this user may run tasks on the host (undefined until the server says).
 *  picked: the names ticked for a bulk action; a name outlives an update, an id does not. */
const ctrState = { tab: 'containers', q: '', chip: '', hosts: null, raw: null, docker: null,
  canChange: undefined, picked: new Set() };

/* ── Host selection ──────────────────────────────────────────────────── */
/** @param {boolean=} force @returns {Promise<{id: string, hostname: string, containers: number|null, running: number|null, engine?: string}[]>} */
async function _ctrHosts(force) {
  if (!ctrState.hosts || force) {
    try { ctrState.hosts = await apiJson('/api/v1/hosts/docker-summary/'); } catch (e) {
      // Said out loud: an empty picker alone would read as "no Docker hosts".
      showToast(t('Could not load the Docker hosts: {message}', { message: e.message }), 'error');
      ctrState.hosts = ctrState.hosts || [];
    }
  }
  return ctrState.hosts;
}

/** The hostname for an id, for labels elsewhere (the stack editor's crumbs). */
/** @param {*=} hostId @returns {string} */
function containersHostLabel(hostId) {
  const h = (ctrState.hosts || []).find(x => x.id === hostId);
  return h ? h.hostname : '';
}

/** `hostId` is whatever the page's data attribute holds: an id, or '' for none. */
/** @param {*=} hostId @returns {void} */
function selectContainersHost(hostId) {
  const input = /** @type {HTMLInputElement} */ (document.getElementById('containers-host'));
  if (containersHostId !== (hostId || null)) {
    ctrState.raw = null;
    ctrState.docker = null;
    ctrState.canChange = undefined;
    ctrState.picked.clear();
    ctrPickedResources.clear();
    _ctrCloseLive();
    _ctrPill('');
  }
  containersHostId = hostId || null;
  if (input) input.value = hostId || '';
  const label = /** @type {HTMLElement|null} */ (document.getElementById('containers-host-label'));
  if (label) label.textContent = containersHostLabel(hostId) || (hostId ? t('Host') : t('Choose a host…'));
  /** @type {HTMLElement} */ (document.getElementById('containers-empty')).hidden = !!containersHostId;
  /** @type {HTMLElement} */ (document.getElementById('containers-content')).hidden = !containersHostId;
  _renderCtrPins();
  refreshContainers();
  if (hostId && !containersHostLabel(hostId)) {
    _ctrHosts(true).then(() => { if (label) label.textContent = containersHostLabel(hostId) || t('Host'); });
  }
}

/** @returns {Promise<void>} */
async function pickContainersHost() {
  const hosts = await _ctrHosts(true);
  openPicker({
    type: 'machine', title: t('Pick a host'), allowAdd: false,
    items: hosts.map(h => ({
      key: h.id, name: h.hostname,
      meta: h.containers
        ? `${tn('{n} container', '{n} containers', h.containers)} (${t('{n} running', { n: h.running })})${h.engine ? ' · ' + h.engine : ''}`
        : t('no containers reported'),
      raw: h,
    })),
    onSelect: (item) => selectContainersHost(item.key),
  });
}

/** Pinned hosts (the Monitor page's pins) as one-click chips. */
/** @returns {void} */
function _renderCtrPins() {
  const wrap = /** @type {HTMLElement|null} */ (document.getElementById('containers-pins'));
  if (!wrap) return;
  const pins = typeof getPins === 'function' ? getPins() : [];
  wrap.innerHTML = pins.slice(0, 8).map(p => `<button type="button" class="chip ctr-pin${p.id === containersHostId ? ' is-on' : ''}"
      data-ctr-host="${escAttr(p.id)}">${escHtml(p.hostname || '')}</button>`).join('');
}

/** @returns {void} */
function refreshContainers() {
  if (!containersHostId) return;
  renderDockerContainers(containersHostId);
  loadDockerResources(containersHostId);
  _ctrGoLive();
}

// Open the Containers page on a given host — the Monitor page's Containers
// button lands here with the host it was showing.
/** @param {*=} hostId @returns {void} */
function openContainersForHost(hostId) {
  navigateTo('containers');
  if (hostId) selectContainersHost(hostId);
}

/** @returns {void} */
function openContainersForCurrentMonitor() {
  openContainersForHost(typeof monitorHostId !== 'undefined' ? monitorHostId : null);
}

// A container's state moves on its own (a crash, a restart policy), so the
// page re-reads while it is the one on screen.
pollingInterval(() => {
  if (document.getElementById('page-containers')?.classList.contains('active')) refreshContainers();
}, 30000);

/* ── navigateTo wrapper: on entry, follow the host the Monitor page shows,
    else the first pinned host, else the first host there is. ── */
const _origNavigateContainers = navigateTo;
window.navigateTo = function(pageName) {
  _origNavigateContainers(pageName);
  if (pageName !== 'containers') { _ctrCloseLive(); return; }
  if (containersHostId) { refreshContainers(); return; }
  _ctrHosts(true).then((hosts) => {
    if (containersHostId) return;   // picked while the list loaded
    const known = (id) => id && hosts.some(h => h.id === id);
    const monitored = typeof monitorHostId !== 'undefined' ? monitorHostId : null;
    const pins = typeof getPins === 'function' ? getPins() : [];
    // The summary is sorted by container count: its first host runs the most.
    const busiest = hosts.length && hosts[0].containers ? hosts[0].id : null;
    const pick = [monitored, pins[0] && pins[0].id, busiest, hosts[0] && hosts[0].id].find(known);
    if (pick) selectContainersHost(pick);
  });
};

/* ── Docker containers ───────────────────────────────────────────────── */
//: The agent's own state words. The page shows them as it receives them; the
//: CSS colours each one by this same id.
const CTR_STATES = ['running', 'exited', 'dead', 'paused', 'restarting', 'created'];  // i18n-ignore

/* Docker's status text carries the exit code ("Exited (137) 2 hours ago").
   Code 0 is a clean stop; anything else (or "dead") is a crash, and the two
   must not look the same. */
/** @param {{status?: string|null}} c @returns {number|null} */
function _ctrExitCode(c) {
  const m = /exited \((-?\d+)\)/i.exec(c.status || '');
  return m ? parseInt(m[1], 10) : null;
}

/** @param {{state?: string|null, status?: string|null}} c @returns {string} */
function _ctrStateBadge(c) {
  const state = (c.state || '').toLowerCase();
  const code = _ctrExitCode(c);
  // A state the agent reports that we have no chip for: the word is part of
  // the data, so it stands alone; "unknown" is ours to translate.
  let text = state || t('unknown');
  let cls = CTR_STATES.includes(state) ? state : '';  // i18n-ignore
  if (state === 'exited' && code !== null) {
    text = code === 0 ? t('stopped (exit 0)') : t('crashed (exit {code})', { code });
    cls = code === 0 ? 'stopped' : 'exited';
  }
  return `<span class="ctr-state ${cls}" title="${escAttr(c.status || state)}">${escHtml(text)}</span>`;
}

/* One state for a whole stack: running, partly running, stopped or crashed —
   so a stack whose containers all exited still reads as down at a glance. */
function _stackStateBadge(rows) {
  const running = rows.filter(c => (c.state || '').toLowerCase() === 'running').length;
  const crashed = rows.filter(c => (c.state || '').toLowerCase() === 'dead'
    || ((c.state || '').toLowerCase() === 'exited' && (_ctrExitCode(c) || 0) !== 0));
  const codes = [...new Set(crashed.map(_ctrExitCode).filter(x => x !== null))];
  const exitNote = codes.length ? ` (exit ${codes.join(', ')})` : '';  // i18n-ignore: an exit code, not a sentence
  let text, cls;
  if (running === rows.length) {
    // The word a person reads; the class beside it is a state id, not text.
    text = t('running');
    cls = 'running';  // i18n-ignore
  } else if (running === 0) {
    text = crashed.length ? t('crashed{note}', { note: exitNote }) : t('stopped (exit 0)');
    cls = crashed.length ? 'exited' : 'stopped';  // i18n-ignore
  } else {
    text = tn('{n}/{total} running', '{n}/{total} running', running, { total: rows.length })
      + (crashed.length ? ` · ${tn('{n} crashed{note}', '{n} crashed{note}', crashed.length, { note: exitNote })}` : '');
    cls = 'partial';  // i18n-ignore
  }
  return `<span class="ctr-state ${cls}">${escHtml(text)}</span>`;
}

/* The Containers tab's quick filters: the ids a click stores (data-ctr-chip). */
const CTR_CHIPS = {  // i18n-ignore
  containers: ['', 'running', 'stopped', 'crashed', 'outdated'],  // i18n-ignore
  updates: [''],  // i18n-ignore
  images: ['', 'used', 'unused', 'dangling'],  // i18n-ignore
  volumes: ['', 'used', 'unused'],  // i18n-ignore
  networks: ['', 'used', 'unused'],  // i18n-ignore
};

//: Each filter id with the words its chip shows.
function ctrChipChoices(tab) {
  const words = {
    '': t('All'), running: t('Running'), stopped: t('Stopped'), crashed: t('Crashed'),
    outdated: t('Update available'), used: t('In use'), unused: t('Unused'), dangling: t('Dangling'),
  };
  return CTR_CHIPS[tab].map((value) => [value, words[value]]);
}

function _ctrContainerMatches(c) {
  const q = ctrState.q.toLowerCase();
  if (q && ![c.name, c.image, c.stack, c.service, c.state].some(v => (v || '').toLowerCase().includes(q))) return false;
  const state = (c.state || '').toLowerCase();
  const code = _ctrExitCode(c);
  switch (ctrState.tab === 'containers' ? ctrState.chip : '') {
    case 'running': return state === 'running';
    case 'stopped': return state !== 'running' && !(state === 'dead' || (code !== null && code !== 0));
    case 'crashed': return state === 'dead' || (state !== 'running' && code !== null && code !== 0);
    case 'outdated': return !!c.outdated;
    default: return true;
  }
}

async function renderDockerContainers(hostId, fromCache) {
  const wrap = document.getElementById('docker-stacks');
  if (!wrap) return;
  if (!fromCache || !ctrState.raw || ctrState.raw.hostId !== hostId) {
    const managed = typeof renderManagedStacks === 'function' ? renderManagedStacks(hostId) : null;
    let fetched = [], stackRows = [], updateRuns = [];
    try {
      const [resp, stackResp, runsResp] = await Promise.all([
        fetch(`/api/v1/hosts/${hostId}/containers/`, { credentials: 'same-origin' }),
        fetch(`/api/v1/hosts/${hostId}/stacks/`, { credentials: 'same-origin' }),
        fetchUpdateRuns(hostId),
      ]);
      if (resp.ok) fetched = await resp.json();
      if (stackResp.ok) stackRows = await stackResp.json();
      updateRuns = runsResp;
    } catch (e) {
      if (hostId !== containersHostId) return;
      // A live page has something better to show than this.
      if (_ctrLive && _ctrLive.rows && ctrState.raw) return;
      _ctrDom = null;
      showLoadFailure(wrap, t('this host\'s containers'), e, () => renderDockerContainers(hostId));
      return;
    }
    await managed;   // the Edit buttons need the managed stacks
    if (hostId !== containersHostId) return;   // the operator moved on
    ctrState.raw = { hostId, containers: fetched, stacks: stackRows, runs: updateRuns };
    _renderUpdateHistory();
  }
  _ctrDraw(hostId, wrap);
}

/** The containers to show: what the last check-in reported or, on a live host,
 *  what its engine says now. Only the server knows some things (policy, newer
 *  image, roll back), and it knows them by container name. */
function _ctrRows() {
  const reported = ctrState.raw.containers;
  if (!_ctrLive || !_ctrLive.rows) return reported;
  const byName = new Map(reported.map(c => [c.name, c]));
  return [..._ctrLive.rows.values()].map((row) => {
    const known = byName.get(row.name) || {};
    // The engine names an image by its hash once its tag has moved on.
    const image = /^sha256:/.test(row.image) && known.image ? known.image : row.image;
    return { ...known, ...row, image, ..._ctrLive.stats.get(row.id) };
  });
}

/** What the page shows, worked out from ctrState, as blocks for _ctrPaint. */
function _ctrDraw(hostId, wrap) {
  const countEl = document.getElementById('docker-count');
  const editButton = (name) => (typeof managedStackEditButton === 'function' ? managedStackEditButton(name) : '');
  const allContainers = _ctrRows();
  const stacks = ctrState.raw.stacks;
  const containers = allContainers.filter(_ctrContainerMatches).sort(_ctrCompare);
  const filtering = !!(ctrState.q || ctrState.chip);
  const tabCount = document.getElementById('ctr-n-containers');
  if (tabCount) tabCount.textContent = /** @type {string} */ (allContainers.length || '');
  const stackInfo = Object.fromEntries((stacks || []).map(s => [s.project, s]));

  // A stack Vigil deployed or adopted keeps its row after `down` or after its
  // containers are removed: it is still there, just down, so it stays listed.
  const allDown = (stacks || []).filter(s => s.ownership !== 'external'
    && !allContainers.some(c => c.stack === s.project));
  if (typeof setListedStacks === 'function') {
    const withContainers = [...new Set(allContainers.map(c => c.stack).filter(Boolean))];
    setListedStacks([...withContainers, ...allDown.map(s => s.project)], withContainers);
  }
  // A down stack has no containers to match a state chip; it shows under
  // All and Stopped, and when the filter text names it.
  const downStacks = allDown.filter(s => (!ctrState.chip || ctrState.chip === 'stopped')
    && (!ctrState.q || s.project.toLowerCase().includes(ctrState.q.toLowerCase())));
  // A host with nothing at all gets New stack under its empty message, where
  // the eye already is, instead of in the bar above it.
  const hostIsEmpty = !allContainers.length && !allDown.length;
  if (typeof setContainersEmpty === 'function') setContainersEmpty(hostIsEmpty);
  if (!containers.length && !downStacks.length) {
    if (ctrState.tab === 'containers') countEl.textContent = '';
    _ctrPaint(wrap, [{ key: 'empty', cls: '', html: `<div class="docker-empty">${filtering && allContainers.length
      ? escHtml(t('No containers match this filter.')) : escHtml(t('No containers reported for this host.'))}</div>`
      + (hostIsEmpty && typeof setContainersEmpty === 'function'
        ? `<div class="docker-empty-act"><button class="btn btn-sm btn-accent" type="button" data-stack-new>${escHtml(t('New stack'))}</button></div>` : '') }]);
    return;
  }
  // Live events draw this while another tab, with its own count, is open.
  if (ctrState.tab === 'containers') {
    countEl.textContent = filtering
      ? t('{shown} of {total} containers', { shown: containers.length, total: allContainers.length })
      : tn('{n} container', '{n} containers', containers.length);
  }

  /** @type {any[]} */
  const blocks = [];
  if (allContainers.some(c => c.update_policy && c.update_policy.needs_agent)) {
    blocks.push({ key: 'note', cls: 'docker-empty ctr-auto-note', html: escHtml(t('An auto-update policy covers containers here, but the agent is too old to run it — needs agent 2027.1.')) });
  }
  // A stack comes where its first container does in the chosen order.
  const groups = new Map();
  for (const c of containers) {
    const key = ctrView.group ? c.stack || '' : null;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(c);
  }
  for (const [stack, rows] of groups) {
    blocks.push({ key: `stack:${stack}`, cls: 'docker-stack', rows,
      head: stack === null ? null : _ctrStackHead(hostId, stack, rows, stackInfo[stack], editButton) });
  }
  for (const s of downStacks) {
    // A down stack reports none, so its count is plural — "0 containers".
    const noun = tn('container', 'containers', 0);
    blocks.push({ key: `down:${s.project}`, cls: 'docker-stack', html: `
      <div class="docker-stack-header">
        <span class="docker-stack-name">${escHtml(s.project)}</span>
        ${editButton(s.project)}
        <span class="docker-stack-count">0 ${escHtml(noun)}</span>
        <span class="ctr-state stopped">${t('down')}</span>
        <span class="chip chip-muted apps-src">${escHtml(s.ownership)}</span>
        ${typeof managedStackDeleteButton === 'function' ? managedStackDeleteButton(s.project) : ''}
      </div>
      <div class="docker-empty">${escHtml(t("No containers reported. Just deployed? They appear after the host's next check-in. Otherwise it was taken down or its containers were removed; Edit it to deploy it again."))}</div>` });
  }
  _ctrPaint(wrap, blocks);
}

function _ctrStackHead(hostId, stack, rows, info, editButton) {
  const label = stack || t('Ungrouped');
  // A stack header counts its own rows; tn() with that number is the only
  // form under which the English below reads exactly as it did.
  const noun = tn('container', 'containers', rows.length);
  const stackMeta = info ? `<span class="chip chip-muted apps-src" title="${escAttr((info.config_files || []).join(', '))}">${escHtml(info.ownership)}</span>${info.engine ? `<span class="chip chip-muted apps-src">${escHtml(info.engine)}</span>` : ''}` : '';
  // A stack from Git updates by redeploying: its images are built from the repo, not pulled.
  const gitStack = stack && typeof managedGitStack === 'function' ? managedGitStack(stack) : null;
  const stackActs = stack ? `<span class="docker-stack-acts">
      <button class="btn btn-xs btn-outline" data-stack-act="Restart stack" data-host="${escAttr(hostId)}" data-project="${escAttr(stack)}">${t('Restart')}</button>
      ${gitStack
        ? `<button class="btn btn-xs btn-outline" data-stack-git-update="${escAttr(gitStack.id)}" title="${escAttr(t('Fetch the latest commit, rebuild and redeploy'))}">${t('Update')}</button>`
        : `<button class="btn btn-xs btn-outline" data-stack-act="Update stack" data-host="${escAttr(hostId)}" data-project="${escAttr(stack)}">${t('Update')}</button>`}
      ${info && info.ownership === 'external' ? `<button class="btn btn-xs btn-lav" data-stack-adopt data-host="${escAttr(hostId)}" data-project="${escAttr(stack)}" title="${escAttr(t('Let Vigil manage this stack where it stands — nothing is recreated'))}">${t('Adopt')}</button>` : ''}
    </span>` : '';
  return `
        <span class="docker-stack-name">${escHtml(label)}</span>
        ${stack ? editButton(stack) : ''}
        <span class="docker-stack-count">${rows.length} ${escHtml(noun)}</span>
        ${stack ? _stackStateBadge(rows) : ''}
        ${stackMeta}${_stackUpdateBadge(stack)}${stackActs}`;
}

/** The markup of one container's cells; its CPU and memory are _ctrPaintStats's. */
function _ctrCells(hostId, c) {
  const svc = c.service ? `<div class="ctr-svc">${escHtml(c.service)}</div>` : '';
  const pol = c.update_policy
    ? `<span class="chip chip-muted ctr-pol" title="${escAttr(t('{mode} — policy {name}', { mode: c.update_policy.mode, name: c.update_policy.name }))}${c.update_policy.needs_agent ? escAttr(' · ' + t('needs agent 2027.1')) : ''}">${escHtml(c.update_policy.name)}${c.update_policy.needs_agent ? ` · ${escHtml(t('needs agent 2027.1'))}` : ''}</span>` : '';
  const target = `data-host="${escAttr(hostId)}" data-name="${escAttr(c.name || '')}"`;
  const canOpen = !!(_ctrLive && _ctrLive.rows);   // looking needs the channel, not the right to change
  const live = _ctrCanAct() ? _ctrLive : null;
  const pick = live ? `<input type="checkbox" class="ctr-pick" data-ctr-pick="${escAttr(c.name)}" aria-label="${escAttr(t('Select {name}', { name: c.name }))}">` : '';
  const doing = live && live.busy.get(c.name);
  const failed = live && live.failed.get(c.name);
  const said = live && live.said.get(c.name);
  return {
    name: `${pick}<div class="ctr-name">${canOpen ? `<button type="button" class="ctr-open" data-ctr-open="${escAttr(c.name)}">${escHtml(c.name || '')}</button>` : escHtml(c.name || '')}</div>${svc}${pol}`,
    image: escHtml(c.image || ''),
    state: (doing ? `<span class="ctr-state partial">${escHtml(CTR_OPS[doing.op].doing())}</span>` : `${_ctrStateBadge(c)}${_ctrHealthBadge(c)}`)
      + (c.rolled_back ? ` <span class="chip apps-chip-warn" title="${escAttr(t('Pinned to {image} — the next update clears it', { image: c.rolled_back }))}">${t('rolled back')}</span>` : '')
      + (said ? `<div class="ctr-svc">${escHtml(said)}</div>` : '')
      + (failed ? `<div class="ctr-failed">${escHtml(failed)}</div>` : ''),
    acts: _ctrActs(c, target, live),
  };
}

/** The buttons of one row: what may be done to it, by this user, on this host.
 *  Those that do not fit on one line, and every data-ctr-menu one, are listed
 *  under the three dots (_ctrFit). */
function _ctrActs(c, target, live) {
  if (live && live.asking === c.name) {
    return `<div class="ctr-ask" role="group" aria-label="${escAttr(t('Kill {name}?', { name: c.name }))}">${escHtml(t('Kill it without letting it shut down?'))}
        <button class="btn btn-xs btn-outline" data-ctr-ask="no">${t('Cancel')}</button>
        <button class="btn btn-xs btn-danger" data-ctr-ask="kill" ${target}>${t('Kill')}</button></div>`;
  }
  const mayChange = ctrState.canChange !== false;
  const running = _ctrIsRunning(c);
  const button = (attrs, label, title = '') => `<button class="btn btn-xs btn-outline" ${attrs} ${target}${title ? ` title="${escAttr(title)}"` : ''}>${label}</button>`;
  const inMenu = (attrs, label, title) => button(`${attrs} data-ctr-menu hidden`, label, title);
  const buttons = [];
  if (mayChange) {
    if (c.outdated) buttons.push(`<button class="btn btn-xs btn-accent" data-ctr-update ${target} title="${escAttr(t('A newer image is available'))}">${t('Update')}</button>`);
    if (live && (c.state || '').toLowerCase() === 'paused') buttons.push(button('data-ctr-op="unpause"', t('Unpause')));
    else if (running) buttons.push(button('data-ctr-act="Restart container"', t('Restart')), button('data-ctr-act="Stop container"', t('Stop')));
    else buttons.push(button('data-ctr-act="Start container"', t('Start')));
  }
  buttons.push(button('data-ctr-shell', t('Shell'), t('Open a shell in this container')), button('data-ctr-logs', t('Logs')));
  if (mayChange) {
    if (c.previous_image && !c.rolled_back) {
      buttons.push(inMenu(`data-ctr-rollback data-image="${escAttr(c.previous_image)}"`, t('Roll back'), t('Go back to {image}', { image: c.previous_image })));
    }
    // Pause and kill have no task behind them, so they are there only when live.
    if (live && running) buttons.push(inMenu('data-ctr-op="pause"', t('Pause')), inMenu('data-ctr-op="kill"', t('Kill')));
    buttons.push(inMenu('data-ctr-remove', t('Remove permanently'), t('Delete it from the host, with its history here')));
  }
  return `<div class="ctr-acts">${buttons.join('')}<button class="btn btn-xs btn-outline" data-ctr-dots aria-haspopup="menu" aria-expanded="false" aria-label="${escAttr(t('More actions for {name}', { name: c.name || '' }))}">⋯</button></div>`;
}

/** A button's width by its words: rows share them, so each is measured once.
 *  @type {Map<string, number>} */
const _ctrWidths = new Map();
const CTR_ACT_GAP = 4;   // .ctr-acts gap

/** Put the buttons that do not fit on one line under the three dots. */
function _ctrFit() {
  if (!_ctrDom) return;
  const rows = [..._ctrDom.rows.values()].map(row => ({ row, box: row.acts.querySelector('.ctr-acts') })).filter(({ box }) => box);
  const room = rows.length ? rows[0].box.clientWidth : 0;   // every table has the same columns
  if (!room) return;   // another tab is open; drawing this one again comes back here
  const todo = rows.filter(({ row, box }) => row.fitted !== box || row.room !== room)
    .map(({ row, box }) => ({ row, box, all: /** @type {HTMLElement[]} */ ([...box.children]) }));
  const fits = (el) => el.getAttribute('data-ctr-menu') === null;
  // All writes, then all reads, then all writes: one layout, however many rows.
  for (const { all } of todo) for (const el of all) el.hidden = !fits(el);
  for (const { all } of todo) for (const el of all) if (fits(el) && !_ctrWidths.has(el.textContent)) _ctrWidths.set(el.textContent, el.offsetWidth);
  for (const { row, box, all } of todo) {
    const dots = all[all.length - 1];
    const inline = all.slice(0, -1).filter(fits);
    const width = (els) => els.reduce((sum, el) => sum + _ctrWidths.get(el.textContent) + CTR_ACT_GAP, -CTR_ACT_GAP);
    let shown = inline.length;
    dots.hidden = shown === all.length - 1 && width(inline) <= room;
    while (!dots.hidden && shown > 0 && width([...inline.slice(0, shown), dots]) > room) shown -= 1;
    inline.forEach((el, i) => { el.hidden = i >= shown; });
    row.fitted = box;
    row.room = room;
  }
}
let _ctrFitTimer = null;
window.addEventListener('resize', () => { clearTimeout(_ctrFitTimer); _ctrFitTimer = setTimeout(_ctrFit, 80); _ctrCloseMenu(); });

/* The menu holds copies of the hidden buttons, so the page's own click handlers
   act on them. It hangs off <body>: a table cell would cut it off. */
/** @type {{el: HTMLElement, dots: HTMLElement, top: number}|null} */
let _ctrMenu = null;

function _ctrCloseMenu() {
  if (!_ctrMenu) return;
  const { el, dots } = _ctrMenu;
  _ctrMenu = null;
  const focused = el.contains(document.activeElement);
  el.remove();
  dots.setAttribute('aria-expanded', 'false');
  if (focused) dots.focus({ preventScroll: true });
}

function _ctrOpenMenu(dots) {
  _ctrCloseMenu();
  const el = document.createElement('div');
  el.className = 'ctr-menu';
  el.setAttribute('role', 'menu');
  for (const button of dots.parentElement.children) {
    if (!button.hidden || button === dots) continue;
    const item = button.cloneNode(true);
    item.hidden = false;
    item.className = 'ctr-menu-item';
    item.setAttribute('role', 'menuitem');
    el.appendChild(item);
  }
  document.body.appendChild(el);
  const at = dots.getBoundingClientRect();
  const below = at.bottom + 4 + el.offsetHeight <= window.innerHeight;
  el.style.top = `${below ? at.bottom + 4 : Math.max(4, at.top - 4 - el.offsetHeight)}px`;
  el.style.left = `${Math.max(4, at.right - el.offsetWidth)}px`;
  dots.setAttribute('aria-expanded', 'true');
  _ctrMenu = { el, dots, top: at.top };
  // Closed before the page's handlers run, so one that moves the focus has the last word.
  el.addEventListener('click', _ctrCloseMenu);
  el.addEventListener('keydown', (ev) => {
    const items = /** @type {HTMLElement[]} */ ([...el.children]);
    const i = items.indexOf(/** @type {HTMLElement} */ (document.activeElement));
    const to = { ArrowDown: i + 1, ArrowUp: i - 1, Home: 0, End: -1 }[ev.key];
    if (to !== undefined) {
      ev.preventDefault();
      items[(to + items.length) % items.length].focus();
    } else if (ev.key === 'Escape' || ev.key === 'Tab') {
      ev.preventDefault();
      ev.stopPropagation();
      _ctrCloseMenu();
    }
  });
  /** @type {HTMLElement} */ (el.firstElementChild).focus();
}
delegateClick('[data-ctr-dots]', (dots) => {
  if (_ctrMenu && _ctrMenu.dots === dots) _ctrCloseMenu();
  else _ctrOpenMenu(dots);
});
document.addEventListener('click', (ev) => {
  const target = /** @type {HTMLElement} */ (ev.target);
  if (_ctrMenu && !target.closest('[data-ctr-dots]')) _ctrCloseMenu();
});
// The menu does not follow its row, so it goes when the row does.
document.addEventListener('scroll', () => {
  if (_ctrMenu && Math.abs(_ctrMenu.dots.getBoundingClientRect().top - _ctrMenu.top) > 8) _ctrCloseMenu();
}, true);

function _ctrIsRunning(c) { return (c.state || '').toLowerCase() === 'running'; }

/** Docker's own health check, said only when it is not fine. */
function _ctrHealthBadge(c) {
  const status = `${c.health || ''} ${c.status || ''}`.toLowerCase();
  if (!_ctrIsRunning(c)) return '';
  if (status.includes('unhealthy')) return ` <span class="ctr-state exited">${escHtml(t('unhealthy'))}</span>`;
  return status.includes('starting') ? ` <span class="ctr-state partial">${escHtml(t('health check starting'))}</span>` : '';
}

/* ── Painting in place ───────────────────────────────────────────────────
   The page redraws on every engine event, so it writes only what changed: a
   block is kept by its key and a container's row by its id, which is what lets
   the focus, a text selection and the scroll position survive. */

/** What is on the page, or null when something else wrote over it.
 *  @type {{blocks: Map<string, any>, rows: Map<string, any>}|null} */
let _ctrDom = null;
/** The markup last given to an element. @type {WeakMap<Element, string>} */
const _ctrHtml = new WeakMap();

function _ctrSetHtml(el, html) {
  if (_ctrHtml.get(el) === html) return;
  _ctrHtml.set(el, html);
  el.innerHTML = html;
}

/** Make *wanted* the children of *parent*, moving only what is out of place. */
function _ctrPlace(parent, wanted) {
  const keep = new Set(wanted);
  for (const child of [...parent.children]) if (!keep.has(child)) child.remove();
  wanted.forEach((el, i) => {
    if (parent.children[i] !== el) parent.insertBefore(el, parent.children[i] || null);
  });
}

/** @param {HTMLElement} wrap @param {{key: string, cls: string, html?: string, head?: string|null, rows?: any[]}[]} blocks */
function _ctrPaint(wrap, blocks) {
  if (!_ctrDom) {
    wrap.innerHTML = '';
    _ctrDom = { blocks: new Map(), rows: new Map() };
  }
  const refocus = _ctrHoldFocus(wrap);
  const before = _ctrDom;
  _ctrDom = { blocks: new Map(), rows: new Map() };
  for (const block of blocks) {
    const kept = before.blocks.get(block.key) || _ctrNewBlock(block);
    _ctrDom.blocks.set(block.key, kept);
    if (!block.rows) { _ctrSetHtml(kept.el, block.html); continue; }
    if (kept.head) _ctrSetHtml(kept.head, block.head);
    _ctrPlace(kept.body, block.rows.map((c) => {
      const id = c.id || c.container_id || c.name;
      const row = before.rows.get(id) || _ctrNewRow(id);
      _ctrDom.rows.set(id, row);
      _ctrPaintRow(row, c);
      return row.el;
    }));
  }
  _ctrPlace(wrap, blocks.map((block) => _ctrDom.blocks.get(block.key).el));
  _ctrFit();
  refocus();
  _ctrDrawBulk();
}

function _ctrNewBlock(block) {
  const el = document.createElement('div');
  el.className = block.cls;
  if (!block.rows) return { el };
  const table = document.createElement('table');
  table.className = 'ctr-table';
  table.innerHTML = `<colgroup>
          <col class="ctr-c-name"><col class="ctr-c-image"><col class="ctr-c-state">
          <col class="ctr-c-cpu"><col class="ctr-c-mem"><col class="ctr-c-acts">
        </colgroup>
        <thead><tr>
          <th>${t('Name')}</th><th>${t('Image')}</th><th>${t('State')}</th>
          <th class="num">${t('CPU')}</th><th class="num">${t('Memory')}</th><th></th>
        </tr></thead>`;
  const body = document.createElement('tbody');
  table.appendChild(body);
  let head = null;
  if (block.head !== null) {
    head = document.createElement('div');
    head.className = 'docker-stack-header';
    el.appendChild(head);
  }
  el.appendChild(table);
  return { el, head, body };
}

function _ctrNewRow(id) {
  const el = document.createElement('tr');
  el.className = 'ctr-row';
  el.dataset.cid = id;
  const cell = (cls) => {
    const td = document.createElement('td');
    td.className = cls;
    el.appendChild(td);
    return td;
  };
  const stat = () => {
    const td = cell('ctr-stat');
    const text = document.createElement('div');
    const bar = document.createElement('div');
    bar.className = 'ctr-bar';
    const fill = document.createElement('div');
    bar.appendChild(fill);
    td.append(text, bar);
    return { text, bar, fill };
  };
  return { el, c: null, name: cell(''), image: cell('ctr-image'), state: cell(''),
           cpu: stat(), mem: stat(), acts: cell('ctr-fix') };
}

function _ctrPaintRow(row, c) {
  const cells = _ctrCells(containersHostId, c);
  for (const cell of ['name', 'image', 'state', 'acts']) _ctrSetHtml(row[cell], cells[cell]);
  const busy = !!_ctrLive && _ctrLive.busy.has(c.name);
  for (const button of row.acts.querySelectorAll('[data-ctr-act], [data-ctr-op], [data-ctr-update], [data-ctr-remove]')) button.disabled = busy;
  const pick = row.name.querySelector('.ctr-pick');
  if (pick) pick.checked = ctrState.picked.has(c.name);
  _ctrPaintStats(row, c);
}

/** The two figures, which change every two seconds on a live host. */
function _ctrPaintStats(row, c) {
  row.c = c;
  const cpu = _ctrIsRunning(c) ? c.cpu_percent ?? null : null;
  const mem = _ctrIsRunning(c) ? c.mem_usage_bytes ?? null : null;
  const show = (stat, text, percent) => {
    if (stat.text.textContent !== text) stat.text.textContent = text;
    stat.bar.hidden = percent === null;
    if (percent !== null) stat.fill.style.width = `${Math.min(percent, 100).toFixed(1)}%`;
  };
  show(row.cpu, cpu === null ? '—' : cpu.toFixed(1) + '%', cpu);
  show(row.mem, mem === null ? '—' : formatBytes(mem),
    mem !== null && c.mem_limit_bytes ? mem / c.mem_limit_bytes * 100 : null);
  // The column is too narrow for both figures.
  row.mem.text.title = mem !== null && c.mem_limit_bytes ? `${formatBytes(mem)} / ${formatBytes(c.mem_limit_bytes)}` : '';
}

/** Remember the focused button; the function returned puts the focus back if
 *  painting took it, on the same button or else the first one beside it. */
function _ctrHoldFocus(wrap) {
  const was = /** @type {HTMLElement|null} */ (document.activeElement);
  const home = was && was !== document.body && wrap.contains(was) ? was.closest('tr, .docker-stack-header') : null;
  if (!home) return () => {};
  const words = was.textContent;
  return () => {
    if (document.activeElement === was) return;
    const buttons = /** @type {HTMLElement[]} */ ([...home.querySelectorAll('button')]).filter(b => !b.hidden);
    const next = wrap.contains(was) ? was : buttons.find(b => b.textContent === words) || buttons[0];
    if (next) next.focus({ preventScroll: true });
  };
}

/* ── Order and grouping ──────────────────────────────────────────────── */
const ctrView = { sort: 'name', group: true };
const CTR_VIEW_KEY = 'vigil-ctr-view';

function _ctrCompare(a, b) {
  const words = (x, y) => (x || '').localeCompare(y || '');
  const byName = (ctrView.group && words(a.stack, b.stack)) || words(a.name, b.name);
  if (ctrView.sort === 'state') return words(a.state, b.state) || byName;
  if (ctrView.sort === 'name') return byName;
  const field = ctrView.sort === 'cpu' ? 'cpu_percent' : 'mem_usage_bytes';
  const size = (c) => (_ctrIsRunning(c) ? c[field] ?? -1 : -1);   // no figure: last
  return size(b) - size(a) || byName;
}

/** Read the saved view; anything but a view of ours is ignored. */
function _ctrLoadView() {
  let saved = null;
  try { saved = JSON.parse(localStorage.getItem(CTR_VIEW_KEY)); } catch (e) { /* state-ok: junk or a private window */ }
  if (saved && ['name', 'state', 'cpu', 'mem'].includes(saved.sort)) ctrView.sort = saved.sort;
  if (saved && typeof saved.group === 'boolean') ctrView.group = saved.group;
  _ctrShowView();
}

function _ctrShowView() {
  const sort = /** @type {HTMLSelectElement|null} */ (document.getElementById('ctr-sort'));
  const group = document.getElementById('ctr-group-btn');
  if (sort) sort.value = ctrView.sort;
  if (group) {
    group.setAttribute('aria-pressed', String(ctrView.group));
    group.classList.toggle('is-on', ctrView.group);
  }
}

function _ctrChangeView(change) {
  Object.assign(ctrView, change);
  try { localStorage.setItem(CTR_VIEW_KEY, JSON.stringify(ctrView)); } catch (e) { /* state-ok: private window */ }
  _ctrShowView();
  _ctrRedraw();
}

/** Draw again from what the page already holds. */
function _ctrRedraw() {
  if (containersHostId && ctrState.raw) renderDockerContainers(containersHostId, true);
  if (typeof paintContainerView === 'function') paintContainerView();
}

/* ── Buttons ─────────────────────────────────────────────────────────── */
delegateClick('[data-ctr-update]', (btn) => {
  if (_ctrCanAct()) { _ctrDo('update', btn.dataset.name); return; }
  if (typeof openUpdateContainer === 'function') openUpdateContainer(btn.dataset.host, btn.dataset.name);
});
delegateClick('[data-ctr-act]', (btn) => {
  const op = Object.keys(CTR_OPS).find(name => CTR_OPS[name].task === btn.dataset.ctrAct);
  if (_ctrCanAct()) { _ctrDo(op, btn.dataset.name); return; }
  openBuiltinTask(btn.dataset.ctrAct, btn.dataset.host, { container_name: btn.dataset.name });
});
delegateClick('[data-ctr-rollback]', (btn) => {
  openBuiltinTask('Roll back container', btn.dataset.host,  // i18n-ignore
    { container_name: btn.dataset.name, image: btn.dataset.image });
});
// High-risk, so a task everywhere: a code, a one-minute hold, a record of who.
delegateClick('[data-ctr-remove]', async (btn) => {
  const sure = await confirmModal(t('This deletes {name} from the host with its unnamed volumes, then its history here. Named volumes stay. If it belongs to a stack, the next deploy of that stack brings it back.', { name: btn.dataset.name }),
    { title: t('Remove this container for good?'), danger: true, confirmText: t('Continue') });
  if (!sure) return;
  openBuiltinTask('Remove container', btn.dataset.host, { container_name: btn.dataset.name });  // i18n-ignore: task name
});
// What is left of a container that is gone: its lines on the Updates tab.
delegateClick('[data-ctr-forget]', async (btn) => {
  const name = btn.dataset.ctrForget;
  const sure = await confirmModal(t('Delete the update history, past images and rollback point Vigil keeps for {name}? This cannot be undone.', { name }),
    { title: t('Forget this container?'), danger: true, confirmText: t('Forget') });
  if (!sure) return;
  try {
    await apiJson(`/api/v1/hosts/${encodeURIComponent(containersHostId)}/containers/history/?name=${encodeURIComponent(name)}`, { method: 'DELETE' });
    refreshContainers();
  } catch (e) { showToast(e.message, 'error'); }
});
delegateClick('[data-ctr-logs]', (btn) => openContainerLogs(btn.dataset.host, btn.dataset.name));
// The same terminal dialog the Connect menu opens. The container's name is
// what the agent shells into; the host id is where the session starts.
delegateClick('[data-ctr-shell]', (btn) => {
  loadTerminalAssets()
    .then(() => openSession(btn.dataset.host, 'container', btn.dataset.name))
    .catch((err) => showToast(err.message, 'error'));
});
delegateClick('[data-stack-adopt]', async (btn) => {
  const { host, project } = btn.dataset;
  const totp = await totpPrompt(t('Adopting {project} reads its compose file and .env into Vigil.', { project }));
  if (!totp) return;
  try {
    await apiJson('/api/v1/stacks/adopt/', { method: 'POST', body: JSON.stringify(
      { host_id: host, project, totp: totp.trim() }) });
    showToast(t("Adopting {project} — it appears under Managed by Vigil after the agent's next check-in", { project }), 'success');
  } catch (e) { showToast(e.message, 'error'); }
});
delegateClick('[data-stack-act]', (btn) => {
  openBuiltinTask(btn.dataset.stackAct, btn.dataset.host, { project: btn.dataset.project });
});
delegateClick('[data-stack-git-update]', (btn) => updateGitStack(btn.dataset.stackGitUpdate));
delegateClick('#ctr-group-btn', () => _ctrChangeView({ group: !ctrView.group }));

/* ── The live channel (dx.3c) ────────────────────────────────────────────
   On a host that offers it, the engine's own events and figures lie over the
   last check-in's rows (_ctrRows). Losing the channel takes them away again,
   so the page never goes on showing old rows as live ones. */
const CTR_LOST_MS = 30000;
const CTR_LIST_MS = 1000;

/** The open channel, or null.
 *  @type {{channel: any, up: boolean, rows: Map<string, any>|null, stats: Map<string, any>,
 *  listing: boolean, missed: boolean, listedAt: number, listTimer: any, lostTimer: any, frame: any, drawing: boolean,
 *  busy: Map<string, {op: string, answered: boolean}>, failed: Map<string, string>, asking: string,
 *  unlockedUntil: number, unlocking: Promise<boolean>|null, running: number, said: Map<string, string>,
 *  resources: Object<string, any[]>, resourcesFresh: boolean, resourcesReading: boolean, resourceTimer: any,
 *  usage: any, measuring: boolean}|null} */
let _ctrLive = null;

/** Open the channel to the chosen host, unless it has none or one is open. */
async function _ctrGoLive() {
  const hostId = containersHostId;
  if (!hostId || _ctrLive) return;
  let answer;
  try {
    answer = await apiJson(`/api/v1/hosts/${encodeURIComponent(hostId)}/docker/live/`);
  } catch (e) {
    answer = { live: false, reason: e.message };
  }
  if (hostId !== containersHostId || _ctrLive || !_ctrPageShown()) return;
  if (ctrState.canChange !== answer.can_change) {
    ctrState.canChange = answer.can_change;
    _ctrRedraw();
    if (ctrState.canChange === false && document.getElementById('ctr-tab-actions')) { _renderCtrChips(); _renderCtrPanel(); }
  }
  if (!answer.live) { _ctrPill('snapshot', _ctrWhyNot(answer.reason)); return; }
  const live = _ctrLive = { channel: connectDockerLive(hostId), up: false,
    busy: new Map(), failed: new Map(), asking: '', unlockedUntil: 0, unlocking: null, running: 0, rows: null, stats: new Map(),
    listing: false, missed: false, listedAt: 0, listTimer: null, lostTimer: null, frame: null, drawing: false,
    said: new Map(), resources: {}, resourcesFresh: false, resourcesReading: false, resourceTimer: null, usage: null, measuring: false };
  // A late answer of a channel that is closed by now goes nowhere.
  const current = (fn) => (arg) => { if (_ctrLive === live) fn(arg); };
  live.channel.stream('events', {}, current((ev) => _ctrOnEvent(live, ev)), current(_ctrDropLive));
  live.channel.stream('stats', {}, current((ev) => _ctrOnStats(live, ev)),
    current(() => { live.stats.clear(); _ctrDrawSoon(live); }));
  live.channel.onStatus(current((status) => _ctrOnStatus(live, status)));
}

function _ctrPageShown() {
  const page = document.getElementById('page-containers');
  return !!page && page.classList.contains('active');
}

function _ctrWhyNot(reason) {
  if (reason === 'offline') return t('the host is offline');
  if (reason === 'agent_unsupported') return t("the host's agent does not offer live updates");
  return reason;
}

function _ctrCloseLive() {
  if (!_ctrLive) return;
  const live = _ctrLive;
  _ctrLive = null;
  if (typeof closeContainerView === 'function') closeContainerView();
  clearTimeout(live.listTimer);
  clearTimeout(live.lostTimer);
  clearTimeout(live.resourceTimer);
  live.channel.close();
}

/** Give the channel up and show what the host last reported. The page's own
 *  refresh tries again. */
function _ctrDropLive(reason) {
  _ctrCloseLive();
  _ctrPill('snapshot', reason);
  if (!containersHostId) return;
  renderDockerContainers(containersHostId);
  if (ctrState.tab !== 'containers') loadDockerResources(containersHostId);
}

function _ctrOnStatus(live, status) {
  live.up = status === 'live';
  live.unlockedUntil = 0;   // each socket is unlocked for itself
  if (live.up) {
    clearTimeout(live.lostTimer);
    live.lostTimer = null;
    _ctrList(live);
    ctrResourcesChanged(live);   // whatever happened while it was away
  } else if (status === 'reconnecting') {
    if (live.rows) _ctrPill('reconnecting');
    live.lostTimer ||= setTimeout(() => _ctrDropLive(t('the live connection was lost')), CTR_LOST_MS);
  }
}

function _ctrList(live) {
  live.listing = true;
  live.missed = false;
  live.listedAt = Date.now();
  const settled = [...live.busy].filter(([, doing]) => doing.answered).map(([name]) => name);
  live.channel.request('list', {}).then((rows) => {
    if (_ctrLive !== live) return;
    live.listing = false;
    live.rows = new Map(rows.map(row => [row.id, row]));
    for (const name of settled) live.busy.delete(name);
    _ctrPill('live');
    _ctrDrawSoon(live);
    if (live.missed) _ctrListSoon(live);
  }, (e) => {
    live.listing = false;
    // Refused by the host. A list lost with the socket is asked for again.
    if (_ctrLive === live && live.up) _ctrDropLive(e.message);
  });
}

/** List again, at most once a second however many containers are created. */
function _ctrListSoon(live) {
  live.listTimer ||= setTimeout(() => {
    live.listTimer = null;
    if (live.up) _ctrList(live);
  }, Math.max(0, CTR_LIST_MS - (Date.now() - live.listedAt)));
}

function _ctrOnEvent(live, ev) {
  // A container made or gone changes what is in use; starting one joins its networks.
  if (ev.type !== 'container' || ev.action === 'create' || ev.action === 'destroy') ctrResourcesChanged(live);
  if (ev.type !== 'container') return;
  live.missed = true;   // a list on its way may have been read before this
  if (!live.rows) return;
  const [action, detail] = ev.action.split(': ');
  const row = live.rows.get(ev.id);
  if (action === 'destroy') {
    live.rows.delete(ev.id);
    live.stats.delete(ev.id);
  } else if (!row || action === 'rename') {
    _ctrListSoon(live);
    return;
  } else {
    const change = {
      start: { state: 'running', status: '', health: '' },
      unpause: { state: 'running', status: '', health: '' },
      pause: { state: 'paused', status: '', health: '' },
      die: { state: 'exited', status: `Exited (${ev.attributes.exitCode || 0})`, health: '' },  // i18n-ignore: the engine's own words
      health_status: { status: '', health: detail },
    }[action];
    if (!change) return;   // exec_start and the like change nothing here
    live.rows.set(ev.id, { ...row, ...change });
    const doing = live.busy.get(row.name);
    if (doing && CTR_OPS[doing.op].settles === action) live.busy.delete(row.name);
    if (change.state) live.stats.delete(ev.id);
  }
  _ctrDrawSoon(live);
}

function _ctrOnStats(live, ev) {
  live.stats.set(ev.id, ev);
  if (typeof onContainerViewStats === 'function') onContainerViewStats(ev);
  // The figures alone: the order stays put, or buttons would move under the pointer.
  live.frame ||= requestAnimationFrame(() => {
    live.frame = null;
    if (_ctrLive !== live || !live.rows || !_ctrDom) return;
    for (const [id, row] of _ctrDom.rows) {
      if (live.rows.has(id) && live.stats.has(id)) _ctrPaintStats(row, { ...row.c, ...live.stats.get(id) });
    }
  });
}

/** Several events in one burst draw once. */
function _ctrDrawSoon(live) {
  if (live.drawing) return;
  live.drawing = true;
  requestAnimationFrame(() => {
    live.drawing = false;
    if (_ctrLive === live) _ctrRedraw();
  });
}

/* ── Changes on a live host (dx.3d) ──────────────────────────────────────
   The agent is told at once, over the channel. The server asks for one code
   per socket and quarter of an hour (docker_ws.py), and leaves high-risk
   changes to tasks. `settles` is the engine event that says it is done. */
const CTR_OPS = {
  start: { task: 'Start container', settles: 'start', doing: () => t('starting…') },          // i18n-ignore: task name
  stop: { task: 'Stop container', settles: 'die', doing: () => t('stopping…') },              // i18n-ignore: task name
  restart: { task: 'Restart container', settles: 'start', doing: () => t('restarting…') },    // i18n-ignore: task name
  update: { task: '', settles: '', doing: () => t('updating…') },
  pause: { task: '', settles: 'pause', doing: () => t('pausing…') },
  unpause: { task: '', settles: 'unpause', doing: () => t('unpausing…') },
  kill: { task: '', settles: 'die', doing: () => t('killing…') },
};
const CTR_BULK_AT_ONCE = 4;
const CTR_RATE_WAIT_MS = 2000;

/** Whether this user can change containers here over the channel right now. */
function _ctrCanAct() {
  return !!(_ctrLive && _ctrLive.up && _ctrLive.rows && ctrState.canChange);
}

/** Ask for a code unless this socket is unlocked; false when none was given. */
function _ctrUnlock(live) {
  if (Date.now() < live.unlockedUntil) return Promise.resolve(true);
  live.unlocking ||= (async () => {
    const totp = await totpPrompt(t('This lets you change containers and read their logs on this host for 15 minutes.'),
      { title: t('Unlock this host'), confirmText: t('Unlock') });
    if (!totp || _ctrLive !== live) return false;
    try {
      const { seconds } = await live.channel.request('unlock', { totp });
      live.unlockedUntil = Date.now() + seconds * 1000;
      return true;
    } catch (e) {
      showToast(e.message, 'error');
      return false;
    }
  })().finally(() => { live.unlocking = null; });
  return live.unlocking;
}

/** Send one change and return its answer. It waits when the host is sent too
 *  many at once and asks for the code again when the socket has locked. */
async function ctrChange(live, op, args) {
  for (;;) {
    try {
      return await live.channel.request(op, args);
    } catch (e) {
      if (_ctrLive !== live || !live.up) throw e;
      if (e.message === 'rate limited') { await new Promise(r => { setTimeout(r, CTR_RATE_WAIT_MS); }); continue; }
      if (e.message !== 'locked') throw e;
      live.unlockedUntil = 0;
      if (!await _ctrUnlock(live)) throw e;
    }
  }
}

/** Do *op* to one container and return why it failed, or ''. The row shows it
 *  until the engine's event or, after the answer, the next list. */
async function _ctrRun(live, op, name) {
  if (live.busy.has(name)) return t('something else is being done to it');
  const doing = { op, answered: false };
  live.busy.set(name, doing);
  live.failed.delete(name);
  live.said.delete(name);
  _ctrRedraw();
  let error = '';
  try {
    const answer = await ctrChange(live, op, { container_name: name });
    // An update says what it did (already current, or old and new image).
    const said = op === 'update' && answer && String(answer.output || '').trim().split('\n').pop();
    if (said) live.said.set(name, said);
  } catch (e) { error = e.message; }
  if (_ctrLive !== live) return error;
  // The event may have settled it already, and a newer change begun.
  if (error && live.busy.get(name) === doing) live.busy.delete(name);
  if (!error) {
    doing.answered = true;
    if (live.busy.get(name) === doing) _ctrListSoon(live);
  }
  _ctrRedraw();
  return error;
}

async function _ctrDo(op, name) {
  const live = _ctrLive;
  if (!await _ctrUnlock(live)) return;
  const error = await _ctrRun(live, op, name);
  if (error) showToast(t('{name}: {error}', { name, error }), 'error');
}

/** *op* on every picked container that is shown, a few at a time. */
async function _ctrBulk(op) {
  const live = _ctrLive;
  const names = _ctrPicked();
  if (!names.length || !await _ctrUnlock(live) || _ctrLive !== live) return;
  const total = names.length;
  live.failed.clear();
  live.running = total;
  let failures = 0;
  const work = async () => {
    for (let name = names.shift(); name !== undefined; name = names.shift()) {
      // After a drop the rest is not sent: nobody has unlocked the new socket.
      const error = _ctrLive === live && live.up ? await _ctrRun(live, op, name) : t('the live connection was lost');
      if (error) { failures += 1; live.failed.set(name, error); }
      live.running -= 1;
      if (_ctrLive === live) _ctrRedraw();
    }
  };
  await Promise.all(Array.from({ length: CTR_BULK_AT_ONCE }, work));
  if (failures) showToast(t('{failed} of {total} containers failed', { failed: failures, total }), 'error');
  else showToast(tn('Done: {n} container', 'Done: {n} containers', total), 'success');
}

/** The names that can be picked: every row shown, in order. */
function _ctrShown() {
  return _ctrDom && _ctrCanAct() ? [..._ctrDom.rows.values()].map(row => row.c.name) : [];
}

/** What a bulk action would touch: never a row the filter hides. */
function _ctrPicked() { return _ctrShown().filter(name => ctrState.picked.has(name)); }

function _ctrDrawBulk() {
  const bar = document.getElementById('ctr-bulk');
  const all = document.getElementById('ctr-pick-all');
  if (!bar || !all) return;
  const live = _ctrCanAct() ? _ctrLive : null;
  const picked = _ctrPicked().length;
  all.hidden = !live;
  bar.hidden = !live || !(picked || live.running);
  if (bar.hidden) return;
  document.getElementById('ctr-bulk-count').textContent = live.running
    ? tn('{n} container to go', '{n} containers to go', live.running) : t('{n} selected', { n: picked });
  for (const button of /** @type {NodeListOf<HTMLButtonElement>} */ (bar.querySelectorAll('[data-ctr-bulk]'))) button.disabled = !!live.running;
}

let _ctrLastPick = '';
delegateClick('[data-ctr-pick]', (el, ev) => {
  const box = /** @type {HTMLInputElement} */ (el);
  const name = box.dataset.ctrPick;
  const shown = _ctrShown();
  const [from, to] = [ev.shiftKey ? shown.indexOf(_ctrLastPick) : -1, shown.indexOf(name)];
  const range = from < 0 ? [name] : shown.slice(Math.min(from, to), Math.max(from, to) + 1);
  for (const one of range) {
    if (box.checked) ctrState.picked.add(one);
    else ctrState.picked.delete(one);
  }
  _ctrLastPick = name;
  _ctrRedraw();
});
delegateClick('#ctr-pick-all', () => {
  for (const name of _ctrShown()) ctrState.picked.add(name);
  _ctrRedraw();
});
delegateClick('#ctr-bulk-clear', () => {
  ctrState.picked.clear();
  if (_ctrLive) { _ctrLive.failed.clear(); _ctrLive.said.clear(); }
  _ctrRedraw();
});
delegateClick('[data-ctr-bulk]', (btn) => { if (_ctrCanAct()) _ctrBulk(btn.dataset.ctrBulk); });
delegateClick('[data-ctr-op]', (btn) => {
  if (!_ctrCanAct()) return;
  if (btn.dataset.ctrOp !== 'kill') { _ctrDo(btn.dataset.ctrOp, btn.dataset.name); return; }
  _ctrLive.asking = btn.dataset.name;
  _ctrRedraw();
  /** @type {HTMLElement} */ (document.querySelector('[data-ctr-ask="no"]')).focus();
});
delegateClick('[data-ctr-ask]', (btn) => {
  if (!_ctrLive) return;
  _ctrLive.asking = '';
  _ctrRedraw();
  if (btn.dataset.ctrAsk === 'kill' && _ctrCanAct()) _ctrDo('kill', btn.dataset.name);
});
document.addEventListener('keydown', (ev) => {
  if (ev.key !== 'Escape' || !_ctrLive || !_ctrLive.asking || document.querySelector('.modal.open')) return;
  _ctrLive.asking = '';
  _ctrRedraw();
});

/** @param {'live'|'reconnecting'|'snapshot'|''} mode @param {string=} why */
function _ctrPill(mode, why) {
  const pill = document.getElementById('ctr-live-pill');
  if (!pill) return;
  const words = { live: t('Live'), reconnecting: t('Reconnecting…'), snapshot: t('Snapshot') }[mode] || '';
  pill.hidden = !words;
  pill.className = `ctr-state ctr-live-pill ${{ live: 'running', reconnecting: 'partial' }[mode] || 'stopped'}`;
  pill.textContent = why ? `${words}: ${why}` : words;
}


/* ── Live container logs (M11) ───────────────────────────────────────── */
// Opening logs is a signed task (TOTP). The agent sends the last lines, then
// streams new ones while this view polls; closing it (or 15 s without a poll)
// stops the agent.
const logView = { session: null, after: 0, timer: null, initialShown: false,
                  lines: [], ansi: null, wrap: false, timestamps: 'off' };
//: The viewer keeps this many lines; past it the oldest go, as in a terminal's
//: scrollback.
const LOG_VIEW_MAX = 5000;

function _logEls() {
  let overlay = document.getElementById('ctr-logs-overlay');
  if (!overlay) {
    overlay = document.createElement('div');
    overlay.className = 'modal-overlay';
    overlay.id = 'ctr-logs-overlay';
    const modal = document.createElement('div');
    modal.className = 'modal modal-wide ctr-logs-modal';
    modal.id = 'ctr-logs-modal';
    modal.setAttribute('role', 'dialog');
    modal.setAttribute('aria-modal', 'true');
    modal.innerHTML = `<div class="modal-title"><span id="ctr-logs-title">${t('Logs')}</span>
        <button class="modal-close" type="button" id="ctr-logs-close" aria-label="${escAttr(t('Close'))}">
          <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
        </button></div>
      <div class="ctr-logs-bar">
        <span class="ctr-logs-state" id="ctr-logs-state">${escHtml(t('Waiting for the agent…'))}</span>
        <button class="btn btn-outline btn-xs" type="button" id="ctr-logs-wrap" aria-pressed="false">${t('Wrap lines')}</button>
        <button class="btn btn-outline btn-xs" type="button" id="ctr-logs-ts" aria-pressed="false">${t('Timestamps')}</button>
        <button class="btn btn-outline btn-xs" type="button" id="ctr-logs-copy">${t('Copy')}</button>
      </div>
      <pre class="ctr-logs term" id="ctr-logs-body" tabindex="0"></pre>`;
    document.body.append(overlay, modal);
    overlay.addEventListener('click', closeContainerLogs);
    modal.querySelector('#ctr-logs-close').addEventListener('click', closeContainerLogs);
    modal.querySelector('#ctr-logs-wrap').addEventListener('click', (/** @type {MouseEvent} */ ev) => {
      logView.wrap = !logView.wrap;
      /** @type {HTMLElement} */ (ev.currentTarget).setAttribute('aria-pressed', String(logView.wrap));
      document.getElementById('ctr-logs-body').classList.toggle('term-wrap', logView.wrap);
    });
    modal.querySelector('#ctr-logs-ts').addEventListener('click', (/** @type {MouseEvent} */ ev) => {
      logView.timestamps = logView.timestamps === 'off' ? 'time' : 'off';
      /** @type {HTMLElement} */ (ev.currentTarget).setAttribute('aria-pressed', String(logView.timestamps === 'time'));
      _renderLogLines();
    });
    modal.querySelector('#ctr-logs-copy').addEventListener('click', _copyLogLines);
    document.addEventListener('keydown', (ev) => {
      if (ev.key === 'Escape' && modal.classList.contains('open')) closeContainerLogs();
    });
  }
  return { overlay, modal: document.getElementById('ctr-logs-modal'),
           body: document.getElementById('ctr-logs-body'), state: document.getElementById('ctr-logs-state') };
}

//: Redraws every kept line, for a change of how they are shown.
function _renderLogLines() {
  const body = document.getElementById('ctr-logs-body');
  if (!body) return;
  logView.ansi = termNewState();
  body.innerHTML = logView.lines.length
    ? termHtml(logView.lines.join('\n'), { timestamps: logView.timestamps }, logView.ansi) + '\n' : '';
}

//: New lines onto the end; the colour state carries on from the line before.
function _appendLogLines(lines) {
  if (!lines.length) return;
  logView.lines.push(...lines);
  if (logView.lines.length > LOG_VIEW_MAX) {
    logView.lines.splice(0, logView.lines.length - LOG_VIEW_MAX);
    _renderLogLines();
    return;
  }
  document.getElementById('ctr-logs-body').insertAdjacentHTML('beforeend',
    termHtml(lines.join('\n'), { timestamps: logView.timestamps }, logView.ansi) + '\n');
}

async function _copyLogLines() {
  const text = termPlain(logView.lines.join('\n'), { timestamps: logView.timestamps });
  try {
    await navigator.clipboard.writeText(text);
    showToast(tn('Copied {n} line', 'Copied {n} lines', logView.lines.length), 'success');
  } catch {
    showToast(t('The browser would not let the page copy; select the text instead.'), 'error');
  }
}

async function openContainerLogs(hostId, name) {
  const totp = await totpPrompt(t('Reading the logs of {name} shows everything those containers printed.', { name }));
  if (!totp) return;
  let opened;
  try {
    opened = await apiJson(`/api/v1/hosts/${hostId}/containers/${encodeURIComponent(name)}/logs/`,
      { method: 'POST', body: JSON.stringify({ totp: totp.trim(), tail: 200 }) });
  } catch (e) { showToast(e.message, 'error'); return; }
  const els = _logEls();
  Object.assign(logView, { session: opened.session, after: 0, initialShown: false,
                           lines: [], ansi: termNewState() });
  document.getElementById('ctr-logs-title').textContent = t('Logs — {name}', { name });
  els.body.textContent = '';
  els.state.textContent = t('Waiting for the agent (up to one check-in)…');
  els.overlay.classList.add('open');
  els.modal.classList.add('open');
  els.body.focus();
  clearPollingInterval(logView.timer);
  logView.timer = pollingInterval(_pollContainerLogs, 1500);
  _pollContainerLogs();
}

async function _pollContainerLogs() {
  if (!logView.session) return;
  const els = _logEls();
  let body;
  try {
    body = await apiJson(`/api/v1/hosts/log-tails/${logView.session}/?after=${logView.after}`);
  } catch { return; /* state-ok: the next poll refetches the log tail */ }
  // Follow the tail only while the reader is already at the bottom; someone
  // scrolled up to read is left where they are.
  const atBottom = els.body.scrollTop + els.body.clientHeight >= els.body.scrollHeight - 8;
  if (!logView.initialShown && body.initial) {
    _appendLogLines(String(body.initial).split('\n'));
    logView.initialShown = true;
  }
  const fresh = [];
  for (const [seq, line] of body.lines) {
    fresh.push(line);
    logView.after = seq;
  }
  _appendLogLines(fresh);
  els.state.textContent = body.task_state === 'failed' ? t('The agent could not read the logs.')
    : body.task_state === 'completed'
      ? (body.live ? t('Live — new lines appear as they are written.') : t('Stopped.'))
      : t('Waiting for the agent (up to one check-in)…');
  if (atBottom) els.body.scrollTop = els.body.scrollHeight;
}

function closeContainerLogs() {
  const els = _logEls();
  els.overlay.classList.remove('open');
  els.modal.classList.remove('open');
  clearPollingInterval(logView.timer);
  if (logView.session) {
    fetch(`/api/v1/hosts/log-tails/${logView.session}/`, {
      method: 'DELETE', credentials: 'same-origin', headers: { 'X-CSRFToken': getCsrf() } });
  }
  logView.session = null;
}


/* ── Images, volumes, networks (14.3) ────────────────────────────────── */
// One fetch per host (and per refresh) feeds all three tabs. What uses each
// object comes from the containers' own edges. What the live channel adds and
// everything that removes one is in vigil-container-resources.js.

async function loadDockerResources(hostId) {
  let body = null;
  try {
    body = await apiJson(`/api/v1/hosts/${encodeURIComponent(hostId)}/docker/`);
  } catch (e) {
    if (hostId !== containersHostId) return;
    ctrState.docker = ctrWithLive(null);
    if (ctrState.docker && ctrState.docker.images) { _renderCtrPanel(); return; }
    if (ctrState.tab === 'containers') { renderDockerContainers(hostId); return; }
    // The panel draws the loading state while the retry is out.
    _renderCtrPanel();
    const el = document.getElementById(`ctr-${ctrState.tab}`);
    if (el) showLoadFailure(el, t('this host\'s images, volumes and networks'), e, () => loadDockerResources(hostId));
    return;
  }
  if (hostId !== containersHostId) return;
  ctrShowDocker(body);
}

/** Show *body*, with the live rows over it: the counts, and the open tab. */
function ctrShowDocker(body) {
  ctrState.docker = ctrWithLive(body);
  for (const kind of ['images', 'volumes', 'networks']) {
    const el = document.getElementById(`ctr-n-${kind}`);
    const rows = ctrState.docker && ctrState.docker[kind];
    if (el) el.textContent = rows && rows.length ? String(rows.length) : '';
  }
  if (ctrState.tab !== 'containers') _renderCtrPanel();
}

function _ctrUsed(kind, item) {
  if (kind === 'images') return item.used_by.length > 0;
  if (kind === 'volumes') return item.used_by.length > 0;
  return item.containers.length > 0;
}

function _ctrResourceMatches(kind, item) {
  const q = ctrState.q.toLowerCase();
  const text = kind === 'images' ? [item.short_id, ...item.tags, ...item.used_by]
    : kind === 'volumes' ? [item.name, item.stack, ...item.used_by.map(u => u.container)]
      : [item.name, item.stack, item.driver, ...item.subnets, ...item.containers.map(c => c.container)];
  if (q && !text.some(v => (v || '').toLowerCase().includes(q))) return false;
  switch (ctrState.chip) {
    case 'used': return _ctrUsed(kind, item);
    case 'unused': return !_ctrUsed(kind, item) && !(kind === 'networks' && item.builtin);
    case 'dangling': return kind === 'images' && item.dangling;
    default: return true;
  }
}

function _bytes(n) { return n === null || n === undefined ? '—' : formatBytes(n); }

function _renderStorageStrip() {
  const strip = document.getElementById('ctr-storage');
  const show = ctrState.tab === 'images' || ctrState.tab === 'volumes';
  strip.hidden = !show;
  if (!show) return;
  const u = ctrState.docker && ctrState.docker.usage;
  const measuring = !!(_ctrLive && _ctrLive.measuring);
  const measure = `<button class="btn btn-outline btn-xs" type="button" data-ctr-measure${measuring ? ' disabled' : ''}>${escHtml(measuring ? t('Measuring…') : u ? t('Measure again') : t('Measure storage'))}</button>`;
  if (!u) {
    strip.innerHTML = `<span class="ctr-storage-note">${escHtml(t('Volume sizes and what pruning would free need a measurement: the engine walks every volume, so it runs when you ask.'))}</span>${measure}`;
    return;
  }
  const cell = (label, size, free) => `<div class="ctr-storage-cell"><span class="ctr-storage-label">${escHtml(label)}</span>
      <span class="ctr-storage-size">${_bytes(size)}</span>
      ${free ? `<span class="ctr-storage-free">${t('{size} reclaimable', { size: _bytes(free) })}</span>` : ''}</div>`;
  strip.innerHTML = cell(t('Images'), u.images_size, u.images_reclaimable)
    + cell(t('Volumes'), u.volumes_size, u.volumes_reclaimable)
    + cell(t('Containers'), u.containers_size, 0)
    + cell(t('Build cache'), u.build_cache_size, u.build_cache_reclaimable)
    + `<span class="ctr-storage-note">${escHtml(t('measured {when}', { when: timeAgo(u.read_at) || '' }))}</span>${measure}`;
}

function _renderCtrChips() {
  const wrap = document.getElementById('ctr-filter-chips');
  wrap.innerHTML = ctrChipChoices(ctrState.tab).map(([v, label]) => `<button type="button"
      class="chip ctr-chip${ctrState.chip === v ? ' is-on' : ' chip-muted'}" data-ctr-chip="${escAttr(v)}"
      aria-pressed="${ctrState.chip === v}">${escHtml(label)}</button>`).join('');
  // Pruning images is what frees space after container churn, so the tab
  // people land on offers it too.
  const pull = `<button class="btn btn-outline btn-xs" type="button" data-ctr-pull>${t('Pull image…')}</button>`;
  const prune = `<button class="btn btn-outline btn-xs" type="button" data-ctr-prune>${t('Prune…')}</button>`;
  const acts = { containers: `${pull} ${prune}`, images: `${pull} ${prune}`, volumes: prune, networks: prune };
  document.getElementById('ctr-tab-actions').innerHTML = ctrState.canChange === false ? '' : acts[ctrState.tab] || '';
  /** @type {HTMLInputElement} */ (document.getElementById('ctr-filter-q')).placeholder = {
    containers: t('Filter by name, image or stack…'), images: t('Filter by tag, id or container…'),
    volumes: t('Filter by name, stack or container…'), networks: t('Filter by name, subnet or container…'),
    updates: t('Filter by container or policy…'),
  }[ctrState.tab];
}

//: The engine's own marker for an image with no tag.
const CTR_NONE = '&lt;none&gt;';  // i18n-ignore

function _usedBy(list) {
  return list.length ? list.map(x => `<span class="chip chip-muted">${escHtml(x)}</span>`).join(' ')
    : `<span class="ctr-unused">${t('unused')}</span>`;
}


/* The tab id as words a person reads. One noun per kind, chosen by the
   sentence's own count: `total` is the whole list's phrase, `shown` the
   filtered one's. */
/** @param {string} kind @param {number} total @param {number} shown @returns {{all: string, some: string}} */
function ctrKindPhrase(kind, total, shown) {
  if (kind === 'images') {
    return { all: tn('{n} image', '{n} images', total),
             some: tn('{shown} of {n} images', '{shown} of {n} images', total, { shown }) };
  }
  if (kind === 'volumes') {
    return { all: tn('{n} volume', '{n} volumes', total),
             some: tn('{shown} of {n} volumes', '{shown} of {n} volumes', total, { shown }) };
  }
  return { all: tn('{n} network', '{n} networks', total),
           some: tn('{shown} of {n} networks', '{shown} of {n} networks', total, { shown }) };
}

//: The same noun without a count, for a sentence naming the kind.
/** @param {string} kind @returns {string} */
function ctrKindName(kind) {
  if (kind === 'images') return t('images');
  if (kind === 'volumes') return t('volumes');
  return t('networks');
}

function _renderImages(items) {
  return `<table class="ctr-table ctr-res-table ctr-img-table"><thead><tr><th>${t('Image')}</th><th>${t('ID')}</th><th class="num">${t('Size')}</th>
      <th>${t('Created')}</th><th>${t('Used by')}</th><th></th></tr></thead><tbody>${items.map(i => `<tr>
      <td>${ctrResourcePick('images', i)}${i.tags.length ? i.tags.map(tag => `<div class="ctr-name">${escHtml(tag)}</div>`).join('') : `<span class="ctr-unused">${CTR_NONE} ${t('dangling')}</span>`}</td>
      <td class="ctr-image">${escHtml(i.short_id)}</td>
      <td class="ctr-stat">${_bytes(i.size)}</td>
      <td class="ctr-image">${escHtml(i.created ? timeAgo(i.created) : '')}</td>
      <td>${_usedBy(i.used_by)}</td>
      <td class="ctr-fix">${ctrResourceRemoveButton('images', i)}</td>
    </tr>`).join('')}</tbody></table>`;
}

function _renderVolumes(items) {
  return `<table class="ctr-table ctr-res-table ctr-vol-table"><thead><tr><th>${t('Volume')}</th><th>${t('Stack')}</th><th class="num">${t('Size')}</th>
      <th>${t('Mounted by')}</th><th>${t('Driver')}</th><th></th></tr></thead><tbody>${items.map(v => `<tr>
      <td>${ctrResourcePick('volumes', v)}<div class="ctr-name">${escHtml(v.name)}</div><div class="ctr-svc">${escHtml(v.mountpoint)}</div></td>
      <td>${escHtml(v.stack || '')}</td>
      <td class="ctr-stat">${_bytes(v.size)}</td>
      <td>${v.used_by.length ? v.used_by.map(u => `<span class="chip chip-muted" title="${escAttr(u.destination)}${u.rw ? '' : ' ' + escAttr(t('(read-only)'))}">${escHtml(u.container)}</span>`).join(' ') : `<span class="ctr-unused">${t('unused')}</span>`}</td>
      <td class="ctr-image">${escHtml(v.driver)}</td>
      <td class="ctr-fix">${ctrResourceRemoveButton('volumes', v)}</td>
    </tr>`).join('')}</tbody></table>`;
}

function _renderNetworks(items) {
  return `<table class="ctr-table ctr-res-table ctr-net-table"><thead><tr><th>${t('Network')}</th><th>${t('Driver')}</th><th>${t('Subnet')}</th>
      <th>${t('Containers')}</th><th>${t('Stack')}</th><th></th></tr></thead><tbody>${items.map(n => `<tr>
      <td>${ctrResourcePick('networks', n)}<div class="ctr-name">${escHtml(n.name)}</div>${n.internal ? `<div class="ctr-svc">${t('internal')}</div>` : ''}</td>
      <td class="ctr-image">${escHtml(n.driver)}${n.scope && n.scope !== 'local' ? ' · ' + escHtml(n.scope) : ''}</td>
      <td class="ctr-image ctr-subnets">${n.subnets.map(x => `<div title="${escAttr(x)}">${escHtml(x)}</div>`).join('')}</td>
      <td>${n.containers.length ? n.containers.map(c => `<span class="chip chip-muted">${escHtml(c.container)}${c.ip ? ' <span class="ctr-ip">' + escHtml(c.ip) + '</span>' : ''}</span>`).join(' ') : `<span class="ctr-unused">${t('none')}</span>`}</td>
      <td>${escHtml(n.stack || '')}</td>
      <td class="ctr-fix">${ctrResourceRemoveButton('networks', n)}</td>
    </tr>`).join('')}</tbody></table>`;
}

function _renderCtrPanel() {
  if (!containersHostId) return;   // nothing chosen yet: the empty state shows
  _renderStorageStrip();
  ctrDrawResourceBulk();
  if (_ctrLive && _ctrOnResourceTab()) ctrReadResources(_ctrLive);
  const kind = ctrState.tab;
  if (kind === 'containers') { renderDockerContainers(containersHostId, true); return; }
  if (kind === 'updates') { _renderUpdateHistory(); return; }
  const el = document.getElementById(`ctr-${kind}`);
  const body = ctrState.docker;
  if (!body || !body[kind]) { el.innerHTML = loadingHtml(); return; }
  const all = body[kind];
  const items = all.filter(item => _ctrResourceMatches(kind, item));
  const countEl = document.getElementById('docker-count');
  const phrases = ctrKindPhrase(kind, all.length, items.length);
  countEl.textContent = items.length === all.length ? phrases.all : phrases.some;
  if (!all.length) {
    el.innerHTML = `<div class="docker-empty">${escHtml(t('No {kind} reported yet. The host sends them with its next check-in (agent 2026.14.3 or newer).', { kind: ctrKindName(kind) }))}</div>`;
    return;
  }
  el.innerHTML = items.length
    ? (kind === 'images' ? _renderImages(items) : kind === 'volumes' ? _renderVolumes(items) : _renderNetworks(items))
    : `<div class="docker-empty">${escHtml(t('No {kind} match this filter.', { kind: ctrKindName(kind) }))}</div>`;
}

function _stackUpdateBadge(stack) {
  const p = typeof managedStackUpdatePolicy === 'function' ? managedStackUpdatePolicy(stack) : null;
  return p ? `<span class="chip chip-muted ctr-pol" title="${escAttr(t('Auto-update policy {name}', { name: p.name }))}">${escHtml(p.mode)}: ${escHtml(p.name)}</span>` : '';
}

function fetchUpdateRuns(hostId) {
  return fetch(`/api/v1/stacks/update-runs/?host=${encodeURIComponent(hostId)}`,
    { credentials: 'same-origin' })
    .then((/** @type {Response} */ r) => (r.ok ? r.json() : { runs: [] }))
    .then((d) => d.runs || [])
    .catch(() => []);
}

function _ctrRunWord(state) {
  if (state === 'queued') return t('queued');
  if (state === 'running') return t('running');
  if (state === 'succeeded') return t('succeeded');
  if (state === 'rolled_back') return t('rolled back');
  return t('failed');
}

function _renderUpdateHistory() {
  const el = document.getElementById('ctr-updates');
  if (!el) return;
  const all = (ctrState.raw && ctrState.raw.runs) || [];
  const q = ctrState.q;
  const runs = q
    ? all.filter(r => `${r.container} ${r.policy}`.toLowerCase().includes(q.toLowerCase()))
    : all;
  const n = document.getElementById('ctr-n-updates');
  if (n) n.textContent = /** @type {string} */ (all.length || '');
  const countEl = document.getElementById('docker-count');
  if (countEl && ctrState.tab === 'updates') {
    countEl.textContent = tn('{n} update', '{n} updates', all.length);
  }
  if (!runs.length) {
    el.innerHTML = `<div class="docker-empty">${all.length
      ? escHtml(t('No updates match this filter.'))
      : escHtml(t('No container updates yet — they appear when an auto-update policy runs.'))}</div>`;
    return;
  }
  const here = new Set(_ctrRows().map(c => c.name));
  const gone = (run) => ctrState.canChange !== false && !here.has(run.container) && !['queued', 'running'].includes(run.state);
  const when = (/** @type {string} */ iso) => String(iso || '').slice(0, 16).replace('T', ' ');
  el.innerHTML = `<table class="ctr-table">
    <thead><tr><th>${t('Container')}</th><th>${t('Policy')}</th><th>${t('State')}</th>
      <th>${t('Image')}</th><th>${t('When')}</th></tr></thead><tbody>` + runs.map((r) => {
    const digest = `${(r.old_image_digest || '').slice(7, 19)} → ${(r.new_image_digest || '').slice(7, 19)}`;
    const lastLine = r.log ? String(r.log).trim().split('\n').pop() : '';
    return `<tr>
      <td>${escHtml(r.container)}${gone(r) ? ` <button class="btn btn-xs btn-outline" data-ctr-forget="${escAttr(r.container)}" title="${escAttr(t('It is no longer on this host. Delete its history here.'))}">${t('Forget')}</button>` : ''}</td>
      <td>${escHtml(r.policy)}</td>
      <td><span class="ctr-state ${escAttr(r.state)}">${escHtml(_ctrRunWord(r.state))}</span></td>
      <td class="ctr-image" title="${escAttr(r.log || '')}">${escHtml(digest)}${lastLine ? `<div class="ctr-svc">${escHtml(lastLine)}</div>` : ''}</td>
      <td>${escHtml(when(r.finished_at || r.started_at))}</td>
    </tr>`;
  }).join('') + '</tbody></table>';
}

function setCtrTab(tab) {
  ctrState.tab = tab;
  ctrState.chip = '';
  document.querySelectorAll('[data-ctr-tab]').forEach((/** @type {HTMLElement} */ t) => {
    const on = t.dataset.ctrTab === tab;
    t.classList.toggle('is-on', on);
    t.setAttribute('aria-selected', on ? 'true' : 'false');
  });
  document.querySelectorAll('[data-ctr-panel]').forEach((/** @type {HTMLElement} */ p) => { p.hidden = p.dataset.ctrPanel !== tab; });
  _renderCtrChips();
  _renderCtrPanel();
  try { sessionStorage.setItem('vigil-ctr-tab', tab); } catch (e) { /* state-ok: private window */ }
}

delegateClick('[data-ctr-pick-host]', () => pickContainersHost());
delegateClick('[data-ctr-host]', (el) => selectContainersHost(el.dataset.ctrHost));
delegateClick('[data-ctr-tab]', (el) => setCtrTab(el.dataset.ctrTab));
delegateClick('[data-ctr-chip]', (el) => {
  ctrState.chip = el.dataset.ctrChip;
  _renderCtrChips();
  _renderCtrPanel();
});
delegateClick('[data-ctr-task]', (el) => {
  if (!containersHostId) return;
  const inputs = el.dataset.ctrInput ? { [el.dataset.ctrInput]: el.dataset.ctrValue } : {};
  openBuiltinTask(el.dataset.ctrTask, containersHostId, inputs);
});

let _ctrFilterTimer = null;
document.addEventListener('input', (/** @type {InputEvent} */ ev) => {
  if (/** @type {HTMLInputElement} */ (ev.target).id !== 'ctr-filter-q') return;
  clearTimeout(_ctrFilterTimer);
  _ctrFilterTimer = setTimeout(() => { ctrState.q = /** @type {HTMLInputElement} */ (ev.target).value.trim(); _renderCtrPanel(); }, 120);
});

document.addEventListener('change', (ev) => {
  const el = /** @type {HTMLSelectElement} */ (ev.target);
  if (el.id === 'ctr-sort') _ctrChangeView({ sort: el.value });
});

// "/" is the search page's key everywhere else (vigil-search.js), so this one
// listens first and keeps the key to itself.
document.addEventListener('keydown', (ev) => {
  const target = /** @type {HTMLElement} */ (ev.target);
  const typing = target.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName);
  if (ev.key !== '/' || ev.ctrlKey || ev.metaKey || ev.altKey || typing) return;
  if (!_ctrPageShown() || !containersHostId || document.querySelector('.modal.open')) return;
  ev.preventDefault();
  ev.stopPropagation();
  document.getElementById('ctr-filter-q').focus();
}, true);

document.addEventListener('DOMContentLoaded', () => {
  _ctrLoadView();
  let tab = 'containers';
  try { tab = sessionStorage.getItem('vigil-ctr-tab') || 'containers'; } catch (e) { /* state-ok: private window */ }
  if (CTR_CHIPS[tab]) setCtrTab(tab);
});
