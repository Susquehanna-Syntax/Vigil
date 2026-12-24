// @ts-check
// vigil-host-cards.js
// Owns: Dashboard host cards, host page, host CRUD actions,
//   pin bar (Monitor page), and the host dropdown selector.
// HTML: templates/pages/_dashboard.html (host cards), templates/pages/_monitor.html
//   (pin bar + dropdown), and the host page in templates/pages/_host.html.
// Depends on: vigil-utils.js (apiPost, apiJson, showToast, escHtml,
//   formatBytes, _formatBytesPerSec, groupByLabel, computeRates),
//   vigil-deploy.js (_deployHostCache invalidated on delete).
// API: GET/PATCH /api/v1/hosts/{id}/, PUT/DELETE /api/v1/hosts/{id}/pin/,
//   GET /api/v1/metrics/{id}/...,
//   POST /api/v1/hosts/{id}/{approve,reject}/, DELETE /api/v1/hosts/{id}/,
//   POST /api/v1/hosts/{id}/{lock,unlock,wipe/request,wipe/approve/<n>}/

/** @typedef {{id: string, hostname: string, os: string, ip: string, kernel: string, status: string,
 *  mode: string, modeDisplay: string, lastCheckin: string, agentVersion: string,
 *  agentSupported: string, agentOutdated: string, tags: string, siteName: string,
 *  siteId: string}} HostCardDataset */

/* ── Host page ─────────────────────────────────────────────────── */
/** @type {HTMLElement} */
const panel = document.getElementById('page-host');
//: The page the host was opened from: where Back goes, and what the sidebar marks.
let _hostFrom = 'dashboard';

/** @param {{dataset: {[k: string]: string | undefined}}} card @returns {void} */
function openHostDetail(card) {
  const d = card.dataset;
  /** @type {HTMLElement} */ (document.getElementById('detail-hostname')).textContent = d.hostname;
  /** @type {HTMLElement} */ (document.getElementById('detail-meta')).textContent =
    d.os + ' · ' + d.ip + (d.kernel ? ' · ' + d.kernel : '');

  const logoEl = document.getElementById('detail-os-logo');
  if (logoEl) {
    logoEl.replaceChildren();
    logoEl.appendChild(osLogoNode(d.os));
  }

  const dot = /** @type {HTMLElement} */ (document.getElementById('detail-status-dot'));
  dot.className = 'status-dot ' + d.status;

  const statusNames = {online: t('Online'), offline: t('Offline'), pending: t('Pending Enrollment')};
  /** @type {HTMLElement} */ (document.getElementById('detail-status-text')).textContent = statusNames[d.status] || d.status;

  const badge = /** @type {HTMLElement} */ (document.getElementById('detail-mode-badge'));
  badge.textContent = d.modeDisplay;
  badge.className = 'mode-badge mode-' + d.mode;

  // The supported-agent window's state (issue #67): painted from the card's own
  // data so it appears with the rest of the host page, and settled again by
  // _refreshDetailAgentVersion from the API. An element that never had this
  // state at all — the inventory page's synthesized row, say — carries neither
  // datum, and "unknown" there means "I was not told", which shows no pill.
  _renderDetailAgentSupport(d.agentVersion || '',
                            d.agentSupported === '0' ? false : (d.agentSupported === '1' ? true : undefined),
                            d.agentOutdated === '1');

  /** @type {HTMLElement} */ (document.getElementById('detail-last-checkin')).textContent =
    d.lastCheckin ? t('Recent') : t('Never');

  // Agent version — colour mint when it matches the server's expected
  // version, peach when it's behind (the same signal the "Agent
  // outdated" alert uses). Paint instantly from the (possibly stale)
  // card data, then refresh from the API so a just-updated agent shows
  // its new version without a full page reload.
  _renderDetailAgentVersion(d.agentVersion || '');
  // A previous host's update line must never show on the next host; the API
  // refresh below paints the real one.
  _renderDetailAgentUpdate(null);
  _renderDetailLostMode(null);
  _renderDetailLostDevice(null, null);
  _renderDetailAgentKey(null);
  _refreshDetailAgentVersion(d.id);
  _refreshDetailAgentSupport(d.id);

  // Force-update control: only meaningful when the host actually runs
  // tasks (monitor-mode agents never will).
  const updateBtn = /** @type {HTMLElement} */ (document.getElementById('detail-update-agent-btn'));
  if (updateBtn) updateBtn.hidden = d.mode === 'monitor';

  // Quick actions for this host's mode and state, wired here.
  _renderDetailActions(d);

  // Store host identity on the panel for the delete button.
  panel.dataset.hostId = d.id;
  panel.dataset.hostname = d.hostname;

  const from = document.querySelector('.page.active')?.id.replace(/^page-/, '') || 'dashboard';
  if (from !== 'host') _hostFrom = from;
  navigateTo('host');
  const icon = /** @type {HTMLElement|null} */ (document.querySelector(`.sidebar-icon[data-page="${_hostFrom}"]`));
  icon?.classList.add('active');
  _sbFollowPage(_hostFrom, icon);
  /** @type {HTMLElement|null} */ (document.querySelector('.tab[data-tab="host-overview"]'))?.click();
  document.getElementById('detail-hostname').focus({ preventScroll: true });

  // Tags — initial render from card data, then refresh from API.
  _renderDetailTags(d.id, (d.tags || '').split(',').filter(Boolean));
  _refreshDetailTags(d.id);
  _loadDetailDependsOn(d.id);
  _loadDetailLifecycle(d.id);

  // Fetch live metrics for this host
  loadDetailMetrics(d.id);

  // Security score — hidden until we know the host has a summary.
  _loadDetailScore(d.id);

  // Encryption (recovery-key escrow, esc.1b) — hidden for hosts whose
  // agent never reported and for operators the API will not answer.
  loadHostEncryption(d.id);

  // AV / disk encryption / local admins — always shown; "not reported" is
  // the honest answer for an agent too old to probe.
  _loadDetailSecurity(d.id);

  // What Jackil links to this host — its own section, hidden until asked.
  loadJackilRelated('host', d.id);
}

/** Opens a host by id, from a link or a page that holds no card of it.
 *  @param {string} hostId @returns {Promise<void>} */
async function openHostPage(hostId) {
  let h;
  try {
    h = await apiJson(`/api/v1/hosts/${encodeURIComponent(hostId)}/`);
  } catch (e) {
    showToast(e.message, 'error');
    return;
  }
  const flag = (value) => (value === undefined ? '' : (value ? '1' : '0'));
  const modes = { monitor: t('Monitor'), managed: t('Managed'), full_control: t('Full Control') };
  openHostDetail({ dataset: {
    id: h.id, hostname: h.hostname, os: h.os || t('Unknown OS'), ip: h.ip_address || '—', kernel: h.kernel || '',
    status: h.status, mode: h.mode, modeDisplay: modes[h.mode] || h.mode, lastCheckin: h.last_checkin || '',
    agentVersion: h.agent_version || '', agentSupported: flag(h.agent_supported),
    agentOutdated: flag(h.agent_outdated), tags: (h.tags || []).join(','),
  } });
}

/* ── "Related in Jackil" (the host page) ─────────────────────────────────── */

// A helpdesk outage, a missing key or an old Jackil are all normal states of
// this section: the view shows the reason or gets out of the way, and never
// fails because another server did.
//
// `stillCurrent()` is the caller's staleness check — it returns true while the
// view still shows `id`, since in flight the host page, the Monitor page or the
// run modal may have moved on to something else.
async function renderJackilRelated(section, body, kind, id, stillCurrent) {
  if (!section || !body) return;
  let data = null;
  try {
    const resp = await fetch(`/api/v1/jackil/related/?type=${encodeURIComponent(kind)}&id=${encodeURIComponent(id)}`,
      { credentials: 'same-origin' });
    if (resp.ok) data = await resp.json();
  } catch { /* state-ok: no answer at all is the same as an unreachable Jackil — the section hides itself */ }

  if (!stillCurrent()) return;
  if (!data || data.configured === false) { section.hidden = true; return; }

  section.hidden = false;
  if (!data.available) {
    body.innerHTML = `<div class="muted-span">${escHtml(data.message || '')}</div>`;
    return;
  }

  const links = data.links || [];
  const items = data.items || [];
  if (!links.length && !items.length) {
    body.innerHTML = `<div class="muted-span">${escHtml(t('Nothing in Jackil is linked to this {kind} yet.', { kind }))}</div>`;
    return;
  }

  let html = '';
  for (const link of links) {
    const status = link.status
      ? `<div class="jackil-link-status" data-css="color: ${_jackilToneColor(link.tone)};">${escHtml(link.status)}</div>`
      : '';
    html += `<div>${escHtml(link.relation)} · ${_jackilLink(link.url, link.label)}</div>${status}`;
  }
  if (items.length) {
    html += `<div class="jackil-related-label">${escHtml(t('Jackil Items'))}</div>`;
    for (const item of items) {
      html += `<div>${_jackilLink(item.url, item.name)}</div>`;
    }
  }
  body.innerHTML = html;
}

// Two-line wrapper for the host page.
function loadJackilRelated(kind, id) {
  renderJackilRelated(document.getElementById('detail-jackil-section'), document.getElementById('detail-jackil-body'),
    kind, id, () => panel.dataset.hostId === String(id));
}

function _jackilToneColor(tone) {
  return {
    ok: 'var(--mint-ink)',
    bad: 'var(--rose-ink)',
    warn: 'var(--peach-ink)',
    info: 'var(--sky-ink)',
  }[tone] || 'var(--text-3)';
}

// An empty url is the endpoint's way of saying "this one is not a link" —
// Jackil sends whatever its agents pasted, and only http(s) may be an href.
function _jackilLink(url, label) {
  const text = escHtml(label || '');
  return url
    ? `<a class="jackil-link" href="${escAttr(url)}" target="_blank" rel="noopener">${text}</a>`
    : text;
}

/** The host's own page among those that show one host at a time.
 *  @param {string} page @param {string} hostId */
function goToHostOn(page, hostId) {
  navigateTo(page);
  if (page === 'monitor') selectMonitorHost(hostId); else selectContainersHost(hostId);
}

/** @param {{[k: string]: string | undefined}} d @returns {void} */
function _renderDetailActions(d) {
  const actions = /** @type {HTMLElement} */ (document.getElementById('detail-actions'));
  if (!actions) return;
  const id = escAttr(d.id);
  const button = (label, act) => `<button type="button" class="btn btn-sm btn-outline" ${act}>${escHtml(label)}</button>`;
  const runsTasks = d.mode !== 'monitor';
  // A sleeping host cannot run any task yet, but it can be woken: the packet is
  // sent by an online neighbour, so "offline" is exactly when Wake is offered.
  actions.innerHTML = [
    runsTasks ? '' : `<div class="detail-actions-note">${escHtml(t('This host is in monitor mode — no task execution.'))}</div>`,
    d.status === 'offline' ? button(t('Wake'), 'id="detail-wake-btn"') : '',
    button(t('Connect'), `data-act="openConnectMenu" data-a1="${id}" data-a2="${escAttr(d.hostname)}" data-a3="$el"`),
    runsTasks ? button(t('Deploy'), `data-act="openDeployForHost" data-a1="${id}"`) : '',
    button(t('Metrics'), `data-act="goToHostOn" data-a1="monitor" data-a2="${id}"`),
    button(t('Containers'), `data-act="goToHostOn" data-a1="containers" data-a2="${id}"`),
    button(t('Copy link'), 'id="detail-copy-link"'),
    runsTasks ? button(t('Rebuild OS…'), 'id="detail-rebuild-btn"') : '',
  ].join('');
  const copyBtn = document.getElementById('detail-copy-link');
  if (copyBtn) copyBtn.onclick = () => copyText(`${location.origin}${location.pathname}#open/host/${d.id}`);
  // Rebuild is offered wherever tasks run. Whether this particular agent will
  // accept it depends on allow_reprovision in its own agent.yml, and whether
  // this user may ask depends on the reprovision capability — the server
  // enforces both; this button only starts the conversation.
  const rebuildBtn = document.getElementById('detail-rebuild-btn');
  if (rebuildBtn) rebuildBtn.onclick = () => openRebuildModal(d.id, d.hostname);
  const wakeBtn = document.getElementById('detail-wake-btn');
  if (wakeBtn) wakeBtn.onclick = () => wakeHost(d.id);
}

/** @param {string} hostId @returns {Promise<void>} */
async function wakeHost(hostId) {
  const btn = /** @type {HTMLButtonElement | null} */ (document.getElementById('detail-wake-btn'));
  if (btn) btn.disabled = true;
  try {
    const resp = await fetch(`/api/v1/hosts/${hostId}/wake/`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRFToken': getCsrf() },
    });
    const body = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(body.error || `HTTP ${resp.status}`);
    if (body.status === 'sent') {
      const hosts = (body.via || []).map(v => v.hostname).join(', ');
      showToast(t('Wake sent via {hosts} — watch for check-in for {minutes} minutes.',
        { hosts, minutes: body.watch_minutes ?? 10 }), 'success');
    } else {
      showToast(body.message || t('No agent could send the wake packet'), 'error');
    }
  } catch (e) {
    showToast(t('Wake failed: {message}', { message: e.message }), 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function forceUpdateAgent() {
  const hostId = panel.dataset.hostId;
  if (!hostId) return;
  const totp = await totpPrompt(t('Force the agent to self-update on this host. It applies on the next check-in.'));
  if (!totp) return;
  const send = (replace) => fetch(`/api/v1/hosts/${hostId}/update-agent/`, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-CSRFToken': _csrfToken() },
    body: JSON.stringify(replace ? { totp, replace: true } : { totp }),
  });
  try {
    let resp = await send(false);
    let body = await resp.json().catch(() => ({}));
    if (resp.status === 409 && body.state !== 'executing') {
      // The earlier update never reported back. Say so, and offer to replace
      // it: the server checked this before spending the code, so it resends.
      const since = body.dispatched_at || body.created_at;
      const when = since ? new Date(since).toLocaleString() : t('earlier');
      const msg = body.state === 'dispatched'
        ? t('An update was sent to this agent at {when} and it has not reported back. Send a new one in its place?', { when })
        : t('An update has been waiting for this agent since {when}. Send a new one in its place?', { when });
      if (!(await confirmModal(msg, { title: t('Update already queued'), confirmText: t('Send a new update') }))) return;
      resp = await send(true);
      body = await resp.json().catch(() => ({}));
    }
    if (resp.status === 201) {
      showToast(t('Agent update queued — applies on the next check-in'), 'success');
    } else if (resp.status === 409) {
      showToast(t('This agent is installing an update right now'), 'info');
    } else {
      throw new Error(body.error || `HTTP ${resp.status}`);
    }
  } catch (e) {
    showToast(t('Update failed: {message}', { message: e.message }), 'error');
  }
}

// Expected agent version, fetched once from /api/v1/about/ and cached.
let _expectedAgentVersion = null;
async function _getExpectedAgentVersion() {
  if (_expectedAgentVersion !== null) return _expectedAgentVersion;
  try {
    const resp = await fetch('/api/v1/about/', { credentials: 'same-origin' });
    _expectedAgentVersion = resp.ok ? ((await resp.json()).expected_agent_version || '') : '';
  } catch {
    _expectedAgentVersion = '';
  }
  return _expectedAgentVersion;
}

//: One host's detail row, and nothing else: the host page reads it for the agent
//: version line and for the window pill beside the mode badge. `undefined` is
//: the answer that says "stop" — no reply, or one for a host the host page has
//: already left — so neither caller paints a stale verdict over the current one.
async function _fetchDetailAgent(hostId) {
  try {
    const resp = await fetch(`/api/v1/hosts/${hostId}/`, { credentials: 'same-origin' });
    if (!resp.ok) return undefined;
    const data = await resp.json();
    return panel.dataset.hostId === hostId ? data : undefined;
  } catch {
    return undefined;                        // the pill keeps what the card painted
  }
}

async function _refreshDetailAgentVersion(hostId) {
  const data = await _fetchDetailAgent(hostId);
  if (data === undefined) return;
  try {
    _renderDetailAgentVersion(data.agent_version || '');
    if (data.last_checkin) document.getElementById('detail-last-checkin').textContent = timeAgo(data.last_checkin);
    // The pill too: an agent that self-updated while the host page was open stops
    // being flagged without needing a reload, and the drift line's own compare
    // waits on /about/, which this does not.
    _renderDetailAgentSupport(data.agent_version || '', data.agent_supported,
                              data.agent_outdated);
    _renderDetailAgentUpdate(data.agent_update || null);
    _renderDetailLostMode(data.lost_mode || null, data.lost_device_permissions || null);
    _renderDetailLostDevice(data.lost_mode || null, data);
    _renderDetailAgentKey(data);
  } catch { /* state-ok: the version line keeps the value painted from card data */ }
}

/** The window's verdict, settled from the API (issue #67): an agent that just
 *  self-updated reads supported again without a page reload, and a card whose
 *  markup predates this state — its dataset carries no value — gets its pill
 *  from here rather than staying silent. */
async function _refreshDetailAgentSupport(hostId) {
  const data = await _fetchDetailAgent(hostId);
  if (data === undefined) return;
  _renderDetailAgentSupport(data.agent_version || '', data.agent_supported,
                            data.agent_outdated);
}

/** The lost-device banner (lock.1b): locked now, or a wipe waiting on a
 * second admin. Nothing here is trusted markup — the skipped account names
 * come out of agent output and are appended as text nodes only. */
function _renderDetailLostMode(lost, perms) {
  const el = document.getElementById('detail-lost-mode');
  if (!el) return;
  const locked = Boolean(lost && lost.locked);
  const pending = !locked && Boolean(lost && lost.wipe_pending);
  el.classList.toggle('detail-lost-mode--locked', locked);
  el.classList.toggle('detail-lost-mode--pending', pending);
  if (!locked && !pending) {
    el.hidden = true;
    el.replaceChildren();
    return;
  }
  el.hidden = false;
  el.replaceChildren();
  const req = (lost && lost.wipe_request) || null;
  const line = document.createElement('p');
  line.className = 'detail-lost-mode-line';
  line.textContent = locked
    ? t('Lost mode — this device is locked.')
    : (req
      ? t('Wipe requested by {requester}, expires {expires} — waiting for a second admin to approve.',
        { requester: String(req.requester || ''), expires: _lostExpiresText(req.expires_at) })
      : t('Wipe requested — waiting for a second admin to approve.'));
  el.appendChild(line);
  const skipped = (lost && Array.isArray(lost.skipped_users)) ? lost.skipped_users : [];
  if (locked && skipped.length) {
    const note = document.createElement('p');
    note.className = 'detail-lost-mode-note';
    note.textContent = t('Accounts the lock could not disable:');
    el.appendChild(note);
    for (const name of skipped) {
      const chip = document.createElement('span');
      chip.className = 'detail-lost-mode-user';
      chip.textContent = String(name);
      el.appendChild(chip);
    }
  }
  if (pending && req) {
    // 4-eyes says the admin who asked must not be the one who approves;
    // the server enforces the same, and the admin-only rule behind it.
    // Who may press Approve is the server's call (admin of the host's site,
    // not the requester); everyone else sees the banner line only.
    if (String(req.requester || '') === _lostUsername()) {
      const note = document.createElement('p');
      note.className = 'detail-lost-mode-note';
      note.textContent = t('Waiting for another admin to approve this wipe.');
      el.appendChild(note);
    } else if (perms && perms.approve) {
      const btn = document.createElement('button');
      btn.className = 'btn btn-rose btn-sm detail-lost-btn detail-lost-btn--approve';
      btn.textContent = t('Approve wipe');
      btn.onclick = () => lostDeviceWipeApprove(req.id);
      el.appendChild(btn);
    }
  }
}

/* ── Lost-device controls (lock.1c) ─────────────────────────────────────── */

function _lostUsername() {
  return String((typeof window !== 'undefined' && window.VIGIL_CONFIG
    && window.VIGIL_CONFIG.username) || '');
}

function _lostExpiresText(iso) {
  const d = iso ? new Date(iso) : null;
  return d && !isNaN(d.getTime()) ? d.toLocaleString() : '';
}

/** The host page's Lock / Unlock / Wipe controls (lock.1c), in their own
 * section: only for a host whose agent can be driven at all (the check
 * behind "Update"), and only as far as the agent's own check-in flags say
 * it accepts the action. The server re-checks every precondition; a
 * button shown anyway would only fail with the same sentence. */
function _renderDetailLostDevice(lost, host) {
  const section = document.getElementById('detail-lost-device-section');
  const el = document.getElementById('detail-lost-device');
  if (!el) return;
  // Only for a user the server lets drive this agent (lock.1b's capability
  // check), and only for a host that runs tasks at all.
  const perms = (host && host.lost_device_permissions) || {};
  const driveable = Boolean(host) && host.mode !== 'monitor' && Boolean(perms.drive);
  if (section) section.hidden = !driveable;
  el.replaceChildren();
  if (!driveable) return;
  const features = Array.isArray(host.agent_features) ? host.agent_features : [];
  if (!features.includes('device_lock')) {
    const p = document.createElement('p');
    p.className = 'detail-lost-mode-note';
    p.textContent = t('Device lock needs agent 2027.1 — this host\'s agent does not advertise device_lock.');
    el.appendChild(p);
    return;
  }
  if (!host.agent_allow_device_lock) {
    const p = document.createElement('p');
    p.className = 'detail-lost-mode-note';
    p.textContent = t('The host owner must set allow_device_lock: true in agent.yml before the agent will accept a device action.');
    el.appendChild(p);
    return;
  }
  const locked = Boolean(lost && lost.locked);
  const lockBtn = document.createElement('button');
  lockBtn.className = 'btn btn-rose btn-sm detail-lost-btn detail-lost-btn--'
    + (locked ? 'unlock' : 'lock');
  lockBtn.textContent = locked ? t('Unlock device…') : t('Lock device…');
  lockBtn.onclick = locked ? () => lostDeviceUnlock() : () => openLostLockModal();
  el.appendChild(lockBtn);
  if (String(host.os || '').toLowerCase().includes('windows')) {
    if (!perms.wipe) {
      // Wipes are admins only; a non-admin who may lock sees no wipe control.
    } else if (lost && lost.wipe_pending) {
      // One request at a time: the banner above carries the pending one.
    } else if (host.agent_allow_device_wipe) {
      const wipeBtn = document.createElement('button');
      wipeBtn.className = 'btn btn-rose btn-sm detail-lost-btn detail-lost-btn--wipe';
      wipeBtn.textContent = t('Wipe device…');
      wipeBtn.onclick = () => openLostWipeModal();
      el.appendChild(wipeBtn);
    } else {
      const p = document.createElement('p');
      p.className = 'detail-lost-mode-note';
      p.textContent = t('The agent on this host has not enabled allow_device_wipe in agent.yml — a wipe would be refused there.');
      el.appendChild(p);
    }
  } else {
    const p = document.createElement('p');
    p.className = 'detail-lost-mode-note';
    p.textContent = t('Remote wipe needs Windows. macOS and Linux devices can be locked, not wiped.');
    el.appendChild(p);
  }
}

/** This host's signing key (issue #66): which one the server holds, and what an
 *  admin may do about it. */
function _renderDetailAgentKey(host) {
  const el = document.getElementById('detail-agent-key');
  if (!el) return;
  el.replaceChildren();
  el.hidden = !host;
  if (!host) return;
  const line = (text, mono, title) => {
    const span = document.createElement('span');
    span.textContent = text;
    if (mono) span.className = 'mono';
    if (title) span.title = title;
    el.appendChild(span);
  };
  const action = (label, run, extra) => {
    if (!host.agent_key_manage) return;
    const button = document.createElement('button');
    button.className = `btn btn-ghost btn-sm detail-agent-btn${extra || ''}`;
    button.textContent = label;
    button.onclick = run;
    el.appendChild(button);
  };

  line(t('Signing key:'));
  if (host.agent_key_id) {
    const since = host.agent_key_registered_at
      ? t('Stored {when}', { when: new Date(host.agent_key_registered_at).toLocaleString() }) : '';
    line(host.agent_key_id.slice(0, 8), true, [host.agent_key_id, since].filter(Boolean).join('\n'));
    if (host.agent_key_rotation_due) line(t('waiting for the agent to replace it'));
    else action(t('Replace key'), () => _agentKeyAction(host, 'renew'));
    action(t('Revoke key'), () => _agentKeyAction(host, 'revoke'), ' detail-agent-btn--revoke');
    return;
  }
  line(t('none, identified by its token alone'));
  if (host.agent_key_enrol_open) line(t('(the next signed check-in stores one)'));
  else action(t('Allow a new key'), () => _agentKeyAction(host, 'allow'));
}

async function _agentKeyAction(host, what) {
  const [ask, done] = {
    renew: [t('The agent makes a new signing key at its next check-in. Nothing is interrupted.'),
      t('The agent replaces its key at its next check-ins')],
    revoke: [t('Its signing key stops working at once and never works again. Live sessions close, and the host waits for approval. To bring it back, allow a new key and approve it.'),
      t('Key revoked. The host is waiting for approval.')],
    allow: [t('The next check-in that signs stores its key. Do this only if you know the machine is yours: whoever holds its token could answer first.'),
      t('The next signed check-in stores its key')],
  }[what];
  const totp = await totpPrompt(ask);
  if (!totp) return;
  try {
    const resp = await fetch(`/api/v1/hosts/${host.id}/agent-key/${what}/`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRFToken': _csrfToken() },
      body: JSON.stringify({ totp }),
    });
    const body = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(body.error || `HTTP ${resp.status}`);
    showToast(done, 'success');
    _refreshDetailAgentVersion(host.id);
  } catch (e) {
    showToast(t('Request failed: {message}', { message: e.message }), 'error');
  }
}

async function _lostPost(hostId, suffix, payload, okMessage) {
  let resp;
  let body = {};
  try {
    resp = await fetch(`/api/v1/hosts/${hostId}/${suffix}`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRFToken': _csrfToken() },
      body: JSON.stringify(payload),
    });
    body = await resp.json().catch(() => ({}));
  } catch (e) {
    showToast(t('Request failed: {message}', { message: (e && e.message) || String(e) }), 'error');
    return;
  }
  if (resp.status === 201) {
    showToast(okMessage || t('Queued — the agent applies it on the next check-in'), 'success');
    _refreshDetailAgentVersion(hostId);
  } else if (resp.status === 409 && !body.error) {
    // lock/unlock answer 409 with the live task rather than queue a second
    // one; the server checked this before spending the code.
    showToast(t('A task is already queued for this host'), 'info');
    _refreshDetailAgentVersion(hostId);
  } else {
    // The one sentence every refusal carries — agent not opted in, expired
    // approval, wrong code. Show it as the server wrote it, as text.
    showToast(String(body.error || `HTTP ${resp.status}`), 'error');
  }
}

async function lostDeviceUnlock() {
  const hostId = panel.dataset.hostId;
  if (!hostId) return;
  const totp = await totpPrompt(t('Unlock this device and leave lost mode.'));
  if (!totp) return;
  await _lostPost(hostId, 'unlock/', { totp });
}

async function lostDeviceWipeApprove(approvalId) {
  const hostId = panel.dataset.hostId;
  if (!hostId || approvalId === undefined || approvalId === null) return;
  const totp = await totpPrompt(t('Approve the pending wipe of this device. It cannot be undone.'));
  if (!totp) return;
  await _lostPost(hostId, `wipe/approve/${approvalId}/`, { totp });
}

function _lostModalShell(id, title, message, extraHtml, okText) {
  const m = mountModal(id, { variant: 'm-pop' });
  m.setBody(`
    <div class="modal-title">
      <span id="${id}-title"></span>
      <button class="modal-close" id="${id}-x" aria-label="${escAttr(t('Close'))}">
        <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>
    <div class="confirm-msg" id="${id}-msg"></div>
    ${extraHtml}
    <div class="confirm-actions">
      <button class="btn btn-outline btn-sm" id="${id}-cancel">${escHtml(t('Cancel'))}</button>
      <button class="btn btn-rose btn-sm" id="${id}-go"></button>
    </div>`);
  document.getElementById(`${id}-title`).textContent = title;
  document.getElementById(`${id}-msg`).textContent = message;
  document.getElementById(`${id}-go`).textContent = okText;
  m.open();
  const close = () => m.close();
  document.getElementById(`${id}-cancel`).onclick = close;
  document.getElementById(`${id}-x`).onclick = close;
  return m;
}

async function openLostLockModal() {
  const hostId = panel.dataset.hostId;
  if (!hostId) return;
  const m = _lostModalShell('lost-lock', t('Lock this device'),
    t('The agent locks every session, shows this message on the locked device, and reboots it.'),
    `<div class="form-group">
       <label for="lost-lock-message">${escHtml(t('Message shown on the locked device'))}</label>
       <textarea class="form-control" id="lost-lock-message" maxlength="500" rows="3"></textarea>
     </div>`,
    t('Lock device'));
  const msg = /** @type {HTMLTextAreaElement} */ (document.getElementById('lost-lock-message'));
  document.getElementById('lost-lock-go').onclick = async () => {
    const message = String(msg.value || '').trim();
    if (!message) {
      showToast(t('A message is required — the agent shows it on the locked device.'), 'error');
      return;
    }
    m.close();
    // The code itself goes through the one shared prompt (vigil-utils.js) —
    // no page grows its own code field.
    const code = await totpPrompt(t('Confirm the lock of {hostname}.',
      { hostname: panel.dataset.hostname || '' }));
    if (!code) return;
    await _lostPost(hostId, 'lock/', { message: message.slice(0, 500), totp: code });
  };
}

async function openLostWipeModal() {
  const hostId = panel.dataset.hostId;
  const hostname = panel.dataset.hostname || '';
  if (!hostId) return;
  const m = _lostModalShell('lost-wipe', t('Request a wipe of this device'),
    t('This destroys everything on the machine. Nothing runs until a second admin approves; until then the request stands for 24 hours.'),
    `<div class="form-group">
       <label for="lost-wipe-hostname">${escHtml(t('Type the hostname to confirm'))}</label>
       <input type="text" class="form-control mono" id="lost-wipe-hostname" autocomplete="off">
     </div>`,
    t('Request wipe'));
  // placeholder is a property, not interpolated markup: the hostname is
  // agent-supplied and escHtml does not escape quotes.
  const typedEl = /** @type {HTMLInputElement} */ (document.getElementById('lost-wipe-hostname'));
  typedEl.placeholder = hostname;
  document.getElementById('lost-wipe-go').onclick = async () => {
    const typed = String(typedEl.value || '').trim();
    if (typed !== hostname) {
      showToast(t('Type the hostname to confirm the wipe.'), 'error');
      return;
    }
    m.close();
    const code = await totpPrompt(t('Confirm the wipe request for {hostname}.', { hostname }));
    if (!code) return;
    await _lostPost(hostId, 'wipe/request/', { confirm_hostname: typed, totp: code },
      t('Wipe requested — waiting for another admin to approve'));
  };
}

async function _renderDetailAgentVersion(reported) {
  const el = document.getElementById('detail-agent-version');
  if (!el) return;
  if (!reported) {
    el.textContent = t('Unknown');
    el.style.color = 'var(--text-3)';
    return;
  }
  el.textContent = 'v' + reported;
  const expected = await _getExpectedAgentVersion();
  if (expected && isOlderVersion(reported, expected)) {
    el.textContent = t('v{reported} (outdated → v{expected})', { reported, expected });
    el.style.color = 'var(--peach-ink)';
  } else if (expected) {
    el.style.color = 'var(--mint-ink)';
  } else {
    el.style.color = 'var(--text-1)';
  }
}

/* ── The agent-state pill on a host card (issue #67) ─────────────────── */
// `_host_card.html` paints the pill out of the same fields this reads and says
// the same three words, so a server-rendered card is right before any script
// runs. This keeps that true while the page lives: it re-paints the pill from
// what the card's data now says — adding one when the state appears, replacing
// it when it changes (an agent self-updated while the page was open), and
// dropping it when there is nothing left to show. A flag that outlives its
// reason is worse than none.
//
// Only a card carrying `data-agent-supported` is touched: an absent attribute
// means nobody gave a verdict — a build's edge case, an older API response — and
// "unknown" must not become a warning the server cannot justify. An element that
// borrows `.host-card` for its layout (a policy drill-down's rows do) carries no
// card data at all and stays out.
function _reconcileAgentSupportPills(root) {
  (root || document).querySelectorAll('.host-card[data-id][data-agent-supported]')
    .forEach((/** @type {HTMLElement} */ card) => {
      const d = /** @type {HTMLElement & HostCardDataset} */ (card).dataset;
      const row = card.querySelector('.host-card-id-row');
      if (!row) return;
      const state = agentSupportState(
        d.agentSupported === '0' ? false : (d.agentSupported === '1' ? true : undefined),
        d.agentVersion || '', d.agentOutdated === '1');
      const pill = /** @type {HTMLElement | null} */ (row.querySelector('.agent-support-pill'));
      if (!state) {
        if (pill) pill.remove();
        return;
      }
      if (pill && pill.textContent === state.text && pill.title === state.title) return;
      const badge = document.createElement('span');
      badge.className = 'chip agent-support-pill ' + state.chip;
      badge.textContent = state.text;
      badge.title = state.title;
      if (pill) pill.remove();
      row.appendChild(badge);
    });
}

/** The host page's own copy of that state, in the mode badge's slot (issue #67).
 *  Reuses `mode-badge` for the shape and picks its words with
 *  agentSupportState(), which is what the cards use too — so a host cannot say
 *  two different things depending on where you looked at it. Below the window an
 *  agent keeps working; this only ever says so. The caller passes `undefined`
 *  when nobody told it anything: that stays silent, and clears any pill the
 *  previous host left behind rather than keeping its verdict for this one.
 *  @param {string} reported @param {boolean|undefined} supported @param {boolean=} outdated */
function _renderDetailAgentSupport(reported, supported, outdated) {
  const row = (document.querySelector && document.querySelector('.detail-status-row')) || null;
  if (!row) return;
  const prev = document.getElementById('detail-agent-support-badge');
  if (prev) prev.remove();
  const state = agentSupportState(supported, reported, Boolean(outdated));
  if (!state) return;
  const badge = document.createElement('span');
  badge.id = 'detail-agent-support-badge';
  badge.className = 'mode-badge agent-support-'
    + (state.text === t('version unknown') ? 'unknown' : 'update-required');
  badge.textContent = state.text;
  badge.title = state.title;
  row.appendChild(badge);
}

/** How the agent's last self-update ended (sprint M8). Text only: every value
 *  came from the agent. @param {{state?: string, from_version?: string, to_version?: string, reason?: string, at?: string}|null} u */
function _renderDetailAgentUpdate(u) {
  const el = document.getElementById('detail-agent-update');
  if (!el) return;
  el.replaceChildren();
  el.className = 'detail-agent-update';
  if (!u || !u.state) { el.hidden = true; return; }
  // `at` arrives verbatim from the agent, so an unparseable one reads as
  // "no time to show" — same contract timeAgo gives everywhere else.
  const when = u.at ? timeAgo(u.at) : '';
  const head = document.createElement('span');
  if (u.state === 'confirmed') {
    // An old success is not news.
    if (_isStaleUpdateStamp(u.at)) { el.hidden = true; return; }
    el.classList.add('detail-agent-update--ok');
    head.textContent = t('Updated to v{version}', { version: u.to_version || '?' }) + (when ? ` ${when}` : '');
  } else if (u.state === 'rolled_back') {
    el.classList.add('detail-agent-update--bad');
    head.textContent = t('Update to v{to} rolled back to v{from}', { to: u.to_version || '?', from: u.from_version || '?' })
      + (when ? ` ${when}` : '');
  } else if (u.state === 'not_applied') {
    el.classList.add('detail-agent-update--bad');
    head.textContent = t('Update to v{version} did not take effect', { version: u.to_version || '?' })
      + (when ? ` ${when}` : '');
  } else {
    el.hidden = true;
    return;
  }
  el.appendChild(head);
  if (u.reason && u.state !== 'confirmed') {
    const reason = document.createElement('span');
    reason.className = 'detail-agent-update-reason';
    reason.textContent = String(u.reason);
    el.appendChild(reason);
  }
  el.hidden = false;
}

/** True when `at` is older than a week — the window in which a self-update
 *  still counts as news. Missing or unparseable stamps are not stale: with no
 *  date the server could not age the record out either. */
function _isStaleUpdateStamp(at) {
  if (!at) return false;
  const then = new Date(at);
  if (Number.isNaN(then.getTime())) return false;
  return Date.now() - then.getTime() > 7 * 24 * 60 * 60 * 1000;
}

async function _loadDetailScore(hostId) {
  const section = document.getElementById('detail-score-section');
  if (!section) return;
  try {
    const resp = await fetch(`/api/v1/vulns/?host=${hostId}`, { credentials: 'same-origin' });
    if (!resp.ok) { section.hidden = true; return; }
    const rows = await resp.json();
    if (!rows.length) { section.hidden = true; return; }
    const s = rows[0];
    section.hidden = false;
    const scoreEl = document.getElementById('detail-score');
    const scanEl = document.getElementById('detail-last-scan');
    if (scoreEl) {
      scoreEl.textContent = s.score;
      scoreEl.style.color = _scoreColor(s.score);
    }
    if (scanEl) scanEl.textContent = s.last_scan_at
      ? new Date(s.last_scan_at).toLocaleString()
      : 'never';
  } catch { /* state-ok: a score is an optional extra on the host page; with no answer it stays hidden */ }
}

// Shared with vigil-vulns.js — same color tiers as the SVG face.
function _scoreColor(score) {
  if (score <= -40) return 'var(--coral-ink)';
  if (score <= 29) return 'var(--rose-ink)';
  if (score <= 49) return 'var(--peach-ink)';
  if (score <= 69) return 'var(--lemon-ink)';
  return 'var(--mint-ink)';
}

/* ── Security posture (103.1) ─────────────────────────────────────────── */

// AV, disk encryption and local admins, once per slow agent refresh. Two
// silences read differently: a host whose agent has never reported a posture
// shows "not reported" (never a pass or a fail), and a null inside a
// reported snapshot shows "unknown" — an unanswered question, not a wrong
// answer. Every value here is agent-supplied, so all of it goes in as text.
async function _loadDetailSecurity(hostId) {
  // The drawer is reused: until this host answers, it must not show the last one's.
  _securityMessage('—');
  _storageMessage('—');
  let host = null;
  try {
    const resp = await fetch(`/api/v1/hosts/${hostId}/`, { credentials: 'same-origin' });
    if (resp.ok) host = await resp.json();
  } catch { /* state-ok: said below */ }
  // Guard against a drawer switch while this was in flight.
  if (panel.dataset.hostId !== String(hostId)) return;
  if (host) {
    _renderDetailSecurity(host);
    _renderDetailStorage(host);
  } else {
    _securityMessage(t('Could not load'));
    _storageMessage(t('Could not load'));
  }
}

function _securityMessage(text) {
  const body = document.getElementById('detail-security-body');
  if (body) body.replaceChildren(_secLine(t('Security posture'), text));
}

function _renderDetailSecurity(host) {
  const body = document.getElementById('detail-security-body');
  if (!body) return;
  body.replaceChildren();
  const posture = host && host.security_posture;
  if (!posture || typeof posture !== 'object') {
    body.appendChild(_secLine(t('Security posture'), t('not reported')));
    return;
  }

  const av = posture.av;
  if (av && typeof av === 'object') {
    const products = Array.isArray(av.products) ? av.products : null;
    let state = t('unknown');
    if (products) {
      const on = products.filter((p) => p && p.enabled === true);
      const unknown = products.filter((p) => p && p.enabled !== true && p.enabled !== false);
      if (!products.length) state = t('none registered');
      else if (on.length) state = t('on') + ' — ' + on.map((p) => String(p.name)).join(', ');
      else if (unknown.length) state = t('unknown');
      else state = t('off');
    }
    body.appendChild(_secLine(t('Antivirus'), state));
    const defender = av.defender;
    if (defender && typeof defender === 'object') {
      const days = defender.signature_age_days;
      body.appendChild(_secLine(t('Defender signatures'),
        (typeof days === 'number' && days >= 0)
          ? t('{days} d', { days: String(days) }) : t('unknown')));
    }
  } else {
    body.appendChild(_secLine(t('Antivirus'), t('not reported')));
  }

  const enc = posture.encryption;
  const volumes = (enc && typeof enc === 'object' && Array.isArray(enc.volumes))
    ? enc.volumes : null;
  if (!volumes) {
    body.appendChild(_secLine(t('Disk encryption'), t('not reported')));
  } else if (!volumes.length) {
    body.appendChild(_secLine(t('Disk encryption'), t('no encrypted volumes found')));
  } else {
    volumes.forEach((entry) => {
      const volume = entry || {};
      const state = volume.protected === true ? t('protected')
        : volume.protected === false ? t('not protected') : t('unknown');
      const method = volume.method ? ' · ' + String(volume.method) : '';
      body.appendChild(_secLine(t('Disk encryption'),
        String(volume.mount || '?') + method + ' · ' + state));
    });
  }

  const admins = posture.local_admins;
  if (admins && typeof admins === 'object' && Array.isArray(admins.members)) {
    body.appendChild(_secLine(t('Local admins'), String(Math.max(Number(admins.count) || 0, admins.members.length))));
    if (admins.members.length) {
      const details = document.createElement('details');
      details.className = 'detail-sub-line';
      const summary = document.createElement('summary');
      summary.textContent = t('Names');
      details.appendChild(summary);
      const names = document.createElement('div');
      names.className = 'detail-sub-line';
      names.textContent = admins.members.map(String).join(', ');
      details.appendChild(names);
      body.appendChild(details);
    }
  } else {
    body.appendChild(_secLine(t('Local admins'), t('not reported')));
  }

  if (host.security_posture_at) {
    const at = new Date(host.security_posture_at);
    body.appendChild(_secLine(t('Probed'),
      Number.isNaN(at.getTime()) ? t('unknown') : at.toLocaleString()));
  }
}

/* ── Disk health (102.1) ─────────────────────────────────────────────────
   Unknown is never shown as healthy: a disk nobody could ask says so. */
function _storageMessage(text) {
  const body = document.getElementById('detail-storage-body');
  if (body) body.replaceChildren(_secLine(t('Disks'), text));
}

function _renderDetailStorage(host) {
  const body = document.getElementById('detail-storage-body');
  if (!body) return;
  const health = host.storage_health;
  if (!health) { _storageMessage(t('not reported')); return; }
  const lines = [];
  for (const disk of health.devices) {
    lines.push(_storageLine(disk.model ? `${disk.device} (${disk.model})` : disk.device, ..._diskState(disk)));
  }
  for (const array of health.arrays) {
    lines.push(_storageLine(array.level ? `${array.name} (${array.level})` : array.name, ..._arrayState(array)));
  }
  if (health.smartctl_missing) {
    lines.push(_secLine(t('Disks'), t('unknown: install smartmontools on this host to read them')));
  } else if (health.scan_failed) {
    lines.push(_secLine(t('Disks'), t('unknown: the last reading failed')));
  } else if (!lines.length) {
    lines.push(_secLine(t('Disks'), t('none found')));
  }
  if (host.storage_health_at) {
    lines.push(_secLine(t('Read'), new Date(host.storage_health_at).toLocaleString()));
  }
  body.replaceChildren(...lines);
}

/** @returns {[string, string]} the words and their colour */
function _diskState(disk) {
  const lost = [
    disk.reallocated ? tn('{n} sector replaced', '{n} sectors replaced', disk.reallocated) : '',
    disk.pending ? tn('{n} sector unreadable', '{n} sectors unreadable', disk.pending) : '',
    disk.uncorrectable ? tn('{n} sector lost', '{n} sectors lost', disk.uncorrectable) : '',
  ].filter(Boolean).join(', ');
  const heat = disk.temperature ? ` · ${disk.temperature} °C` : '';
  if (disk.passed === false) return [[t('failing'), lost].filter(Boolean).join(', ') + heat, 'rose'];
  if (lost) return [lost + heat, 'lemon'];
  return disk.passed ? [t('healthy') + heat, 'mint'] : [t('unknown'), ''];
}

/** @returns {[string, string]} the words and their colour */
function _arrayState(array) {
  if (array.state === 'active') return [t('running'), 'mint'];
  if (array.state === 'recovering') return [t('rebuilding'), 'lemon'];
  if (array.state === 'inactive') return [t('not running'), 'lemon'];
  return [t('degraded'), 'rose'];
}

function _storageLine(name, text, color) {
  const line = _secLine(name, text);
  if (color) /** @type {HTMLElement} */ (line.lastElementChild).style.color = `var(--${color}-ink)`;
  return line;
}

function _secLine(label, value) {
  const row = document.createElement('div');
  row.className = 'detail-sub-line';
  const l = document.createElement('span');
  l.textContent = label + ': ';
  const v = document.createElement('span');
  v.className = 'mono';
  v.textContent = value;
  row.appendChild(l);
  row.appendChild(v);
  return row;
}

const _detailTagState = { hostId: null, tags: [] };

function _renderDetailTags(hostId, tags) {
  _detailTagState.hostId = hostId;
  _detailTagState.tags = (tags || []).slice();
  const wrap = document.getElementById('detail-tags-row');
  wrap.replaceChildren();
  if (!_detailTagState.tags.length) {
    const empty = document.createElement('div');
    empty.className = 'confirm-hint';
    empty.textContent = t('No tags yet.');
    wrap.appendChild(empty);
    return;
  }
  for (const tag of _detailTagState.tags) {
    const isAuto = /^(os|os_family|pkg|arch):/.test(tag);
    const chip = document.createElement('span');
    chip.className = 'host-tag-chip' + (isAuto ? ' host-tag-auto' : '');
    if (isAuto) {
      chip.title = t('Auto-classified from inventory — recomputed on every check-in.');
      chip.textContent = tag;
    } else {
      chip.style.cursor = 'pointer';
      chip.title = t('Click to remove');
      chip.textContent = tag + '  ✕';
      chip.addEventListener('click', () => _removeDetailTag(tag));
    }
    wrap.appendChild(chip);
  }
}

async function _refreshDetailTags(hostId) {
  try {
    const host = await apiJson(`/api/v1/hosts/${hostId}/`);
    _renderDetailTags(hostId, host.tags || []);
  } catch (e) { /* state-ok: the card's own tags are already drawn in the host page */ }
}

/* ── Depends on (the host page) ──────────────────────────────────────────── */

// Which host the host page is showing, so a slow answer for a host the user has
// already left is dropped instead of painted over the current one.
const _detailDependsState = { hostId: null, value: '' };

async function _loadDetailDependsOn(hostId) {
  _detailDependsState.hostId = hostId;
  const select = /** @type {HTMLSelectElement|null} */ (document.getElementById('detail-depends-on'));
  if (!select) return;
  // Never leave the previous host's choice showing while this one loads.
  const placeholder = (text) => {
    const opt = document.createElement('option');
    opt.value = '';
    opt.textContent = text;
    select.replaceChildren(opt);
  };
  // A select cannot hold the shared loading block, so its one option says it.
  placeholder(t('Fetching the hosts…'));
  select.disabled = true;
  let host;
  let all;
  try {
    [host, all] = await Promise.all([apiJson(`/api/v1/hosts/${hostId}/`), fetchAllHosts()]);
  } catch (e) {
    if (_detailDependsState.hostId === hostId) placeholder(t('Could not load the hosts'));
    return;
  }
  if (_detailDependsState.hostId !== hostId) return;
  const current = host.depends_on ? String(host.depends_on) : '';
  // Only hosts of the same site can be chosen (the server refuses others).
  const choices = all.filter(h => String(h.id) !== String(hostId) && (h.site || null) === (host.site || null))
    .sort((a, b) => String(a.hostname).localeCompare(String(b.hostname)));
  select.replaceChildren();
  const none = document.createElement('option');
  none.value = '';
  none.textContent = t('Nothing');
  select.appendChild(none);
  for (const h of choices) {
    const opt = document.createElement('option');
    opt.value = String(h.id);
    opt.textContent = h.hostname;
    select.appendChild(opt);
  }
  // A parent this user cannot list still shows, by id, rather than vanishing.
  if (current && !choices.some(h => String(h.id) === current)) {
    const opt = document.createElement('option');
    opt.value = current;
    opt.textContent = current;
    select.appendChild(opt);
  }
  select.value = current;
  _detailDependsState.value = current;
  select.disabled = false;
}

/** @param {HTMLSelectElement} select */
async function saveDetailDependsOn(select) {
  const hostId = _detailDependsState.hostId;
  if (!hostId) return;
  const before = _detailDependsState.value;
  const wanted = select.value || null;
  select.disabled = true;
  try {
    const host = await apiJson(`/api/v1/hosts/${hostId}/depends-on/`, {
      method: 'PATCH',
      body: JSON.stringify({ depends_on: wanted }),
    });
    _detailDependsState.value = host.depends_on ? String(host.depends_on) : '';
    showToast(wanted ? t('Dependency saved') : t('Dependency cleared'), 'success');
  } catch (e) {
    select.value = before;
    showToast(t('Could not save: {message}', { message: e.message }), 'error');
  } finally {
    select.disabled = false;
  }
}

/* ── Lifecycle (the host page) ───────────────────────────────────────────── */

// The record itself is not the agent's to report, so nothing about it arrives
// with the card data: the host page asks for it, and the fields stay hidden until
// the answer is in hand.
const _detailLifecycleState = { hostId: null };

/** Field name → the element holding it. */
const _LIFECYCLE_FIELDS = {
  state: 'detail-lifecycle-state',
  purchase_date: 'detail-lifecycle-purchase',
  warranty_end: 'detail-lifecycle-warranty',
  warranty_provider: 'detail-lifecycle-provider',
  assigned_user: 'detail-lifecycle-owner',
  notes: 'detail-lifecycle-notes',
};

/** @param {string} id */
function _lifecycleField(id) {
  return /** @type {HTMLInputElement|HTMLSelectElement|HTMLTextAreaElement|null} */ (document.getElementById(id));
}

/** @param {Record<string, any>} data */
function _renderDetailLifecycle(data) {
  for (const [key, id] of Object.entries(_LIFECYCLE_FIELDS)) {
    const el = _lifecycleField(id);
    if (el) el.value = data[key] == null ? '' : String(data[key]);
  }
}

/** The "Saved …" line under the button; blank when nothing is recorded yet. */
function _renderDetailLifecycleUpdated(data) {
  const stamp = document.getElementById('detail-lifecycle-updated');
  if (!stamp) return;
  stamp.textContent = data && data.updated_at
    ? t('Updated {when}', { when: timeAgo(data.updated_at) })
    : '';
}

/** The inventory's serial, labelled as such: the card cannot edit it, so an
 *  operator who finds it blank is sent to the inventory rather than to this box. */
function _renderDetailLifecycleSerial(text, missing = false) {
  const el = document.getElementById('detail-lifecycle-serial');
  if (!el) return;
  if (!text) {
    el.textContent = missing ? t('no serial in inventory') : '';
    return;
  }
  el.innerHTML = `<span class="detail-lifecycle-serial-label">${escHtml(t('Serial (from inventory)'))}</span>`
    + `<span class="detail-lifecycle-serial-value">${escHtml(text)}</span>`;
}

async function _loadDetailLifecycle(hostId) {
  _detailLifecycleState.hostId = hostId;
  const fields = document.getElementById('detail-lifecycle-fields');
  const save = /** @type {HTMLButtonElement|null} */ (document.getElementById('detail-lifecycle-save'));
  if (!fields) return;
  // The previous host's serial and notes never stay on screen while this one
  // loads, and a save cannot be aimed at the host the host page left.
  _renderDetailLifecycleSerial('');
  _renderDetailLifecycleUpdated(null);
  fields.hidden = true;
  if (save) save.disabled = true;
  let data;
  try {
    data = await apiJson(`/api/v1/hosts/${hostId}/lifecycle/`);
  } catch (e) {
    if (_detailLifecycleState.hostId === hostId) {
      const serial = document.getElementById('detail-lifecycle-serial');
      if (serial) serial.textContent = t('Could not load the lifecycle record');
    }
    return;
  }
  if (_detailLifecycleState.hostId !== hostId) return;
  // The serial is the inventory's, read-only here: an operator who finds it
  // blank goes to the inventory, not to this card.
  _renderDetailLifecycleSerial(data.serial ? String(data.serial) : '', !data.serial);
  _renderDetailLifecycle(data);
  _renderDetailLifecycleUpdated(data);
  fields.hidden = false;
  if (save) save.disabled = false;
}

async function saveDetailLifecycle() {
  const hostId = _detailLifecycleState.hostId;
  if (!hostId) return;
  /** @type {Record<string, any>} */
  const body = {};
  for (const [key, id] of Object.entries(_LIFECYCLE_FIELDS)) {
    const el = _lifecycleField(id);
    if (!el) continue;
    // An emptied date box means "not recorded", which the endpoint reads as
    // null; an empty string there would be a date that is not one.
    body[key] = (el.type === 'date' && el.value === '') ? null : el.value;
  }
  const save = /** @type {HTMLButtonElement|null} */ (document.getElementById('detail-lifecycle-save'));
  if (save) save.disabled = true;
  try {
    const data = await apiJson(`/api/v1/hosts/${hostId}/lifecycle/`, {
      method: 'PUT',
      body: JSON.stringify(body),
    });
    showToast(t('Lifecycle saved'), 'success');
    // The drawer may be showing another host by now; this answer is not its.
    if (_detailLifecycleState.hostId !== hostId) return;
    _renderDetailLifecycle(data);
    _renderDetailLifecycleUpdated(data);
  } catch (e) {
    // What was typed stays in the boxes, so it can be put right and sent again.
    showToast(t('Could not save: {message}', { message: e.message }), 'error');
  } finally {
    if (save && _detailLifecycleState.hostId === hostId) save.disabled = false;
  }
}

async function _saveDetailTags(tags) {
  if (!_detailTagState.hostId) return;
  try {
    const host = await apiJson(`/api/v1/hosts/${_detailTagState.hostId}/tags/`, {
      method: 'PATCH',
      body: JSON.stringify({ tags }),
    });
    _renderDetailTags(_detailTagState.hostId, host.tags || []);
    showToast(t('Tags updated'), 'success');
  } catch (e) {
    showToast(t('Failed to update tags: {message}', { message: e.message }), 'error');
  }
}

function _removeDetailTag(tag) {
  const next = _detailTagState.tags.filter(t => t !== tag);
  _saveDetailTags(next);
}

/** Add one tag to the open host and save (the host page's tag combobox, vigil-tags.js). */
async function addDetailTag(name) {
  const v = String(name || '').trim().toLowerCase();
  if (!v || _detailTagState.tags.includes(v)) return;
  await _saveDetailTags([..._detailTagState.tags, v]);
}

let detailChartCpu = null;
let detailChartNet = null;

async function loadDetailMetrics(hostId) {
  const from = new Date(Date.now() - 60 * 60000).toISOString();

  async function fetchDetailMetric(category, metric) {
    try {
      const resp = await fetch(`/api/v1/metrics/${hostId}/${category}/${metric}/?from=${from}&limit=200`, { credentials: 'same-origin' });
      if (!resp.ok) return [];
      return await resp.json();
    } catch { return []; }
  }

  const [cpuData, memData, diskData, swapData, netRecv, netSent] = await Promise.all([
    fetchDetailMetric('cpu', 'usage_percent'),
    fetchDetailMetric('memory', 'usage_percent'),
    fetchDetailMetric('disk', 'usage_percent'),
    fetchDetailMetric('memory', 'swap_usage_percent'),
    fetchDetailMetric('network', 'bytes_recv'),
    fetchDetailMetric('network', 'bytes_sent'),
  ]);

  // Update resource cards
  const metricCards = panel.querySelectorAll('.metric-card');
  const metrics = [
    { data: cpuData, filter: { core: 'total' } },
    { data: memData, filter: null },
    { data: diskData, filter: null },
    { data: swapData, filter: null },
  ];

  metrics.forEach((m, i) => {
    if (i >= metricCards.length) return;
    let pts = m.data;
    if (m.filter) {
      pts = pts.filter(p => {
        for (const [k, v] of Object.entries(m.filter)) {
          if ((p.labels || {})[k] !== v) return false;
        }
        return true;
      });
    }
    const card = /** @type {HTMLElement} */ (metricCards[i]);
    const valueEl = /** @type {HTMLElement} */ (card.querySelector('.metric-card-value'));
    const fillEl = /** @type {HTMLElement} */ (card.querySelector('.metric-card-fill'));
    if (pts.length) {
      const latest = pts.sort((a, b) => new Date(b.time).getTime() - new Date(a.time).getTime())[0];
      const pct = Math.round(latest.value);
      valueEl.textContent = pct + '%';
      fillEl.style.width = pct + '%';
    } else {
      valueEl.textContent = '—';
      fillEl.style.width = '0%';
    }
  });

  // CPU History chart
  const cpuCanvas = /** @type {HTMLCanvasElement} */ (document.getElementById('detail-chart-cpu'));
  if (detailChartCpu) detailChartCpu.destroy();
  const cpuFiltered = cpuData
    .filter(p => (p.labels || {}).core === 'total')
    .map(p => ({ x: new Date(p.time), y: p.value }))
    .sort((a, b) => a.x - b.x);
  detailChartCpu = new Chart(cpuCanvas.getContext('2d'), {
    type: 'line',
    data: {
      datasets: [{
        label: t('CPU'),
        data: cpuFiltered,
        borderColor: '#82c4ee',
        backgroundColor: '#82c4ee18',
        fill: true,
      }]
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      interaction: { intersect: false, mode: 'index' },
      scales: {
        x: { type: 'time', grid: { color: tok('--s3'), drawTicks: false }, border: { color: tok('--s3') }, ticks: { maxTicksLimit: 6, font: { family: "'IBM Plex Mono', monospace", size: 10 } } },
        y: { min: 0, max: 100, grid: { color: tok('--s3'), drawTicks: false }, border: { color: tok('--s3') }, ticks: { callback: v => v + '%', maxTicksLimit: 4, font: { family: "'IBM Plex Mono', monospace", size: 10 } } },
      },
      plugins: { tooltip: { backgroundColor: tok('--s1'), borderColor: tok('--border'), borderWidth: 1, callbacks: { label: ctx => ctx.parsed.y.toFixed(1) + '%' } } },
    }
  });

  // Network I/O chart
  const netCanvas = /** @type {HTMLCanvasElement} */ (document.getElementById('detail-chart-net'));
  if (detailChartNet) detailChartNet.destroy();
  const recvSorted = netRecv.sort((a, b) => new Date(a.time).getTime() - new Date(b.time).getTime());
  const sentSorted = netSent.sort((a, b) => new Date(a.time).getTime() - new Date(b.time).getTime());
  const recvByIface = groupByLabel(recvSorted, 'interface');
  const sentByIface = groupByLabel(sentSorted, 'interface');
  const iface = Object.keys(recvByIface)[0] || Object.keys(sentByIface)[0];
  const recvRates = iface ? computeRates(recvByIface[iface] || []) : [];
  const sentRates = iface ? computeRates(sentByIface[iface] || []) : [];
  detailChartNet = new Chart(netCanvas.getContext('2d'), {
    type: 'line',
    data: {
      datasets: [
        { label: t('Received'), data: recvRates, borderColor: '#82c4ee', backgroundColor: '#82c4ee18', fill: true },
        { label: t('Sent'), data: sentRates, borderColor: '#f0b888', backgroundColor: '#f0b88818', fill: true },
      ]
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      interaction: { intersect: false, mode: 'index' },
      scales: {
        x: { type: 'time', grid: { color: tok('--s3'), drawTicks: false }, border: { color: tok('--s3') }, ticks: { maxTicksLimit: 6, font: { family: "'IBM Plex Mono', monospace", size: 10 } } },
        y: { grid: { color: tok('--s3'), drawTicks: false }, border: { color: tok('--s3') }, ticks: { maxTicksLimit: 4, font: { family: "'IBM Plex Mono', monospace", size: 10 }, callback: v => formatBytes(v) } },
      },
      plugins: { legend: { display: false }, tooltip: { backgroundColor: tok('--s1'), borderColor: tok('--border'), borderWidth: 1, callbacks: { label: ctx => ctx.dataset.label + ': ' + formatBytes(ctx.parsed.y) } } },
    }
  });
}

function closeHostDetail() {
  if (panel.classList.contains('active')) navigateTo(_hostFrom);
  if (detailChartCpu) { detailChartCpu.destroy(); detailChartCpu = null; }
  if (detailChartNet) { detailChartNet.destroy(); detailChartNet = null; }
}

/* ── Approve / reject / delete actions ───────────────────────────────── */
async function approveHost(hostId, btn) {
  const totp = await totpPrompt(t('Approve this host.'));
  if (!totp) return;
  try {
    btn.disabled = true;
    await apiJson(`/api/v1/hosts/${hostId}/approve/`, {
      method: 'POST',
      body: JSON.stringify({ totp }),
    });
    showToast(t('Host approved'), 'success');
    btn.closest('.enroll-card').style.opacity = '0.4';
    setTimeout(() => location.reload(), 800);
  } catch (e) {
    showToast(t('Failed: {message}', { message: e.message }), 'error');
    btn.disabled = false;
  }
}

async function rejectHost(hostId, btn) {
  try {
    btn.disabled = true;
    await apiPost(`/api/v1/hosts/${hostId}/reject/`);
    showToast(t('Host rejected'), 'success');
    btn.closest('.enroll-card').style.opacity = '0.4';
    setTimeout(() => location.reload(), 800);
  } catch (e) {
    showToast(t('Failed: {message}', { message: e.message }), 'error');
    btn.disabled = false;
  }
}

/* ── Bulk approval — checkbox selection, one TOTP for the whole batch ──── */
/** @returns {HTMLInputElement[]} */
function _enrollPicks() {
  return [.../** @type {NodeListOf<HTMLInputElement>} */ (document.querySelectorAll('.enroll-pick'))];
}

function syncEnrollBulkBar() {
  const boxes = _enrollPicks();
  const picked = boxes.filter((b) => b.checked);
  const btn = /** @type {HTMLButtonElement} */ (document.getElementById('enroll-approve-selected'));
  if (btn) btn.disabled = picked.length === 0;
  const all = /** @type {HTMLInputElement} */ (document.getElementById('enroll-select-all'));
  if (all) {
    all.checked = picked.length > 0 && picked.length === boxes.length;
    all.indeterminate = picked.length > 0 && picked.length < boxes.length;
  }
}

function selectAllEnrollPicks(checked) {
  _enrollPicks().forEach((b) => { b.checked = !!checked; });
  syncEnrollBulkBar();
}

async function approveSelectedHosts(btn) {
  const ids = _enrollPicks().filter((b) => b.checked).map((b) => b.dataset.hostId);
  if (!ids.length) return;
  const totp = await totpPrompt(t('Approve {count} hosts.', { count: String(ids.length) }));
  if (!totp) return;
  try {
    btn.disabled = true;
    const res = await apiJson('/api/v1/hosts/bulk-approve/', {
      method: 'POST',
      body: JSON.stringify({ host_ids: ids, totp_code: totp }),
    });
    const approved = (res.approved || []).length;
    const skipped = (res.skipped || []).length;
    showToast(skipped
      ? t('Approved {approved}, skipped {skipped}.', { approved: String(approved), skipped: String(skipped) })
      : t('Approved {approved} hosts.', { approved: String(approved) }),
      skipped ? 'error' : 'success');
    document.querySelectorAll('.enroll-card').forEach((c) => { /** @type {HTMLElement} */ (c).style.opacity = '0.4'; });
    setTimeout(() => location.reload(), 800);
  } catch (e) {
    showToast(t('Failed: {message}', { message: e.message }), 'error');
    btn.disabled = !_enrollPicks().some((b) => b.checked);
  }
}

async function deleteHost(hostId, hostname, btn) {
  if (!hostId) return;
  // Two-step confirm: first click arms, second click fires.
  if (btn.dataset.armed !== '1') {
    btn.dataset.armed = '1';
    const orig = btn.innerHTML;
    btn.innerHTML = btn.innerHTML.replace(/Remove.*/, 'Confirm remove?');
    btn.style.background = 'rgba(242,139,130,.18)';
    setTimeout(() => {
      btn.dataset.armed = '0';
      btn.innerHTML = orig;
      btn.style.background = '';
    }, 3000);
    return;
  }
  try {
    btn.disabled = true;
    const resp = await fetch(`/api/v1/hosts/${hostId}/`, {
      method: 'DELETE',
      headers: { 'X-CSRFToken': getCsrf() },
      credentials: 'same-origin',
    });
    if (!resp.ok) throw new Error((await resp.json().catch(() => ({}))).error || t('Delete failed'));
    showToast(t('{hostname} removed', { hostname }), 'success');
    closeHostDetail();
    // Remove the card from the DOM immediately.
    const card = document.querySelector(`.host-card[data-id="${hostId}"]`);
    if (card) card.remove();
    // Invalidate fleet cache so the deploy modal won't show the deleted host.
    _deployHostCache = null;
  } catch (e) {
    showToast(t('Failed: {message}', { message: e.message }), 'error');
    btn.disabled = false;
  }
}

/* ── Pinned hosts (server-side, per user) ─────────────────────────────── */
// Pins live on the server now (PUT/DELETE /api/v1/hosts/<id>/pin/, GitHub
// #81), so they follow the operator to any other browser. _pins mirrors the
// requester's pins in memory: the host-list `pinned` flag is the read path,
// the toggle the write path.
const PIN_KEY = 'vigil-pinned-hosts'; // the old per-browser store, import-only

/** @type {Map<string, {id: string, hostname: string, status: string}>} */
const _pins = new Map();

function isPinned(hostId) {
  return _pins.has(hostId);
}

/** The requester's pins, in the order they were added. vigil-monitor.js
 *  (auto-select) and vigil-containers.js read the bar through this. */
function getPins() {
  return [..._pins.values()];
}

async function togglePin(hostId, hostname, status, btnEl) {
  const pinning = !_pins.has(hostId);
  try {
    const resp = await fetch(`/api/v1/hosts/${hostId}/pin/`, {
      method: pinning ? 'PUT' : 'DELETE',
      headers: { 'X-CSRFToken': getCsrf() },
      credentials: 'same-origin',
    });
    if (!resp.ok) throw new Error((await resp.json().catch(() => ({}))).error || t('Request failed'));
  } catch (e) {
    // No optimistic flip: the button changes only once the server agrees, so
    // a refused toggle cannot leave the bar claiming a pin that is not there.
    showToast(t('Failed: {message}', { message: e.message }), 'error');
    return;
  }
  if (pinning) _pins.set(hostId, { id: hostId, hostname, status });
  else _pins.delete(hostId);
  if (btnEl) btnEl.classList.toggle('pinned', pinning);
  renderPinBar();
}

/* One-time import of the old per-browser store: every still-visible id gets
   one PUT, then the key goes away. The endpoint is idempotent, so retrying
   the import after a hard failure (network, 5xx — the key stays put) never
   double-pins what already landed. A 404 is not a failure: the host was
   deleted or lives in a site this user cannot see, so that one entry is
   simply left behind and the rest of the import goes on. */
async function importLocalPins() {
  let raw = null;
  try { raw = localStorage.getItem(PIN_KEY); }
  catch { return; /* state-ok: a blocked storage area simply has nothing to import */ }
  if (raw === null) return;
  let local = [];
  try { local = JSON.parse(raw) || []; }
  catch { /* state-ok: unreadable pins are not pins; the key still goes below */ }
  let failed = false;
  for (const pin of local) {
    const id = pin && pin.id;
    if (!id) continue;
    try {
      const resp = await fetch(`/api/v1/hosts/${id}/pin/`, {
        method: 'PUT',
        headers: { 'X-CSRFToken': getCsrf() },
        credentials: 'same-origin',
      });
      if (resp.status === 404) continue;
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      _pins.set(id, { id, hostname: pin.hostname || '', status: pin.status || '' });
    } catch { failed = true; break; }
  }
  if (!failed) {
    try { localStorage.removeItem(PIN_KEY); }
    catch { /* state-ok: the import itself landed; the stale key only retries harmlessly */ }
  }
}

// The list is the read path for `pinned` (one payload for the whole bar).
// A failed fetch says so rather than leaving the bar silently empty.
async function loadPins() {
  try {
    const rows = await apiJson('/api/v1/hosts/');
    for (const h of (Array.isArray(rows) ? rows : (rows.results || []))) {
      if (h.pinned) _pins.set(h.id, { id: h.id, hostname: h.hostname, status: h.status });
    }
  } catch (e) {
    showToast(t('Could not load pinned hosts: {message}', { message: e.message }), 'error');
  }
  renderPinBar();
}

/* The pin button in the host dropdown used to carry
   onclick="togglePin('{{ host.hostname }}', …)". Django escapes the quote in
   that hostname to &#x27;, and the browser turns it back into a live quote
   when it parses the attribute — so the autoescaping produced the injection
   rather than preventing it. The button now carries no handler at all and the
   values come from the dropdown item's existing data-* attributes, which is
   the pattern base.html already uses for the host page delete button. */
document.addEventListener('click', (/** @type {MouseEvent} */ ev) => {
  const target = /** @type {HTMLElement} */ (ev.target);
  const btn = /** @type {HTMLElement} */ (target.closest && target.closest('.hdi-pin'));
  if (!btn) return;
  ev.stopPropagation();
  const item = /** @type {HTMLElement} */ (btn.closest('.host-dropdown-item'));
  if (!item) return;
  const { hostId, hostname, status } = item.dataset;
  togglePin(hostId, hostname, status, btn);
});

function renderPinBar() {
  const bar = document.getElementById('pin-bar');
  const selectorWrap = bar.querySelector('.host-selector-wrap');
  // Remove old chips
  bar.querySelectorAll('.pin-chip').forEach(c => c.remove());
  // Add chips before the selector
  const pins = getPins();
  pins.forEach(pin => {
    const chip = document.createElement('div');
    // vigil-monitor.js declares monitorHostId and loads after this file, so it
    // does not exist yet on the initial render below.
    const selected = typeof monitorHostId !== 'undefined' ? monitorHostId : null;
    chip.className = 'pin-chip' + (pin.id === selected ? ' selected' : '');
    const dotColor = pin.status === 'online' ? 'var(--mint)' : pin.status === 'pending' ? 'var(--peach)' : 'var(--rose)';

    // Built element by element rather than as an HTML string. A hostname is
    // whatever an agent reported, and this used to interpolate it twice into
    // markup — once as raw HTML, once inside a single-quoted JS string in an
    // onclick attribute. escHtml would not have saved the second one: the
    // escaping there is for the wrong context, because the browser decodes the
    // attribute before the JS parser ever sees it. textContent and a real
    // listener have no such context to get wrong.
    const dot = document.createElement('div');
    dot.className = 'pin-dot';
    dot.style.background = dotColor;
    chip.appendChild(dot);
    chip.appendChild(document.createTextNode(pin.hostname));

    const remove = document.createElement('button');
    remove.className = 'pin-remove';
    remove.innerHTML = '&times;';
    remove.addEventListener('click', (ev) => {
      ev.stopPropagation();
      togglePin(pin.id, pin.hostname, pin.status, null);
    });
    chip.appendChild(remove);

    chip.addEventListener('click', () => selectMonitorHost(pin.id));
    bar.insertBefore(chip, selectorWrap);
  });
  // Sync pin buttons in dropdown
  document.querySelectorAll('.hdi-pin').forEach(btn => {
    const item = /** @type {HTMLElement} */ (btn.closest('.host-dropdown-item'));
    if (item && isPinned(item.dataset.hostId)) btn.classList.add('pinned');
    else btn.classList.remove('pinned');
  });
}

/* ── Host dropdown selector (used by Monitor page) ───────────────────── */
function toggleHostDropdown(e) {
  e.stopPropagation();
  document.getElementById('host-dropdown').classList.toggle('open');
}

document.addEventListener('click', e => {
  const dd = document.getElementById('host-dropdown');
  if (dd && !dd.contains(/** @type {Node} */ (e.target)) && /** @type {HTMLElement} */ (e.target).id !== 'host-selector-btn') {
    dd.classList.remove('open');
  }
});

document.querySelectorAll('.host-dropdown-item').forEach((/** @type {HTMLElement} */ item) => {
  item.addEventListener('click', () => {
    selectMonitorHost(item.dataset.hostId);
    document.getElementById('host-dropdown').classList.remove('open');
  });
});

/* ── Live host card metrics + filter ─────────────────────────────────── */
// `root` scopes the refresh to one subtree — the dashboard's host widget
// renders the same cards, and refreshing the whole document from there would
// re-fetch every metric series for every card on the hosts page as well.
// N is per label set: the newest reading of each core and mount, and the last
// two of each interface (a rate needs two samples).
const _CARD_SERIES = 'cpu/usage_percent:1,memory/usage_percent:1,disk/usage_percent:1,'
                   + 'network/bytes_recv:2,network/bytes_sent:2';

// One request carries the five series for up to this many hosts; beyond it the
// URL would grow past what a proxy will accept, so ask in chunks.
const _CARD_CHUNK = 500;

async function _fetchCardMetrics(ids) {
  const from = new Date(Date.now() - 5 * 60000).toISOString();
  const all = {};
  for (let i = 0; i < ids.length; i += _CARD_CHUNK) {
    const chunk = ids.slice(i, i + _CARD_CHUNK);
    const resp = await fetch(`/api/v1/metrics/recent/?series=${_CARD_SERIES}`
      + `&from=${encodeURIComponent(from)}` + chunk.map(id => `&host=${encodeURIComponent(id)}`).join(''),
      { credentials: 'same-origin' });
    if (!resp.ok) throw new Error(`metrics/recent failed: HTTP ${resp.status}`);
    Object.assign(all, await resp.json());
  }
  return all;
}

async function refreshHostCards(/** @type {HTMLElement=} */ root) {
  // Skip cards inside the collapsed inactive section — no live data needed.
  const cards = [.../** @type {NodeListOf<HTMLElement & {dataset: HostCardDataset}>} */ ((root || document).querySelectorAll('.host-card:not([data-inactive="1"])'))];
  const ids = cards.filter(c => c.dataset.id && c.dataset.status === 'online').map(c => c.dataset.id);
  if (!ids.length) return;
  let all = {};
  try {
    all = await _fetchCardMetrics(ids);
  } catch (e) { /* state-ok: a card keeps the dashes it renders with; there is no list to draw over */ }

  for (const card of cards) {
    const hostId = card.dataset.id;
    if (!hostId || card.dataset.status !== 'online') continue;
    const s = all[hostId] || {};
    const cpuData = s['cpu/usage_percent'] || [];
    const memData = s['memory/usage_percent'] || [];
    const diskData = s['disk/usage_percent'] || [];
    const netInData = s['network/bytes_recv'] || [];
    const netOutData = s['network/bytes_sent'] || [];
    const cpuEl = card.querySelector('[data-metric="cpu"]');
    const memEl = card.querySelector('[data-metric="memory"]');
    const diskEl = card.querySelector('[data-metric="disk"]');
    const netInEl = card.querySelector('[data-metric="net-in"]');
    const netOutEl = card.querySelector('[data-metric="net-out"]');

    const cpuPts = cpuData.filter(p => (p.labels || {}).core === 'total');
    if (cpuPts.length && cpuEl) {
      const v = Math.round(cpuPts[0].value);
      /** @type {HTMLElement} */ (cpuEl.querySelector('.host-metric-value')).textContent = v + '%';
      /** @type {HTMLElement} */ (cpuEl.querySelector('.host-metric-fill')).style.width = v + '%';
    }
    if (memData.length && memEl) {
      const v = Math.round(memData[0].value);
      /** @type {HTMLElement} */ (memEl.querySelector('.host-metric-value')).textContent = v + '%';
      /** @type {HTMLElement} */ (memEl.querySelector('.host-metric-fill')).style.width = v + '%';
    }
    if (diskData.length && diskEl) {
      // Aggregate latest disk usage across mounts — show the highest %.
      const max = diskData.reduce((m, p) => Math.max(m, p.value || 0), 0);
      const v = Math.round(max);
      /** @type {HTMLElement} */ (diskEl.querySelector('.host-metric-value')).textContent = v + '%';
      /** @type {HTMLElement} */ (diskEl.querySelector('.host-metric-fill')).style.width = v + '%';
    }

    // Network rates require two adjacent samples. Sum across interfaces
    // (excluding loopback) to give a top-level fleet view.
    function _rate(points) {
      if (!points || points.length < 2) return 0;
      const byIface = {};
      for (const p of points) {
        const iface = (p.labels || {}).interface || '_';
        if (!byIface[iface]) byIface[iface] = [];
        byIface[iface].push(p);
      }
      let total = 0;
      for (const samples of Object.values(byIface)) {
        samples.sort((a,b) => new Date(a.time).getTime() - new Date(b.time).getTime());
        if (samples.length < 2) continue;
        const a = samples[samples.length - 2];
        const b = samples[samples.length - 1];
        const dt = (new Date(b.time).getTime() - new Date(a.time).getTime()) / 1000;
        if (dt > 0) total += Math.max(0, (b.value - a.value) / dt);
      }
      return total;
    }
    const inRate = _rate(netInData);
    const outRate = _rate(netOutData);
    if (netInEl) {
      /** @type {HTMLElement} */ (netInEl.querySelector('.host-metric-value')).textContent = _formatBytesPerSec(inRate);
      const pct = Math.min(100, Math.round((inRate / (1024*1024)) * 100));
      /** @type {HTMLElement} */ (netInEl.querySelector('.host-metric-fill')).style.width = pct + '%';
    }
    if (netOutEl) {
      /** @type {HTMLElement} */ (netOutEl.querySelector('.host-metric-value')).textContent = _formatBytesPerSec(outRate);
      const pct = Math.min(100, Math.round((outRate / (1024*1024)) * 100));
      /** @type {HTMLElement} */ (netOutEl.querySelector('.host-metric-fill')).style.width = pct + '%';
    }
  }
}

// Inject OS logos into server-rendered host cards.
// osLogoNode() builds an <img> whose src comes from a fixed slug list, so
// nothing here parses or interpolates the host-supplied OS string.
function _injectOsLogos(root) {
  (root || document).querySelectorAll('.host-os-logo[data-os]').forEach(el => {
    if (el.firstChild) return;
    el.appendChild(osLogoNode(el.dataset.os));
  });
}
_injectOsLogos();
// One pass at load settles every card already in the page — including a card
// whose markup predates this state, or one whose pill stopped being true while
// nobody was looking. Widget renders reconcile themselves from their own data.
_reconcileAgentSupportPills();

// Refresh host cards on page load
refreshHostCards();

function filterHostCards(query) {
  const q = (query || '').trim().toLowerCase();
  for (const card of /** @type {NodeListOf<HTMLElement>} */ (document.querySelectorAll('.host-card'))) {
    if (!q) {
      card.classList.remove('hidden');
      continue;
    }
    const hay = [
      card.dataset.hostname || '',
      card.dataset.os || '',
      card.dataset.ip || '',
      card.dataset.tags || '',
      card.dataset.modeDisplay || '',
    ].join(' ').toLowerCase();
    card.classList.toggle('hidden', !hay.includes(q));
  }
  // Auto-expand the inactive section when a search is active so matches
  // there don't stay hidden behind a collapsed details element.
  const inactive = /** @type {HTMLDetailsElement} */ (document.getElementById('inactive-hosts-section'));
  if (inactive) inactive.open = !!q;
}

// ── Card-level quick actions ──
function downloadHostRdp(hostId, hostname) {
  const url = `/api/v1/hosts/${hostId}/rdp/`;
  const a = document.createElement('a');
  a.href = url;
  a.download = (hostname || 'host') + '.rdp';
  document.body.appendChild(a);
  a.click();
  a.remove();
}

// The Connect menu's lazily loaded session assets (below). Declared ahead of
// the initial render so nothing that render throws can leave them in the
// temporal dead zone, which breaks every Connect click until a reload.
let _termAssets = null;
let _rdpAssets = null;

// Initial render of pinned-hosts bar (empty), then any old per-browser pins
// move up to the server and the real set renders behind _pinsReady.
renderPinBar();
const _pinsReady = (async () => {
  await importLocalPins();
  await loadPins();
})().catch(() => { /* state-ok: the bar just stays as the empty render left it */ });

/* ── The Connect menu (QA-58) ──────────────────────────────────────────────
   One button per host, and a server-side answer to "which of these can I
   actually use?" Every greyed item carries its reason: an operator left to
   guess why an item is dead files the bug against the wrong subsystem. Nothing
   here decides availability locally — _start()'s checks are the authority and
   /sessions/options/ repeats them, so the menu cannot promise a shell the API
   would refuse. */

//: The vendored terminal, on demand. base.html does not carry it: xterm is
//: ~260 KB that only someone about to open a session needs. Resolved once, in
//: the order the scripts require (xterm, its fit addon, then ours).
function loadTerminalAssets() {
  if (_termAssets) return _termAssets;
  _termAssets = (async () => {
    const src = document.getElementById('vigil-term-assets');
    if (!src) throw new Error('terminal assets not found');
    _appendStylesheet(src.dataset.xtermCss);
    await _appendScript(src.dataset.xterm);
    await _appendScript(src.dataset.fit);
    await _appendScript(src.dataset.js);
    return true;
  })().catch((err) => { _termAssets = null; throw err; });
  return _termAssets;
}

//: The desktop's vendored Guacamole, on demand, exactly like the terminal's:
//: one script here and ours, in that order — vigil-rdp.js needs Guacamole to
//: exist when its tunnel reaches for a state constant.
function loadRdpAssets() {
  if (_rdpAssets) return _rdpAssets;
  _rdpAssets = (async () => {
    const src = document.getElementById('vigil-term-assets');
    if (!src) throw new Error('remote desktop assets not found');
    await _appendScript(src.dataset.guac);
    await _appendScript(src.dataset.rdp);
    return true;
  })().catch((err) => { _rdpAssets = null; throw err; });
  return _rdpAssets;
}

function _appendStylesheet(href) {
  if (!href || document.querySelector('link[data-term-css]')) return;
  const link = document.createElement('link');
  link.rel = 'stylesheet';
  link.href = href;
  link.setAttribute('data-term-css', '');
  document.head.appendChild(link);
}

//: Resolved on load rather than error, so one unreadable vendor file fails with
//: a named toast instead of "Terminal is not defined" three steps later.
function _appendScript(src) {
  return new Promise((resolve, reject) => {
    const el = document.createElement('script');
    el.src = src;
    el.onload = () => resolve(src);
    el.onerror = () => reject(new Error(`could not load ${src}`));
    document.body.appendChild(el);
  });
}

function _closeConnectMenu() {
  const open = document.querySelector('.connect-menu');
  if (open) open.remove();
}

async function openConnectMenu(hostId, hostname, anchorEl) {
  _closeConnectMenu();
  let opts;
  try {
    opts = await apiJson(`/api/v1/sessions/options/?host=${encodeURIComponent(hostId)}`);
  } catch (err) {
    showToast(err.message, 'error');
    return;
  }

  const menu = document.createElement('div');
  menu.className = 'connect-menu';
  menu.setAttribute('role', 'menu');

  const always = { available: true, reason: '' };
  const addRow = (label, item, run) => {
    const row = document.createElement('button');
    row.type = 'button';
    row.className = 'connect-item' + (item.available ? '' : ' connect-item-off');
    row.setAttribute('role', 'menuitem');
    row.innerHTML = `<span class="connect-item-label">${escHtml(label)}</span>`
      + (item.available ? ''
        : `<span class="connect-item-reason">${escAttr(item.reason || '')}</span>`);
    if (item.available) {
      row.addEventListener('click', () => { _closeConnectMenu(); run(); });
    } else {
      // aria-disabled rather than [disabled]: a disabled button swallows the
      // hover that reveals why, and "why is this grey" is the whole question.
      row.setAttribute('aria-disabled', 'true');
      row.title = item.reason || '';
    }
    menu.appendChild(row);
  };

  addRow(t('Web shell'), opts.shell, () => {
    loadTerminalAssets()
      .then(() => openSession(hostId, 'shell'))
      .catch((err) => showToast(err.message, 'error'));
  });
  // Windows serves RDP itself, Linux through xrdp, and a Mac's desktop is its
  // own Screen Sharing (VNC): the same session either way, named for what it is.
  addRow(opts.os_family === 'macos' ? t('Screen sharing') : t('Web RDP'), opts.rdp, () => {
    // vigil-host-cards.js is loaded by base.html; guacamole-common.js and
    // vigil-rdp.js only when a desktop is first opened, so the reference to
    // openRdpSession has to stay dynamic. The item is offered only when
    // /sessions/options/ reported rdp available — agent switch on, guacd
    // configured — the one path that can reach it.
    loadRdpAssets()
      .then(() => { if (typeof openRdpSession === 'function') openRdpSession(hostId); })
      .catch((err) => showToast(err.message, 'error'));
  });
  // Only where RustDesk is turned on; the page has what the technician needs.
  if (opts.rustdesk) {
    addRow(t('Remote control (RustDesk)'), opts.rustdesk, () => { navigateTo('remote'); startRustdesk(hostId, opts.host); });
  }
  if (opts.is_windows) {
    addRow(t('Download .rdp file'), always,
      () => downloadHostRdp(hostId, hostname || opts.host));
  } else {
    addRow(t('SSH command'), always,
      () => openSshFor(hostname || opts.host, opts.ssh_target));
  }
  if (opts.recorded) {
    const note = document.createElement('div');
    note.className = 'connect-note';
    note.textContent = t('Sessions on this install are recorded.');
    menu.appendChild(note);
  }

  // Two frames before measuring: setting .open is what makes the dialog
  // display:block, so a rect taken any earlier has no width to place by.
  document.body.appendChild(menu);
  menu.classList.add('open');
  await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
  const at = anchorEl.getBoundingClientRect();
  const box = menu.getBoundingClientRect();
  // Fixed, so it outlives any overflow:hidden ancestor — host cards clip.
  let left = Math.max(8, Math.min(at.left, window.innerWidth - box.width - 8));
  let top = at.bottom + 4;
  if (top + box.height > window.innerHeight - 8) {
    top = Math.max(8, at.top - box.height - 4);
  }
  menu.style.left = `${Math.round(left)}px`;
  menu.style.top = `${Math.round(top)}px`;

  const dismiss = () => {
    _closeConnectMenu();
    document.removeEventListener('mousedown', onDown, true);
    document.removeEventListener('keydown', onKey, true);
  };
  const onDown = (ev) => { if (!menu.contains(ev.target)) dismiss(); };
  const onKey = (ev) => { if (ev.key === 'Escape') dismiss(); };
  // Capture phase, registered after this click has opened the menu: the
  // pointerdown that got us here would otherwise close it again immediately.
  setTimeout(() => {
    document.addEventListener('mousedown', onDown, true);
    document.addEventListener('keydown', onKey, true);
  }, 0);
}


/* The host page's delete button used to reach into the DOM from inside its
   own onclick attribute. Named here so the attribute is just a name. */
function deleteHostFromDetailPanel(btn) {
  deleteHost(panel.dataset.hostId, panel.dataset.hostname, btn);
}

document.getElementById('detail-depends-on')?.addEventListener('change', (e) => saveDetailDependsOn(/** @type {HTMLSelectElement} */ (e.target)));
document.getElementById('detail-lifecycle-save')?.addEventListener('click', () => saveDetailLifecycle());
