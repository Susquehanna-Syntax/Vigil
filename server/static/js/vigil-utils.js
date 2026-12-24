// @ts-check
// vigil-utils.js
// Owns: shared helpers used across all other vigil-*.js files.
// Depends on: nothing — must load FIRST.
// API: GET/POST helpers for /api/v1/* endpoints.
//
// Includes:
//   getCsrf, showToast, apiPost, apiJson  — HTTP / UI primitives
//   escHtml, formatBytes, _formatBytesPerSec  — formatters
//   groupByLabel, computeRates  — metric aggregation helpers used by
//                                  monitor + host-cards detail charts.

/* ── HTTP / CSRF ─────────────────────────────────────────────────────── */

// navigator.clipboard is undefined outside a secure context, and a self-hosted
// Vigil is normally reached at http://10.x on the LAN. Every Copy button threw
// a TypeError there and silently did nothing. Falls back to a hidden textarea
// and execCommand, which still works on plain HTTP.
async function copyText(text) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch (e) { /* state-ok: falls back to the legacy copy path below */ }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok;
  } catch (e) {
    return false;
  }
}

/** @returns {string} */
function getCsrf() {
  const el = /** @type {HTMLInputElement|null} */ (document.querySelector('[name=csrfmiddlewaretoken]'));
  return el ? el.value : '';
}

function showToast(message, type) {
  const container = document.getElementById('toast-container');
  const toast = document.createElement('div');
  toast.className = 'toast ' + (type || '');
  toast.textContent = message;
  container.appendChild(toast);
  setTimeout(() => toast.remove(), 4000);
}

/**
 * Draw a failed load in place of the content: what could not be loaded, the
 * error's own message, and a Try again button that reruns the load.
 * @param {HTMLElement | null} container
 * @param {string} what   e.g. 'alerts', 'the task library'
 * @param {unknown} err
 * @param {(() => unknown) | null} [retry]
 */
function showLoadFailure(container, what, err, retry) {
  if (!container) return;
  const block = document.createElement('div');
  block.className = 'load-failed';
  block.setAttribute('role', 'alert');

  const title = document.createElement('div');
  title.className = 'load-failed-title';
  title.textContent = t('Could not load {what}', { what });
  block.appendChild(title);

  const raw = err && typeof /** @type {{message?: unknown}} */ (err).message === 'string'
    ? /** @type {{message: string}} */ (err).message
    : String(err);
  const message = raw.trim();
  if (message) {
    const desc = document.createElement('div');
    desc.className = 'load-failed-desc';
    desc.textContent = message;
    block.appendChild(desc);
  }

  if (typeof retry === 'function') {
    const button = document.createElement('button');
    button.setAttribute('type', 'button');
    button.className = 'btn btn-outline btn-sm';
    button.textContent = t('Try again');
    button.addEventListener('click', () => { retry(); });
    block.appendChild(button);
  }

  container.replaceChildren(block);
}

// ── Loading, empty and failed: one look for every list ──────────────────
// A list shows exactly one of three states while it has no rows to draw:
// loading (the request is out), empty (it came back with nothing) or failed
// (showLoadFailure above). A failed load is never drawn as empty: "No
// policies yet" after a 500 tells the reader something false.
// `compact` is the inline size (inside a card, a panel or a picker); the
// default is the page-level block with a serif title.

/** Markup for a list that is loading. @param {string} [label] @returns {string} */
function loadingHtml(label) {
  return `<div class="state-loading" role="status" aria-live="polite">${escHtml(label || t('Loading…'))}</div>`;
}

/** Draw the loading state in a container. @param {HTMLElement|null} container @param {string} [label] */
function showLoading(container, label) {
  if (container) container.innerHTML = loadingHtml(label);
}

/**
 * Markup for an empty list. `desc` may hold trusted markup (catalog text with
 * escaped values); `title` is escaped here.
 * @param {{title: string, desc?: string, compact?: boolean}} opts @returns {string}
 */
function emptyHtml(opts) {
  if (opts.compact) {
    return `<div class="apps-empty-state">${escHtml(opts.title)}${opts.desc ? ` ${opts.desc}` : ''}</div>`;
  }
  return `<div class="empty-state"><div class="empty-state-title">${escHtml(opts.title)}</div>`
    + (opts.desc ? `<div class="empty-state-desc">${opts.desc}</div>` : '') + '</div>';
}

/** Draw the empty state in a container. @param {HTMLElement|null} container @param {{title: string, desc?: string, compact?: boolean}} opts */
function showEmpty(container, opts) {
  if (container) container.innerHTML = emptyHtml(opts);
}

/**
 * One table row spanning every column, holding a state's markup:
 * `tbody.innerHTML = stateRowHtml(6, loadingHtml())`.
 * @param {number} colspan @param {string} inner @returns {string}
 */
function stateRowHtml(colspan, inner) {
  return `<tr class="state-row"><td colspan="${colspan}">${inner}</td></tr>`;
}

async function apiPost(url) {
  const resp = await fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRFToken': getCsrf(),
    },
    credentials: 'same-origin',
  });
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({}));
    throw new Error(err.error || t('Request failed'));
  }
  return resp.json();
}

/** @param {string} url @param {RequestInit} [opts] @returns {Promise<any>} */
async function apiJson(url, opts) {
  const resp = await fetch(url, {
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-CSRFToken': getCsrf() },
    ...opts,
  });
  const body = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    if (resp.status === 401 && typeof body.reason === 'string' && body.reason.startsWith('session_')
        && typeof _sessionLeave === 'function') {
      _sessionLeave(body.reason === 'session_max' ? 'max' : 'idle');
    }
    // The body rides along for callers that place per-field errors
    // ({errors: {field: message}}) next to their fields.
    const err = /** @type {Error & {status?: number, body?: any}} */ (new Error(body.detail || body.error || t('Request failed')));
    err.status = resp.status;
    err.body = body;
    throw err;
  }
  return body;
}

// Every host the API lists, following its pages. `next` is absolute and,
// behind a proxy, may carry the wrong scheme or host: only its path and query
// are kept. Stops after 100 pages; a failed page keeps what was read.
async function fetchAllHosts() {
  const rows = [];
  let url = '/api/v1/hosts/';
  try {
    for (let page = 0; url && page < 100; page += 1) {
      const r = await apiJson(url);
      rows.push(...(Array.isArray(r) ? r : (r.results || [])));
      const next = Array.isArray(r) ? null : r.next;
      url = next ? (() => { const u = new URL(next, location.href); return u.pathname + u.search; })() : null;
    }
  } catch (e) { /* state-ok: a failed page keeps the hosts already read; callers fill pickers */ }
  return rows;
}

/* ── Formatters ──────────────────────────────────────────────────────── */
/* ── Version comparison ──────────────────────────────────────────────────
   Mirrors _version_key/_is_older in apps/alerts/tasks.py — the alert and the
   badge must agree about what "outdated" means, or the drawer contradicts
   the alert list. Change one, change the other. */

// [2026, 7, 1] for "2026.7.1", or null when it cannot be read. Trailing
// letters are tolerated: Vigil has shipped "2026.1.8b".
function parseVersion(version) {
  if (!version) return null;
  const parts = [];
  for (const chunk of String(version).trim().replace(/^v/i, '').split('.')) {
    const digits = /^\d+/.exec(chunk);
    if (!digits) return null;
    parts.push(parseInt(digits[0], 10));
  }
  return parts.length ? parts : null;
}

// True only when `reported` is provably behind `expected`. An agent NEWER
// than the server is not outdated — rolling the server back used to flag the
// whole fleet, telling operators to upgrade agents already ahead of it.
// Unreadable on either side means unknown, and unknown never warns.
function isOlderVersion(reported, expected) {
  const left = parseVersion(reported);
  const right = parseVersion(expected);
  if (!left || !right) return false;
  const width = Math.max(left.length, right.length);
  for (let i = 0; i < width; i++) {
    const a = left[i] || 0;
    const b = right[i] || 0;
    if (a !== b) return a < b;
  }
  // Same release number: an rc or ex build is behind its final, rc1 behind
  // rc2; rc against ex has no order, so it never warns (alerts/tasks.py too).
  const pre = (v) => { const m = /-(rc|ex)(\d+)\s*$/.exec(String(v)); return m ? [m[1], parseInt(m[2], 10)] : null; };
  const lp = pre(reported);
  const rp = pre(expected);
  if (lp && !rp) return true;
  if (lp && rp && lp[0] === rp[0]) return lp[1] < rp[1];
  return false;
}

// The supported-agent window's one card/drawer state (issue #67, phase 67.2).
// Both inputs come from HostSerializer: `agent_supported` is this server
// release's window (`VIGIL_AGENT_MIN_SUPPORTED`, the agent two minor releases
// back), `agent_outdated` is plain drift against the build it ships. A host
// reports one of three things, and never both at once — two pills on the same
// card would disagree about the same agent:
//   unsupported + known version → "Update required"  (below the window)
//   unsupported + no version    → "version unknown"  (nothing to compare)
//   supported but behind        → "Agent update"     (drift, as before)
// `supported` arriving undefined — from an older API response or a card
// rendered before this state existed — is not a verdict, so it flags nobody;
// that case stays unknown rather than becoming a warning we cannot justify.
// Inside the window and current gives null: the card shows no pill. Below the
// window an agent keeps working — this flags it for the operator, it is not a
// gate; the task gates name their own required versions.
function agentSupportState(supported, version, outdated) {
  if (supported === false) {
    return version
      ? { text: t('Update required'), chip: 'chip-peach',
          title: t('Agent v{v} is below this server\'s supported window', { v: version }) }
      : { text: t('version unknown'), chip: 'chip-muted',
          title: t('This host has never reported its agent version') };
  }
  if (outdated) {
    return { text: t('Agent update'), chip: 'chip-peach',
             title: t('Agent v{v} is behind this server', { v: version || '' }) };
  }
  return null;
}

function escHtml(str) {
  const d = document.createElement('div');
  d.textContent = str;
  return d.innerHTML;
}

// escHtml goes through textContent, which escapes & < > and nothing else — so
// a value carrying a quote breaks straight out of an HTML attribute. Use this
// for anything interpolated between quotes in a built-up tag.
function escAttr(str) {
  return String(str == null ? '' : str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatBytes(bytes) {
  if (bytes === 0) return '0 B';
  if (!isFinite(bytes)) return '—';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  // Clamped: under 1 B (a chart's 0.5 B tick) the log is negative, and past
  // the last unit it runs off the list; both used to print "512 undefined".
  const i = Math.min(sizes.length - 1,
    Math.max(0, Math.floor(Math.log(Math.abs(bytes)) / Math.log(k))));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

function _formatBytesPerSec(value) {
  if (!isFinite(value) || value <= 0) return '0 B/s';
  const units = ['B/s','KB/s','MB/s','GB/s'];
  let v = value, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return v.toFixed(v >= 100 ? 0 : v >= 10 ? 1 : 2) + ' ' + units[i];
}

/* ── Metric helpers (used by monitor + host-cards detail charts) ─────── */
/** @typedef {(number|string)} TimeLike */
/** One sample from a PromQL range query: {labels, time, value}. `time` is the
 * caller's timestamp — epoch ms as the monitor charts and the API responses
 * carry it, or an ISO string as jstests/utils.test.mjs passes them. Either way
 * it reaches a Date constructor below. */
/** @typedef {{labels?: Object<string, string>, time: TimeLike, value: number}} MetricPoint */

/**
 * @param {MetricPoint[]} points
 * @param {string} labelKey
 * @returns {Record<string, MetricPoint[]>}
 */
function groupByLabel(points, labelKey) {
  const groups = /** @type {Record<string, MetricPoint[]>} */ ({});
  for (const p of points) {
    const key = (p.labels || {})[labelKey] || '_default';
    if (!groups[key]) groups[key] = [];
    groups[key].push(p);
  }
  return groups;
}

/** @param {MetricPoint[]} points @returns {{x: number, y: number}[]} */
function computeRates(points) {
  const rates = [];
  for (let i = 1; i < points.length; i++) {
    // getTime() on each side rather than `new Date(a) - new Date(b)`: tsc
    // rejects the latter because a caller may pass an ISO string. Same value.
    const dt = ((new Date(points[i].time)).getTime() - (new Date(points[i-1].time)).getTime()) / 1000;
    if (dt <= 0) continue;
    const rate = Math.max(0, (points[i].value - points[i-1].value) / dt);
    // Numeric x: the charts run with `parsing: false`, which hands this
    // array straight to the time scale and expects milliseconds.
    rates.push({ x: new Date(points[i].time).getTime(), y: rate });
  }
  return rates;
}

// Distro marks. Real logo images rather than hand-drawn SVG paths: the paths
// were hard to author and several were wrong for a long time without anything
// failing — Mint, Debian and Red Hat each drew their glyph in the colour of
// their own disc, so they rendered as flat circles, and Fedora's path drew a
// capital D.
//
// The files are 96px PNGs in static/img/os/, built from Simple Icons
// (CC0-1.0, so no attribution burden) on a brand-coloured disc. Windows and
// Bazzite are drawn by hand in the same idiom — Simple Icons carries neither.
// Bundled, not hot-linked: Vigil runs on networks with no route to the
// internet.
const OS_LOGOS = [
  // Order matters: derivatives before their parents. Linux Mint's os_family
  // is ubuntu and Bazzite's is rhel, so a parent listed first would claim
  // both. Test the specific name first.
  ['mint', 'linuxmint'],
  ['bazzite', 'bazzite'],
  ['zorin', 'zorin'],
  ['pop', 'popos'],
  ['ubuntu', 'ubuntu'],
  ['debian', 'debian'],
  ['fedora', 'fedora'],
  ['rocky', 'rockylinux'],
  ['alma', 'almalinux'],
  ['arch', 'archlinux'],
  ['suse', 'opensuse'],
  ['centos', 'centos'],
  ['red hat', 'redhat'],
  ['redhat', 'redhat'],
  ['rhel', 'redhat'],
  ['windows', 'windows'],
  ['macos', 'apple'],
  ['mac os', 'apple'],
  ['darwin', 'apple'],
];

// The file name for an OS, or 'linux' (Tux) when nothing matches.
function osLogoSlug(name) {
  const n = (name || '').toLowerCase();
  for (const [needle, slug] of OS_LOGOS) {
    if (n.includes(needle)) return slug;
  }
  return 'linux';
}

function osLogoSrc(name) {
  return `/static/img/os/${osLogoSlug(name)}.png`;
}

// An <img> element. Preferred over osLogo(): nothing is parsed, and the src
// comes from the fixed list above, so no caller can inject through it.
function osLogoNode(name, size) {
  const img = document.createElement('img');
  img.className = 'os-logo';
  img.src = osLogoSrc(name);
  img.alt = '';               // decorative; the OS name is always beside it
  img.loading = 'lazy';
  if (size) { img.width = size; img.height = size; }
  return img;
}

// String form for innerHTML call sites. The only interpolated value is a slug
// from the fixed list above.
function osLogo(name) {
  return `<img class="os-logo" src="${osLogoSrc(name)}" alt="" loading="lazy">`;
}

/* ── Modal helper ────────────────────────────────────────────────────────
   The app's modals are a SIBLING overlay + modal, both toggled `.open`
   (a nested modal only opening the overlay renders as a blank blur). This
   helper mounts that pair once per id and returns open/close/setBody. */
const MODAL_BASE_Z = 210;  // the host drawer's z-index: a dialog it opens goes on top
let _modalDepth = 0;

/** @typedef {string} ModalId — a mountModal id, and `<id>-overlay` /
 * `<id>-modal` the element ids it uses. */
/** What mountModal returns: the overlay + modal pair, both toggled `.open`. */
/** @typedef {{overlay: HTMLElement, modal: HTMLElement, open: () => void, close: () => void, setBody: (html: string) => void}} MountedModal */
/** Options the confirm / prompt / totp prompts read. */
/** @typedef {{title?: string, html?: boolean, confirmText?: string, confirmLabel?: string, danger?: boolean, value?: string, placeholder?: string}} ModalOpts */

/** *run* once typing has stopped for *ms*. @param {() => void} run @param {number} ms @returns {() => void} */
function debounce(run, ms) {
  let timer = 0;
  return () => { clearTimeout(timer); timer = window.setTimeout(run, ms); };
}

/** @param {ModalId} id @param {{wide?: boolean, xwide?: boolean, variant?: string}} [opts] @returns {MountedModal} */
function mountModal(id, opts) {
  opts = opts || {};
  /** @type {HTMLElement} */
  let overlay = /** @type {HTMLElement|null} */ (document.getElementById(id + '-overlay'));
  /** @type {HTMLElement} */
  let modal = /** @type {HTMLElement|null} */ (document.getElementById(id + '-modal'));
  if (!overlay) {
    overlay = document.createElement('div');
    overlay.id = id + '-overlay';
    overlay.className = 'modal-overlay';
    modal = document.createElement('div');
    modal.id = id + '-modal';
    modal.className = 'modal' + (opts.wide ? ' modal-wide' : '') + (opts.xwide ? ' modal-xwide' : '')
      + (opts.variant ? ' ' + opts.variant : '');
    document.body.appendChild(overlay);
    document.body.appendChild(modal);
  }
  const close = () => {
    overlay.classList.remove('open');
    modal.classList.remove('open');
    if (_modalDepth > 0) _modalDepth -= 1;
  };
  overlay.onclick = close;
  // Every modal shares one z-index in the stylesheet, so which of two open
  // modals sat on top came down to the order their elements happened to be
  // appended to <body> — and mountModal reuses an element wherever it was
  // first mounted. Opening "Edit as YAML" from an editor that mounted later
  // put the YAML modal underneath the thing that opened it. Each open now
  // claims the next layer up.
  const open = () => {
    _modalDepth += 1;
    const base = MODAL_BASE_Z + _modalDepth * 2;
    overlay.style.zIndex = String(base);
    modal.style.zIndex = String(base + 1);
    overlay.classList.add('open');
    modal.classList.add('open');
  };
  return { overlay, modal, open, close, setBody: (html) => { modal.innerHTML = html; } };
}

/* ── Remote sessions: start one, or free a slot first ────────────────────
   A user holds at most three sessions. When all three are taken the server
   names them in the 429, and a slot held by a socket that died (a closed tab,
   a restart) is visible nowhere else, so the prompt offers to close them. */
async function startRemoteSession(payload) {
  try {
    return await apiJson('/api/v1/sessions/', { method: 'POST', body: JSON.stringify(payload) });
  } catch (err) {
    const held = err.status === 429 && err.body && Array.isArray(err.body.open) ? err.body.open : null;
    if (!held || !held.length) { showToast(err.message, 'error'); return null; }
    const rows = held.map((s) => `<li>${escHtml(s.kind === 'container' && s.container
      ? t('{container} on {host}', { container: s.container, host: s.host })
      : t('{kind} on {host}', { kind: s.kind, host: s.host }))}</li>`).join('');
    const intro = escHtml(t('You already have {n} sessions open. These are holding the slots:', { n: held.length }));
    const ask = escHtml(t('Close them and start this one?'));
    const message = `<p>${intro}</p><ul>${rows}</ul><p>${ask}</p>`;
    const ok = await confirmModal(message, { html: true, title: t('Too many sessions'), confirmText: t('Close them'), danger: true });
    if (!ok) return null;
    for (const s of held) {
      try {
        await apiJson(`/api/v1/sessions/${encodeURIComponent(s.id)}/close/`,
          { method: 'POST', body: JSON.stringify({ force: true }) });
      } catch (e) { /* state-ok: a row another close already finished; the retry below says if a slot is still taken */ }
    }
    try {
      return await apiJson('/api/v1/sessions/', { method: 'POST', body: JSON.stringify(payload) });
    } catch (again) {
      showToast(again.message, 'error');
      return null;
    }
  }
}

/* ── Custom confirm modal (replaces window.confirm) ──────────────────── */
function confirmModal(message, opts) {
  opts = opts || {};
  return new Promise((resolve) => {
    const m = mountModal('confirm', { variant: 'm-pop' });
    m.setBody(`
      <div class="modal-title">
        <span id="confirm-title"></span>
        <button class="modal-close" id="confirm-x" aria-label="${escAttr(t('Close'))}">
          <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
        </button>
      </div>
      <div class="confirm-msg" id="confirm-msg"></div>
      <div class="confirm-actions">
        <button class="btn btn-outline btn-sm" id="confirm-cancel">${escHtml(t('Cancel'))}</button>
        <button class="btn btn-sm" id="confirm-ok"></button>
      </div>`);
    m.modal.querySelector('#confirm-title').textContent = opts.title || t('Are you sure?');
    // textContent by default: almost every caller passes a plain sentence and
    // must not be able to inject markup through it. opts.html is for the few
    // confirmations that need emphasis, and those escape their own values.
    const msgEl = /** @type {HTMLElement} */ (m.modal.querySelector('#confirm-msg'));
    if (opts.html) msgEl.innerHTML = message;
    else msgEl.textContent = message;
    const okBtn = /** @type {HTMLButtonElement} */ (m.modal.querySelector('#confirm-ok'));
    okBtn.textContent = opts.confirmText || opts.confirmLabel || t('Confirm');
    okBtn.className = 'btn btn-sm ' + (opts.danger ? 'btn-rose' : 'btn-mint');
    const done = (val) => { m.close(); setTimeout(() => resolve(val), 200); };
    okBtn.onclick = () => done(true);
    /** @type {HTMLButtonElement} */ (m.modal.querySelector('#confirm-cancel')).onclick = () => done(false);
    /** @type {HTMLButtonElement} */ (m.modal.querySelector('#confirm-x')).onclick = () => done(false);
    m.overlay.onclick = () => done(false);
    requestAnimationFrame(m.open);
  });
}

/* ── Text prompt (replaces window.prompt) ─────────────────────────────── */
function promptModal(message, opts) {
  opts = opts || {};
  return new Promise((resolve) => {
    const m = mountModal('prompt', { variant: 'm-pop' });
    m.setBody(`
      <div class="modal-title">
        <span id="prompt-title"></span>
        <button class="modal-close" id="prompt-x" aria-label="${escAttr(t('Close'))}">
          <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
        </button>
      </div>
      <div class="form-group">
        <input type="text" class="form-control" id="prompt-input" maxlength="120">
      </div>
      <div class="confirm-actions">
        <button class="btn btn-outline btn-sm" id="prompt-cancel">${escHtml(t('Cancel'))}</button>
        <button class="btn btn-mint btn-sm" id="prompt-ok"></button>
      </div>`);
    m.modal.querySelector('#prompt-title').textContent = message;
    const input = /** @type {HTMLInputElement} */ (m.modal.querySelector('#prompt-input'));
    input.value = opts.value || '';
    if (opts.placeholder) input.placeholder = opts.placeholder;
    m.modal.querySelector('#prompt-ok').textContent = opts.confirmText || t('Save');

    const done = (val) => { m.close(); setTimeout(() => resolve(val), 200); };
    /** @type {HTMLButtonElement} */ (m.modal.querySelector('#prompt-ok')).onclick = () => done(input.value.trim() || null);
    /** @type {HTMLButtonElement} */ (m.modal.querySelector('#prompt-cancel')).onclick = () => done(null);
    /** @type {HTMLButtonElement} */ (m.modal.querySelector('#prompt-x')).onclick = () => done(null);
    m.overlay.onclick = () => done(null);
    input.onkeydown = (ev) => {
      if (ev.key === 'Enter') done(input.value.trim() || null);
      if (ev.key === 'Escape') done(null);
    };
    requestAnimationFrame(() => { m.open(); input.focus(); input.select(); });
  });
}

/* ── TOTP dialog (replaces the bare window.prompt the writes used) ────── */
//: The reason is operator copy, not untrusted data: the dialog renders the
//: `reason` argument as plain text via textContent, so callers interpolate
//: freely without escaping. opts: title, confirmText. Every confirm-with-a-code
//: goes through here, so a second factor (a hardware key) has one place to land.
//: With an enrolled security key the dialog offers the ceremony first and
//: resolves with the one-time token the server hands back (`wa_…`), which
//: `consume_totp` accepts in place of six digits — so no caller changes.

/* ── base64url, both ways (WebAuthn speaks it, the browser speaks bytes) ── */
function b64urlToBytes(value) {
  const s = String(value).replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(s + '='.repeat((4 - (s.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64url(buf) {
  const bytes = buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array(buf.buffer ?? buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

//: Cached so the 42 call sites do not each fetch the status before they ask.
let _keyFactor = null;

function _securityKeyOffer() {
  if (_keyFactor) return Promise.resolve(_keyFactor);
  return apiJson('/api/v1/accounts/totp/')
    .then((data) => {
      _keyFactor = {
        offer: !!(data.keys > 0 && data.keys_possible && window.PublicKeyCredential),
        reason: data.keys > 0 && !data.keys_possible
          ? (data.keys_reason || t('Security keys need HTTPS.')) : '',
      };
      return _keyFactor;
    })
    .catch(() => ({ offer: false, reason: '' }));
}

//: The assert ceremony: options → the browser → the server → the token.
async function _runSecurityKeyCeremony() {
  const opts = await apiJson('/api/v1/accounts/security-keys/assert/options/', { method: 'POST' });
  const publicKey = {
    challenge: b64urlToBytes(opts.challenge).buffer,
    timeout: opts.timeout || 60000,
    rpId: opts.rpId,
    userVerification: opts.userVerification || 'preferred',
    allowCredentials: (opts.allowCredentials || []).map((c) => ({
      type: c.type || 'public-key', id: b64urlToBytes(c.id).buffer,
    })),
  };
  const cred = /** @type {PublicKeyCredential} */ (await navigator.credentials.get({ publicKey }));
  const r = /** @type {AuthenticatorAssertionResponse} */ (cred.response);
  const credential = {
    id: cred.id || bytesToB64url(cred.rawId),
    rawId: bytesToB64url(cred.rawId),
    type: cred.type || 'public-key',
    response: {
      clientDataJSON: bytesToB64url(r.clientDataJSON),
      authenticatorData: bytesToB64url(r.authenticatorData),
      signature: bytesToB64url(r.signature),
      userHandle: r.userHandle ? bytesToB64url(r.userHandle) : null,
    },
  };
  const body = await apiJson('/api/v1/accounts/security-keys/assert/', {
    method: 'POST', body: JSON.stringify({ credential }),
  });
  if (!body || !body.token) throw new Error(t('The server did not accept the key.'));
  return body.token;
}

function totpPrompt(reason, opts) {
  opts = opts || {};
  let closed = false;
  return new Promise((resolve) => {
    const m = mountModal('totp', { variant: 'm-pop' });
    m.setBody(`
      <div class="modal-title">
        <span id="totp-title">${escHtml(t('Confirm with your authenticator'))}</span>
        <button class="modal-close" id="totp-x" aria-label="${escAttr(t('Close'))}">
          <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
        </button>
      </div>
      <div class="confirm-msg" id="totp-reason"></div>
      <div id="totp-key-slot" class="totp-key-slot" style="display:none;">
        <button class="btn btn-mint btn-sm totp-key-btn" id="totp-key-btn">${escHtml(t('Use security key'))}</button>
        <div class="totp-sub" id="totp-key-hint">${escHtml(t('or enter the 6-digit code'))}</div>
        <div class="totp-key-error" id="totp-key-error" style="display:none;"></div>
      </div>
      <div class="form-group">
        <input type="text" class="form-control totp-input" id="totp-input" inputmode="numeric"
               autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}"
               aria-label="${escAttr(t('6-digit code'))}" placeholder="••••••">
      </div>
      <div class="confirm-actions">
        <button class="btn btn-outline btn-sm" id="totp-cancel">${escHtml(t('Cancel'))}</button>
        <button class="btn btn-mint btn-sm" id="totp-ok"></button>
      </div>`);
    m.modal.querySelector('#totp-title').textContent = opts.title || t('Confirm with your authenticator');
    m.modal.querySelector('#totp-reason').textContent = reason || '';
    const input = /** @type {HTMLInputElement} */ (m.modal.querySelector('#totp-input'));
    const okBtn = /** @type {HTMLButtonElement} */ (m.modal.querySelector('#totp-ok'));
    okBtn.textContent = opts.confirmText || t('Confirm');
    okBtn.disabled = true;

    // Digits only, and never more than six: the pattern in the markup is a
    // hint, this is the enforcement (a pasted "12 34 56" still yields 123456).
    input.oninput = () => {
      input.value = input.value.replace(/\D/g, '').slice(0, 6);
      okBtn.disabled = input.value.length !== 6;
    };

    const done = (val) => {
      if (closed) return;
      closed = true;
      m.close(); setTimeout(() => resolve(val), 200);
    };
    const submit = () => { if (/^\d{6}$/.test(input.value)) done(input.value); };
    okBtn.onclick = submit;
    /** @type {HTMLButtonElement} */ (m.modal.querySelector('#totp-cancel')).onclick = () => done(null);
    /** @type {HTMLButtonElement} */ (m.modal.querySelector('#totp-x')).onclick = () => done(null);
    m.overlay.onclick = () => done(null);
    input.onkeydown = (ev) => {
      if (ev.key === 'Enter') { ev.preventDefault(); submit(); }
      // Escape closes this prompt only, not the modal it was opened over.
      if (ev.key === 'Escape') { ev.stopPropagation(); done(null); }
    };

    const keyBtn = /** @type {HTMLButtonElement} */ (m.modal.querySelector('#totp-key-btn'));
    const keyErr = /** @type {HTMLElement} */ (m.modal.querySelector('#totp-key-error'));
    keyBtn.onclick = () => {
      keyErr.style.display = 'none';
      keyBtn.disabled = true;
      _runSecurityKeyCeremony()
        .then((token) => { if (!closed) done(token); })
        .catch((err) => {
          // A cancelled or refused ceremony is the ordinary case: say so under
          // the button and leave the code field exactly as usable as it was.
          if (closed) return;
          keyBtn.disabled = false;
          keyErr.textContent = (err && err.name === 'NotAllowedError')
            ? t('Key request cancelled.')
            : ((err && err.message) || t('The key was not accepted.'));
          keyErr.style.display = '';
        });
    };

    _securityKeyOffer().then((offer) => {
      if (closed || !offer.offer) return;
      /** @type {HTMLElement} */ (m.modal.querySelector('#totp-key-slot')).style.display = '';
      requestAnimationFrame(() => keyBtn.focus());
    });
    requestAnimationFrame(() => {
      m.open();
      if (/** @type {HTMLElement} */ (m.modal.querySelector('#totp-key-slot')).style.display !== 'none') return;
      input.focus();
    });
  });
}

/* ── Lightweight YAML syntax coloring (display only) ─────────────────── */
function yamlToHtml(src) {
  const esc = (s) => { const d = document.createElement('div'); d.textContent = s; return d.innerHTML; };
  return src.split('\n').map(line => {
    // comment
    const c = line.indexOf('#');
    let comment = '';
    let body = line;
    if (c >= 0 && !line.slice(0, c).includes('"')) { comment = line.slice(c); body = line.slice(0, c); }
    let html = esc(body)
      // list dash
      .replace(/^(\s*)(- )/, '$1<span class="y-dash">- </span>')
      // key:
      .replace(/^(\s*(?:<span class="y-dash">- <\/span>)?)([\w.-]+)(:)/,
               '$1<span class="y-key">$2</span><span class="y-punc">$3</span>')
      // quoted strings
      .replace(/(&quot;[^&]*?&quot;|&#39;[^&]*?&#39;)/g, '<span class="y-str">$1</span>')
      // bare numbers after colon
      .replace(/(<span class="y-punc">:<\/span>\s*)(\d+(?:\.\d+)?)(\s*)$/, '$1<span class="y-num">$2</span>$3');
    if (comment) html += '<span class="y-comment">' + esc(comment) + '</span>';
    return html;
  }).join('\n');
}

/* ── Theme (Dark / Light / Paper / River / Ink, or System) ──────────────
 *
 * The five themes of the SQSY design language. Paper is stored as "light",
 * so a browser that chose light before M12 lands on Paper; Light is stored as
 * "classic" and is the conventional white-on-grey option. Two controls drive
 * the same preference: the sidebar icon, which steps through the five, and
 * the Appearance card in Settings, which also offers "System" — Dark or Light
 * with the OS. "System" is stored as the word, not as the colour it resolved
 * to, so the page keeps tracking the OS afterwards.
 *
 * The identical resolution runs inline in base.html before first paint; a
 * mismatch between the two shows up as a flash of the wrong theme. */
const THEMES = ['dark', 'classic', 'light', 'river', 'ink'];
const THEME_LABELS = { dark: t('Dark'), classic: t('Light'), light: t('Paper'), river: t('River'), ink: t('Ink') };
const _MQ_DARK = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

function _systemTheme() {
  return _MQ_DARK && _MQ_DARK.matches ? 'dark' : 'classic';
}
function _storedTheme() {
  try {
    const v = localStorage.getItem('vigil-theme');
    if (THEMES.includes(v) || v === 'system') return v;
  } catch (e) { /* state-ok: a private-mode Safari refuses; the default theme is fine */ }
  return 'dark';
}
function _applyThemeIcon(theme) {
  const sun = document.getElementById('theme-icon-sun');
  const moon = document.getElementById('theme-icon-moon');
  /* Sun for the two light themes, moon for the three dark ones. */
  if (sun) sun.style.display = (theme === 'light' || theme === 'classic') ? 'block' : 'none';
  if (moon) moon.style.display = (theme === 'light' || theme === 'classic') ? 'none' : 'block';
  const toggle = document.getElementById('theme-toggle');
  // _sidebarLabels() shows the tip up to its colon, so the label reads "Theme".
  if (toggle) {
    const name = t('Theme: {name}', { name: THEME_LABELS[theme] || THEME_LABELS.dark });
    toggle.dataset.tip = name;
    toggle.setAttribute('aria-label', name);   // the icon has no text of its own
  }
}
function _applyThemeButtons(pref) {
  ['system', ...THEMES].forEach((m) => {
    const b = document.getElementById('theme-' + m);
    if (!b) return;
    b.classList.toggle('active', m === pref);
    b.setAttribute('aria-pressed', String(m === pref));
  });
}
function setTheme(mode) {
  const pref = (THEMES.includes(mode) || mode === 'system') ? mode : 'dark';
  const resolved = pref === 'system' ? _systemTheme() : pref;
  document.documentElement.setAttribute('data-theme', resolved);
  try { localStorage.setItem('vigil-theme', pref); } catch (e) { /* state-ok: a preference write, no list behind it */ }
  _applyThemeIcon(resolved);
  _applyThemeButtons(pref);
  // Charts draw their grid and tooltips from the tokens once; they re-read them.
  document.dispatchEvent(new CustomEvent('vigil:theme', { detail: { theme: resolved } }));
}
function toggleTheme() {
  const cur = document.documentElement.getAttribute('data-theme');
  setTheme(THEMES[(THEMES.indexOf(cur) + 1) % THEMES.length]);
}

//: A token's current value, for the few things (Chart.js) that cannot take var().
function cssVar(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}
//: A Chart.js scriptable option that reads a token every draw, so a chart
//: follows a theme change on its next update instead of keeping Dark's greys.
function tok(name) {
  return () => cssVar(name);
}

/* ── Reduce motion (Settings) — the same collapse as the OS setting ────── */
function _applyMotionButton(on) {
  const b = document.getElementById('motion-reduce');
  if (b) b.setAttribute('aria-checked', String(on));
}
function toggleReduceMotion() {
  const on = !document.documentElement.classList.contains('rm-sim');
  document.documentElement.classList.toggle('rm-sim', on);
  try { localStorage.setItem('vigil-reduce-motion', on ? '1' : '0'); } catch (e) { /* state-ok: a preference write, no list behind it */ }
  _applyMotionButton(on);
}
if (_MQ_DARK && _MQ_DARK.addEventListener) {
  _MQ_DARK.addEventListener('change', () => {
    if (_storedTheme() === 'system') setTheme('system');
  });
}

/* ── Sidebar: icons only, or icons with page names ───────────────────── */
// The names are the icons' own data-tip text, so a page added to the sidebar
// is labelled without a second copy of its name. "Theme: Dark" and
// "Search (Ctrl+K)" read as "Theme" and "Search".
function _sidebarLabels() {
  document.querySelectorAll('.sidebar .sidebar-icon[data-tip]').forEach((/** @type {HTMLElement} */ icon) => {
    if (icon.querySelector('.sidebar-label')) return;
    const label = document.createElement('span');
    label.className = 'sidebar-label';
    label.textContent = icon.dataset.tip.replace(/\s*\(.*\)\s*$/, '').replace(/:.*$/, '');
    icon.appendChild(label);
  });
}
function _applySidebarToggle(expanded) {
  const btn = document.getElementById('sidebar-toggle');
  if (!btn) return;
  const words = expanded ? t('Hide page names') : t('Show page names');
  btn.setAttribute('aria-expanded', expanded ? 'true' : 'false');
  btn.setAttribute('aria-label', words);
  btn.dataset.tip = words;
  const label = btn.querySelector('.sidebar-label');
  if (label) label.textContent = expanded ? t('Collapse') : t('Expand');
}
function toggleSidebar() {
  const expanded = document.documentElement.getAttribute('data-sidebar') !== 'expanded';
  if (expanded) document.documentElement.setAttribute('data-sidebar', 'expanded');
  else document.documentElement.removeAttribute('data-sidebar');
  // On a phone it always starts folded, and opening it there is not a choice for every screen.
  if (window.matchMedia('(max-width: 760px)').matches) { _applySidebarToggle(expanded); return; }
  try { localStorage.setItem('vigil-sidebar', expanded ? 'expanded' : 'collapsed'); } catch (e) { /* state-ok: a preference write, no list behind it */ }
  _applySidebarToggle(expanded);
}
document.addEventListener('DOMContentLoaded', () => {
  _sidebarLabels();
  _applySidebarToggle(document.documentElement.getAttribute('data-sidebar') === 'expanded');
  // A window made as narrow as a phone folds it too, and a wide one gets back what was chosen.
  window.matchMedia('(max-width: 760px)').addEventListener('change', (ev) => {
    let folded = ev.matches;
    try { folded = folded || localStorage.getItem('vigil-sidebar') === 'collapsed'; } catch (e) { /* state-ok: a preference, no list behind it */ }
    if (folded) document.documentElement.removeAttribute('data-sidebar');
    else document.documentElement.setAttribute('data-sidebar', 'expanded');
    _applySidebarToggle(!folded);
  });
});
document.addEventListener('keydown', (ev) => {
  if (ev.target && /** @type {HTMLElement} */ (ev.target).id === 'sidebar-toggle' && (ev.key === 'Enter' || ev.key === ' ')) {
    ev.preventDefault();
    toggleSidebar();
  }
});

/* ── Layout density (cozy / compact) ─────────────────────────────────── */
function _applyDensityButtons(mode) {
  const cozy = document.getElementById('density-cozy');
  const compact = document.getElementById('density-compact');
  if (cozy) cozy.classList.toggle('active', mode === 'cozy');
  if (compact) compact.classList.toggle('active', mode === 'compact');
}
function setDensity(mode) {
  const next = mode === 'compact' ? 'compact' : 'cozy';
  document.documentElement.setAttribute('data-density', next);
  try { localStorage.setItem('vigil-density', next); } catch (e) { /* state-ok: a preference write, no list behind it */ }
  _applyDensityButtons(next);
}

document.addEventListener('DOMContentLoaded', () => {
  _applyThemeIcon(document.documentElement.getAttribute('data-theme') || 'dark');
  _applyThemeButtons(_storedTheme());
  _applyMotionButton(document.documentElement.classList.contains('rm-sim'));
  _applyDensityButtons(document.documentElement.getAttribute('data-density') || 'cozy');
});


/* ── Escape closes the top modal ──────────────────────────────────────────
 *
 * A safety net so no dialog can trap the page behind an overlay that silently
 * swallows clicks — which reads to a user as the whole UI having frozen, with
 * nothing on screen to explain it. The handler lives in vigil-modal.js, which
 * knows which dialog is on top.
 *
 * It runs BEFORE any module's own Escape handler, so it cannot simply strip
 * the `open` class: doing so would make the module's
 * `classList.contains('open')` guard fail and skip its cleanup. Instead it
 * looks for the module's real close function by naming convention and calls
 * that, falling back to the class removal only when no such function exists.
 */
function _closeFnFor(modalId) {
  // "wave-editor-modal" → closeWaveEditor / closeWaveEditorModal
  const base = modalId.replace(/-modal$/, '')
    .split('-')
    .map(w => w.charAt(0).toUpperCase() + w.slice(1))
    .join('');
  for (const name of ['close' + base, 'close' + base + 'Modal']) {
    if (typeof window[name] === 'function') return /** @type {() => void} */ (window[name]);
  }
  return null;
}



/* ── Polling that stops when nobody is looking ────────────────────────────
 *
 * The app polls in eight places. None of them checked whether the tab was
 * visible, so every open Vigil tab kept fetching and redrawing charts forever
 * — which is fine on a workstation and very much not fine on a low-power
 * laptop with a few tabs open.
 *
 * `pollingInterval` behaves like setInterval, except the tick is skipped while
 * the document is hidden, and it fires once immediately on becoming visible so
 * the view is never showing stale data when you come back to it.
 */
const _pollTimers = new Map();   // id -> { fn, skipped }

function pollingInterval(fn, ms) {
  const id = setInterval(() => {
    const rec = _pollTimers.get(id);
    if (document.visibilityState === 'hidden') {
      if (rec) rec.skipped = true;
      return;
    }
    fn();
  }, ms);
  _pollTimers.set(id, { fn, skipped: false });
  return id;
}

function clearPollingInterval(id) {
  clearInterval(id);
  _pollTimers.delete(id);
}

document.addEventListener('visibilitychange', () => {
  if (document.visibilityState !== 'visible') return;
  // Catch up on return. Without this, coming back to the tab leaves stale
  // numbers on screen for up to a full interval — 60s on the monitor page —
  // which reads as the page having frozen.
  for (const rec of _pollTimers.values()) {
    if (!rec.skipped) continue;
    rec.skipped = false;
    try {
      rec.fn();
    } catch (e) {
      // One broken poller must not stop the others catching up.
      console.error('poll catch-up failed', e);
    }
  }
});


/* ── Field hints ───────────────────────────────────────────────────────────
   The "?" markers carry their text in data-hint. The bubble used to be a
   ::after on the marker, which meant any hint inside a modal was clipped: a
   modal sets overflow-y:auto so it can scroll, and that makes it a scroll
   container on both axes. A 380px bubble hanging off an 18px marker near the
   modal's edge was cut off — visible as a hint that simply is not there.

   So the bubble lives on <body>, positioned fixed against the marker's rect
   and clamped to the viewport. One listener pair, delegated, so hints added to
   the DOM later work without re-binding. */
(function () {
  let bubble = null;

  function hide() {
    if (bubble) { bubble.remove(); bubble = null; }
  }

  function show(marker) {
    const text = marker.dataset.hint;
    if (!text) return;
    hide();
    bubble = document.createElement('div');
    bubble.className = 'field-hint-bubble';
    bubble.textContent = text;          // never innerHTML: this is authored copy
    document.body.appendChild(bubble);

    const at = marker.getBoundingClientRect();
    const box = bubble.getBoundingClientRect();
    const margin = 12;
    // Centre on the marker, then pull back inside whichever edge it crosses.
    let left = at.left + at.width / 2 - box.width / 2;
    left = Math.max(margin, Math.min(left, window.innerWidth - box.width - margin));
    // Below by default; above when there is no room, which is what happens for
    // a hint near the bottom of a tall modal.
    let top = at.bottom + 8;
    if (top + box.height > window.innerHeight - margin) {
      top = Math.max(margin, at.top - box.height - 8);
    }
    bubble.style.left = `${Math.round(left)}px`;
    bubble.style.top = `${Math.round(top)}px`;
  }

  const enter = (ev) => {
    const marker = /** @type {HTMLElement} */ (ev.target).closest && /** @type {HTMLElement} */ (ev.target).closest('.field-hint');
    if (marker) show(marker);
  };
  document.addEventListener('mouseover', enter);
  document.addEventListener('focusin', enter);
  document.addEventListener('mouseout', (ev) => {
    if (/** @type {HTMLElement} */ (ev.target).closest && /** @type {HTMLElement} */ (ev.target).closest('.field-hint')) hide();
  });
  document.addEventListener('focusout', (ev) => {
    if (/** @type {HTMLElement} */ (ev.target).closest && /** @type {HTMLElement} */ (ev.target).closest('.field-hint')) hide();
  });
  // A bubble pinned to a rect goes stale the moment anything moves.
  window.addEventListener('scroll', hide, true);
  window.addEventListener('resize', hide);
})();

/* ── Relative time ─────────────────────────────────────────────────────────
   Dashboard cards are narrow, so a timestamp has to fit in a few characters.
   Returns '' for a missing or unparseable value, so a caller can drop the
   whole clause rather than print "Invalid Date". */
function timeAgo(value) {
  if (!value) return '';
  const then = new Date(value);
  if (Number.isNaN(then.getTime())) return '';
  const secs = Math.round((Date.now() - then.getTime()) / 1000);
  if (secs < 0) return 'just now';           // clock skew reads better as now
  if (secs < 60) return `${secs}s ago`;
  const mins = Math.round(secs / 60);
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.round(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.round(hours / 24);
  if (days < 30) return `${days}d ago`;
  return then.toLocaleDateString();
}

/* ── Delegated click handlers ──────────────────────────────────────────────
   Inline onclick attributes are why the Content-Security-Policy had to keep
   'unsafe-inline' for scripts, which is the directive that would otherwise
   contain an injected <script>. They are also the wrong tool twice over: the
   escaping needed inside an attribute-delimited JS string is not the escaping
   Django or escHtml applies, and a handler built by string concatenation is
   one interpolation away from being an injection.

   delegateClick binds once, at the document, for markup that does not exist
   yet — which is what every one of these call sites actually needed. */
function delegateClick(selector, handler) {
  document.addEventListener('click', (ev) => {
    const el = /** @type {HTMLElement} */ (ev.target).closest && /** @type {HTMLElement} */ (ev.target).closest(selector);
    if (!el) return;
    handler(el, ev);
  });
}


/* ── Declarative handlers ──────────────────────────────────────────────────
   Templates carried ~110 inline onclick/onchange attributes. None was
   injectable — they are author-written strings, not built from data — but
   `script-src` cannot allow inline handlers selectively: keeping any of them
   means keeping 'unsafe-inline', which is the directive that would otherwise
   stop an injected <script> from running at all.

   So they became attributes a dispatcher reads:

       onclick="setDeployTab('yaml')"     ->  data-act="setDeployTab" data-a1="yaml"
       onclick="setTimeRange(60, this)"   ->  data-act="setTimeRange" data-a1="60" data-a2="$el"
       onchange="toggleAll(this.checked)" ->  data-change="toggleAll" data-a1="$checked"

   No eval and no new Function: CSP blocks both, and reaching for them here
   would have swapped one hole for a worse one. */

const _ACT_TOKENS = {
  $el: (el) => el,
  $event: (el, ev) => ev,
  $checked: (el) => !!el.checked,
  $value: (el) => el.value,
  $true: () => true,
  $false: () => false,
};

function _actArg(raw, el, ev) {
  if (raw === undefined) return undefined;
  if (Object.prototype.hasOwnProperty.call(_ACT_TOKENS, raw)) return _ACT_TOKENS[raw](el, ev);
  if (/^-?\d+(\.\d+)?$/.test(raw)) return Number(raw);
  return raw;
}

function _runAct(el, ev, name) {
  const fn = window[name];
  if (typeof fn !== 'function') {
    // Loud, because the failure mode this replaces is a button that silently
    // does nothing — which is exactly what a typo here would reintroduce.
    console.error(`vigil: no handler named ${name} for`, el);
    return;
  }
  const args = [];
  for (let i = 1; i <= 4; i += 1) {
    const raw = el.dataset['a' + i];
    if (raw === undefined) break;
    args.push(_actArg(raw, el, ev));
  }
  if (el.hasAttribute('data-stop')) ev.stopPropagation();
  fn(...args);
}

document.addEventListener('click', (ev) => {
  const el = /** @type {HTMLElement|null} */ (/** @type {HTMLElement} */ (ev.target).closest && /** @type {HTMLElement} */ (ev.target).closest('[data-act]'));
  if (el) _runAct(el, ev, el.dataset.act);
});
document.addEventListener('change', (ev) => {
  const el = /** @type {HTMLElement|null} */ (/** @type {HTMLElement} */ (ev.target).closest && /** @type {HTMLElement} */ (ev.target).closest('[data-change]'));
  if (el) _runAct(el, ev, el.dataset.change);
});
document.addEventListener('input', (ev) => {
  const el = /** @type {HTMLElement|null} */ (/** @type {HTMLElement} */ (ev.target).closest && /** @type {HTMLElement} */ (ev.target).closest('[data-input]'));
  if (el) _runAct(el, ev, el.dataset.input);
});
document.addEventListener('submit', (ev) => {
  const el = /** @type {HTMLElement|null} */ (/** @type {HTMLElement} */ (ev.target).closest && /** @type {HTMLElement} */ (ev.target).closest('[data-submit]'));
  if (el) _runAct(el, ev, el.dataset.submit);
});

/* ── Terminal text (container logs, run output) ─────────────────────────
   User, 2026-10-16: logs should read the way they look in the log file, not
   as a wall of text. termHtml turns raw output into escaped markup: ANSI
   colours become spans, a carriage return overwrites the line the way a
   terminal does, and any other control byte or escape sequence is dropped.
   Every piece of text goes through escHtml; nothing from the log is markup. */

//: Docker's `timestamps=1` prefix: RFC 3339 with nanoseconds, then a space.
const _TERM_TS = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(\.\d+)?Z /;
//: The escape sequences a terminal acts on rather than prints: CSI (colours,
//: cursor moves), OSC (titles, links) and the two-byte ones.
const _TERM_ESC = /\x1b\[([0-9;:?]*)([@-~])|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b[@-Z\\-_]/g;
//: C0 controls but tab, and DEL — a lone ESC included, once the sequences it
//: starts are gone. A newline never reaches here (lines are split first).
const _TERM_CTRL = /[\x00-\x08\x0b-\x1f\x7f]/g;
const _TERM_COLOURS = ['k', 'r', 'g', 'y', 'b', 'm', 'c', 'w'];

function termNewState() {
  return { fg: '', bold: false, dim: false, italic: false, underline: false };
}

//: One SGR sequence applied to the running state. 256- and 24-bit colours are
//: consumed with their arguments; the first sixteen of the 256 are honoured.
function _termSgr(state, params) {
  const codes = params === '' ? [0] : params.split(/[;:]/).map(n => Number(n) || 0);
  for (let i = 0; i < codes.length; i++) {
    const c = codes[i];
    if (c === 0) Object.assign(state, termNewState());
    else if (c === 1) state.bold = true;
    else if (c === 2) state.dim = true;
    else if (c === 3) state.italic = true;
    else if (c === 4) state.underline = true;
    else if (c === 22) { state.bold = false; state.dim = false; }
    else if (c === 23) state.italic = false;
    else if (c === 24) state.underline = false;
    else if (c >= 30 && c <= 37) state.fg = _TERM_COLOURS[c - 30];
    else if (c >= 90 && c <= 97) state.fg = 'b' + _TERM_COLOURS[c - 90];
    else if (c === 39) state.fg = '';
    else if (c === 38 || c === 48) {
      if (codes[i + 1] === 5) {
        const n = codes[i + 2];
        if (c === 38) state.fg = n < 8 ? _TERM_COLOURS[n] : n < 16 ? 'b' + _TERM_COLOURS[n - 8] : '';
        i += 2;
      } else if (codes[i + 1] === 2) {
        if (c === 38) state.fg = '';
        i += 4;
      }
    }
  }
}

function _termClasses(state) {
  const out = [];
  if (state.fg) out.push('term-' + state.fg);
  if (state.bold) out.push('term-bold');
  if (state.dim) out.push('term-dim');
  if (state.italic) out.push('term-italic');
  if (state.underline) out.push('term-ul');
  return out.join(' ');
}

//: What a terminal leaves on screen after a carriage return: the text written
//: last. A trailing \r (a CRLF line end) leaves the line as it was.
function _termOverwrite(line) {
  const parts = line.split('\r');
  for (let i = parts.length - 1; i >= 0; i--) {
    if (parts[i] !== '') return parts[i];
  }
  return '';
}

//: One line as markup. opts.timestamps: 'off' drops Docker's prefix, 'time'
//: keeps it as a dim HH:MM:SS, anything else leaves the line as it came.
function _termLineHtml(raw, state, opts) {
  // Docker's timestamp is written ahead of the program's own output, so it
  // comes off before a carriage return in that output overwrites anything.
  let line = raw;
  let prefix = '';
  const ts = opts.timestamps ? _TERM_TS.exec(line) : null;
  if (ts) line = line.slice(ts[0].length);
  line = _termOverwrite(line);
  if (ts && opts.timestamps === 'time') {
    prefix = `<span class="term-ts" title="${escAttr(ts[1] + ' ' + ts[2] + (ts[3] || '') + ' UTC')}">${escHtml(ts[2])}</span> `;
  }
  let html = '';
  let last = 0;
  const emit = (text) => {
    const clean = text.replace(_TERM_CTRL, '');
    if (!clean) return;
    const cls = _termClasses(state);
    html += cls ? `<span class="${cls}">${escHtml(clean)}</span>` : escHtml(clean);
  };
  _TERM_ESC.lastIndex = 0;
  let m;
  while ((m = _TERM_ESC.exec(line)) !== null) {
    emit(line.slice(last, m.index));
    if (m[2] === 'm') _termSgr(state, m[1] || '');
    last = _TERM_ESC.lastIndex;
  }
  emit(line.slice(last));
  return prefix + html;
}

//: Raw output as terminal markup, one line per line. Pass the same state to
//: carry colours across calls when lines arrive a few at a time.
function termHtml(text, opts, state) {
  const o = opts || {};
  const st = state || termNewState();
  return String(text ?? '').split('\n').map(l => _termLineHtml(l, st, o)).join('\n');
}

//: The same text as plain characters, for copying: no escapes, no controls.
function termPlain(text, opts) {
  const o = opts || {};
  return String(text ?? '').split('\n').map(raw => {
    const ts = o.timestamps ? _TERM_TS.exec(raw) : null;
    let line = _termOverwrite(ts ? raw.slice(ts[0].length) : raw);
    if (ts && o.timestamps === 'time') line = `${ts[2]} ${line}`;
    return line.replace(_TERM_ESC, '').replace(_TERM_CTRL, '');
  }).join('\n');
}

// The min-max band of a bucketed metric series (phase 02a): two lines, the
// bucket maxima and minima, oldest first, for a chart to fill between. Null
// when no point carries both, which is every series of 24 hours or less.
function bandSeries(points) {
  const both = (points || []).filter(p => typeof p.min === 'number' && typeof p.max === 'number');
  if (!both.length) return null;
  const rows = both.map(p => ({ x: new Date(p.time).getTime(), min: p.min, max: p.max }))
    .sort((a, b) => a.x - b.x);
  return {
    high: rows.map(r => ({ x: r.x, y: r.max })),
    low: rows.map(r => ({ x: r.x, y: r.min })),
  };
}

// ── Per-render styles without inline style attributes ────────────────────
// The CSP refuses an inline style attribute in markup, so a value worked out
// per render (a bar's width, a state colour, a node's position) is written as
// `data-css="width:42%;color:var(--mint)"` and applied here through
// `element.style`, which the CSP does not govern. Only the properties below
// are accepted and no value may load anything, so markup injected past the
// escaping still cannot restyle the page into a fake one or fetch a URL.
// A MutationObserver applies them as markup lands; a caller that measures
// layout straight after setting innerHTML calls applyDataCss(container) first.
const _DATA_CSS_PROPS = new Set([
  'width', 'height', 'min-width', 'max-width', 'min-height', 'max-height',
  'left', 'top', 'right', 'bottom', 'transform',
  'color', 'background', 'background-color', 'border-color', 'box-shadow',
  'fill', 'stroke', 'opacity',
]);
const _DATA_CSS_UNSAFE = /url\s*\(|image-set|image\s*\(|expression|\\|[<>{}@"']/i;

//: [[property, value], ...] for the declarations in a data-css value that are
//: allowed; anything else is dropped silently, never half-applied.
function parseDataCss(text) {
  const out = [];
  for (const chunk of String(text ?? '').split(';')) {
    const at = chunk.indexOf(':');
    if (at < 1) continue;
    const prop = chunk.slice(0, at).trim().toLowerCase();
    const value = chunk.slice(at + 1).trim();
    if (!value || _DATA_CSS_UNSAFE.test(value)) continue;
    if (!_DATA_CSS_PROPS.has(prop) && !/^--[a-z0-9-]+$/.test(prop)) continue;
    out.push([prop, value]);
  }
  return out;
}

//: Applies every data-css at or under `root` and removes the attribute, so a
//: second pass (the observer after a direct call) does nothing.
function applyDataCss(root) {
  if (!root || root.nodeType !== 1) return;
  const els = root.matches && root.matches('[data-css]') ? [root] : [];
  els.push(...(root.querySelectorAll ? root.querySelectorAll('[data-css]') : []));
  for (const el of els) {
    for (const [prop, value] of parseDataCss(el.getAttribute('data-css'))) {
      el.style.setProperty(prop, value);
    }
    el.removeAttribute('data-css');
  }
}

if (typeof MutationObserver !== 'undefined' && typeof document !== 'undefined'
    && document.documentElement) {
  new MutationObserver((records) => {
    for (const r of records) r.addedNodes.forEach((n) => applyDataCss(/** @type {Element} */ (n)));
  }).observe(document.documentElement, { childList: true, subtree: true });
  document.addEventListener('DOMContentLoaded', () => applyDataCss(document.body));
}

// ── Strings a person reads ────────────────────────────────────────────────
// Every user-facing string a script builds goes through t() (or tn() when it
// depends on a count), so a later language is a .po file, not a code change.
// Django's JavaScript catalog (/jsi18n/) defines gettext and ngettext; without
// it (English, or the node tests) the string passes through unchanged. Named
// placeholders, not positional ones, so a translation can reorder them:
// t('Restart {host}?', { host: name }).
function _tFill(text, params) {
  if (!params) return text;
  return text.replace(/\{(\w+)\}/g, (m, k) => (Object.prototype.hasOwnProperty.call(params, k)
    ? String(params[k]) : m));
}

//: The translated form of `msg`, with {name} placeholders filled from params.
function t(msg, params) {
  const g = typeof gettext === 'function' ? gettext : (s) => s;
  return _tFill(g(String(msg)), params);
}

//: The singular or plural form for `n` ({n} is filled in for you).
function tn(singular, plural, n, params) {
  const ng = typeof ngettext === 'function' ? ngettext
    : (a, b, c) => (c === 1 ? a : b);
  return _tFill(ng(String(singular), String(plural), n), Object.assign({ n }, params || {}));
}
