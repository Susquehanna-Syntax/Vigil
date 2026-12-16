// @ts-check
// vigil-api-keys.js
// Owns: Settings → API & Webhooks — minting and revoking scoped API keys,
//   and adding, testing, pausing and deleting webhooks.
// HTML: templates/pages/_settings.html — #api-keys and #webhooks in the
//   data-pane="api" pane. The look lives in .ak-* / .wh-* classes next to the
//   other Settings rules in static/css/vigil/09-settings-pages.css.
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, mountModal,
//   confirmModal, showToast, delegateClick), vigil-branding.js
//   (vigilHasRoute — issue #79 gating)
//
// Both endpoints live in the SQSY Business package. Without it VIGIL_CONFIG
// says so and the card shows its Business line without asking a route that
// would 404 (issue #79).
// A licence can be missing on top of an installed package — then the list
// still renders, because a key minted under an old licence has to be
// revocable, and only the create form says it needs a licence.
//
// A key or a secret arrives exactly once, from the create (or rotate)
// response, and is written into the modal's box and nowhere else; closing the
// modal empties it out of the DOM.

const AK_WEBHOOKS_API = '/api/v1/webhooks/';
const AK_NOT_LICENSED = t('Scoped API keys and webhooks come with SQSY Business.');
const AK_ADMIN_ONLY = t('Only an admin can manage these.');
const AK_EVENTS = [
  ['alert.sent', t('Alert fires')],
  ['alert.resolved', t('Alert clears')],
  ['task.finished', t('Task finishes')],
  ['host.approved', t('Host approved')],
];

let _akState = null;

/** The keys endpoint, or null when this install does not mount it — so every
 *  call site reads as "only ask if gated" (issue #79). Gated on the route,
 *  not the licence: a key minted under a lapsed licence must stay revocable. */
function _akKeysApi() {
  return vigilHasRoute('api_keys') ? '/api/v1/api-keys/' : null;
}

async function loadApiPane() {
  const keysHost = document.getElementById('api-keys');
  const hooksHost = document.getElementById('webhooks');
  if (!keysHost && !hooksHost) return;
  const keysApi = _akKeysApi();
  const sitesApi = vigilHasRoute('sites') ? '/api/v1/sites/' : null;
  const hooksApi = vigilHasRoute('webhooks') ? AK_WEBHOOKS_API : null;
  /** @type {{ body?: any, status?: number, message?: string }[]} */
  const [keys, hooks, lic, sites] = await Promise.all([
    keysApi ? _akFetch(keysApi) : Promise.resolve({ status: 404 }),
    hooksApi ? _akFetch(hooksApi) : Promise.resolve({ status: 404 }),
    _akFetch('/api/v1/license/'),
    sitesApi ? _akFetch(sitesApi) : Promise.resolve({ body: [] }),
  ]);
  _akState = {
    keys: keys.body ? (keys.body.keys || []) : null,
    keysStatus: keys.status,
    keysMessage: keys.message,
    hooks: hooks.body ? (hooks.body.webhooks || []) : null,
    hooksStatus: hooks.status,
    hooksMessage: hooks.message,
    features: lic.body ? (lic.body.features || []) : [],
    sites: sites.body && Array.isArray(sites.body) ? sites.body : [],
  };
  _renderKeys();
  _renderWebhooks();
}

// One fetch, three outcomes: the body, or the status we branch on. A refused
// read still tells the card which refusal it was — "not installed" and "not
// an admin" are different sentences, and anything else gets the server's own
// words in a muted line.
async function _akFetch(url) {
  try {
    return { body: await apiJson(url) };
  } catch (e) {
    return { status: e.status || 0, message: e.message || t('Could not load') };
  }
}

function _akFeatureActive(name) {
  const f = (_akState.features || []).find((x) => x.name === name);
  return !!(f && f.active);
}

// 404 — the Business package is not here at all. 403 — a scoped session that
// reaches the pane but may not manage it. The sites endpoint is optional in
// the same way: 404 on a source build, and then there are no pickers.
function _akAbsence(status) {
  if (status === 404) return AK_NOT_LICENSED;
  if (status === 403) return AK_ADMIN_ONLY;
  return null;
}

/* ── Business-only, shown rather than hidden ───────────────────────────────
   On Free the form still appears, greyed out under a Business label with a
   link to pricing: a feature that is simply absent reads as missing, not as
   something an upgrade adds. */

const AK_PRICING = 'https://www.susquehannasyntax.com/pricing';  // i18n-ignore — a URL

function _akLocked(formHtml) {
  return `<div class="ak-locked">`
    + `<div class="ak-locked-note"><span class="chip chip-lavender">${escHtml(t('Business'))}</span>`
    + `<span>${escHtml(AK_NOT_LICENSED)}</span>`
    + `<a class="btn btn-outline btn-xs" href="${AK_PRICING}" target="_blank" rel="noopener">${escHtml(t('See pricing'))}</a></div>`
    + `<fieldset class="ak-locked-form" disabled>${formHtml}</fieldset></div>`;
}

function _akIntroKeys() {
  return `<p class="muted ak-pane-intro">${escHtml(t('A scoped key lets a script or Jackil use Vigil’s API as you, limited to the sites you pick. Read-only keys cannot change anything.'))}</p>`;
}

function _akIntroHooks() {
  return `<p class="muted ak-pane-intro">${escHtml(t('Vigil posts signed JSON to these addresses. Check the X-Vigil-Signature header: sha256 HMAC of the body with the webhook’s secret.'))}</p>`;
}

/* ── Scoped API keys ───────────────────────────────────────────────────── */

function _renderKeys() {
  const host = document.getElementById('api-keys');
  if (!host || !_akState) return;
  if (_akState.keysStatus === 404) { host.innerHTML = _akIntroKeys() + _akLocked(_akKeyForm()); return; }
  const note = _akAbsence(_akState.keysStatus);
  if (note) { host.innerHTML = `<p class="muted">${escHtml(note)}</p>`; return; }
  // The list needs no licence — a key minted under one that lapsed must still
  // be revocable — but nothing can be read without the package either.
  if (_akState.keys === null) {
    host.innerHTML = `<p class="muted">${escHtml(_akState.keysMessage || t('Could not load keys'))}</p>`;
    return;
  }
  const form = _akFeatureActive('api_keys') ? _akKeyForm() : _akLocked(_akKeyForm());
  const rows = _akState.keys.map(_akKeyRow).join('');
  host.innerHTML = _akIntroKeys()
    + form
    + (rows ? `<div class="dash-cards ak-cards-below">${rows}</div>`
            : `<p class="muted ak-empty-below">${escHtml(t('No keys yet.'))}</p>`);
}

function _akKeyForm() {
  return `<div class="ak-form-row">`
    + `<input type="text" class="form-control ak-name-field" id="api-key-name" maxlength="80"`
      + ` placeholder="${escAttr(t('Key name, e.g. Backups'))}">`
    + `<select class="form-control ak-access-field" id="api-key-access">`
      + `<option value="read" selected>${escHtml(t('Read only'))}</option>`
      + `<option value="write">${escHtml(t('Read and write'))}</option>`
    + `</select>`
    + `<button type="button" class="btn btn-mint btn-sm" data-ak-create>${escHtml(t('Create key'))}</button>`
    + `</div>`
    + _akSitePicker('data-ak-site');
}

// A shared picker for both cards: with no sites there is nothing to choose,
// and the server's "everything you can see" default stands.
function _akSitePicker(attr) {
  const sites = (_akState && _akState.sites) || [];
  if (!sites.length) return '';
  return `<div class="ak-sites-row">`
    + sites.map((s) => `<label class="totp-sub ak-site-check">`
      + `<input type="checkbox" ${attr}="${escAttr(String(s.id))}">`
      + `${escHtml(s.name)}</label>`).join('')
    + `</div>`;
}

function _akCheckedIds(attr) {
  return [...document.querySelectorAll(`input[${attr}]:checked`)].map((el) => el.getAttribute(attr));
}

function _akKeyRow(k) {
  const created = k.created_at ? new Date(k.created_at).toLocaleDateString() : '—';
  const used = k.last_used_at ? new Date(k.last_used_at).toLocaleDateString() : t('never');
  const sites = (k.sites || []).map((s) => s.name).join(', ') || t('All your sites');
  const sub = `vsk_${escHtml(k.prefix)}… · ${escHtml(k.read_only ? t('Read only') : t('Read and write'))}`
    + ` · ${escHtml(sites)} · ${escHtml(t('created by {who}', { who: k.created_by }))}`
    + ` · ${escHtml(created)} · ${escHtml(t('last used {used}', { used: used }))}`;
  const right = k.revoked_at ? `<span class="muted">${escHtml(t('Revoked'))}</span>`
    : `<button type="button" class="btn btn-rose btn-sm" data-ak-revoke="${escAttr(String(k.id))}">${escHtml(t('Revoke'))}</button>`;
  return `<div class="dash-card${k.revoked_at ? ' ak-row-revoked' : ''}">`
    + `<div class="dash-card-main">`
      + `<div class="dash-card-title">${escHtml(k.name)}</div>`
      + `<div class="dash-card-sub">${sub}</div>`
    + `</div>`
    + `<div class="dash-card-right">${right}</div>`
  + `</div>`;
}

delegateClick('[data-ak-create]', async () => {
  const input = /** @type {HTMLInputElement|null} */ (document.getElementById('api-key-name'));
  const name = (input?.value || '').trim();
  if (!name) { showToast(t('Give the key a name'), 'error'); return; }
  const access = (/** @type {HTMLSelectElement|null} */ (document.getElementById('api-key-access')))?.value || 'read';
  const api = _akKeysApi();
  if (!api) return;   // issue #79: no feature, no call
  let created;
  try {
    created = await apiJson(api, {
      method: 'POST',
      body: JSON.stringify({ name, site_ids: _akCheckedIds('data-ak-site'), read_only: access === 'read' }),
    });
  } catch (e) {
    showToast(e.message || t('Could not create the key'), 'error');
    return;
  }
  if (input) input.value = '';
  _akShowPlainKey(created.key);
});

function _akShowPlainKey(raw) {
  const m = mountModal('api-key-plain', { variant: 'm-pop' });
  m.setBody(
    `<div class="modal-title">${escHtml(t('Copy your key now'))}</div>`
    + `<p class="muted ak-pane-intro">${escHtml(t('Vigil keeps only a hash of it and cannot show it again.'))}</p>`
    + `<input type="text" class="form-control totp-input ak-secret-field" id="api-key-plain" readonly`
      + ` value="${escAttr(raw)}">`
    + `<div class="is-actions">`
      + `<button type="button" class="btn btn-accent btn-sm" data-ak-copy>${escHtml(t('Copy'))}</button>`
      + `<button type="button" class="btn btn-outline btn-sm" data-ak-done>${escHtml(t('Done'))}</button>`
    + `</div>`);
  /** @type {HTMLElement} */ (m.modal.querySelector('[data-ak-copy]')).onclick = async () => {
    const field = /** @type {HTMLInputElement} */ (document.getElementById('api-key-plain'));
    try {
      await navigator.clipboard.writeText(field ? field.value : '');
      showToast(t('Key copied'), 'success');
    } catch (e) {
      showToast(t('Copy failed — select it and copy manually'), 'error');
    }
  };
  /** @type {HTMLElement} */ (m.modal.querySelector('[data-ak-done]')).onclick = () => m.close();
  // However it closes — Done, the scrim, Esc — the key leaves the page with
  // the modal rather than sitting hidden in the DOM, and the list reloads.
  const forget = new MutationObserver(() => {
    if (m.modal.classList.contains('open')) return;
    forget.disconnect();
    m.setBody('');
    loadApiPane();
  });
  forget.observe(m.modal, { attributes: true, attributeFilter: ['class'] });
  m.open();
}

delegateClick('[data-ak-revoke]', async (el) => {
  const yes = await confirmModal(
    t('Revoke this key? Anything using it stops working straight away.'),
    { title: t('Revoke key'), confirmText: t('Revoke'), danger: true });
  if (!yes) return;
  const api = _akKeysApi();
  if (!api) return;   // issue #79: no feature, no call
  try {
    await apiJson(`${api}${encodeURIComponent(el.dataset.akRevoke)}/revoke/`,
      { method: 'POST', body: '{}' });
  } catch (e) {
    showToast(e.message || t('Could not revoke the key'), 'error');
    return;
  }
  showToast(t('Key revoked'), 'success');
  loadApiPane();
});

/* ── Webhooks ──────────────────────────────────────────────────────────── */

function _renderWebhooks() {
  const host = document.getElementById('webhooks');
  if (!host || !_akState) return;
  if (_akState.hooksStatus === 404) { host.innerHTML = _akIntroHooks() + _akLocked(_akHookForm()); return; }
  const note = _akAbsence(_akState.hooksStatus);
  if (note) { host.innerHTML = `<p class="muted">${escHtml(note)}</p>`; return; }
  if (_akState.hooks === null) {
    host.innerHTML = `<p class="muted">${escHtml(_akState.hooksMessage || t('Could not load webhooks'))}</p>`;
    return;
  }
  const form = _akFeatureActive('webhooks') ? _akHookForm() : _akLocked(_akHookForm());
  const rows = _akState.hooks.map(_akHookRow).join('');
  host.innerHTML = _akIntroHooks()
    + form
    + (rows ? `<div class="dash-cards ak-cards-below">${rows}</div>`
            : `<p class="muted ak-empty-below">${escHtml(t('No webhooks yet.'))}</p>`);
}

function _akHookForm() {
  return `<div class="wh-form-row">`
    + `<input type="text" class="form-control wh-name-field" id="wh-name" maxlength="80"`
      + ` placeholder="${escAttr(t('Name, e.g. Helpdesk'))}">`
    + `<input type="url" class="form-control wh-url-field" id="wh-url"`
      + ` placeholder="${escAttr('https://example.com/hooks/vigil')}">` // i18n-ignore
    + `<button type="button" class="btn btn-accent btn-sm" data-wh-create>${escHtml(t('Add webhook'))}</button>`
    + `</div>`
    + `<div class="ak-sites-row">`
    + AK_EVENTS.map(([name, label], i) => `<label class="totp-sub ak-site-check">`
      + `<input type="checkbox" data-wh-event="${escAttr(name)}"${i < 2 ? ' checked' : ''}>`
      + `${escHtml(label)}</label>`).join('')
    + `</div>`
    + _akSitePicker('data-wh-site');
}

function _akEventLabel(name) {
  const found = AK_EVENTS.find((row) => row[0] === name);
  return found ? found[1] : name;
}

function _akDeliveryText(w) {
  const d = w.last_delivery;
  if (!d) return t('not sent yet');
  const at = d.created_at ? new Date(d.created_at).toLocaleString() : '—';
  if (d.status_code) {
    return escHtml(t('last sent {at}, HTTP {code}', { at, code: String(d.status_code) }));
  }
  return escHtml(t('last sent {at}, failed: {error}', { at, error: d.error || t('no response') }));
}

function _akHookRow(w) {
  const events = (w.events || []).map(_akEventLabel).join(', ');
  const sub = `${escHtml(w.url)} · ${escHtml(events)} · ${_akDeliveryText(w)}`;
  const right = `<button type="button" class="btn btn-outline btn-sm wh-act" data-wh-test="${escAttr(String(w.id))}">${escHtml(t('Send test'))}</button>`
    + `<button type="button" class="btn btn-outline btn-sm wh-act" data-wh-log="${escAttr(String(w.id))}">${escHtml(t('Deliveries'))}</button>`
    + `<button type="button" class="btn btn-outline btn-sm wh-act" data-wh-toggle="${escAttr(String(w.id))}"`
      + ` data-active="${escAttr(w.is_active ? '1' : '0')}">${w.is_active ? escHtml(t('Pause')) : escHtml(t('Resume'))}</button>`
    + `<button type="button" class="btn btn-outline btn-sm wh-act" data-wh-rotate="${escAttr(String(w.id))}">${escHtml(t('New secret'))}</button>`
    + `<button type="button" class="btn btn-rose btn-sm wh-act" data-wh-delete="${escAttr(String(w.id))}">${escHtml(t('Delete'))}</button>`;
  return `<div class="dash-card${w.is_active ? '' : ' ak-row-revoked'}">`
    + `<div class="dash-card-main">`
      + `<div class="dash-card-title">${escHtml(w.name)}</div>`
      + `<div class="dash-card-sub">${sub}</div>`
    + `</div>`
    + `<div class="dash-card-right">${right}</div>`
  + `</div>`;
}

delegateClick('[data-wh-create]', async () => {
  const nameInput = /** @type {HTMLInputElement|null} */ (document.getElementById('wh-name'));
  const urlInput = /** @type {HTMLInputElement|null} */ (document.getElementById('wh-url'));
  const name = (nameInput?.value || '').trim();
  const url = (urlInput?.value || '').trim();
  if (!name || !url) { showToast(t('Give the webhook a name and a URL'), 'error'); return; }
  const events = [...document.querySelectorAll('input[data-wh-event]:checked')]
    .map((/** @type {HTMLInputElement} */ el) => el.dataset.whEvent);
  if (!events.length) { showToast(t('Pick at least one event'), 'error'); return; }
  let created;
  try {
    created = await apiJson(AK_WEBHOOKS_API, {
      method: 'POST',
      body: JSON.stringify({ name, url, events, site_ids: _akCheckedIds('data-wh-site') }),
    });
  } catch (e) {
    showToast(e.message || t('Could not add the webhook'), 'error');
    return;
  }
  if (nameInput) nameInput.value = '';
  if (urlInput) urlInput.value = '';
  _akShowSecret(created.secret, t('Copy your secret now'));
});

delegateClick('[data-wh-test]', async (el) => {
  const id = encodeURIComponent(el.dataset.whTest);
  let result;
  try {
    result = await apiJson(`${AK_WEBHOOKS_API}${id}/test/`, { method: 'POST', body: '{}' });
  } catch (e) {
    showToast(e.message || t('Test failed'), 'error');
    return;
  }
  showToast(result.error
    ? t('Test failed: {error}', { error: result.error })
    : t('Test sent: HTTP {code}', { code: String(result.status_code) }),
    result.error ? 'error' : 'success');
  loadApiPane();
});

delegateClick('[data-wh-log]', async (el) => {
  const id = encodeURIComponent(el.dataset.whLog);
  let body;
  try {
    body = await apiJson(`${AK_WEBHOOKS_API}${id}/deliveries/`);
  } catch (e) {
    showToast(e.message || t('Could not load deliveries'), 'error');
    return;
  }
  const rows = (body.deliveries || []).slice(0, 50);
  const m = mountModal('webhook-log', { wide: true });
  m.setBody(`<div class="modal-title">`
    + `<span>${escHtml(t('Deliveries'))}</span>`
    + `<button class="modal-close" data-wh-log-close aria-label="${escAttr(t('Close'))}">`
      + `<svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`
      + `</button></div>`
    + (rows.length ? `<div class="dash-cards">${rows.map(_akDeliveryRow).join('')}</div>`
                   : `<p class="muted">${escHtml(t('Nothing has been sent yet.'))}</p>`));
  /** @type {HTMLElement} */ (m.modal.querySelector('[data-wh-log-close]')).onclick = () => m.close();
  m.open();
});

function _akDeliveryRow(d) {
  const at = d.created_at ? new Date(d.created_at).toLocaleString() : '—';
  const outcome = d.status_code ? `HTTP ${escHtml(String(d.status_code))}` : escHtml(t('failed'));
  const ms = d.duration_ms === null || d.duration_ms === undefined ? '' : ` · ${escHtml(String(d.duration_ms))} ms`;
  return `<div class="dash-card">`
    + `<div class="dash-card-main">`
      + `<div class="dash-card-title">${escHtml(_akEventLabel(d.event))} · ${outcome}${ms}</div>`
      + `<div class="dash-card-sub">${escHtml(at)}</div>`
      + (d.error ? `<div class="dash-card-sub">${escHtml(d.error)}</div>` : '')
    + `</div>`
  + `</div>`;
}

delegateClick('[data-wh-toggle]', async (el) => {
  const id = encodeURIComponent(el.dataset.whToggle);
  try {
    await apiJson(`${AK_WEBHOOKS_API}${id}/`, {
      method: 'PATCH', body: JSON.stringify({ is_active: el.dataset.active !== '1' }),
    });
  } catch (e) {
    showToast(e.message || t('Could not change the webhook'), 'error');
    return;
  }
  loadApiPane();
});

delegateClick('[data-wh-rotate]', async (el) => {
  const id = encodeURIComponent(el.dataset.whRotate);
  let body;
  try {
    body = await apiJson(`${AK_WEBHOOKS_API}${id}/rotate-secret/`, { method: 'POST', body: '{}' });
  } catch (e) {
    showToast(e.message || t('Could not create a new secret'), 'error');
    return;
  }
  _akShowSecret(body.secret, t('Copy your new secret now'));
});

delegateClick('[data-wh-delete]', async (el) => {
  const yes = await confirmModal(
    t('Delete this webhook? Vigil stops posting to it and its delivery history goes too.'),
    { title: t('Delete webhook'), confirmText: t('Delete'), danger: true });
  if (!yes) return;
  try {
    await apiJson(`${AK_WEBHOOKS_API}${encodeURIComponent(el.dataset.whDelete)}/`, { method: 'DELETE' });
  } catch (e) {
    showToast(e.message || t('Could not delete the webhook'), 'error');
    return;
  }
  showToast(t('Webhook deleted'), 'success');
  loadApiPane();
});

// Keys and secrets share one shape of dialog: a read-only box, a copy button,
// and a MutationObserver that empties it whichever way the modal closed.
function _akShowSecret(secret, title) {
  const m = mountModal('webhook-secret', { variant: 'm-pop' });
  m.setBody(
    `<div class="modal-title">${escHtml(title)}</div>`
    + `<p class="muted ak-pane-intro">${escHtml(t('Vigil shows this secret once. Verify each delivery with it: the X-Vigil-Signature header is a sha256 HMAC of the body, sent as {format}.', { format: 'sha256=<digest>' }))}</p>`
    + `<input type="text" class="form-control totp-input ak-secret-field" id="webhook-secret-plain" readonly`
      + ` value="${escAttr(secret)}">`
    + `<div class="is-actions">`
      + `<button type="button" class="btn btn-accent btn-sm" data-wh-copy>${escHtml(t('Copy'))}</button>`
      + `<button type="button" class="btn btn-outline btn-sm" data-wh-done>${escHtml(t('Done'))}</button>`
    + `</div>`);
  /** @type {HTMLElement} */ (m.modal.querySelector('[data-wh-copy]')).onclick = async () => {
    const field = /** @type {HTMLInputElement} */ (document.getElementById('webhook-secret-plain'));
    try {
      await navigator.clipboard.writeText(field ? field.value : '');
      showToast(t('Secret copied'), 'success');
    } catch (e) {
      showToast(t('Copy failed — select it and copy manually'), 'error');
    }
  };
  /** @type {HTMLElement} */ (m.modal.querySelector('[data-wh-done]')).onclick = () => m.close();
  const forget = new MutationObserver(() => {
    if (m.modal.classList.contains('open')) return;
    forget.disconnect();
    m.setBody('');
    loadApiPane();
  });
  forget.observe(m.modal, { attributes: true, attributeFilter: ['class'] });
  m.open();
}
