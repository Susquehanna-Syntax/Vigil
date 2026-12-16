// @ts-check
// vigil-enrollment-keys.js
// Owns: Settings → Enrollment Keys — issuing and revoking reusable
//   enrollment keys (issue #99). A key is handed to installers as
//   VIGIL_ENROLL_KEY and enrolls many hosts; each host still keeps its own
//   agent token. The server stores only a hash, so the plaintext arrives
//   once, from the create response, and lives in the modal until it closes.
// HTML: templates/pages/_settings.html — #enrollment-keys in the
//   data-pane="enroll-keys" pane; the look reuses the .dash-card / .ak-*
//   Settings rules in static/css/vigil/09-settings-pages.css.
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, mountModal,
//   confirmModal, totpPrompt, showToast, delegateClick, t),
//   vigil-sitepick.js (sitePickFill, sitePickValue)

const EK_API = '/api/v1/enrollment-keys/';
const EK_ADMIN_ONLY = t('Only an admin can manage enrollment keys.');

let _ekState = null;

async function loadEnrollmentKeys() {
  const host = document.getElementById('enrollment-keys');
  if (!host) return;
  let keys = null;
  let status = 200;
  let message = '';
  try {
    keys = await apiJson(EK_API);
  } catch (e) {
    status = e.status || 0;
    message = e.message;
  }
  _ekState = { keys: Array.isArray(keys) ? keys : null, status, message };
  _renderEnrollmentKeys();
}

function _renderEnrollmentKeys() {
  const host = document.getElementById('enrollment-keys');
  if (!host || !_ekState) return;
  if (_ekState.keys === null) {
    const note = _ekState.status === 403 ? EK_ADMIN_ONLY
      : (_ekState.message || t('Could not load enrollment keys'));
    host.innerHTML = `<p class="muted">${escHtml(note)}</p>`;
    return;
  }
  const rows = _ekState.keys.map(_ekRow).join('');
  host.innerHTML = _ekIntro()
    + _ekForm()
    + (rows ? `<div class="dash-cards ak-cards-below">${rows}</div>`
            : `<p class="muted ak-empty-below">${escHtml(t('No enrollment keys yet.'))}</p>`);
  // The select is its own field: hidden where there are no sites to choose.
  const site = /** @type {HTMLSelectElement} */ (document.getElementById('enroll-key-site'));
  sitePickFill(site, site);
}

function _ekIntro() {
  return `<p class="muted ak-pane-intro">${escHtml(t('One key enrolls many hosts: pass it to the installer as VIGIL_ENROLL_KEY and each host keeps its own agent token. The key is stored only as a hash — its text is shown once, here.'))}</p>`;
}

// auto_approve stays unchecked by default: enrollment keys hand out
// registration, approving hosts remains a human decision unless the admin
// opts in per key.
function _ekForm() {
  return `<div class="ak-form-row">`
    + `<input type="text" class="form-control ak-name-field" id="enroll-key-name" maxlength="120"`
      + ` placeholder="${escAttr(t('Key name, e.g. Lab fleet'))}">`
    + `<input type="number" class="form-control ak-access-field" id="enroll-key-max-uses" min="1"`
      + ` placeholder="${escAttr(t('Max uses (optional)'))}">`
    + `<select class="form-control ak-access-field" id="enroll-key-site" aria-label="${escAttr(t('Site'))}" hidden></select>`
    + `<button type="button" class="btn btn-mint btn-sm" data-ek-create>${escHtml(t('Create key'))}</button>`
    + `</div>`
    + `<label class="totp-sub ak-site-check"><input type="checkbox" id="enroll-key-auto-approve">`
      + `${escHtml(t('Auto-approve: hosts registered with this key skip the approval queue.'))}</label>`;
}

function _ekRow(k) {
  const created = k.created_at ? new Date(k.created_at).toLocaleDateString() : '—';
  const cap = (k.max_uses === null || k.max_uses === undefined)
    ? t('{used} used', { used: String(k.uses) })
    : t('{used} of {max} used', { used: String(k.uses), max: String(k.max_uses) });
  const bits = [cap];
  if (k.auto_approve) bits.push(t('auto-approve'));
  if (k.site_id) bits.push(t('bound to one site'));
  if (k.revoked_at) bits.push(t('revoked'));
  else if (k.expires_at) bits.push(t('expires {when}', { when: new Date(k.expires_at).toLocaleDateString() }));
  const sub = bits.map((b) => escHtml(b)).join(' · ') + ` · ${escHtml(created)}`;
  const right = k.revoked_at
    ? `<span class="muted">${escHtml(t('Revoked'))}</span>`
    : `<button type="button" class="btn btn-rose btn-sm" data-ek-revoke="${escAttr(String(k.id))}">${escHtml(t('Revoke'))}</button>`;
  return `<div class="dash-card${k.revoked_at ? ' ak-row-revoked' : ''}">`
    + `<div class="dash-card-main">`
      + `<div class="dash-card-title">${escHtml(k.name)}</div>`
      + `<div class="dash-card-sub">${sub}</div>`
    + `</div>`
    + `<div class="dash-card-right">${right}</div>`
  + `</div>`;
}

async function createEnrollmentKey() {
  const nameInput = /** @type {HTMLInputElement|null} */ (document.getElementById('enroll-key-name'));
  const name = (nameInput?.value || '').trim();
  if (!name) { showToast(t('Give the key a name'), 'error'); return; }
  const maxInput = /** @type {HTMLInputElement|null} */ (document.getElementById('enroll-key-max-uses'));
  const maxRaw = (maxInput?.value || '').trim();
  const maxUses = maxRaw ? Number(maxRaw) : null;
  if (maxUses !== null && (!Number.isInteger(maxUses) || maxUses < 1)) {
    showToast(t('Max uses must be a whole number of at least 1'), 'error');
    return;
  }
  const autoApprove = !!/** @type {HTMLInputElement|null} */ (document.getElementById('enroll-key-auto-approve'))?.checked;
  const site = /** @type {HTMLSelectElement|null} */ (document.getElementById('enroll-key-site'));
  /** @type {Record<string, unknown>} */
  const body = { name, auto_approve: autoApprove, max_uses: maxUses };
  const siteId = sitePickValue(site, site);
  if (siteId !== undefined) body.site_id = siteId;
  if (autoApprove) {
    // The same code approving a host asks for: this key approves them all.
    const totp = await totpPrompt(t('This key approves every host that uses it.'));
    if (!totp) return;
    body.totp = totp;
  }
  let created;
  try {
    created = await apiJson(EK_API, {
      method: 'POST',
      body: JSON.stringify(body),
    });
  } catch (e) {
    const fieldError = e.body && e.body.errors ? Object.values(e.body.errors)[0] : '';
    showToast(String(fieldError) || e.message || t('Could not create the key'), 'error');
    return;
  }
  if (nameInput) nameInput.value = '';
  if (maxInput) maxInput.value = '';
  _ekShowPlainKey(created.token);
}
delegateClick('[data-ek-create]', createEnrollmentKey);

function _ekShowPlainKey(raw) {
  const m = mountModal('enroll-key-plain', { variant: 'm-pop' });
  m.setBody(
    `<div class="modal-title">${escHtml(t('Copy your enrollment key now'))}</div>`
    + `<p class="muted ak-pane-intro">${escHtml(t('Vigil keeps only a hash of it and cannot show it again.'))}</p>`
    + `<input type="text" class="form-control totp-input ak-secret-field" id="enroll-key-plain" readonly`
      + ` value="${escAttr(raw)}">`
    + `<div class="is-actions">`
      + `<button type="button" class="btn btn-accent btn-sm" data-ek-copy>${escHtml(t('Copy'))}</button>`
      + `<button type="button" class="btn btn-outline btn-sm" data-ek-done>${escHtml(t('Done'))}</button>`
    + `</div>`);
  /** @type {HTMLElement} */ (m.modal.querySelector('[data-ek-copy]')).onclick = async () => {
    const field = /** @type {HTMLInputElement} */ (document.getElementById('enroll-key-plain'));
    try {
      await navigator.clipboard.writeText(field ? field.value : '');
      showToast(t('Key copied'), 'success');
    } catch (e) {
      showToast(t('Copy failed — select it and copy manually'), 'error');
    }
  };
  /** @type {HTMLElement} */ (m.modal.querySelector('[data-ek-done]')).onclick = () => m.close();
  // However it closes — Done, the scrim, Esc — the key leaves the page with
  // the modal rather than sitting hidden in the DOM, and the list reloads.
  const forget = new MutationObserver(() => {
    if (m.modal.classList.contains('open')) return;
    forget.disconnect();
    m.setBody('');
    loadEnrollmentKeys();
  });
  forget.observe(m.modal, { attributes: true, attributeFilter: ['class'] });
  m.open();
}

delegateClick('[data-ek-revoke]', async (el) => {
  const yes = await confirmModal(
    t('Revoke this key? Hosts already enrolled keep working; nothing new can register with it.'),
    { title: t('Revoke key'), confirmText: t('Revoke'), danger: true });
  if (!yes) return;
  try {
    await apiJson(`${EK_API}${encodeURIComponent(el.dataset.ekRevoke)}/revoke/`,
      { method: 'POST', body: '{}' });
  } catch (e) {
    showToast(e.message || t('Could not revoke the key'), 'error');
    return;
  }
  showToast(t('Key revoked'), 'success');
  loadEnrollmentKeys();
});
