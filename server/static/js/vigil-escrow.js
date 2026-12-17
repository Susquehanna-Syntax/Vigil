// @ts-check
// vigil-escrow.js
// Owns: the host drawer's Encryption card (esc.1b) — volume and protection
//   state as the agent last reported them, the escrowed keys, and the
//   collect / reveal / rotate actions — plus its data-act handlers.
// HTML: templates/base.html (#detail-escrow-section); the card body comes
//   from escrowCardHtml below.
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, totpPrompt,
//   mountModal, copyText, showToast, t).
//
// SECURITY: escrowCardHtml returns a string, and every value inside it came
// from the agent — so every one of them goes through escHtml or escAttr
// before it is interpolated. The plaintext key exists only inside the reveal
// response: it is painted via textContent into its own modal and is never
// written back into the card, the drawer or storage.
//
// API: GET  /api/v1/escrow/hosts/<id>/
//      POST /api/v1/escrow/hosts/<id>/collect/
//      POST /api/v1/escrow/hosts/<id>/reveal/
//      POST /api/v1/escrow/hosts/<id>/rotate/

/** Fill (or hide) the drawer's Encryption section for one host. */
async function loadHostEncryption(hostId) {
  const section = document.getElementById('detail-escrow-section');
  if (!section) return;
  const body = document.getElementById('detail-escrow-body');
  // Never leave the previous host's card up while this one loads.
  section.hidden = true;
  if (body) body.replaceChildren();
  let data;
  try {
    data = await apiJson(`/api/v1/escrow/hosts/${hostId}/`);
  } catch {
    // state-ok: a 403/404 here is optional content, not a failed list —
    // an operator who cannot administer escrow simply gets no card.
    return;
  }
  const panel = document.getElementById('detail-panel');
  if (panel && panel.dataset.hostId !== String(hostId)) return;  // drawer moved on
  if (body) body.innerHTML = escrowCardHtml(data);
  section.hidden = false;
}

/** @param {any} d @returns {string} */
function escrowCardHtml(d) {
  const data = d || {};
  const hostId = escAttr(String(data.host ?? ''));
  const lines = [];

  if (!data.advertised) {
    lines.push(`<div class="detail-sub-line">${escHtml(
      t('Recovery-key escrow needs agent 2027.1 or newer on this host.'))}</div>`);
    return `<div class="escrow-card">${lines.join('')}</div>`;
  }

  const when = data.collected_at ? String(data.collected_at).slice(0, 10) : '';
  lines.push(`<div class="detail-sub-line">${escHtml(
    t('Last report: {when}', { when: when || t('never') }))} — ${escHtml(
    t('{count} key(s) escrowed', { count: (data.keys || []).length }))}</div>`);
  if (!data.allowed) {
    lines.push(`<div class="detail-sub-line">${escHtml(
      t('This host\'s agent will not collect keys until allow_recovery_escrow: true is set in its agent.yml.'))}</div>`);
  }

  const vols = data.volumes || [];
  if (vols.length) {
    const rows = vols.map((v) => `<tr>
      <td class="mono">${escHtml(String(v.volume ?? ''))}</td>
      <td>${escHtml(_escrowProtection(v.protection))}</td>
      <td>${escHtml(v.key_available ? t('Yes') : t('No'))}</td>
      <td class="escrow-col-note">${escHtml(v.added ? t('added this run') : '')}</td>
    </tr>`).join('');
    lines.push(`<table class="escrow-vols">
      <thead><tr><th>${escHtml(t('Volume'))}</th><th>${escHtml(t('Protection'))}</th>
      <th>${escHtml(t('Key'))}</th><th></th></tr></thead>
      <tbody>${rows}</tbody></table>`);
  }

  const keys = data.keys || [];
  if (!keys.length) {
    lines.push(`<div class="detail-sub-line">${escHtml(t('No recovery keys escrowed yet.'))}</div>`);
  }
  for (const k of keys) {
    const keyId = escAttr(String(k.id ?? ''));
    const revealed = k.revealed_at ? String(k.revealed_at).slice(0, 10) : '';
    lines.push(`<div class="escrow-key-row">
      <span class="mono">${escHtml(String(k.volume ?? ''))}</span>
      <span class="escrow-key-meta">${escHtml(revealed
        ? t('collected {a}, revealed {b}', { a: String(k.collected_at ?? '').slice(0, 10), b: revealed })
        : t('collected {a}, never revealed', { a: String(k.collected_at ?? '').slice(0, 10) }))}</span>
      <button class="btn btn-sm btn-outline" data-act="escrowRevealKey" data-a1="${hostId}" data-a2="${keyId}">${escHtml(t('Reveal'))}</button>
      <button class="btn btn-sm btn-lemon" data-act="escrowRotateKey" data-a1="${hostId}" data-a2="${keyId}">${escHtml(t('Rotate'))}</button>
    </div>`);
  }

  if (data.advertised && data.allowed) {
    lines.push(`<div class="escrow-key-row">
      <button class="btn btn-sm btn-mint" data-act="escrowCollectNow" data-a1="${hostId}">${escHtml(t('Collect now'))}</button>
    </div>`);
  }
  return `<div class="escrow-card">${lines.join('')}</div>`;
}

function _escrowProtection(state) {
  if (state === 'on') return t('On');
  if (state === 'off') return t('Off');
  return t('Unknown');
}

async function escrowCollectNow(hostId) {
  try {
    await apiJson(`/api/v1/escrow/hosts/${hostId}/collect/`, { method: 'POST' });
    showToast(t('Collection queued — it lands on the next check-in'), 'success');
  } catch (e) {
    // Carries the server's refusal with it: "needs agent 2027.1" and the
    // not-opted-in message are the two answers worth reading in full.
    showToast(t('Collect failed: {message}', { message: e.message }), 'error');
  }
}

async function escrowRevealKey(hostId, keyId) {
  const code = await totpPrompt(t('Showing this recovery key in the clear.'),
    { title: t('Show recovery key'), confirmText: t('Show recovery key') });
  if (!code) return;
  let body;
  try {
    body = await apiJson(`/api/v1/escrow/hosts/${hostId}/reveal/`, {
      method: 'POST', body: JSON.stringify({ key_id: Number(keyId), totp: code.trim() }),
    });
  } catch (e) {
    showToast(t('Reveal failed: {message}', { message: e.message }), 'error');
    return;
  }
  _escrowKeyModal(String(hostId), body);
}

/** The one place a plaintext key is ever shown. textContent only; closed is
 *  final — re-showing means a fresh TOTP, so the card is reloaded to paint
 *  the new revealed mark. */
function _escrowKeyModal(hostId, body) {
  const m = mountModal('escrow-key', { variant: 'm-pop' });
  m.setBody(`
    <div class="modal-title">
      <span id="escrow-key-title">${escHtml(t('Recovery key'))}</span>
      <button class="modal-close" id="escrow-key-x" aria-label="${escAttr(t('Close'))}">
        <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>
    <div class="detail-sub-line" id="escrow-key-what"></div>
    <div class="form-group"><input type="text" class="form-control mono" id="escrow-key-value" readonly></div>
    <div class="confirm-actions">
      <button class="btn btn-outline btn-sm" id="escrow-key-copy">${escHtml(t('Copy'))}</button>
      <button class="btn btn-mint btn-sm" id="escrow-key-done">${escHtml(t('Done'))}</button>
    </div>`);
  m.modal.querySelector('#escrow-key-what').textContent = t('Volume {volume}', { volume: body.volume || '' });
  const key = /** @type {HTMLInputElement} */ (m.modal.querySelector('#escrow-key-value'));
  key.value = body.key || '';
  /** @type {HTMLButtonElement} */ (m.modal.querySelector('#escrow-key-copy')).onclick =
    () => copyText(body.key || '');
  const done = () => { m.close(); loadHostEncryption(hostId); };
  /** @type {HTMLButtonElement} */ (m.modal.querySelector('#escrow-key-done')).onclick = done;
  /** @type {HTMLButtonElement} */ (m.modal.querySelector('#escrow-key-x')).onclick = done;
  m.overlay.onclick = done;
  m.open();
  key.select();
}

async function escrowRotateKey(hostId, keyId) {
  const code = await totpPrompt(
    t('Rotating issues a new recovery key on the host and retires the one on file. The host runs it at its next check-in.'),
    { title: t('Rotate recovery keys'), confirmText: t('Rotate') });
  if (!code) return;
  void keyId;  // rotation is a host-level act; the row only carries the cue
  try {
    await apiJson(`/api/v1/escrow/hosts/${hostId}/rotate/`, {
      method: 'POST', body: JSON.stringify({ totp: code.trim() }),
    });
    showToast(t('Rotation queued — it applies on the next check-in'), 'success');
  } catch (e) {
    showToast(t('Rotate failed: {message}', { message: e.message }), 'error');
  }
}
