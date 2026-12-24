// @ts-check
/* Sign-in with a passkey or security key (login_mfa.py): the second step on
 * /login/verify/, and the passkey-only sign-in on /login/. The button's data
 * attributes name the two endpoints, and data-next where to go afterwards.
 *
 * Runs on the pre-auth page, so it carries its own base64url helpers rather
 * than loading vigil-utils.js and the dashboard it assumes. */
(function () {
  const btn = /** @type {HTMLButtonElement|null} */ (document.getElementById('login-key-btn'));
  if (!btn) return;
  const errBox = /** @type {HTMLElement} */ (document.getElementById('login-key-error'));
  const csrfInput = /** @type {HTMLInputElement|null} */ (document.querySelector('input[name=csrfmiddlewaretoken]'));
  const csrf = csrfInput ? csrfInput.value : '';
  // vigil-utils.js and its t() are not loaded here; the catalog (/jsi18n/) is.
  /** @param {string} msg */
  const t = (msg) => (typeof gettext === 'function' ? gettext(msg) : msg);

  function b64urlToBytes(value) {
    const s = String(value).replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(s + '='.repeat((4 - (s.length % 4)) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToB64url(buf) {
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function showError(message) {
    errBox.textContent = message;
    errBox.hidden = false;
    errBox.style.display = '';
  }

  async function post(url, body) {
    const r = await fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf },
      body: JSON.stringify(body || {}),
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || t('The key could not be checked. Try again.'));
    return data;
  }

  async function useKey() {
    errBox.style.display = 'none';
    btn.disabled = true;
    try {
      const opts = await post(btn.dataset.options);
      const cred = /** @type {PublicKeyCredential} */ (await navigator.credentials.get({ publicKey: {
        challenge: b64urlToBytes(opts.challenge).buffer,
        timeout: opts.timeout || 60000,
        rpId: opts.rpId,
        userVerification: opts.userVerification || 'preferred',
        allowCredentials: (opts.allowCredentials || []).map((c) => ({
          type: c.type || 'public-key', id: b64urlToBytes(c.id).buffer,
        })),
      } }));
      const r = /** @type {AuthenticatorAssertionResponse} */ (cred.response);
      const result = await post(btn.dataset.verify, { next: btn.dataset.next || '', credential: {
        id: cred.id || bytesToB64url(/** @type {ArrayBuffer} */ (cred.rawId)),
        rawId: bytesToB64url(/** @type {ArrayBuffer} */ (cred.rawId)),
        type: cred.type || 'public-key',
        response: {
          clientDataJSON: bytesToB64url(r.clientDataJSON),
          authenticatorData: bytesToB64url(r.authenticatorData),
          signature: bytesToB64url(r.signature),
          userHandle: r.userHandle ? bytesToB64url(r.userHandle) : null,
        },
      } });
      window.location.assign(result.next || '/');
    } catch (e) {
      // NotAllowedError is the browser's word for "cancelled or timed out".
      // Any other DOMException is the browser declining in its own words
      // (no authenticator, an unsupported option): say so plainly. The
      // server's refusals arrive as plain Errors and are shown as written.
      if (e && e.name === 'NotAllowedError') {
        showError(t('The key request was cancelled or timed out.'));
      } else if (typeof DOMException !== 'undefined' && e instanceof DOMException) {
        showError(t('This browser could not use a passkey or security key here.'));
      } else {
        showError((e && e.message) || t('The key could not be checked. Try again.'));
      }
      btn.disabled = false;
    }
  }

  if (!window.PublicKeyCredential) {
    btn.disabled = true;
    showError(t('This browser does not support passkeys or security keys.'));
    return;
  }
  btn.addEventListener('click', useKey);
})();
