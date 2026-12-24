/* Security requirements pane (sprint 103.2).
   HTML: templates/pages/_settings.html (data-pane="notifications")
   API:  GET/POST /api/v1/hosts/security/requirements/, GET/PATCH/DELETE .../<id>/
         GET /api/v1/hosts/security/posture.csv — all admin-only.

   One row says what a site's hosts must satisfy; the global row answers for
   every site without one of its own. The row is the bar, not the verdict:
   `alerts.evaluate_security_requirements` raises an alert per check the agent
   reports against it and resolves them on compliance, so the list here never
   claims a host is failing. Editing sends every field the form holds, like
   the maintenance card above. Rows reuse the relay row styles. */

let _secReqById = {};

/* What a requirement demands, checks in the order the evaluator reads them.
   An unticked trio is a real state: a row kept disabled-ready. */
function _secChecks(req) {
  const parts = [];
  if (req.require_av) {
    parts.push(t('antivirus on, signatures {max} days or newer', { max: req.max_signature_age_days }));
  }
  if (req.require_encryption) parts.push(t('encrypted volumes'));
  if (req.max_local_admins !== null && req.max_local_admins !== undefined) {
    parts.push(tn('at most {n} local admin', 'at most {n} local admins', req.max_local_admins));
  }
  return parts.length ? parts.join(', ') : t('Nothing checked');
}

function _secCovers(req) {
  return req.site_id ? t('Every host in its site') : t('Every host in every site');
}

function _secStatusHtml(req) {
  if (!req.enabled) return `<span class="relay-status off">${escHtml(t('Off'))}</span>`;
  return `<span class="relay-status ok">${escHtml(t('Enforced'))}</span>`;
}

function _secRowHtml(req) {
  const id = escAttr(req.id);
  return '<div class="relay-row">'
    + '<div class="relay-main">'
      + `<div class="relay-name">${escHtml(_secCovers(req))}`
      + `<span class="relay-badge">${req.site_id ? escHtml(t('Site')) : escHtml(t('Global'))}</span></div>`
      + `<div class="relay-meta">${escHtml(_secChecks(req))}</div>`
    + '</div>'
    + `<div class="relay-status-cell">${_secStatusHtml(req)}`
      + '<div class="relay-actions">'
        + `<button class="btn btn-sm btn-outline" data-act="editSecurityRequirement" data-a1="${id}">${escHtml(t('Edit'))}</button>`
        + `<button class="btn btn-sm btn-outline" data-act="toggleSecurityRequirement" data-a1="${id}">${req.enabled ? escHtml(t('Turn off')) : escHtml(t('Turn on'))}</button>`
        + `<button class="btn btn-sm btn-rose" data-act="deleteSecurityRequirement" data-a1="${id}">${escHtml(t('Delete'))}</button>`
      + '</div>'
    + '</div>'
  + '</div>';
}

async function loadSecurityRequirements() {
  const list = document.getElementById('security-requirements-list');
  if (!list) return;
  let rows;
  try {
    rows = await apiJson('/api/v1/hosts/security/requirements/');
  } catch (e) {
    list.innerHTML = `<p class="muted">${escHtml(t('Could not load security requirements: {error}', { error: e.message }))}</p>`;
    return;
  }
  _secReqById = {};
  rows.forEach((r) => { _secReqById[r.id] = r; });
  list.innerHTML = rows.length ? rows.map(_secRowHtml).join('')
    : `<p class="muted">${escHtml(t('No requirements. Hosts report their posture, but nothing checks it.'))}</p>`;
}

/* The age cap only enters the AV check, so it hides with the tick. */
function _secShowAge(m) {
  m.modal.querySelector('#srf-age-group').hidden = !m.modal.querySelector('#srf-av').checked;
}

function _secInt(value, low, high) {
  const n = Number(value);
  return Number.isInteger(n) && n >= low && n <= high ? n : null;
}

function openSecurityRequirementForm(req) {
  const editing = Boolean(req && req.id);
  const m = mountModal('security-requirement-form', { wide: false });
  m.setBody(`
    <div class="modal-title"><span id="srf-title"></span>
      <button class="modal-close" id="srf-x" aria-label="${escAttr(t('Close'))}">
        <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>
    <div class="form-group" id="srf-site-field" hidden><label class="form-label" for="srf-site">${escHtml(t('Site'))}</label>
      <select class="form-control" id="srf-site"></select>
      <div class="totp-sub">${escHtml(t('While it is on, a site requirement replaces the global one for its hosts.'))}</div></div>
    <div class="form-group"><label class="setting-check"><input type="checkbox" id="srf-av">
      ${escHtml(t('Require antivirus enabled'))}</label></div>
    <div class="form-group" id="srf-age-group">
      <label class="form-label" for="srf-age">${escHtml(t('Signatures at most this many days old'))}</label>
      <input type="number" class="form-control" id="srf-age" min="0" max="3650" step="1" value="7"></div>
    <div class="form-group"><label class="setting-check"><input type="checkbox" id="srf-enc">
      ${escHtml(t('Require disk encryption'))}</label>
      <div class="totp-sub">${escHtml(t('Alerts only when a host reports an unencrypted volume. A volume it cannot read does not count.'))}</div></div>
    <div class="form-group"><label class="form-label" for="srf-admins">${escHtml(t('Maximum local administrators'))}</label>
      <input type="number" class="form-control" id="srf-admins" min="0" max="100000" step="1">
      <div class="totp-sub">${escHtml(t('Leave empty for no cap.'))}</div></div>
    <div class="confirm-actions">
      <button class="btn btn-outline btn-sm" id="srf-cancel">${escHtml(t('Cancel'))}</button>
      <button class="btn btn-mint btn-sm" id="srf-save">${escHtml(t('Save'))}</button>
    </div>`);
  const $ = (sel) => m.modal.querySelector(sel);
  $('#srf-title').textContent = editing ? t('Edit security requirement') : t('Add a security requirement');
  $('#srf-av').checked = !!(editing && req.require_av);
  $('#srf-age').value = editing ? req.max_signature_age_days : 7;
  $('#srf-enc').checked = !!(editing && req.require_encryption);
  $('#srf-admins').value = editing && req.max_local_admins !== null && req.max_local_admins !== undefined
    ? req.max_local_admins : '';
  $('#srf-av').onchange = () => _secShowAge(m);
  _secShowAge(m);
  sitePickFill($('#srf-site'), $('#srf-site-field'), editing ? req.site_id : null, { editing });

  const close = () => m.close();
  $('#srf-x').onclick = close;
  $('#srf-cancel').onclick = close;
  $('#srf-save').onclick = async () => {
    const av = $('#srf-av').checked;
    const age = av ? _secInt($('#srf-age').value, 0, 3650) : 7;
    if (av && age === null) { showToast(t('Signature age must be a whole number of days from 0 to 3650'), 'error'); return; }
    const adminsText = $('#srf-admins').value.trim();
    let admins = null;
    if (adminsText !== '') {
      admins = _secInt(adminsText, 0, 100000);
      if (admins === null) { showToast(t('The administrator cap must be a whole number from 0 to 100000, or empty'), 'error'); return; }
    }
    const body = {
      require_av: av,
      max_signature_age_days: age,
      require_encryption: $('#srf-enc').checked,
      max_local_admins: admins,
      enabled: editing ? req.enabled : true,
    };
    const site = sitePickValue($('#srf-site'), $('#srf-site-field'));
    if (site !== undefined) body.site_id = site;
    try {
      await apiJson(editing ? `/api/v1/hosts/security/requirements/${req.id}/`
                            : '/api/v1/hosts/security/requirements/', {
        method: editing ? 'PATCH' : 'POST', body: JSON.stringify(body),
      });
      close();
      showToast(t('Security requirement saved'), 'success');
      loadSecurityRequirements();
    } catch (e) {
      showToast(e.body && e.body.error ? e.body.error : e.message, 'error');
    }
  };
  requestAnimationFrame(() => { m.open(); $('#srf-site').focus(); });
}

function addSecurityRequirement() { openSecurityRequirementForm(null); }

function editSecurityRequirement(id) {
  const req = _secReqById[id];
  if (req) openSecurityRequirementForm(req);
}

async function toggleSecurityRequirement(id) {
  const req = _secReqById[id];
  if (!req) return;
  try {
    await apiJson(`/api/v1/hosts/security/requirements/${id}/`, {
      method: 'PATCH', body: JSON.stringify({ enabled: !req.enabled }),
    });
  } catch (e) {
    showToast(e.message, 'error');
  }
  loadSecurityRequirements();
}

async function deleteSecurityRequirement(id) {
  const req = _secReqById[id];
  if (!req) return;
  const ok = await confirmModal(
    t('Delete this requirement? Its open alerts resolve at the next evaluation.'),
    { title: t('Delete security requirement'), confirmText: t('Delete'), danger: true });
  if (!ok) return;
  try {
    await apiJson(`/api/v1/hosts/security/requirements/${id}/`, { method: 'DELETE' });
    showToast(t('Security requirement deleted'), 'success');
  } catch (e) {
    showToast(e.message, 'error');
  }
  loadSecurityRequirements();
}
