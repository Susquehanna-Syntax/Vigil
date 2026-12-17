/* Service requirements pane (#101).
   HTML: templates/pages/_settings.html (data-pane="notifications")
   API:  GET/POST /api/v1/services/, GET/PUT/DELETE /api/v1/services/<id>/
         — all admin-only.

   A requirement names a SERVICE and the host tags (and site) it must run on.
   The agent matches it by the name its service manager uses — a systemd unit, a
   Windows service name or a launchd label — never by process name. A host only reports it once its agent advertises service_watch, so a
   covered host whose agent has not is named as unsupported in the row, never
   shown as a silent OK. Rows reuse the relay row styles, like the maintenance
   card above. */

let _servicesById = {};

function _svcSeverity(sev) {
  return sev === 'warning' ? t('Warning') : t('Critical');
}

/* "2 min", "1 min 30 s", "45 s" — a grace period a person sets in seconds but
   reads back as a stretch of time. */
function _svcGrace(seconds) {
  const secs = Number(seconds) || 0;
  if (secs < 60) return t('{n} s', { n: secs });
  const mins = Math.floor(secs / 60);
  const rest = secs % 60;
  return rest ? t('{m} min {s} s', { m: mins, s: rest }) : t('{m} min', { m: mins });
}

/* Which hosts the requirement covers. Empty tags means the whole site, or
   every host when it has no site. */
function _svcCovers(req) {
  const tags = (req && req.target_tags) || [];
  if (tags.length) return t('Hosts tagged {tags}', { tags: tags.join(', ') });
  return req && req.site_id ? t('Every host in its site') : t('Every host');
}

/* Each covered host as a chip. A supported one is just its name; an unsupported
   one carries the reason, because a host that will never report the service is
   the one fact the admin must not be able to misread as "watched, all clear". */
function _svcHostChips(req) {
  const hosts = (req && req.hosts) || [];
  if (!hosts.length) {
    return `<span class="muted">${escHtml(t('No hosts match these tags yet'))}</span>`;
  }
  const chips = hosts.map((h) => {
    const name = escHtml(h.hostname || h.host_id || '');
    return h.supports_service_watch
      ? `<span class="svc-host">${name}</span>`
      : `<span class="svc-host svc-host--unsupported">${name} — `
        + `${escHtml(t('agent does not support service watch'))}</span>`;
  }).join('');
  return `<div class="svc-hosts">${chips}</div>`;
}

function _svcStatusHtml(req) {
  if (!req.enabled) return `<span class="relay-status off">${escHtml(t('Off'))}</span>`;
  return `<span class="relay-status ok">${escHtml(t('Enabled'))}</span>`;
}

function _svcRowHtml(req) {
  const id = escAttr(req.id);
  return '<div class="relay-row">'
    + '<div class="relay-main">'
      + `<div class="relay-name">${escHtml(req.name)}`
      + `<span class="relay-badge">${escHtml(_svcSeverity(req.severity))}</span></div>`
      + `<div class="relay-meta">${escHtml(_svcCovers(req))}</div>`
      + `<div class="relay-meta">${escHtml(t('Alerts once it reads as down for {grace}', { grace: _svcGrace(req.grace_seconds) }))}</div>`
      + (req.auto_restart
        ? `<div class="relay-meta">${escHtml(t('Auto-restarts at most 3 times per hour; every restart is audited'))}</div>`
        : '')
      + _svcHostChips(req)
    + '</div>'
    + `<div class="relay-status-cell">${_svcStatusHtml(req)}`
      + '<div class="relay-actions">'
        + `<button class="btn btn-sm btn-outline" data-act="editService" data-a1="${id}">${escHtml(t('Edit'))}</button>`
        + `<button class="btn btn-sm btn-outline" data-act="toggleService" data-a1="${id}">${req.enabled ? escHtml(t('Turn off')) : escHtml(t('Turn on'))}</button>`
        + `<button class="btn btn-sm btn-rose" data-act="deleteService" data-a1="${id}">${escHtml(t('Delete'))}</button>`
      + '</div>'
    + '</div>'
  + '</div>';
}

async function loadServices() {
  const list = document.getElementById('services-list');
  if (!list) return;
  let rows;
  try {
    const data = await apiJson('/api/v1/services/');
    rows = Array.isArray(data) ? data : (data.results || []);
  } catch (e) {
    list.innerHTML = `<p class="muted">${escHtml(t('Could not load service requirements: {error}', { error: e.message }))}</p>`;
    return;
  }
  _servicesById = {};
  rows.forEach((r) => { _servicesById[r.id] = r; });
  list.innerHTML = rows.length ? rows.map(_svcRowHtml).join('')
    : `<p class="muted">${escHtml(t('No service requirements. Nothing is watched unless an agent is told to.'))}</p>`;
}

/* full_clean returns exc.messages as a list, and DRF may hand back a per-field
   object; show the first message rather than a JSON blob. */
function _svcFirstError(detail) {
  if (Array.isArray(detail)) return String(detail[0] || t('Could not save'));
  if (detail && typeof detail === 'object') {
    const vals = Object.values(detail).flat();
    return String(vals[0] || t('Could not save'));
  }
  return String(detail);
}

function openServiceForm(req) {
  const editing = Boolean(req && req.id);
  const m = mountModal('service-form');
  m.setBody(`
    <div class="modal-title"><span id="svf-title"></span>
      <button class="modal-close" id="svf-x" aria-label="${escAttr(t('Close'))}">
        <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>
    <div class="form-group"><label class="form-label" for="svf-name">${escHtml(t('Service name'))}</label>
      <input type="text" class="form-control" id="svf-name" maxlength="120" autocomplete="off"
             placeholder="${escAttr(t('nginx'))}">
      <div class="totp-sub">${escHtml(t("The name the system's service manager uses, not a process name: nginx on Linux (systemd), Spooler on Windows (the Service name, not the Display name), com.example.backup on macOS (launchd)."))}</div></div>
    <div class="form-group"><label class="form-label" for="svf-tags">${escHtml(t('Hosts tagged'))}</label>
      <input type="text" class="form-control" id="svf-tags" autocomplete="off"
             placeholder="${escAttr(t('web, edge'))}">
      <div class="totp-sub">${escHtml(t('Leave empty to watch every host.'))}</div></div>
    <div class="form-group"><label class="form-label" for="svf-severity">${escHtml(t('Severity'))}</label>
      <select class="form-control" id="svf-severity">
        <option value="critical">${escHtml(t('Critical'))}</option>
        <option value="warning">${escHtml(t('Warning'))}</option>
      </select></div>
    <div class="form-group"><label class="form-label" for="svf-grace">${escHtml(t('Grace period (seconds)'))}</label>
      <input type="number" class="form-control" id="svf-grace" min="60" step="1" value="120">
      <div class="totp-sub">${escHtml(t('How long the service may read as down before the alert fires.'))}</div></div>
    <div class="form-group"><label class="setting-check"><input type="checkbox" id="svf-enabled" checked> ${escHtml(t('Enabled'))}</label></div>
    <div class="form-group"><label class="setting-check"><input type="checkbox" id="svf-auto-restart"> ${escHtml(t('Auto-restart'))}</label>
      <div class="totp-sub">${escHtml(t('Restart the service on its own once the alert fires. No approval is asked for; at most 3 restarts per hour per host, and every restart is written to the audit trail.'))}</div></div>
    <div class="form-group" id="svf-site-field" hidden><label class="form-label" for="svf-site">${escHtml(t('Site'))}</label>
      <select class="form-control" id="svf-site"></select>
      <div class="totp-sub">${escHtml(t("A site's requirement watches only that site's hosts."))}</div></div>
    <div class="confirm-actions">
      <button class="btn btn-outline btn-sm" id="svf-cancel">${escHtml(t('Cancel'))}</button>
      <button class="btn btn-mint btn-sm" id="svf-save">${escHtml(t('Save'))}</button>
    </div>`);
  const $ = (sel) => m.modal.querySelector(sel);
  $('#svf-title').textContent = editing ? t('Edit {name}', { name: req.name }) : t('Add a service requirement');
  $('#svf-name').value = editing ? req.name : '';
  $('#svf-tags').value = editing ? (req.target_tags || []).join(', ') : '';
  $('#svf-severity').value = editing && req.severity === 'warning' ? 'warning' : 'critical';
  $('#svf-grace').value = editing ? (req.grace_seconds || 120) : 120;
  $('#svf-enabled').checked = editing ? Boolean(req.enabled) : true;
  $('#svf-auto-restart').checked = editing ? Boolean(req.auto_restart) : false;
  sitePickFill($('#svf-site'), $('#svf-site-field'), editing ? req.site_id : null, { editing });
  if (typeof attachTagPicker === 'function') {
    attachTagPicker('svf-tags', { title: t('Hosts watched by this requirement are tagged'), includeReserved: true });
  }

  const close = () => m.close();
  $('#svf-x').onclick = close;
  $('#svf-cancel').onclick = close;
  $('#svf-save').onclick = async () => {
    const name = $('#svf-name').value.trim();
    if (!name) { showToast(t('Name the service'), 'error'); return; }
    const body = {
      name,
      target_tags: $('#svf-tags').value.split(',').map((x) => x.trim()).filter(Boolean),
      severity: $('#svf-severity').value,
      grace_seconds: Number($('#svf-grace').value),
      enabled: $('#svf-enabled').checked,
      auto_restart: $('#svf-auto-restart').checked,
    };
    const site = sitePickValue($('#svf-site'), $('#svf-site-field'));
    if (site !== undefined) body.site_id = site;
    try {
      await apiJson(editing ? `/api/v1/services/${req.id}/` : '/api/v1/services/', {
        method: editing ? 'PUT' : 'POST', body: JSON.stringify(body),
      });
      close();
      showToast(t('Service requirement saved'), 'success');
      loadServices();
    } catch (e) {
      const shown = e.body && e.body.detail ? _svcFirstError(e.body.detail)
        : (e.body && e.body.error ? e.body.error : e.message);
      showToast(shown, 'error');
    }
  };
  requestAnimationFrame(() => { m.open(); $('#svf-name').focus(); });
}

function addService() { openServiceForm(null); }

function editService(id) {
  const req = _servicesById[id];
  if (req) openServiceForm(req);
}

async function toggleService(id) {
  const req = _servicesById[id];
  if (!req) return;
  try {
    await apiJson(`/api/v1/services/${id}/`, {
      method: 'PUT', body: JSON.stringify({ enabled: !req.enabled }),
    });
  } catch (e) {
    showToast(e.message, 'error');
  }
  loadServices();
}

async function deleteService(id) {
  const req = _servicesById[id];
  if (!req) return;
  const ok = await confirmModal(t('Stop watching {name}? Its open alerts close.', { name: req.name }),
    { title: t('Delete service requirement'), confirmText: t('Delete'), danger: true });
  if (!ok) return;
  try {
    await apiJson(`/api/v1/services/${id}/`, { method: 'DELETE' });
    showToast(t('{name} deleted', { name: req.name }), 'success');
  } catch (e) {
    showToast(e.message, 'error');
  }
  loadServices();
}
