// The stack editor's Backups tab (vbk.1, vbk.2): when the stack's volumes are
// backed up and where to, the backups there are, and getting one back.
//
// API: /api/v1/stacks/<id>/backups/ (GET everything, POST a policy),
//      /<policy>/ (PATCH, DELETE), /<policy>/run/,
//      /files/<backup>/restore/, /files/<backup>/download/
// Every change takes a code: a policy runs commands in containers and sends
// data away, on a schedule.

/** @type {{seq: number, data: any, editing: string|null}} editing: a policy's id, 'new' or null. */
const sbak = { seq: 0, data: null, editing: null };

function sbakReset(editing) {
  sbak.seq++;
  sbak.data = null;
  sbak.editing = null;
  _stedEl('sted-backups-tab').hidden = !editing;
  _stedEl('sbak-root').innerHTML = '';
}

async function sbakLoad() {
  const seq = ++sbak.seq;
  try {
    const data = await apiJson(_sbakUrl());
    if (seq !== sbak.seq) return;
    sbak.data = data;
    _sbakRender();
  } catch (e) {
    if (seq === sbak.seq) {
      _stedEl('sbak-root').innerHTML = `<div class="sbak-error" role="alert">${escHtml(e.message)}</div>`;
    }
  }
}

function _sbakUrl(rest) {
  return `/api/v1/stacks/${stackEd.stack.id}/backups/${rest || ''}`;
}

/* ── What is shown ───────────────────────────────────────────────────── */
function _sbakWhen(value) {
  return value ? new Date(value).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—';
}

function _sbakState(row) {
  const [text, tint] = {
    pending: [t('Waiting for the host'), 't-peach'], running: [t('Running'), 't-lemon'],
    success: [t('Done'), 't-mint'], failed: [t('Failed'), 't-rose'], pruned: [t('Deleted'), ''],
  }[row.state] || [row.state, ''];
  return `<span class="run-state ${tint}">${escHtml(text)}</span>`;
}

function _sbakTrouble(row) {
  return (row.error ? `<div class="sbak-error">${escHtml(row.error)}</div>` : '')
    + (row.warning ? `<div class="sbak-warning">${escHtml(row.warning)}</div>` : '');
}

function _sbakPolicyHtml(p) {
  const id = escAttr(p.id);
  const target = p.use_instance_target ? t("Vigil's own backup storage") : p.s3_bucket;
  return `<div class="sbak-row">
    <div class="sbak-line"><b>${escHtml(p.volumes.join(', ') || t('All volumes'))}</b>
      <span class="chip ${p.enabled ? 'chip-mint' : 'chip-muted'}">${escHtml(p.enabled ? t('on') : t('off'))}</span>
      ${p.last_run ? `<span>${escHtml(t('last run:'))} ${_sbakState(p.last_run)}</span>` : ''}</div>
    <div class="sbak-line"><code>${escHtml(p.cron)}</code>
      <span>${escHtml(t('keeps {count} of each volume', { count: p.retention }))}</span>
      <span>${escHtml(t('to {target}', { target }))}</span></div>
    <div class="sbak-line">
      <button class="btn btn-lav btn-xs" type="button" data-sbak-run="${id}">${escHtml(t('Back up now'))}</button>
      <button class="btn btn-outline btn-xs" type="button" data-sbak-edit="${id}">${escHtml(t('Edit'))}</button>
      <button class="btn btn-ghost btn-xs" type="button" data-sbak-delete="${id}">${escHtml(t('Delete'))}</button>
    </div></div>`;
}

function _sbakBackupHtml(b, canRestore) {
  const id = escAttr(b.id);
  const actions = b.state !== 'success' ? '' : `
    ${canRestore ? `<button class="btn btn-outline btn-xs" type="button" data-sbak-restore="${id}">${escHtml(t('Restore'))}</button>` : ''}
    <button class="btn btn-ghost btn-xs" type="button" data-sbak-download="${id}">${escHtml(t('Download'))}</button>`;
  return `<tr><td>${escHtml(b.volume)}</td><td>${_sbakState(b)}${_sbakTrouble(b)}</td>
    <td>${escHtml(_sbakWhen(b.created_at))}</td><td>${b.size ? escHtml(formatBytes(b.size)) : '—'}</td>
    <td>${actions}</td></tr>`;
}

function _sbakRestoreHtml(r) {
  const where = r.in_place ? t('In place') : (r.target || t('A new volume'));
  return `<tr><td>${escHtml(r.volume)}</td><td>${_sbakState(r)}${_sbakTrouble(r)}</td>
    <td>${escHtml(_sbakWhen(r.created_at))}</td><td>${escHtml(where)}</td>
    <td>${escHtml(r.requested_by)}</td></tr>`;
}

function _sbakTable(headings, rows, empty) {
  if (!rows.length) return `<div class="bl-hint">${escHtml(empty)}</div>`;
  return `<div class="sbak-table"><table class="hunt-table"><thead><tr>${
    headings.map((h) => `<th>${escHtml(h)}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`;
}

function _sbakRender() {
  const d = sbak.data;
  const missing = [d.can_back_up ? '' : 'allow_volume_backup: true',
    d.can_restore ? '' : 'allow_volume_restore: true'].filter(Boolean).join(', ');
  _stedEl('sbak-root').innerHTML = `
    ${missing ? `<div class="bl-hint">${escHtml(t('This host does not allow all of it. Its agent.yml needs: {settings}', { settings: missing }))}</div>` : ''}
    <div class="sted-card">
      <div class="sted-card-title sted-card-title-row">${escHtml(t('Backup policies'))}
        <button class="btn btn-outline btn-xs" type="button" data-sbak-new>${escHtml(t('New policy'))}</button></div>
      ${d.policies.map(_sbakPolicyHtml).join('') || `<div class="bl-hint">${escHtml(
        t("The stack's volumes are not backed up yet."))}</div>`}
    </div>
    ${sbak.editing ? _sbakFormHtml(d.policies.find((p) => p.id === sbak.editing), d) : ''}
    <div class="sted-card">
      <div class="sted-card-title sted-card-title-row">${escHtml(t('Backups'))}
        <button class="btn btn-ghost btn-xs" type="button" data-sbak-refresh>${escHtml(t('Refresh'))}</button></div>
      ${_sbakTable([t('Volume'), t('State'), t('Started'), t('Size'), ''],
        d.backups.map((b) => _sbakBackupHtml(b, d.can_restore)), t('No backups yet.'))}
    </div>
    ${d.restores.length ? `<div class="sted-card"><div class="sted-card-title">${escHtml(t('Restores'))}</div>
      ${_sbakTable([t('Volume'), t('State'), t('Started'), t('Went to'), t('By')],
        d.restores.map(_sbakRestoreHtml), '')}</div>` : ''}`;
  _sbakShowTarget();
}

/* ── The policy form ─────────────────────────────────────────────────── */
function _sbakInput(name, label, value, extra) {
  return `<div class="sted-field"><label class="sted-label" for="sbak-${name}">${escHtml(label)}</label>
    <input class="form-control" id="sbak-${name}" autocomplete="off" spellcheck="false" value="${escAttr(value)}" ${extra || ''}></div>`;
}

function _sbakCheck(name, label, on) {
  return `<label class="sdom-check sdom-wide"><input type="checkbox" id="sbak-${name}" ${on ? 'checked' : ''}>
    ${escHtml(label)}</label>`;
}

function _sbakHookHtml(name, label, hook, services) {
  const chosen = hook ? hook.service : '';
  return `<div class="sted-field"><label class="sted-label" for="sbak-${name}-service">${escHtml(label)}</label>
      <select class="form-control" id="sbak-${name}-service"><option value="">${escHtml(t('Nothing'))}</option>${
    services.map((s) => `<option value="${escAttr(s)}" ${s === chosen ? 'selected' : ''}>${escHtml(s)}</option>`).join('')}</select></div>
    <div class="sted-field"><label class="sted-label" for="sbak-${name}-argv">${escHtml(t('Command, one argument per line'))}</label>
      <textarea class="form-control" id="sbak-${name}-argv" rows="2" spellcheck="false">${escHtml(hook ? hook.argv.join('\n') : '')}</textarea></div>`;
}

function _sbakFormHtml(policy, d) {
  const p = policy || { volumes: [], cron: '0 3 * * *', retention: 14, use_instance_target: true, enabled: true };
  return `<div class="sted-card">
    <div class="sted-card-title">${escHtml(policy ? t('Edit policy') : t('New policy'))}</div>
    <div class="sdom-add-grid">
      <div class="sted-field sdom-wide"><span class="sted-label">${escHtml(t('Volumes (none ticked: all of them)'))}</span>
        ${d.volumes.map((v) => `<label class="sdom-check"><input type="checkbox" data-sbak-volume="${escAttr(v)}"
          ${p.volumes.includes(v) ? 'checked' : ''}>${escHtml(v)}</label>`).join('')
          || `<div class="bl-hint">${escHtml(t('The compose file declares no volumes of its own.'))}</div>`}</div>
      ${_sbakInput('cron', t('Schedule (cron)'), p.cron)}
      ${_sbakInput('retention', t('Good backups to keep of each volume'), p.retention, 'type="number" min="1" max="3650"')}
      ${_sbakCheck('stop_services', t('Stop the stack while its files are read, so that they belong together'), p.stop_services)}
      ${_sbakHookHtml('pre_hook', t('Run before, in'), p.pre_hook, d.services)}
      ${_sbakHookHtml('post_hook', t('Run after, in'), p.post_hook, d.services)}
      ${_sbakCheck('use_instance_target', t("Store them where Vigil's own backups go"), p.use_instance_target)}
    </div>
    <div class="sdom-add-grid" id="sbak-target">
      ${_sbakInput('s3_url', t('S3 address'), p.s3_url || '', `placeholder="${escAttr(t('https://s3.example.com'))}"`)}
      ${_sbakInput('s3_bucket', t('Bucket'), p.s3_bucket || '')}
      ${_sbakInput('s3_region', t('Region'), p.s3_region || '')}
      ${_sbakInput('s3_access_key', t('Access key'), p.s3_access_key || '')}
      ${_sbakInput('s3_secret', p.s3_secret_set ? t('Secret key (empty: keep the stored one)') : t('Secret key'), '', 'type="password"')}
    </div>
    <div class="sdom-add-grid">${_sbakCheck('enabled', t('Run on schedule'), p.enabled)}</div>
    <div class="sbak-error" id="sbak-error" role="alert"></div>
    <div class="sbak-line">
      <button class="btn btn-mint btn-sm" type="button" data-sbak-save>${escHtml(t('Save policy'))}</button>
      <button class="btn btn-outline btn-sm" type="button" data-sbak-close>${escHtml(t('Cancel'))}</button></div>
  </div>`;
}

function _sbakShowTarget() {
  const own = /** @type {HTMLInputElement} */ (_stedEl('sbak-use_instance_target'));
  if (own) _stedEl('sbak-target').hidden = own.checked;
}

//: The request body from the form's values, as `_sbakValues` reads them.
function _sbakBody(v) {
  const hook = (name) => {
    const argv = v[`${name}-argv`].split('\n').map((line) => line.trim()).filter(Boolean);
    return v[`${name}-service`] ? { service: v[`${name}-service`], argv } : null;
  };
  const body = {
    volumes: v.volumes, cron: v.cron.trim(), retention: parseInt(v.retention, 10) || 0,
    stop_services: v.stop_services, enabled: v.enabled, use_instance_target: v.use_instance_target,
    pre_hook: hook('pre_hook'), post_hook: hook('post_hook'),
  };
  if (v.use_instance_target) return body;
  for (const name of ['s3_url', 's3_bucket', 's3_region', 's3_access_key']) body[name] = v[name].trim();
  if (v.s3_secret) body.s3_secret = v.s3_secret;      // left out, the stored one stays
  return body;
}

function _sbakValues() {
  const root = _stedEl('sbak-root');
  const v = { volumes: [] };
  root.querySelectorAll('input, select, textarea').forEach((/** @type {HTMLInputElement} */ el) => {
    if (el.dataset.sbakVolume) {
      if (el.checked) v.volumes.push(el.dataset.sbakVolume);
    } else v[el.id.slice('sbak-'.length)] = el.type === 'checkbox' ? el.checked : el.value;
  });
  return v;
}

/* ── Doing things ────────────────────────────────────────────────────── */
//: Ask for a code, then send. Resolves with the answer, or null after a cancel.
async function _sbakSend(rest, method, reason, title, body) {
  const code = await totpPrompt(reason, { title, confirmText: title });
  if (!code) return null;
  const answer = await apiJson(_sbakUrl(rest),
    { method, body: JSON.stringify({ ...(body || {}), totp: code.trim() }) });
  return answer || {};
}

async function sbakSave() {
  const adding = sbak.editing === 'new';
  try {
    const saved = await _sbakSend(adding ? '' : `${sbak.editing}/`, adding ? 'POST' : 'PATCH',
      t('It can run commands in the stack and sends its data to storage.'), t('Save policy'), _sbakBody(_sbakValues()));
    if (!saved) return;
    sbak.editing = null;
    showToast(t('Backup policy saved'), 'success');
    await sbakLoad();
  } catch (e) { _stedEl('sbak-error').textContent = e.message; }
}

async function sbakRun(id) {
  try {
    if (!await _sbakSend(`${id}/run/`, 'POST', t('It starts at the next check-in.'), t('Back up now'))) return;
    showToast(t('Backup queued'), 'success');
    await sbakLoad();
  } catch (e) { showToast(e.message, 'error'); }
}

async function sbakDelete(id) {
  const kept = sbak.data.backups.some((b) => b.policy === id && b.state === 'success');
  const sure = await confirmModal(kept
    ? t('This also deletes the backups it made. They cannot be brought back.') : t('It has made no backups yet.'),
  { title: t('Delete this backup policy?'), danger: true, confirmText: t('Delete policy') });
  if (!sure) return;
  try {
    if (!await _sbakSend(`${id}/`, 'DELETE', t('Deleting the policy and its backups.'), t('Delete policy'))) return;
    if (sbak.editing === id) sbak.editing = null;
    showToast(t('Backup policy deleted'), 'success');
  } catch (e) {
    showToast(e.message, 'error');
    if (kept) await _sbakForget(id);
  }
  await sbakLoad();
}

//: The storage may be gone for good. Then only the policy itself can go.
async function _sbakForget(id) {
  const sure = await confirmModal(
    t('If the storage is gone for good, the policy can be deleted without its files. Files that are still there can never be opened again.'),
    { title: t('Delete it without the files?'), danger: true, confirmText: t('Delete without the files') });
  if (!sure) return;
  try {
    await _sbakSend(`${id}/`, 'DELETE', t('Deleting the policy, not its files.'), t('Delete policy'), { keep_files: true });
  } catch (e) { showToast(e.message, 'error'); }
}

async function sbakRestore(id) {
  const name = stackEd.stack.name;
  const typed = await promptModal(
    t('Leave this as it is to restore to a new volume, beside the one in use. To replace what is in the volume now, type the name of the stack: {name}. The stack is stopped for that.', { name }),
    { value: t('new volume'), confirmText: t('Restore') });
  if (!typed) return;
  const inPlace = typed === name;
  if (!inPlace && typed !== t('new volume')) {
    showToast(t('That is not the name of the stack. Nothing was restored.'), 'error');
    return;
  }
  try {
    const done = await _sbakSend(`files/${id}/restore/`, 'POST',
      inPlace ? t('This replaces what is in the volume now.') : t('This makes a new volume on the host.'),
      t('Restore'), inPlace ? { in_place: true, confirm_name: typed } : {});
    if (!done) return;
    showToast(t('Restore queued'), 'success');
    await sbakLoad();
  } catch (e) { showToast(e.message, 'error'); }
}

async function sbakDownload(id) {
  try {
    const answer = await _sbakSend(`files/${id}/download/`, 'POST',
      t('The file is decrypted: whoever has it can read everything in the volume.'), t('Download'));
    if (answer) window.location.assign(answer.url);
  } catch (e) { showToast(e.message, 'error'); }
}

function _sbakEdit(id) {
  sbak.editing = id;
  _sbakRender();
}

/* ── Wiring ──────────────────────────────────────────────────────────── */
delegateClick('[data-tab="sted-pane-backups"]', () => { if (stackEd.stack) sbakLoad(); });
delegateClick('[data-sbak-new]', () => _sbakEdit('new'));
delegateClick('[data-sbak-edit]', (el) => _sbakEdit(el.dataset.sbakEdit));
delegateClick('[data-sbak-close]', () => _sbakEdit(null));
delegateClick('[data-sbak-save]', () => sbakSave());
delegateClick('[data-sbak-refresh]', () => sbakLoad());
delegateClick('[data-sbak-run]', (el) => sbakRun(el.dataset.sbakRun));
delegateClick('[data-sbak-delete]', (el) => sbakDelete(el.dataset.sbakDelete));
delegateClick('[data-sbak-restore]', (el) => sbakRestore(el.dataset.sbakRestore));
delegateClick('[data-sbak-download]', (el) => sbakDownload(el.dataset.sbakDownload));
document.addEventListener('change', (ev) => {
  if (/** @type {HTMLElement} */ (ev.target).id === 'sbak-use_instance_target') _sbakShowTarget();
});
