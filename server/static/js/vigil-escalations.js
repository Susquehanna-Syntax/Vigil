/* Escalation policies pane (issue #95 phase 3).
   HTML: templates/pages/_settings.html (data-pane="notifications")
   API:  GET/POST /api/v1/alerts/escalations/, GET/PATCH/DELETE .../<id>/
         GET /api/v1/alerts/rules/, GET /api/v1/alerts/channels/
         — all admin-only.

   A policy hangs off exactly one alert rule, or off one device-check kind:
   an alert still FIRING after a step's delay moves to that step's channels,
   one step per minute-long pass of the beat. The editor is a plain steps
   list; the server owns the rules (1-10 steps, strictly increasing delays,
   known channels, exactly one target) and the toast shows whatever 400
   message it gives back. Editing sends every field the form holds, so what
   the admin sees in the form is exactly what is saved.
   Rows reuse the relay row styles, like the maintenance card above. */

/* Built on each call, not once at load: t() needs the translations, which may not be in yet. */
function _escKindNames() {
  return { icmp: t('Ping'), tcp: 'TCP', http: 'HTTP', dns: 'DNS', snmp: 'SNMP', ssh: t('SSH backup') };
}

let _policiesById = {};
let _policyChannelNames = {};
let _policyEditorRuleNames = {};
let _policyEditorRules = [];
let _policyEditorChannels = [];
let _escSteps = [];

/* A 400 from this API is {field: [message]}: show the first message, which
   names the step or the channel the server minded. */
function _escError(e) {
  const body = e && e.body;
  if (body && typeof body === 'object') {
    const first = Object.values(body)[0];
    if (Array.isArray(first) && first.length) return String(first[0]);
    if (typeof first === 'string' && first) return first;
  }
  return (e && e.message) || t('Request failed');
}

function _escTarget(p, ruleNames) {
  if (p.rule) return t('Alert rule: {name}', { name: ruleNames[p.rule] || p.rule });
  const kinds = _escKindNames();
  return t('Device checks: {kind}', { kind: kinds[p.device_kind] || p.device_kind });
}

function _escStepsSummary(p) {
  return (p.steps || []).map((s) => {
    const names = (s.channel_ids || []).map((id) => _policyChannelNames[String(id)] || String(id));
    return t('{minutes} min to {channels}', { minutes: s.after_minutes, channels: names.join(', ') });
  }).join(' · ');
}

function _escStatusHtml(p) {
  return `<span class="relay-status ${p.enabled ? 'ok' : 'off'}">${escHtml(p.enabled ? t('On') : t('Off'))}</span>`;
}

function _escRowHtml(p) {
  const id = escAttr(p.id);
  const n = (p.steps || []).length;
  return '<div class="relay-row">'
    + '<div class="relay-main">'
      + `<div class="relay-name">${escHtml(p.name)}`
      + `<span class="relay-badge">${tn('{n} step', '{n} steps', n)}</span></div>`
      + `<div class="relay-meta">${escHtml(_escTarget(p, _policyEditorRuleNames))}</div>`
      + `<div class="relay-meta">${escHtml(_escStepsSummary(p))}</div>`
    + '</div>'
    + `<div class="relay-status-cell">${_escStatusHtml(p)}`
      + (p.can_change === false ? '' : '<div class="relay-actions">'
        + `<button class="btn btn-sm btn-outline" data-act="editEscalation" data-a1="${id}">${escHtml(t('Edit'))}</button>`
        + `<button class="btn btn-sm btn-outline" data-act="toggleEscalation" data-a1="${id}">${p.enabled ? escHtml(t('Turn off')) : escHtml(t('Turn on'))}</button>`
        + `<button class="btn btn-sm btn-rose" data-act="deleteEscalation" data-a1="${id}">${escHtml(t('Delete'))}</button>`
      + '</div>')
    + '</div>'
  + '</div>';
}

async function loadEscalations() {
  const list = document.getElementById('escalations-list');
  if (!list) return;
  let rows, rules, channels;
  try {
    [rows, rules, channels] = await Promise.all([
      apiJson('/api/v1/alerts/escalations/'),
      apiJson('/api/v1/alerts/rules/'),
      apiJson('/api/v1/alerts/channels/'),
    ]);
  } catch (e) {
    showLoadFailure(list, t('escalation policies'), e, loadEscalations);
    return;
  }
  _policiesById = {};
  rows.forEach((p) => { _policiesById[p.id] = p; });
  _policyEditorRuleNames = {};
  rules.forEach((r) => { _policyEditorRuleNames[r.id] = r.name; });
  _policyChannelNames = {};
  channels.forEach((c) => { _policyChannelNames[String(c.id)] = c.name; });
  if (!rows.length) {
    showEmpty(list, { compact: true, title: t('No escalation policies. Alerts are announced once and stay there.') });
    return;
  }
  list.innerHTML = rows.map(_escRowHtml).join('');
}

/** @param {string[]} ids @returns {string} the names of the channels, or what to do */
function _escChannelsText(ids) {
  return ids.map((id) => _policyEditorChannels.find((c) => String(c.id) === String(id))?.name || t('(deleted channel)')).join(', ') || t('Choose channels');
}

function _escTargetOptions(selected) {
  const kinds = _escKindNames();
  const kindOpts = Object.keys(kinds).map((k) => `<option value="kind:${escAttr(k)}"${selected === `kind:${k}` ? ' selected' : ''}>`
    + `${escHtml(kinds[k])}</option>`).join('');
  const ruleOpts = _policyEditorRules.map((r) => `<option value="rule:${escAttr(r.id)}"${selected === `rule:${r.id}` ? ' selected' : ''}>`
    + `${escHtml(r.name)}</option>`).join('');
  return `<option value=""${selected ? '' : ' selected'}>${escHtml(t('Choose what to escalate'))}</option>`
    + `<optgroup label="${escAttr(t('Alert rules'))}">${ruleOpts}</optgroup>`
    + `<optgroup label="${escAttr(t('Device checks'))}">${kindOpts}</optgroup>`;
}

/* The editor state is the source of truth between rebuilds; every change to
   it reads the inputs back first, so a rebuild never eats an edit. */
function _escSyncSteps() {
  const box = document.getElementById('esc-steps');
  if (!box) return;
  box.querySelectorAll('input[type="number"]').forEach((el, i) => { _escSteps[i].after_minutes = Number(/** @type {HTMLInputElement} */ (el).value); });
}

delegateClick('[data-esc-channels]', (el) => {
  const step = _escSteps[Number(el.dataset.escChannels)];
  chooseMany({ title: t('Choose channels'), find: t('Search channels'), chosen: step.channel_ids, items: _policyEditorChannels.map((c) => ({ id: String(c.id), name: c.name, meta: c.kind || '' })),
    done: (ids) => { _escSyncSteps(); step.channel_ids = ids; _escRenderSteps(); },
    count: (n) => tn('{n} channel chosen', '{n} channels chosen', n), none: t('No channel matches.') });
});

function _escStepsHtml() {
  return _escSteps.map((s, i) => '<div class="esc-step-row">'
    + `<div class="form-group esc-step-min"><span class="form-label">${escHtml(t('After (minutes)'))}</span>`
      + `<input type="number" class="form-control" min="1" max="10080" step="1" aria-label="${escAttr(t('After (minutes)'))}" value="${escAttr(s.after_minutes)}"></div>`
    + `<div class="form-group esc-step-ch"><span class="form-label">${escHtml(t('Channels'))}</span>`
      + `<button class="form-control pick-control" type="button" data-esc-channels="${i}">${escHtml(_escChannelsText(s.channel_ids))}</button></div>`
    + `<button class="btn btn-sm btn-rose esc-step-del" data-act="removeEscalationStep" data-a1="${i}">${escHtml(t('Remove'))}</button>`
  + '</div>').join('');
}

function _escRenderSteps() {
  const box = document.getElementById('esc-steps');
  if (box) box.innerHTML = _escStepsHtml();
}

function addEscalationStep() {
  _escSyncSteps();
  if (_escSteps.length >= 10) { showToast(t('A policy has at most 10 steps.'), 'error'); return; }
  const last = _escSteps.length ? Number(_escSteps[_escSteps.length - 1].after_minutes) || 0 : 0;
  _escSteps.push({ after_minutes: Math.min(10080, last + 15), channel_ids: [] });
  _escRenderSteps();
}

function removeEscalationStep(i) {
  _escSyncSteps();
  if (_escSteps.length <= 1) { showToast(t('A policy needs at least one step.'), 'error'); return; }
  _escSteps.splice(Number(i), 1);
  _escRenderSteps();
}

async function openEscalationForm(p) {
  const editing = Boolean(p && p.id);
  try {
    const [rules, channels] = await Promise.all([
      apiJson('/api/v1/alerts/rules/'),
      apiJson('/api/v1/alerts/channels/'),
    ]);
    _policyEditorRules = rules;
    _policyEditorChannels = channels;
  } catch (e) {
    showToast(_escError(e), 'error');
    return;
  }
  _escSteps = editing && (p.steps || []).length
    ? p.steps.map((s) => ({ after_minutes: s.after_minutes, channel_ids: (s.channel_ids || []).map(String) }))
    : [{ after_minutes: 15, channel_ids: [] }];
  const target = editing ? (p.rule ? `rule:${p.rule}` : `kind:${p.device_kind}`) : '';
  const m = mountModal('escalation-form', { wide: true });
  m.setBody(`
    <div class="modal-title"><span id="eaf-title"></span>
      <button class="modal-close" id="eaf-x" aria-label="${escAttr(t('Close'))}">
        <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>
    <section data-form-step="${escAttr(t('What escalates'))}">
    <div class="form-group"><label class="form-label" for="eaf-name">${escHtml(t('Name'))}</label>
      <input type="text" class="form-control" id="eaf-name" data-needed="${escAttr(t('Name'))}" maxlength="200" autocomplete="off"></div>
    <div class="form-group"><label class="form-label" for="eaf-target">${escHtml(t('Escalates'))}</label>
      <select class="form-control" id="eaf-target" data-needed="${escAttr(t('Escalates'))}">${_escTargetOptions(target)}</select>
      <div class="totp-sub">${escHtml(t('One policy per alert rule, and one per device-check kind.'))}</div></div>
    </section><section data-form-step="${escAttr(t('Who hears, and when'))}">
    <div class="form-group">
      <div id="esc-steps">${_escStepsHtml()}</div>
      <button class="btn btn-outline btn-sm" data-act="addEscalationStep">${escHtml(t('Add a step'))}</button>
      <div class="totp-sub">${escHtml(t('Each step runs once, after its delay from the alert firing, to its channels.'))}</div></div>
    <label class="setting-check"><input type="checkbox" id="eaf-enabled" checked> ${escHtml(t('Enabled'))}</label>
    </section>
    <div class="confirm-actions">
      <button class="btn btn-outline btn-sm" id="eaf-cancel">${escHtml(t('Cancel'))}</button>
      <button class="btn btn-mint btn-sm" id="eaf-save">${escHtml(t('Save'))}</button>
    </div>`);
  const $ = (sel) => m.modal.querySelector(sel);
  $('#eaf-title').textContent = editing ? t('Edit {name}', { name: p.name }) : t('Add an escalation policy');
  $('#eaf-name').value = editing ? p.name : '';
  $('#eaf-target').value = target;
  $('#eaf-enabled').checked = editing ? Boolean(p.enabled) : true;

  const close = () => m.close();
  $('#eaf-x').onclick = close;
  $('#eaf-cancel').onclick = close;
  $('#eaf-save').onclick = async () => {
    const name = $('#eaf-name').value.trim();
    if (!name) { showToast(t('Give the policy a name'), 'error'); return; }
    const targetValue = $('#eaf-target').value;
    if (!targetValue) { showToast(t('Choose the rule or the device kind'), 'error'); return; }
    _escSyncSteps();
    const body = {
      name,
      enabled: $('#eaf-enabled').checked,
      rule: targetValue.startsWith('rule:') ? targetValue.slice(5) : null,
      device_kind: targetValue.startsWith('kind:') ? targetValue.slice(5) : '',
      steps: _escSteps.map((s) => ({ after_minutes: s.after_minutes, channel_ids: s.channel_ids })),
    };
    try {
      await apiJson(editing ? `/api/v1/alerts/escalations/${p.id}/` : '/api/v1/alerts/escalations/', {
        method: editing ? 'PATCH' : 'POST', body: JSON.stringify(body),
      });
      close();
      showToast(t('Escalation policy saved'), 'success');
      loadEscalations();
    } catch (e) {
      showToast(_escError(e), 'error');
    }
  };
  pageDialog(m.modal, { finish: '#eaf-save', anytime: editing });
  requestAnimationFrame(() => { m.open(); $('#eaf-name').focus(); });
}

function addEscalation() { openEscalationForm(null); }

function editEscalation(id) {
  const p = _policiesById[id];
  if (p) openEscalationForm(p);
}

async function toggleEscalation(id) {
  const p = _policiesById[id];
  if (!p) return;
  try {
    await apiJson(`/api/v1/alerts/escalations/${id}/`, {
      method: 'PATCH', body: JSON.stringify({ enabled: !p.enabled }),
    });
  } catch (e) {
    showToast(_escError(e), 'error');
  }
  loadEscalations();
}

async function deleteEscalation(id) {
  const p = _policiesById[id];
  if (!p) return;
  const ok = await confirmModal(t('Delete {name}? Its alerts stop escalating where they stand.', { name: p.name }),
    { title: t('Delete escalation policy'), confirmText: t('Delete'), danger: true });
  if (!ok) return;
  try {
    await apiJson(`/api/v1/alerts/escalations/${id}/`, { method: 'DELETE' });
    showToast(t('{name} deleted', { name: p.name }), 'success');
  } catch (e) {
    showToast(_escError(e), 'error');
  }
  loadEscalations();
}
