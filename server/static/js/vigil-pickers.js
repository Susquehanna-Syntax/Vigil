// @ts-check
// vigil-pickers.js
// Owns: two reusable stacked modals used from the playbook/automation editors
// (and the AI "Use this" flow):
//   openPicker({type, onSelect})  — a searchable list of tasks / playbooks /
//                                    machines with Add-new and per-item Edit,
//                                    stacking on top of whatever opened it.
//   openTaskModal({id?, yaml?, onSaved?}) — a lightweight task-definition
//                                    editor (name + YAML + live preview) that
//                                    never navigates away, so editing a task
//                                    from a picker keeps the modal you were in.
// Also: inputsFormMount / inputsFormRead — the declared-inputs form shared by
//   the rollout start dialog and the automation editor (same rows as the
//   deploy dialog's inputs, in a container the caller owns).
// Depends on: vigil-utils.js (mountModal, apiJson, escHtml, showToast,
//             confirmModal, yamlToHtml).

/** One row of the picker list, as a caller builds it or _loadPickerData makes
 *  it. vigil-tags.js spells out the same shape in its own typedef; keep the two identical. */
/** @typedef {{key: string|number, name: string, meta?: string|null, risk?: string|null, editable?: boolean, raw?: any}} PickerItem */
/** `openPicker`'s onSelect. vigil-reprovision.js adds a `close` field to the
 *  options object it passes and calls that from its own onSelect. */
/** @typedef {((item: any) => void) & {close?: () => void}} PickerOnSelect */
/** One option of `openPicker`. `type` names a list the picker can fetch
 *  ('task' | 'playbook' | 'machine' | 'rollout_target') or anything at all
 *  when the caller supplies its own `items`, which openPicker never fetches. */
/** @typedef {{type: string, title?: string, onSelect: PickerOnSelect, allowAdd?: boolean, items?: PickerItem[], ineligible?: (item: PickerItem) => string|null|undefined}} PickerOpts */
/** Rows drawn at once: with a thousand machines the rest is found by typing. */
const PICKER_SHOWN = 100;
/** @type {PickerOpts|null} */
let _pickerState = null;
/** A row of /api/v1/tasks/definitions/, as far as the picker and the in-modal editor read it. */
/** @typedef {{id: string, name: string, risk_level?: string|null, action_count?: number, parsed_spec?: {actions?: object[]}, yaml_source?: string}} TaskDefRow */
/** @typedef {{id: string, name: string, steps?: any[], step_count?: number, enabled?: boolean}} PlaybookRow */
/** One host of /api/v1/status-pages/hosts/, as far as the machine picker reads it. */
/** @typedef {{id: string, hostname: string, os?: string, up?: boolean, site_id?: string|null, tags?: string[]}} HostRow */
/** One action's registry entry from /api/v1/tasks/actions/. */
/** @typedef {{label?: string, required?: string[], optional?: string[]}} ActionEntry */
/** One action of a task definition's parsed spec, as openInputsModal reads it. */
/** @typedef {{type: string, params?: Record<string, any>}} SpecAction */
/** A task definition whose per-action params the inputs modal can override. */
/** @typedef {{name: string, parsed_spec?: {actions?: SpecAction[]}}} InputsModalDef */
/** One action of a validate response — its declared step, as the preview shows it. */
/** @typedef {{id?: string, label?: string, type?: string, params?: Record<string, any>}} ValidatedAction */
/** What /api/v1/tasks/definitions/validate/ says about some task YAML. */
/** @typedef {{parsed_spec?: {name?: string, derived_risk?: string, risk?: string, actions?: ValidatedAction[]}}} ValidateResult */
/** One input a caller types into an inputs row, as the form renders it. */
/** @typedef {{id: string, type?: string|null, label?: string|null, description?: string|null, required?: boolean, default?: any, choices?: {value: string, label?: string|null}[]}} DeclaredInput */
/** One option of `openTaskModal`. */
/** @typedef {{onSaved?: (def: any) => void, id?: string|number|null, yaml?: string}} TaskModalOpts */

/* ═══ Picker modal ═══════════════════════════════════════════════════════ */

/** @param {PickerOpts} opts @returns {Promise<void>} */
async function openPicker(opts) {
  // opts: { type: 'task'|'playbook'|'machine', title, onSelect(item), allowAdd }
  _pickerState = opts;
  const m = mountModal('picker', { wide: true, variant: 'm-pop m-sheet-sm' });
  m.modal.querySelector('#picker-close') || m.setBody(`
    <div class="modal-title">
      <span id="picker-title"></span>
      <button class="modal-close" id="picker-close" aria-label="${escAttr(t('Close'))}">
        <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>
    <div class="picker-toolbar">
      <input type="text" class="form-control" id="picker-search" placeholder="${escAttr(t('Search…'))}">
      <button class="btn btn-accent btn-sm" id="picker-add" type="button">${escHtml(t('Add new'))}</button>
    </div>
    <div class="picker-list" id="picker-list"></div>`);
  /** @type {HTMLElement} */ (m.modal.querySelector('#picker-close')).onclick = m.close;
  /** @type {HTMLElement} */ (m.modal.querySelector('#picker-title')).textContent =
    opts.title || t('Pick a {item}', { item: opts.type });
  const addBtn = /** @type {HTMLButtonElement} */ (m.modal.querySelector('#picker-add'));
  addBtn.style.display = opts.allowAdd === false ? 'none' : '';
  addBtn.textContent = opts.type === 'playbook' ? t('New playbook')
    : opts.type === 'task' ? t('New task') : t('Add');
  addBtn.onclick = () => _pickerAdd(opts.type);
  const search = /** @type {HTMLInputElement} */ (m.modal.querySelector('#picker-search'));
  search.value = '';
  search.oninput = () => _renderPickerList(search.value);
  m.open();
  await _loadPickerData(opts.type);
  _renderPickerList('');
  search.focus();
}

function closePicker() { const o = document.getElementById('picker-overlay'); if (o) o.classList.remove('open'); document.getElementById('picker-modal')?.classList.remove('open'); }

/** @type {string|null} */
let _pickerPartialFailure = null;
/** @type {PickerItem[]} */
let _pickerItems = [];
/** @param {string} type @returns {Promise<void>} */
async function _loadPickerData(type) {
  const list = /** @type {HTMLElement} */ (document.getElementById('picker-list'));
  list.innerHTML = loadingHtml();
  // A caller may supply its own items (a fixed in-page list, like the task
  // editor's starter templates) rather than a type the picker knows how to
  // fetch. Same modal, same search, no API round-trip.
  if (Array.isArray(_pickerState?.items)) {
    _pickerItems = _pickerState.items;
    return;
  }
  // Cleared per load: a stale flag from a previous picker would label this
  // one's empty list as a failure that never happened.
  _pickerPartialFailure = null;
  try {
    if (type === 'task') {
      const defs = await apiJson('/api/v1/tasks/definitions/');
      _pickerItems = (Array.isArray(defs) ? defs : defs.results || []).map((/** @type {TaskDefRow} */ d) => ({
        key: d.id, name: d.name, meta: t('{risk} · {count}', {
          risk: d.risk_level || 'standard',
          count: tn('{n} action', '{n} actions', (d.parsed_spec && d.parsed_spec.actions ? d.parsed_spec.actions.length : d.action_count || 0)) }),
        risk: d.risk_level, editable: true, raw: d }));
    } else if (type === 'rollout_target') {
      // Tasks and playbooks in one list — a rollout can carry either, and the
      // question is "what am I rolling out", not "which internal type is it".
      // null on failure, not []: an empty array reads as "you have no
      // playbooks", and the picker renders that as
      // "Nothing here yet — use 'Add new'". An operator with a dead API was
      // told they owned nothing and started writing one they already had.
      // The task list still loads, so the picker is useful either way.
      const [defs, bls] = await Promise.all([
        apiJson('/api/v1/tasks/definitions/'),
        apiJson('/api/v1/playbooks/').catch(() => null),
      ]);
      _pickerPartialFailure = bls === null ? t('playbooks') : null;
      const defList = Array.isArray(defs) ? defs : defs.results || [];
      const blRaw = bls === null ? [] : (Array.isArray(bls) ? bls : bls.playbooks || []);
      const blList = blRaw.filter((/** @type {PlaybookRow} */ b) => b.enabled !== false);
      _pickerItems = [
        ...defList.map((/** @type {TaskDefRow} */ d) => ({
          key: 'task:' + d.id, name: d.name,
          meta: t('task · {risk}', { risk: d.risk_level || 'standard' }),
          risk: d.risk_level, editable: false, raw: d })),
        ...blList.map((/** @type {PlaybookRow} */ b) => ({
          key: 'playbook:' + b.id, name: b.name,
          meta: t('playbook · {steps}', { steps: tn('{n} step', '{n} steps', b.steps.length) }),
          editable: false, raw: b })),
      ];
    } else if (type === 'playbook') {
      const bl = await apiJson('/api/v1/playbooks/');
      _pickerItems = bl.map((/** @type {PlaybookRow} */ b) => ({ key: b.name, name: b.name,
        meta: tn('{n} step', '{n} steps', b.steps.length),
        editable: true, raw: b }));
    } else {
      const hosts = await apiJson('/api/v1/status-pages/hosts/');
      _pickerItems = hosts.map((/** @type {HostRow} */ h) => ({ key: h.id, name: h.hostname,
        meta: h.up ? t('online') : t('offline'), editable: false, raw: h }));
    }
  } catch (e) { list.innerHTML = `<div class="picker-empty">${escHtml(e.message)}</div>`; }
}

/** @param {string} q @returns {void} */
function _renderPickerList(q) {
  const list = /** @type {HTMLElement} */ (document.getElementById('picker-list'));
  if (!list) return;
  q = (q || '').trim().toLowerCase();
  const items = q ? _pickerItems.filter((/** @type {PickerItem} */ i) => i.name.toLowerCase().includes(q) || (i.meta || '').toLowerCase().includes(q)) : _pickerItems;
  if (!items.length) {
    // Distinguish "we could not ask" from "there is nothing": they point an
    // operator in opposite directions.
    const nothing = _pickerPartialFailure
      ? t('Could not load {what} — that request failed. Close and reopen to retry.', { what: _pickerPartialFailure })
      : t('Nothing here yet — use “Add new”.');
    list.innerHTML = `<div class="picker-empty">${escHtml(_pickerItems.length ? t('No matches.') : nothing)}</div>`;
    return;
  }
  const rest = items.length - PICKER_SHOWN;
  list.innerHTML = items.slice(0, PICKER_SHOWN).map((/** @type {PickerItem} */ i, /** @type {number} */ idx) => {
    // Some contexts can't accept every item (e.g. high-risk tasks while
    // building a playbook) — show them greyed with the reason, not hidden.
    const why = _pickerState.ineligible ? _pickerState.ineligible(i) : null;
    return `
    <div class="picker-row${why ? ' picker-row-disabled' : ''}" data-key="${escAttr(String(i.key))}">
      <div class="picker-row-main">
        <span class="picker-row-name"><button class="name-link" type="button" data-pick-sel="${idx}" ${why ? 'disabled' : ''}>${escHtml(i.name)}</button>${i.risk ? ` <span class="risk-badge risk-${escHtml(i.risk)}">${escHtml(i.risk)}</span>` : ''}</span>
        <span class="picker-row-meta">${escHtml(i.meta || '')}${why ? `${i.meta ? ' · ' : ''}<span class="picker-why">${escHtml(why)}</span>` : ''}</span>
      </div>
      ${i.editable ? `<div class="picker-row-actions"><button class="btn btn-outline btn-xs" type="button" data-pick-edit="${idx}">${escHtml(t('Edit'))}</button></div>` : ''}
    </div>`;
  }).join('') + (rest > 0 ? `<div class="picker-empty">${escHtml(t('{n} more. Type to narrow it down.', { n: rest }))}</div>` : '');
  // The whole row picks it; the name is the button, for the keyboard.
  list.querySelectorAll('.picker-row:not(.picker-row-disabled)').forEach((/** @type {HTMLElement} */ row) => row.addEventListener('click', (ev) => {
    if (/** @type {HTMLElement} */ (ev.target).closest('[data-pick-edit]')) return;
    const b = /** @type {HTMLElement} */ (row.querySelector('[data-pick-sel]'));
    const item = items[+b.dataset.pickSel];
    closePicker();
    _pickerState.onSelect(item);
  }));
  list.querySelectorAll('[data-pick-edit]').forEach((/** @type {HTMLElement} */ b) => b.addEventListener('click', () => {
    const item = items[+b.dataset.pickEdit];
    if (_pickerState.type === 'task') {
      openTaskModal({ id: item.key, onSaved: () => { _loadPickerData('task').then(() => _renderPickerList(/** @type {HTMLInputElement} */ (document.getElementById('picker-search')).value)); } });
    } else if (_pickerState.type === 'playbook') {
      closePicker();
      // Reuse the playbooks editor modal for the playbook.
      if (typeof _startEdit === 'function') _startEdit(item.raw.id);
    }
  }));
}

function _pickerAdd(type) {
  if (type === 'task') {
    openTaskModal({ onSaved: (def) => {
      _loadPickerData('task').then(() => _renderPickerList(''));
      showToast(t('Task created'), 'success');
    } });
  } else if (type === 'playbook') {
    closePicker();
    if (typeof _openEditor === 'function') _openEditor(null, null);   // playbooks editor
  }
}

/* ═══ Inputs modal — per-use param overrides for a task definition ═══════ */
/** @type {Record<string, ActionEntry>|null} */
let _actionRegistry = null;

/** @param {{def: InputsModalDef, override?: Record<string, any>, onSave: (override: Record<string, any>) => void}} opts @returns {Promise<void>} */
async function openInputsModal(opts) {
  // opts: { def, override, onSave(newOverride) }
  if (!_actionRegistry) _actionRegistry = await apiJson('/api/v1/tasks/actions/');
  const def = opts.def;
  const override = opts.override || {};
  const m = mountModal('inputs', { wide: true, variant: 'm-pop m-sheet-sm' });
  const actions = (def.parsed_spec && def.parsed_spec.actions) || [];
  const sections = actions.map((/** @type {SpecAction} */ a, /** @type {number} */ i) => {
    const entry = _actionRegistry[a.type];
    const head = `<div class="inputs-action"><span class="bl-editor-step-num">${i + 1}</span> ${escHtml(entry && entry.label ? entry.label : a.type)}</div>`;
    if (!entry) return head + `<div class="muted-note">${escHtml(t('No editable inputs.'))}</div>`;
    const names = [...(entry.required || []), ...(entry.optional || [])];
    if (!names.length) return head + `<div class="muted-note">${escHtml(t('This action takes no inputs.'))}</div>`;
    const rows = names.map((/** @type {string} */ name) => {
      const required = (entry.required || []).includes(name);
      const current = (override[String(i)] || {})[name];
      const fallback = (a.params || {})[name];
      return `<label>${escHtml(name)}${required ? ' *' : ''}</label>
        <input type="text" class="form-control" data-inp-action="${i}" data-inp-name="${escAttr(name)}"
          value="${current != null ? escHtml(String(current)) : ''}"
          placeholder="${fallback != null ? escHtml(String(fallback)) : ''}">`;
    }).join('');
    return `${head}<div class="inputs-grid">${rows}</div>`;
  }).join('');
  m.setBody(`
    <div class="modal-title">
      <span>${escHtml(t('Inputs — {name}', { name: def.name }))}</span>
      <button class="modal-close" id="inputs-close" aria-label="${escAttr(t('Close'))}">
        <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>
    <div class="muted-note inputs-intro-note">${escHtml(t('Changes apply only where this task is used here — the task itself is untouched. Blank fields use the task\'s own values.'))}</div>
    ${sections || `<div class="muted-note">${escHtml(t('This task has no actions.'))}</div>`}
    <div class="modal-actions">
      <button class="btn btn-ghost" id="inputs-reset" type="button">${escHtml(t('Reset to task defaults'))}</button>
      <button class="btn btn-ghost" id="inputs-cancel" type="button">${escHtml(t('Cancel'))}</button>
      <button class="btn btn-mint" id="inputs-save" type="button">${escHtml(t('Save inputs'))}</button>
    </div>`);
  /** @type {HTMLElement} */ (m.modal.querySelector('#inputs-close')).onclick = m.close;
  /** @type {HTMLElement} */ (m.modal.querySelector('#inputs-cancel')).onclick = m.close;
  m.overlay.onclick = m.close;
  /** @type {HTMLElement} */ (m.modal.querySelector('#inputs-reset')).onclick = () => {
    m.modal.querySelectorAll('[data-inp-action]').forEach((/** @type {HTMLInputElement} */ el) => { el.value = ''; });
  };
  /** @type {HTMLElement} */ (m.modal.querySelector('#inputs-save')).onclick = () => {
    /** @type {Record<string, Record<string, string>>} */
    const built = {};
    m.modal.querySelectorAll('[data-inp-action]').forEach((/** @type {HTMLInputElement} */ el) => {
      const v = el.value.trim();
      if (!v) return;
      const key = el.dataset.inpAction;
      (built[key] = built[key] || {})[el.dataset.inpName] = v;
    });
    m.close();
    opts.onSave(built);
  };
  m.open();
}


/* ── Declared-inputs form ────────────────────────────────────────────────
   The deploy dialog renders a task's declared inputs into its own fixed
   markup; the rollout start dialog and the automation editor need the same
   rows inside a container the caller owns, with starting values that come
   from a saved automation rather than the declaration's defaults. Same
   per-type controls and the same reading/validation rules as
   _renderDeployInputs / _readDeployInputs in vigil-deploy.js. */
/** @param {HTMLElement} container @param {DeclaredInput[]} inputs @param {Record<string, any>=} values @returns {void} */
function inputsFormMount(container, inputs, values) {
  values = values || {};
  container.replaceChildren();
  for (const inp of inputs || []) {
    const start = Object.prototype.hasOwnProperty.call(values, inp.id) ? values[inp.id] : undefined;
    const row = document.createElement('div');
    row.className = 'inputs-form-row' + (inp.type === 'boolean' ? ' bool' : '');
    row.dataset.inputId = inp.id;
    row.dataset.inputType = inp.type;

    const label = document.createElement('label');
    label.className = 'inputs-form-label';
    label.textContent = inp.label || inp.id;
    if (inp.type === 'text' && inp.required) {
      const req = document.createElement('span');
      req.className = 'inputs-form-req';
      req.textContent = ' ' + t('(required)');
      label.appendChild(req);
    }

    let control;
    if (inp.type === 'choice') {
      control = document.createElement('select');
      control.className = 'form-control';
      for (const c of (inp.choices || [])) {
        const opt = document.createElement('option');
        opt.value = c.value;
        opt.textContent = c.label || c.value;
        if (c.value === (start !== undefined ? String(start) : inp.default)) opt.selected = true;
        control.appendChild(opt);
      }
    } else if (inp.type === 'boolean') {
      control = document.createElement('input');
      control.type = 'checkbox';
      control.checked = start !== undefined ? !!start : !!inp.default;
    } else if (inp.type === 'number') {
      control = document.createElement('input');
      control.type = 'number';
      control.step = 'any';   // the server accepts decimals; the browser default (1) would refuse 3.7
      control.className = 'form-control';
      control.value = start !== undefined && start !== null ? start : (inp.default ?? '');
    } else {
      control = document.createElement('input');
      control.type = 'text';
      control.className = 'form-control';
      control.value = start !== undefined && start !== null ? start : (inp.default ?? '');
      if (inp.required) control.required = true;
    }
    control.classList.add('inputs-form-control');

    if (inp.type === 'boolean') {
      row.appendChild(control);
      row.appendChild(label);
    } else {
      row.appendChild(label);
      if (inp.description) {
        const d = document.createElement('div');
        d.className = 'inputs-form-desc';
        d.textContent = inp.description;
        row.appendChild(d);
      }
      row.appendChild(control);
    }
    container.appendChild(row);
  }
}

/** @param {HTMLElement} container @returns {{values: Record<string, any>, error: string}} */
function inputsFormRead(container) {
  /** @type {Record<string, any>} */
  const values = {};
  let error = '';
  for (const row of /** @type {NodeListOf<HTMLElement>} */ (container.querySelectorAll('.inputs-form-row'))) {
    const id = row.dataset.inputId;
    const type = row.dataset.inputType;
    const ctrl = /** @type {HTMLInputElement|null} */ (row.querySelector('.inputs-form-control'));
    if (!ctrl) continue;
    if (!error) {
      const name = (row.querySelector('.inputs-form-label')?.firstChild?.textContent || id).trim();
      if (type === 'number' && (ctrl.value === '' || !ctrl.checkValidity())) {
        error = t('{name}: enter a number', { name });
      } else if (ctrl.required && !ctrl.value.trim()) {
        error = t('{name} is required', { name });
      }
    }
    if (type === 'boolean') values[id] = !!ctrl.checked;
    else if (type === 'number') values[id] = ctrl.value === '' ? null : Number(ctrl.value);
    else values[id] = ctrl.value;
  }
  return { values, error };
}

/** What a task or playbook asks for when it runs. @param {string} kind task or playbook @param {string|number} id
 *  @returns {Promise<DeclaredInput[]>} */
async function declaredInputs(kind, id) {
  if (kind === 'playbook') return (await apiJson(`/api/v1/playbooks/${id}/`)).inputs || [];
  return (await apiJson(`/api/v1/tasks/definitions/${id}/`)).parsed_spec?.inputs || [];
}

/** The same form inside a step of openSteps(). Once something in it is changed, v.inputs has
 *  its values; v.inputsWrong says what is still missing. @param {HTMLElement} box @param {DeclaredInput[]} declared @param {any} v */
function inputsInStep(box, declared, v) {
  inputsFormMount(box, declared, v.inputs);
  v.inputsWrong = inputsFormRead(box).error;
  const read = () => { const now = inputsFormRead(box); v.inputs = now.values; v.inputsWrong = now.error; };
  box.addEventListener('input', read);
  box.addEventListener('change', read);
}

/* ═══ In-modal task editor ═══════════════════════════════════════════════ */
/** @type {((def: any) => void)|null} */
let _taskModalSaved = null;
/** @type {string|number|null} */
let _taskModalId = null;
/** @type {number|null} */
let _taskValidateTimer = null;

/** A sample task shown in the empty editor: YAML, not a sentence. */
const _TE_YAML_SAMPLE = 'name: My task&#10;risk: standard&#10;actions:&#10;  - type: run_command&#10;    params:&#10;      command: uptime'; // i18n-ignore

/** @param {TaskModalOpts=} opts @returns {void} */
function openTaskModal(opts) {
  opts = opts || {};
  _taskModalSaved = opts.onSaved || null;
  _taskModalId = opts.id || null;
  const m = mountModal('taskedit');
  m.modal.classList.add('te-modal');
  m.setBody(`
    <div class="modal-title">
      <span id="te-title">${opts.id ? escHtml(t('Edit task')) : escHtml(t('New task'))}</span>
      <button class="modal-close" id="te-close" aria-label="${escAttr(t('Close'))}">
        <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>
    <div class="te-grid">
      <div class="te-pane">
        <label class="form-label">${escHtml(t('Task YAML'))}</label>
        <div class="te-editor" id="te-editor">
          <pre class="te-highlight" id="te-highlight" aria-hidden="true"></pre>
          <textarea class="te-yaml" id="te-yaml" spellcheck="false" autocapitalize="off" autocorrect="off"
            placeholder="${_TE_YAML_SAMPLE}"></textarea>
        </div>
      </div>
      <div class="te-pane">
        <label class="form-label">${escHtml(t('Preview'))}</label>
        <div class="te-preview" id="te-preview"><div class="muted-note">${escHtml(t('Start typing to see steps.'))}</div></div>
      </div>
    </div>
    <div class="modal-actions">
      <button class="btn btn-ghost" id="te-cancel" type="button">${escHtml(t('Cancel'))}</button>
      <button class="btn btn-mint" id="te-save">${escHtml(t('Save task'))}</button>
    </div>`);
  /** @type {HTMLElement} */ (m.modal.querySelector('#te-close')).onclick = m.close;
  /** @type {HTMLElement} */ (m.modal.querySelector('#te-cancel')).onclick = m.close;
  m.overlay.onclick = m.close;
  const ta = /** @type {HTMLTextAreaElement} */ (m.modal.querySelector('#te-yaml'));
  const hl = /** @type {HTMLElement} */ (m.modal.querySelector('#te-highlight'));
  const sync = () => {
    hl.innerHTML = yamlToHtml(ta.value) + '\n';   // trailing NL keeps last line visible
    hl.scrollTop = ta.scrollTop; hl.scrollLeft = ta.scrollLeft;
  };
  ta.addEventListener('input', () => {
    sync();
    clearTimeout(_taskValidateTimer);
    _taskValidateTimer = setTimeout(() => _teValidate(ta.value), 400);
  });
  ta.addEventListener('scroll', () => { hl.scrollTop = ta.scrollTop; hl.scrollLeft = ta.scrollLeft; });
  /** @type {HTMLElement} */ (m.modal.querySelector('#te-save')).onclick = () => _teSave(ta.value, m.close);
  m.open();

  /** @param {string} yaml @returns {void} */
  const load = (yaml) => { ta.value = yaml || ''; sync(); _teValidate(ta.value); };
  if (opts.id) apiJson(`/api/v1/tasks/definitions/${opts.id}/`).then((/** @type {TaskDefRow} */ d) => load(d.yaml_source || ''));
  else load(opts.yaml || '');
  setTimeout(() => ta.focus(), 50);
}

/** @param {string} yaml @returns {Promise<void>} */
async function _teValidate(yaml) {
  const prev = /** @type {HTMLElement|null} */ (document.getElementById('te-preview'));
  if (!prev) return;
  if (!yaml.trim()) { prev.innerHTML = `<div class="muted-note">${escHtml(t('Start typing to see steps.'))}</div>`; return; }
  try {
    const r = /** @type {ValidateResult} */ (await apiJson('/api/v1/tasks/definitions/validate/', { method: 'POST', body: JSON.stringify({ yaml_source: yaml }) }));
    const spec = r.parsed_spec || {};
    const risk = spec.derived_risk || spec.risk || 'standard';
    const steps = (spec.actions || []).map((/** @type {ValidatedAction} */ a, /** @type {number} */ i) => `
      <div class="te-step">
        <div class="te-step-num">${i + 1}</div>
        <div class="te-step-body">
          <div class="te-step-title">${escHtml(a.id || ('step' + (i + 1)))} — ${escHtml(a.label || a.type)}</div>
          <div class="te-step-action">${escHtml(a.type)}${Object.keys(a.params || {}).length ? ' · ' + escHtml(Object.entries(a.params).map(([k, v]) => `${k}=${v}`).join(' ')) : ''}</div>
        </div>
      </div>`).join('');
    // Whole task shares ONE pastel: an accent bar down the preview, not a
    // tiny per-step stripe.
    prev.innerHTML = `<div class="te-preview-inner task-${escHtml(risk)}">
      <div class="te-preview-name">${escHtml(spec.name || t('Untitled'))} <span class="risk-badge risk-${escHtml(risk)}">${escHtml(risk)}</span></div>
      ${steps || `<div class="muted-note">${escHtml(t('No steps.'))}</div>`}</div>`;
  } catch (e) {
    prev.innerHTML = `<div class="ai-err">${escHtml(e.message)}</div>`;
  }
}

/** @param {string} yaml @param {() => void} close @returns {Promise<any>} */
async function _teSave(yaml, close) {
  if (!yaml.trim()) return showToast(t('Write some task YAML'), 'error');
  try {
    let def;
    if (_taskModalId) def = await apiJson(`/api/v1/tasks/definitions/${_taskModalId}/`, { method: 'PUT', body: JSON.stringify({ yaml_source: yaml }) });
    else def = await apiJson('/api/v1/tasks/definitions/', { method: 'POST', body: JSON.stringify({ yaml_source: yaml }) });
    showToast(t('Task saved'), 'success');
    close();
    if (_taskModalSaved) _taskModalSaved(def);
  } catch (e) { showToast(e.message, 'error'); }
}


// Escape closes the picker, like the deploy modal and host detail. Without it
// the overlay stays up and silently swallows every click on the page behind —
// which reads as the whole UI having frozen.
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Escape') return;
  if (document.getElementById('picker-modal')?.classList.contains('open')) {
    closePicker();
  }
});
