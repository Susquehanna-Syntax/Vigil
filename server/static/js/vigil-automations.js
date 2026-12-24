// @ts-check
// vigil-automations.js
// Owns: the Automations tab of Deployments: the cards and the editor. Create rules that run
// a task or playbook when an event fires (with severity/tag filters) or on a
// cron schedule. Backed by /api/v1/automations/.
// Depends on: vigil-utils.js, vigil-cards.js (thingCard), vigil-steps.js (openSteps), vigil-target.js,
//   vigil-pickers.js (openPicker, declaredInputs, inputsInStep), vigil-sitepick.js,
//   vigil-baselines.js (BASELINE_DAYS), vigil-contentyaml.js.

/** The five cron fields as `views._row` renders them — each a string. */
/** @typedef {{minute: string, hour: string, dom: string, month: string, dow: string}} AutomationCron */
/** One automation as `apps/automations/views.py:_row` renders it and as the
 *  editor reads it back. Every id in that JSON is already `str(...)`-ed, so all
 *  of them — and the ones a dataset attribute or a hash link supplies — are
 *  strings here; that is also why rows compare with String() rather than ===.
 *  `auto_schedule_display` is the annotation `_index` adds on top of `_row`,
 *  and an automation opened from `#open/automation/<id>` before the index
 *  arrives carries only its id. */
/** @typedef {{id: string, name?: string, enabled?: boolean, allow_high_risk?: boolean,
 *  site_id?: string|null, trigger?: string, event?: string, min_severity?: string,
 *  event_tags?: string[], event_rule?: string|null, event_rule_name?: string|null,
 *  event_host?: string|null, event_host_name?: string|null, match_text?: string,
 *  match_field?: string, match_mode?: string, condition_logic?: string,
 *  conditions?: {field: string, op: string, value?: any}[], cron?: AutomationCron,
 *  cron_display?: string, auto_schedule_display?: string|null, action_kind?: string,
 *  dispatch_mode?: string, task_definition?: string|null, task_auto_sync?: boolean,
 *  task_stale?: boolean, task_name?: string|null, playbook_name?: string,
 *  params_override?: Record<string, any>, inputs?: Record<string, any>,
 *  target?: string, target_tags?: string[], target_host?: string|null,
 *  last_run?: string|null, run_count?: number} & Record<string, any>} AutomationRow */
/** A task definition row / a playbook row / a host row, as far as this panel reads
 *  them: an id and a name, plus the declared `inputs` the Inputs form mounts. */
/** @typedef {{id: string|number, name: string, hostname?: string, inputs?: any[],
 *  parsed_spec?: {inputs?: any[], actions?: {type: string, params?: Record<string, any>}[]}}} AutoPickRow */
/** A task definition detail row, as far as the Inputs form and `openInputsModal`
 *  read it: a name plus the parsed spec's declared `inputs` and per-action list.
 *  The API is the only writer of this cache, so both are always present; the
 *  modal reads `parsed_spec.actions` and requires a `name`. */
/** @typedef {{id: string|number, name: string, inputs?: any[],
 *  parsed_spec: {inputs?: any[], actions?: {type: string, params?: Record<string, any>}[]}}} AutoTaskDef */

/** One condition field of /api/v1/automations/condition-meta/ — `kind` is
 *  'severity' | 'number' | 'string' | 'bool', and `operators` holds the operator
 *  names this field accepts. */
/** @typedef {{name: string, label: string, kind: string, help: string, operators: string[]}} AutoCondField */
/** One operator of the same payload. */
/** @typedef {{name: string, label: string}} AutoCondOperator */
/** What /api/v1/automations/condition-meta/ returns. */
/** @typedef {{fields: AutoCondField[], operators: AutoCondOperator[], valueless: string[]}} AutoCondMeta */

/** event name -> label */
/** @type {Record<string, string>} */
let _autoEvents = {};      // event name -> label
/** @type {AutoCondMeta} */
let _autoCondMeta = { fields: [], operators: [], valueless: [] };
/** @type {AutoPickRow[]} task definitions */
let _autoDefs = [];        // task definitions
/** @type {AutoPickRow[]} playbook names */
let _autoPlaybooks = [];   // playbook names
/** @type {AutoPickRow[]} selectable hosts */
let _autoHosts = [];       // selectable hosts
/** @type {{id: string|number, name: string, severity?: string}[]} alert rules (for specific-event) */
let _autoRules = [];       // alert rules (for specific-event)
/** unfiltered, so the search box can re-filter without refetching */
/** @type {AutomationRow[]} */
let _allAutomations = [];  // unfiltered, so the search box can re-filter without refetching

async function loadAutomations() {
  const list = document.getElementById('automations-list');
  if (!list) return;
  list.innerHTML = loadingHtml();
  try {
    const [data, defs, playbooks, hosts, rules] = await Promise.all([
      apiJson('/api/v1/automations/'),
      apiJson('/api/v1/tasks/definitions/'),
      apiJson('/api/v1/playbooks/'),
      apiJson('/api/v1/status-pages/hosts/'),
      apiJson('/api/v1/alerts/rules/').catch(() => []), /* state-ok: alert-rule names are an extra on the trigger row; the automation still loads and works without them */
    ]);
    _autoEvents = data.events || {};
    if (data.condition_meta) _autoCondMeta = data.condition_meta;
    _autoDefs = Array.isArray(defs) ? defs : (defs.results || []);
    _autoPlaybooks = playbooks;
    _autoHosts = hosts;
    _autoRules = rules;
    _allAutomations = data.automations;
    _renderAutomations(_filterAutomations());
    // The #open/automation/<id> deep link needs the row it is named after,
    // and this is the fetch that has it.
    return _allAutomations;
  } catch (e) {
    showLoadFailure(list, t('automations'), e, loadAutomations);
  }
}

function _filterAutomations() {
  const q = (/** @type {HTMLInputElement|null} */ (document.getElementById('auto-search'))?.value || '').trim().toLowerCase();
  if (!q) return _allAutomations;
  return _allAutomations.filter(a =>
    (a.name || '').toLowerCase().includes(q) ||
    (a.trigger || '').toLowerCase().includes(q) ||
    (a.event || '').toLowerCase().includes(q) ||
    (a.playbook_name || '').toLowerCase().includes(q) ||
    (a.task_name || '').toLowerCase().includes(q) ||
    (a.target_tags || []).some(tag => tag.toLowerCase().includes(q)));
}

document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('auto-search')?.addEventListener(
    'input', () => _renderAutomations(_filterAutomations()));
});

function _renderAutomations(autos) {
  const list = document.getElementById('automations-list');
  if (!autos.length) {
    list.innerHTML = `<div class="empty-block">
      <h4>${escHtml(t('No automations yet'))}</h4>
      <p>${escHtml(t('Run a task or playbook automatically — for example "when a critical alert fires, run the cleanup playbook on that host," or "every night at 2am, run backups on the backup hosts."'))}</p></div>`;
    return;
  }
  list.innerHTML = autos.map(_automationCard).join('');
}

/** @param {AutomationRow} a @returns {string} */
function _automationCard(a) {
  // Each sentence is trusted catalog text; its values carry their own escaped markup.
  const when = a.trigger === 'event'
    ? t('When {event}', { event: `<b>${escHtml(_autoEvents[a.event] || a.event)}</b>` })
      + `${a.event_rule_name ? ` — <b>${escHtml(a.event_rule_name)}</b>` : ''}`
      + `${a.event_host_name ? ` ${t('on {host}', { host: `<b>${escHtml(a.event_host_name)}</b>` })}` : ''}`
      + _autoCondSummary(a)
    : escHtml(_autoClockText(a.cron));
  const action = a.action_kind === 'playbook'
    ? t('playbook {name}', { name: `<b>${escHtml(a.playbook_name)}</b>` })
    : t('task {name}', { name: `<b>${escHtml(a.task_name || '?')}</b>` });
  const last = a.last_run ? timeAgo(a.last_run) : t('never');
  const id = escAttr(a.id);
  return thingCard({ name: a.name, open: `data-au-edit="${id}"`, chips: stateChip(a.enabled ? t('On') : t('Off'), a.enabled ? 'ok' : ''),
    text: t('{when} → run {action} on {target}.', { when, action, target: escHtml(_autoWhereText(a)) }),
    body: `<div class="bl-meta"><span>${tn('Ran {n} time', 'Ran {n} times', a.run_count, { n: `<b>${a.run_count}</b>` })}</span><span>${escHtml(t('Last run:'))} ${escHtml(last)}</span></div>`,
    actions: [{ attrs: `data-au-run="${id}"`, label: t('Run now'), kind: 'btn-mint' },
      { attrs: `data-au-edit="${id}"`, label: t('Edit'), menu: true },
      { attrs: `data-au-toggle="${id}"`, label: a.enabled ? t('Switch off') : t('Switch on'), menu: true },
      { attrs: `data-au-yaml="${id}"`, label: t('Edit as YAML'), menu: true },
      { attrs: `data-au-del="${id}"`, label: t('Delete'), menu: true, danger: true }] });
}

/** @param {any} a an automation, or the editor's values @returns {string} which machines it runs on */
function _autoWhereText(a) {
  if (a.dispatch_mode === 'rollout') return t('the machines in your waves, one wave at a time');
  return a.target === 'event_host' ? t('the machine it happened on')
    : a.target === 'host' ? t('one machine') : targetText({ target_tags: [], target_hosts: [], ...a });
}

/** @param {AutomationCron|undefined} c @returns {string} */
function _autoClockText(c) {
  if (!c) return '';
  const plain = _autoPlainClock(c);
  return plain ? t('{days} at {time}', { days: BASELINE_DAYS.find((d) => d[0] === c.dow)[1], time: plain }) : t('On the schedule {cron}', { cron: `${c.minute} ${c.hour} ${c.dom} ${c.month} ${c.dow}` });
}

/** The clock time of a schedule the editor can show as a time and days, else "". @param {AutomationCron} c @returns {string} */
function _autoPlainClock(c) {
  const number = (/** @type {string} */ x) => /^\d{1,2}$/.test(x);
  return number(c.minute) && number(c.hour) && c.dom === '*' && c.month === '*' && BASELINE_DAYS.some((d) => d[0] === c.dow)
    ? `${c.hour.padStart(2, '0')}:${c.minute.padStart(2, '0')}` : '';
}

/** @param {string} what @param {() => Promise<any>} run */
async function _autoDo(what, run) {
  try { await run(); } catch (e) { showToast(t('{what} failed: {message}', { what, message: e.message }), 'error'); }
  loadAutomations();
}
const _autoRow = (/** @type {HTMLElement} */ el, /** @type {string} */ key) => _allAutomations.find((a) => a.id === el.dataset[key]);

delegateClick('[data-au-edit]', (el) => _openAutoEditor(_autoRow(el, 'auEdit')));
delegateClick('[data-au-yaml]', (el) => openContentYaml('automation', el.dataset.auYaml));
delegateClick('[data-au-toggle]', (el) => {
  const a = _autoRow(el, 'auToggle');
  if (a) _autoDo(t('Saving'), () => apiJson(`/api/v1/automations/${a.id}/`, { method: 'PATCH', body: JSON.stringify({ enabled: !a.enabled }) }));
});
delegateClick('[data-au-del]', async (el) => {
  const a = _autoRow(el, 'auDel');
  if (!a || !await confirmModal(t('Delete {name}?', { name: a.name }), { danger: true, confirmText: t('Delete') })) return;
  _autoDo(t('Deleting'), () => apiJson(`/api/v1/automations/${a.id}/`, { method: 'DELETE' }));
});
delegateClick('[data-au-run]', (el) => _autoDo(t('Running'), async () => {
  const r = await apiJson(`/api/v1/automations/${el.dataset.auRun}/run/`, { method: 'POST', body: '{}' });
  if (!r.dispatched && r.reason) showToast(t('Nothing dispatched. {reason}', { reason: r.reason }), 'error');
  else showToast(tn('Dispatched to {n} host', 'Dispatched to {n} hosts', r.dispatched), 'success');
}));

/* ── The editor: When, Run, On, Finish ───────────────────────────────── */

/** What the editor starts with. @param {any} a none for a new one @returns {any} */
function automationValues(a) {
  const cron = a?.cron || { minute: '0', hour: '2', dom: '*', month: '*', dow: '*' };
  const time = _autoPlainClock(cron);
  return { name: '', enabled: true, allow_high_risk: false, trigger: 'event', event: Object.keys(_autoEvents)[0] || '', condition_logic: 'all',
    action_kind: 'task', task_definition: '', playbook_name: '', params_override: {}, inputs: {}, target_tags: [], ...a,
    site_id: undefined, event_rule: a?.event_rule || '', event_host: a?.event_host || '', conditions: (a?.conditions || []).map((/** @type {any} */ c) => ({ ...c })),
    ...cron, clock: time ? 'plain' : 'cron', time: time || '02:00',
    // One machine and several are the same question.
    target: ['event_host', undefined].includes(a?.target) ? 'all' : a.target === 'host' ? 'hosts' : a.target,
    target_hosts: a?.target === 'host' ? [a.target_host].filter(Boolean) : [...(a?.target_hosts || [])],
    where: a?.dispatch_mode === 'rollout' ? 'waves' : a && a.target !== 'event_host' ? 'chosen' : 'event', declared: [], inputsWrong: '' };
}

/** @param {any} v @returns {any} what the server is sent */
function automationBody(v) {
  const timed = v.trigger === 'schedule';
  const [hour, minute] = v.time.split(':').map((/** @type {string} */ n) => String(Number(n)));
  const cron = v.clock === 'plain' ? { minute, hour, dom: '*', month: '*', dow: v.dow } : { minute: v.minute, hour: v.hour, dom: v.dom, month: v.month, dow: v.dow };
  const body = {
    name: v.name.trim(), enabled: v.enabled, allow_high_risk: v.allow_high_risk,
    trigger: v.trigger, event: timed ? '' : v.event, event_rule: (!timed && v.event.startsWith('alert_') && v.event_rule) || null, event_host: (!timed && v.event_host) || null,
    condition_logic: v.condition_logic, conditions: timed ? [] : v.conditions.filter((/** @type {any} */ c) => c.field && c.op).map((/** @type {any} */ c) => ({ field: c.field, op: c.op, value: c.value || '' })),
    ...(timed ? { cron } : {}),
    action_kind: v.action_kind, task_definition: v.action_kind === 'task' ? v.task_definition : null, playbook_name: v.action_kind === 'playbook' ? v.playbook_name : '',
    params_override: v.params_override, inputs: v.inputs,
    ...automationWhere(v), target_tags: v.target_tags, target_hosts: v.target_hosts, target_host: null,
  };
  return v.site_id === undefined ? body : { ...body, site_id: v.site_id };
}

/** Where it runs, as the server names it. In waves the waves decide, so the target is only a formality.
 *  @param {any} v @returns {{target: string, dispatch_mode: string}} */
function automationWhere(v) {
  return { target: v.where === 'event' ? 'event_host' : v.where === 'waves' ? 'all' : v.target, dispatch_mode: v.where === 'waves' ? 'rollout' : 'direct' };
}

/** @param {any} v @returns {string} */
function automationSentence(v) {
  const body = automationBody(v);
  const when = v.trigger === 'schedule' ? _autoClockText(body.cron) : t('When this happens: {event}', { event: _autoEvents[v.event] || v.event });
  return t('{when}, Vigil runs {action}. It runs on: {where}.', { when, action: v.action_kind === 'task' ? _autoTaskName(v) : v.playbook_name, where: _autoWhereText({ ...v, ...automationWhere(v) }) });
}

/** @param {any} v @returns {string} */
function _autoTaskName(v) { return _autoDefs.find((d) => String(d.id) === String(v.task_definition))?.name || v.task_name || ''; }

/** @param {any} v @returns {string} */
function _autoWhenHtml(v) {
  const field = (/** @type {string} */ name, /** @type {string} */ label) => stepField(label, `<input class="form-control" name="${name}" value="${escAttr(v[name])}" autocomplete="off" spellcheck="false">`);
  const days = BASELINE_DAYS.some((d) => d[0] === v.dow) ? BASELINE_DAYS : [...BASELINE_DAYS, [v.dow, v.dow]];
  const clock = () => `${choiceTiles('clock', v.clock, [{ value: 'plain', title: t('A time and days'), text: t('Such as every day at 02:00.') },
    { value: 'cron', title: t('A cron schedule'), text: t('For anything else, such as every 15 minutes.') }])}
    ${v.clock === 'plain' ? `<div class="steps-pair">${stepField(t('At'), `<input class="form-control" type="time" name="time" value="${escAttr(v.time)}">`)}
      ${stepField(t('On'), `<select class="form-control" name="dow">${optionsHtml(days, v.dow)}</select>`)}</div>`
    : `<div class="field-row">${field('minute', t('Minute'))}${field('hour', t('Hour'))}${field('dom', t('Day of the month'))}${field('month', t('Month'))}${field('dow', t('Day of the week'))}</div>
      <p class="field-help">${escHtml(t('* means every one, */15 every fifteenth, 1-5 a range. Day 0 is Sunday.'))}</p>`}`;
  const host = _autoHosts.find((h) => String(h.id) === String(v.event_host));
  const event = () => `<div class="steps-pair">${stepField(t('What happens'), `<select class="form-control" name="event">${optionsHtml(Object.entries(_autoEvents), v.event)}</select>`)}
      ${v.event.startsWith('alert_') ? stepField(t('Which alert'), `<select class="form-control" name="event_rule">${optionsHtml([['', t('Any alert')], ..._autoRules.map((r) => [r.id, `${r.name} (${r.severity})`])], v.event_rule)}</select>`) : ''}</div>
    <div><span class="form-label">${escHtml(t('On which machine'))}</span><button class="form-control pick-control" type="button" data-auto-host>${escHtml(host ? String(host.hostname) : t('Any machine'))}</button>
      ${host ? `<button class="btn btn-ghost btn-sm" type="button" data-auto-any-host>${escHtml(t('Use any machine'))}</button>` : ''}</div>
    <div><div class="auto-cond-head"><span class="form-label">${escHtml(t('Only when (optional)'))}</span>
      ${v.conditions.length > 1 ? `<select class="form-control auto-cond-logic" name="condition_logic" aria-label="${escAttr(t('How the conditions count'))}">${optionsHtml([['all', t('All of these are true')], ['any', t('One of these is true')]], v.condition_logic)}</select>` : ''}
      <button class="btn btn-outline btn-sm" type="button" data-auto-cond-add>${escHtml(t('Add a condition'))}</button></div><div data-auto-conds></div></div>`;
  return `${choiceTiles('trigger', v.trigger, [{ value: 'event', title: t('Something happens'), text: t('An alert, a new machine, a finished task.') },
    { value: 'schedule', title: t('It is time'), text: t('On the days and at the time you choose.') }])}${v.trigger === 'schedule' ? clock() : event()}`;
}

/** @param {HTMLElement} root @param {any} v @param {() => void} redraw */
function _autoWhenReady(root, v, redraw) {
  root.querySelectorAll('[name=trigger], [name=clock], [name=event]').forEach((el) => { /** @type {HTMLElement} */ (el).onchange = redraw; });
  const on = (/** @type {string} */ sel, /** @type {() => void} */ run) => { const el = /** @type {HTMLElement|null} */ (root.querySelector(sel)); if (el) el.onclick = run; };
  on('[data-auto-host]', () => openPicker({ type: 'machine', title: t('Only when it happens on this machine'), allowAdd: false, onSelect: (item) => { v.event_host = item.key; redraw(); } }));
  on('[data-auto-any-host]', () => { v.event_host = ''; redraw(); });
  on('[data-auto-cond-add]', () => {
    const field = _autoCondMeta.fields[0];
    if (field) v.conditions.push({ field: field.name, op: (field.operators || [])[0] || '', value: '' });
    redraw();
  });
  const box = /** @type {HTMLElement|null} */ (root.querySelector('[data-auto-conds]'));
  if (box) _autoCondRows(box, v.conditions, redraw);
}

/** @param {any} v @returns {string} */
function _autoRunHtml(v) {
  const task = v.action_kind === 'task';
  const name = task ? _autoTaskName(v) : v.playbook_name;
  return `${choiceTiles('action_kind', v.action_kind, [{ value: 'task', title: t('A task'), text: t('One thing, such as restarting a service.') },
    { value: 'playbook', title: t('A playbook'), text: t('Several tasks in a row.') }])}
    <button class="form-control pick-control" type="button" data-auto-pick>${escHtml(name || (task ? t('Choose a task') : t('Choose a playbook')))}</button>
    ${name ? `<div class="chip-line"><button class="btn btn-ghost btn-sm" type="button" data-auto-view>${escHtml(t('Look at {name}', { name }))}</button>
      ${task ? `<button class="btn btn-ghost btn-sm" type="button" data-auto-params>${escHtml(t('Change what its steps use'))}</button>` : ''}</div>` : ''}
    ${v.declared.length ? `<p class="field-help">${escHtml(t('It runs with these values each time. Nobody is asked.'))}</p><div class="inputs-form" data-auto-inputs></div>` : ''}`;
}

/** The inputs of what is chosen now. @param {any} v */
async function _autoDeclared(v) {
  const id = v.action_kind === 'task' ? v.task_definition : _autoPlaybooks.find((p) => p.name === v.playbook_name)?.id;
  try { v.declared = id ? await declaredInputs(v.action_kind, id) : []; } catch (e) { v.declared = []; showToast(e.message, 'error'); }
  v.inputsWrong = '';
}

/** @param {HTMLElement} root @param {any} v @param {() => void} redraw */
function _autoRunReady(root, v, redraw) {
  const on = (/** @type {string} */ sel, /** @type {() => void} */ run) => { const el = /** @type {HTMLElement|null} */ (root.querySelector(sel)); if (el) el.onclick = run; };
  const chosen = async () => { Object.assign(v, { params_override: {}, inputs: {} }); await _autoDeclared(v); redraw(); };
  // The other kind starts empty, so that what is shown is what runs.
  root.querySelectorAll('[name=action_kind]').forEach((el) => { /** @type {HTMLElement} */ (el).onchange = () => { Object.assign(v, { task_definition: '', playbook_name: '', declared: [] }); redraw(); }; });
  on('[data-auto-pick]', () => {
    const task = v.action_kind === 'task';
    openPicker({ type: v.action_kind, title: task ? t('Choose a task') : t('Choose a playbook'), onSelect: (item) => {
      const list = task ? _autoDefs : _autoPlaybooks;
      if (item.raw && !list.some((one) => String(one.id) === String(item.raw.id))) list.push(item.raw);
      if (task) v.task_definition = item.key; else v.playbook_name = item.key;
      chosen();
    } });
  });
  on('[data-auto-view]', () => {
    if (v.action_kind === 'playbook') { _startEdit(_autoPlaybooks.find((p) => p.name === v.playbook_name)?.id); return; }
    openTaskModal({ id: v.task_definition, onSaved: (def) => { _autoDefs = [..._autoDefs.filter((d) => String(d.id) !== String(def.id)), def]; _autoDeclared(v).then(redraw); } });
  });
  on('[data-auto-params]', () => {
    const def = _autoDefs.find((d) => String(d.id) === String(v.task_definition));
    if (def) openInputsModal({ def, override: v.params_override, onSave: (/** @type {any} */ ov) => { v.params_override = ov; } });
  });
  if (v.declared.length) inputsInStep(/** @type {HTMLElement} */ (root.querySelector('[data-auto-inputs]')), v.declared, v);
}

/** @param {any} v @param {any} from @returns {string} */
function _autoOnHtml(v, from) {
  if (v.trigger === 'schedule' && v.where === 'event') v.where = 'chosen';
  return `${choiceTiles('where', v.where, [
    ...(v.trigger === 'event' ? [{ value: 'event', title: t('The machine it happened on'), text: t('Whichever machine that is.') }] : []),
    { value: 'chosen', title: t('Machines you choose'), text: t('All, by tag, or by name. At the same time.') },
    { value: 'waves', title: t('Your waves'), text: t('One wave after the other. It stops if too much fails.') }])}
    ${v.where === 'chosen' ? targetHtml(v, from) : ''}`;
}

/** @param {any} v @returns {string} */
function _autoFinishHtml(v) {
  return `${stepField(t('Name'), `<input class="form-control" name="name" maxlength="120" value="${escAttr(v.name)}" autocomplete="off" placeholder="${escAttr(t('Such as: clean the disk when it is full'))}">`)}
    <label class="form-group" data-site hidden><span class="form-label">${escHtml(t('Site'))}</span><select class="form-control" data-site-pick></select></label>
    <label class="setting-check"><input type="checkbox" name="enabled" ${v.enabled ? 'checked' : ''}> ${escHtml(t('Switched on'))}</label>
    <label class="setting-check"><input type="checkbox" name="allow_high_risk" ${v.allow_high_risk ? 'checked' : ''}> ${escHtml(t('Allow high-risk steps. They run with nobody watching, so you are asked for a code.'))}</label>
    <p class="page-note">${escHtml(automationSentence(v))}</p>`;
}

/** @param {any} from @param {any} a @returns {any[]} */
function _autoSteps(from, a) {
  return [
    { name: t('When'), html: _autoWhenHtml, ready: _autoWhenReady,
      check: (v) => (v.trigger === 'event' ? (v.event ? '' : t('Choose what starts it.')) : v.clock === 'plain' ? (v.time ? '' : t('Choose a time.'))
        : ['minute', 'hour', 'dom', 'month', 'dow'].every((k) => String(v[k]).trim()) ? '' : t('Fill in all five parts of the schedule.')) },
    { name: t('Run'), html: _autoRunHtml, ready: _autoRunReady,
      check: (v) => ((v.action_kind === 'task' ? v.task_definition : v.playbook_name) ? v.inputsWrong : v.action_kind === 'task' ? t('Choose a task.') : t('Choose a playbook.')) },
    { name: t('Machines'), html: (v) => _autoOnHtml(v, from),
      ready: (root, v, redraw) => {
        root.querySelectorAll('[name=where]').forEach((el) => { /** @type {HTMLElement} */ (el).onchange = redraw; });
        if (v.where === 'chosen') targetReady(root, v, from, redraw);
      },
      check: (v) => (v.where === 'chosen' ? targetMissing(v) : '') },
    { name: t('Finish'), html: _autoFinishHtml,
      ready: (root, v) => {
        const field = /** @type {HTMLElement} */ (root.querySelector('[data-site]'));
        const select = /** @type {HTMLSelectElement} */ (field.querySelector('select'));
        sitePickFill(select, field, v.site_id === undefined ? a?.site_id : v.site_id, { editing: !!a });
        select.onchange = () => { v.site_id = sitePickValue(select, field); };
      },
      check: (v) => (String(v.name).trim() ? '' : t('Give it a name.')) },
  ];
}

/** @param {AutomationRow|null|undefined} a none for a new one @returns {Promise<void>} */
async function _openAutoEditor(a) {
  const v = automationValues(a);
  await _autoDeclared(v);
  openSteps('auto-steps', { title: a ? t('Edit {name}', { name: a.name }) : t('New automation'), steps: _autoSteps({ hosts: _autoHosts, sites: [] }, a), values: v,
    finish: t('Save'), save: (now) => _saveAutomation(now, a) });
}

/** @param {any} v @param {any} a the automation as it was @returns {Promise<boolean>} */
async function _saveAutomation(v, a) {
  const body = automationBody(v);
  // Only asked when it is being turned on: codes are single-use, so one spent
  // on a no-op change is burned for nothing.
  if (body.allow_high_risk && !a?.allow_high_risk) {
    const totp = await totpPrompt(t('High-risk steps will run unattended every time this automation fires.'),
      { title: t('Allow high-risk steps'), confirmText: t('Authorize and save') });
    if (!totp) return false;
    body.totp = totp;
  }
  await apiJson(a ? `/api/v1/automations/${a.id}/` : '/api/v1/automations/', { method: a ? 'PATCH' : 'POST', body: JSON.stringify(body) });
  showToast(t('Automation saved'), 'success');
  loadAutomations();
  return true;
}

document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('auto-new-btn')?.addEventListener('click', () => _openAutoEditor(null));
});

/* Conditions in words, for the card. The list used to print the severity and
   tag filters; those are conditions now, so this is what replaced them. */
function _autoCondSummary(a) {
  const items = a.conditions || [];
  if (!items.length) return '';
  const meta = _autoCondMeta.fields || [];
  const label = (n) => (meta.find(f => f.name === n) || {}).label || n;
  const opLabel = (n) => ((_autoCondMeta.operators || []).find(o => o.name === n) || {}).label || n;
  const parts = items.map(c =>
    `${label(c.field)} ${opLabel(c.op)}${c.value ? ' ' + c.value : ''}`);
  const joiner = a.condition_logic === 'any' ? t('or') : t('and');
  return ` <span class="muted">— ${parts.map(p => escHtml(p)).join(' ' + escHtml(joiner) + ' ')}</span>`;
}

/* ── Condition rows ───────────────────────────────────────────────────────
   Built from the field/operator list the server advertises, so the two can
   never drift: a field added in apps/automations/conditions.py appears here
   with no JS change, and an operator the server would refuse is not offered. */

function _autoFieldMeta(name) {
  return _autoCondMeta.fields.find(f => f.name === name) || _autoCondMeta.fields[0];
}

/** @param {string} name @returns {string} */
function _autoOpLabel(name) {
  const op = (_autoCondMeta.operators || []).find(o => o.name === name);
  return op ? op.label : name;
}

/** @param {any} c @param {number} i @returns {string} */
function _autoCondRowHtml(c, i) {
  const meta = _autoFieldMeta(c.field) || { operators: [] };
  const needsValue = !(_autoCondMeta.valueless || []).includes(c.op);
  return `<div class="auto-cond-row" data-i="${i}">
    <select class="form-control auto-cond-field" aria-label="${escAttr(t('What to look at'))}">${optionsHtml(_autoCondMeta.fields.map(f => [f.name, f.label]), c.field)}</select>
    <select class="form-control auto-cond-op" aria-label="${escAttr(t('How to compare'))}">${optionsHtml((meta.operators || []).map(o => [o, _autoOpLabel(o)]), c.op)}</select>
    ${needsValue ? `<input type="text" class="form-control auto-cond-value" aria-label="${escAttr(t('Value'))}" value="${escAttr(c.value || '')}" placeholder="${escAttr(/** @type {AutoCondField} */ (meta).help || t('value'))}" maxlength="500">` : ''}
    <button type="button" class="btn btn-ghost btn-sm" data-auto-cond-rm>${escHtml(t('Remove'))}</button></div>`;
}

/** @param {HTMLElement} box @param {any[]} conds changed in place @param {() => void} redraw */
function _autoCondRows(box, conds, redraw) {
  box.innerHTML = conds.map(_autoCondRowHtml).join('');
  box.querySelectorAll('.auto-cond-row').forEach((row, i) => {
    const on = (/** @type {string} */ sel, /** @type {string} */ ev, /** @type {(el: HTMLInputElement) => void} */ run) => {
      const el = /** @type {HTMLInputElement|null} */ (row.querySelector(sel));
      el?.addEventListener(ev, () => run(el));
    };
    on('.auto-cond-field', 'change', (el) => {
      conds[i].field = el.value;
      // Keep the operator only when the new field actually supports it.
      const allowed = (_autoFieldMeta(el.value) || { operators: [] }).operators || [];
      if (!allowed.includes(conds[i].op)) conds[i].op = allowed[0] || '';
      redraw();
    });
    on('.auto-cond-op', 'change', (el) => { conds[i].op = el.value; redraw(); });
    on('.auto-cond-value', 'input', (el) => { conds[i].value = el.value; });
    on('[data-auto-cond-rm]', 'click', () => { conds.splice(i, 1); redraw(); });
  });
}
