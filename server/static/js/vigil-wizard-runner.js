// @ts-check
// vigil-wizard-runner.js
// Owns: running a wizard — one step at a time, only the questions the answers
//   so far call for, then a review of what would be made, then Create.
// HTML: templates/pages/_wizards.html (#wizards-runner)
// Depends on: vigil-wizard-builder.js (wbState, _wbEl, _wbRow, _wbToggleModes,
//   wizards-page helpers in vigil-wizards.js), vigil-pickers.js (openPicker), vigil-target.js,
//   vigil-builder.js (openBuilder), vigil-builder-steps.js (taskCardHtml), vigil-sitepick.js, vigil-deploy.js (highlightYaml), vigil-utils.js.
//
// SECURITY: labels, help, options and answers are typed by people and reach the
// DOM through escHtml, escAttr or textContent. The server asks every question
// again: what is checked here only saves a round trip.

/* ── Pure helpers (tested in jstests/wizard-runner.test.mjs) ──────────── */

const WR_UNITS = [[86400, 'days'], [3600, 'hours'], [60, 'minutes'], [1, 'seconds']];

/** An answer that counts as not given, as the server reads it. @param {any} v */
function wrIsEmpty(v) {
  return v === undefined || v === null || v === ''
    || (typeof v === 'object' && Object.keys(v).length === 0);
}

/** Does a show_if hold? @param {any} cond @param {Record<string, any>} answers */
function wrActive(cond, answers) {
  if (!cond) return true;
  const value = answers[cond.field];
  if ('equals' in cond) return value === cond.equals;
  if ('in' in cond) return cond.in.includes(value);
  if ('not_empty' in cond) return !!(value && !wrIsEmpty(value)) === !!cond.not_empty;
  return true;
}

/** What the form starts with: the defaults, and No for a yes-or-no question.
 *  @param {any[]} steps @returns {Record<string, any>} */
function wrInitial(steps) {
  const out = {};
  for (const step of steps) {
    for (const field of step.fields) {
      if (field.default !== undefined) out[field.id] = field.default;
      else if (field.type === 'bool') out[field.id] = false;
      // Never every machine by itself: somebody has to say so.
      else if (field.type === 'machines') out[field.id] = { target: 'tags', target_site: null, target_tags: [], target_hosts: [] };
    }
  }
  return out;
}

/** The steps and questions these answers lead to, and the answers to send:
 *  only to questions that are asked, null for one left empty.
 *  @param {any[]} steps @param {Record<string, any>} answers */
function wrPlan(steps, answers) {
  const asked = {};
  const send = {};
  const shown = [];
  for (const step of steps) {
    if (!wrActive(step.show_if, asked)) continue;
    const fields = step.fields.filter((field) => {
      if (!wrActive(field.show_if, asked)) return false;
      const value = answers[field.id];
      send[field.id] = wrIsEmpty(value) ? null : value;
      if (!wrIsEmpty(value)) asked[field.id] = value;
      return true;
    });
    if (fields.length) shown.push({ ...step, fields });
  }
  return { steps: shown, answers: send };
}

/** Seconds as a count of the largest unit that fits evenly. @param {number} s */
function wrDuration(s) {
  const [size, unit] = WR_UNITS.find(([n]) => s > 0 && s % Number(n) === 0) || WR_UNITS[2];
  return { count: s / Number(size), unit: String(unit) };
}

/** @param {number} s */
function wrDurationText(s) {
  const { count, unit } = wrDuration(s);
  switch (unit) {
    case 'days': return tn('{n} day', '{n} days', count);
    case 'hours': return tn('{n} hour', '{n} hours', count);
    case 'minutes': return tn('{n} minute', '{n} minutes', count);
    default: return tn('{n} second', '{n} seconds', count);
  }
}

/** What is plainly wrong with an answer, or ''. @param {any} field @param {any} v */
function wrProblem(field, v) {
  if (wrIsEmpty(v)) return field.required === false ? '' : t('This needs an answer.');
  if (field.type === 'text') {
    if (field.min_length && v.length < field.min_length) return tn('At least {n} character.', 'At least {n} characters.', field.min_length);
  } else if (field.type === 'number' || field.type === 'duration') {
    if (!Number.isFinite(v)) return t('This must be a number.');
    const say = (n) => (field.type === 'duration' ? wrDurationText(n) : String(n));
    if (field.min !== undefined && v < field.min) return t('At least {value}.', { value: say(field.min) });
    if (field.max !== undefined && v > field.max) return t('At most {value}.', { value: say(field.max) });
  } else if (field.type === 'machines') {
    return targetMissing(v);
  } else if (field.type === 'schedule') {
    if (WB_CRON.some((key) => !/^[0-9*,/-]+$/.test(String(v[key] ?? '*')))) return t('Each part may hold digits and * , / - only.');
  }
  return '';
}

/** The server's "answers.<id>: message" lines by question, and the rest.
 *  @param {string[]} errors */
function wrSplitErrors(errors) {
  /** @type {Record<string, string>} */
  const fields = {};
  const other = [];
  for (const line of errors) {
    const m = /^answers\.([a-z][a-z0-9_]*): ([\s\S]+)$/.exec(line);
    if (m) fields[m[1]] = m[2];
    else other.push(line);
  }
  return { fields, other };
}

/** Which plain form a schedule fits: every day, some weekday, a day of the
 *  month, or the five cron parts. @param {any} v */
function wrScheduleMode(v) {
  const s = { minute: '*', hour: '*', day: '*', month: '*', weekday: '*', ...(v || {}) };
  const plain = /^\d{1,2}$/;
  if (!plain.test(s.minute) || !plain.test(s.hour) || s.month !== '*') return 'custom';
  if (s.day === '*' && s.weekday === '*') return 'daily';
  if (s.day === '*' && /^[0-6]$/.test(s.weekday)) return 'weekly';
  if (s.weekday === '*' && plain.test(s.day)) return 'monthly';
  return 'custom';
}

function _wrWeekdays() {
  return [t('Sunday'), t('Monday'), t('Tuesday'), t('Wednesday'), t('Thursday'), t('Friday'), t('Saturday')];
}

/** @param {any} v */
function wrScheduleText(v) {
  const time = [v.hour, v.minute].map((p) => String(p).padStart(2, '0')).join(':');
  switch (wrScheduleMode(v)) {
    case 'daily': return t('Every day at {time}', { time });
    case 'weekly': return t('Every {day} at {time}', { day: _wrWeekdays()[Number(v.weekday)], time });
    case 'monthly': return t('Day {day} of every month at {time}', { day: v.day, time });
    default: return WB_CRON.map((key) => v[key] ?? '*').join(' ');
  }
}

/** One option's words. @param {any} field @param {string} option */
function wrOptionText(field, option) {
  return (field.labels && field.labels[option]) || option;
}

/** An answer as the review shows it; `names` knows what picked ids are called.
 *  @param {any} field @param {any} v @param {Record<string, string>} names */
function wrAnswerText(field, v, names) {
  if (wrIsEmpty(v)) return field.type === 'site' ? t('Every site') : t('Not answered');
  switch (field.type) {
    case 'bool': return v ? t('Yes') : t('No');
    case 'choice': return wrOptionText(field, v);
    case 'multi_choice': return v.map((o) => wrOptionText(field, o)).join(', ');
    case 'hosts': return v.map((id) => names[id] || id).join(', ');
    case 'duration': return wrDurationText(v);
    case 'schedule': return wrScheduleText(v);
    case 'machines': return targetText(v, wrState.lists.machines);
    default: return names[v] || String(v);
  }
}

/* ── State ───────────────────────────────────────────────────────────── */

/** `turn` grows whenever the runner opens or closes, so an answer that comes
 *  back late can tell it is no longer wanted.
 *  @type {{wizard: any, answers: Record<string, any>, at: number, reached: number,
 *   errors: Record<string, string>, other: string[], review: any, made: any, busy: boolean,
 *   names: Record<string, string>, lists: Record<string, any>, custom: Record<string, boolean>,
 *   units: Record<string, number>, typed: Record<string, string>, turn: number}} */
const wrState = {
  wizard: null, answers: {}, at: 0, reached: 0, errors: {}, other: [], review: null,
  made: null, busy: false, names: {}, lists: {}, custom: {}, units: {}, typed: {}, turn: 0,
};

function _wrPlan() {
  return wrPlan(wrState.wizard.steps, wrState.answers);
}

/** @param {number|string} id */
async function wizardRun(id) {
  const row = _wbRow(id);
  if (!row || !row.can_run || !_wbEl('wizards-runner')) return;
  Object.assign(wrState, {
    wizard: row, answers: JSON.parse(JSON.stringify(wrInitial(row.steps))), at: 0, reached: 0,
    errors: {}, other: [], review: null, made: null, busy: false, names: {}, lists: {},
    custom: {}, units: {}, typed: {}, turn: wrState.turn + 1,
  });
  wbState.mode = 'runner';
  _wbToggleModes();
  wrRender();
  _wbEl('wizards-run-title').focus();
  await _wrLoadLists(row, wrState.turn);
}

/** Fetches what this wizard's pickers offer. One that fails says so under its
 *  question. @param {any} wizard @param {number} turn */
async function _wrLoadLists(wizard, turn) {
  const types = new Set(wizard.steps.flatMap((s) => s.fields.map((f) => f.type)));
  const named = (rows, key = 'id') => rows.map((r) => ({ value: String(r[key]), text: r.name }));
  /** @type {Record<string, () => Promise<any>>} */
  const load = {
    site: async () => {
      const info = await sitePickLoad();
      return { rows: named(info.sites), enabled: info.enabled, global: info.global };
    },
    tag: async () => ({ rows: named(await apiJson('/api/v1/tags/'), 'name') }),
    credential: async () => ({ rows: named((await apiJson('/api/v1/stacks/git-credentials/')).results || []) }),
    policy: async () => ({ rows: named((await apiJson('/api/v1/policies/')).results || []) }),
    hosts: async () => { const from = await loadTargets(); return { ...from, rows: from.hosts.map((h) => ({ value: String(h.id), text: h.hostname })) }; },
    machines: async () => ({ ...await loadTargets(), rows: [] }),
    task: async () => ({ rows: await _wrTasks() }),
  };
  await Promise.all(Object.keys(load).filter((type) => types.has(type)).map(async (type) => {
    let list;
    try { list = await load[type](); } catch (err) {
      list = { rows: [], failed: err instanceof Error ? err.message : t('Request failed') };
    }
    if (turn !== wrState.turn) return;
    wrState.lists[type] = list;
    for (const row of list.rows) wrState.names[row.value] = row.text;
    if (type !== 'site' || list.global) return;
    // Someone who may not make things for every site starts on a site of theirs.
    for (const f of wizard.steps.flatMap((s) => s.fields)) {
      if (f.type === 'site' && list.rows.length && !wrState.answers[f.id]) wrState.answers[f.id] = list.rows[0].value;
    }
  }));
  if (turn === wrState.turn) wrRender();
}

/** The tasks to pick from: somebody's own first, then the shared ones. */
async function _wrTasks() {
  const list = (/** @type {any} */ x) => (Array.isArray(x) ? x : x.results || []);
  const [own, shared] = await Promise.all([apiJson('/api/v1/tasks/definitions/'),
    apiJson('/api/v1/tasks/definitions/?scope=community').catch(() => [])]); // state-ok: their own tasks are enough to go on
  const mine = new Set(list(own).map((/** @type {any} */ d) => d.id));
  return [...list(own), ...list(shared).filter((/** @type {any} */ d) => !mine.has(d.id))].filter((d) => !d.archived_at).map((d) => ({
    value: String(d.id), text: d.name, name: d.name, about: d.description || '', risk: d.risk_level || 'standard',
    group: d.visibility === 'community' ? t('Ready-made') : t('Your tasks') }));
}

/* ── Drawing ─────────────────────────────────────────────────────────── */

/** Redraws the runner; the control in use keeps its focus and cursor. */
function wrRender() {
  if (!wrState.wizard || !_wbEl('wizards-runner')) return;
  const active = /** @type {any} */ (document.activeElement);
  const inside = active && active.closest && active.closest('#wizards-run-body');
  const focus = inside ? active.id : '';
  // Parts without an id of their own: a tag, a task card, one of the large choices.
  const part = !inside || focus ? '' : active.dataset.targetTag !== undefined ? `[data-target-tag="${CSS.escape(active.dataset.targetTag)}"]`
    : active.dataset.a2 && active.dataset.act === 'wrTask' ? `[data-act="wrTask"][data-a2="${CSS.escape(active.dataset.a2)}"]` : active.name === 'target' ? '[name="target"]:checked' : '';
  const cursor = focus && active.type === 'text' ? active.selectionStart : null;

  const plan = _wrPlan();
  wrState.at = Math.min(wrState.at, plan.steps.length);
  _wbEl('wizards-run-title').textContent = wrState.wizard.name;
  _wbEl('wizards-run-intro').textContent = wrState.wizard.description || '';
  const bar = _wbEl('wizards-run-steps');
  bar.hidden = !!wrState.made;
  bar.innerHTML = [...plan.steps.map((s) => s.title), t('Check')].map((title, i) =>
    `<li><button type="button" data-act="wrGo" data-a1="${i}"${i === wrState.at ? ' aria-current="step"' : ''}${wrState.reached < i ? ' disabled' : ''}>`
    + `<span>${escHtml(t('Step {n}', { n: i + 1 }))}</span>${escHtml(title)}</button></li>`).join('');

  const review = wrState.at === plan.steps.length;
  const body = _wbEl('wizards-run-body');
  body.innerHTML = wrState.made ? wrMadeHtml() : review ? wrReviewHtml(plan) : wrStepHtml(plan.steps[wrState.at]);
  _wbEl('wizards-run-errors').textContent = wrState.other.join('\n');
  _wbEl('wizards-run-nav').innerHTML = wrState.made ? '' : [
    `<button type="button" class="btn btn-outline" data-act="wrBack"${wrState.at ? '' : ' disabled'}>${escHtml(t('Back'))}</button>`,
    `<span class="wr-pair">${review && _wrPlanForBuilder() ? `<button type="button" class="btn btn-outline" data-act="wrToBuilder">${escHtml(t('Open in the builder'))}</button>` : ''}`,
    (review
      ? `<button type="button" class="btn btn-mint" id="wizards-run-create" data-act="wrCreate"${wrState.review && !wrState.review.errors.length && !wrState.busy ? '' : ' disabled'}>${escHtml(t('Create'))}</button>`
      : `<button type="button" class="btn btn-mint" id="wizards-run-next" data-act="wrNext">${escHtml(t('Next'))}</button>`) + '</span>',
  ].join('');
  if (!wrState.made && !review) _wrReady(plan.steps[wrState.at], body);

  const again = focus ? _wbEl(focus) : part ? body.querySelector(part) : null;
  if (again) {
    again.focus();
    if (cursor !== null && again.setSelectionRange) again.setSelectionRange(cursor, cursor);
  }
}

/** Wires the machines control of a step. @param {any} step @param {HTMLElement} body */
function _wrReady(step, body) {
  const from = wrState.lists.machines;
  const field = step.fields.find((/** @type {any} */ f) => f.type === 'machines');
  const root = field && _wbEl(`wizards-run-f-${field.id}`);
  if (!root || !from || from.failed) return;
  const v = wrState.answers[field.id];
  targetReady(root, v, from, () => {
    const picked = /** @type {HTMLInputElement|null} */ (body.querySelector('[name=target]:checked'));
    if (picked) v.target = picked.value;
    _wrStore(field.id, v, true);
  });
}

/** @param {any} step */
function wrStepHtml(step) {
  // A site question has no answers to pick from where there are no sites.
  const sites = wrState.lists.site;
  const fields = step.fields.filter((f) => !(f.type === 'site' && sites && !sites.enabled && f.required === false));
  return `<h3 class="wr-step-title">${escHtml(step.title)}</h3>`
    + (step.help ? `<p class="logs-meta">${escHtml(step.help)}</p>` : '')
    + (fields.length ? fields.map(wrFieldHtml).join('') : `<p>${escHtml(t('Nothing to answer here.'))}</p>`);
}

/** @param {any} field */
function wrFieldHtml(field) {
  const id = `wizards-run-f-${escAttr(field.id)}`;
  const error = wrState.errors[field.id] || '';
  const optional = field.required === false ? ` <span class="wr-optional">${escHtml(t('(optional)'))}</span>` : '';
  const label = escHtml(field.label || field.id) + optional;
  const about = `${field.help ? `<div class="logs-meta" id="${id}-help">${escHtml(field.help)}</div>` : ''}`
    + `<div class="wb-error" id="${id}-error">${escHtml(error)}</div>`;
  const aria = `aria-describedby="${id}-help ${id}-error"${error ? ' aria-invalid="true"' : ''}`;
  const value = wrState.answers[field.id];
  if (field.type === 'bool') {
    return `<div class="form-group"><label class="wb-check"><input type="checkbox" id="${id}" ${aria} data-change="wrSet" data-a1="${escAttr(field.id)}" data-a2="$el"${value ? ' checked' : ''}> ${label}</label>${about}</div>`;
  }
  if (['multi_choice', 'machines', 'schedule', 'tag', 'task'].includes(field.type)) {
    return `<fieldset class="wr-group" id="${id}" tabindex="-1" ${aria}><legend>${label}</legend>${_wrGroupHtml(field, id, value)}${about}</fieldset>`;
  }
  return `<div class="form-group"><label class="form-label" for="${id}">${label}</label>${_wrControlHtml(field, id, aria, value)}${about}</div>`;
}

/** A single control: text, number, a list to choose from, or a picker button. */
function _wrControlHtml(field, id, aria, value) {
  const wire = `id="${id}" ${aria} data-a1="${escAttr(field.id)}" data-a2="$el"`;
  switch (field.type) {
    case 'text':
      // The parser drops one newline right after the tag; this is the one it drops.
      if (field.multiline) return `<textarea class="form-control mono" rows="8" spellcheck="false" ${wire} data-input="wrSet"${field.max_length ? ` maxlength="${escAttr(field.max_length)}"` : ''}>\n${escHtml(value ?? '')}</textarea>`;
      return `<input type="text" class="form-control" ${wire} data-input="wrSet" value="${escAttr(value ?? '')}"${field.max_length ? ` maxlength="${escAttr(field.max_length)}"` : ''} autocomplete="off">`;
    case 'number':
      return `<input type="number" step="any" class="form-control wr-short" ${wire} data-input="wrSet" value="${escAttr(value ?? '')}"${field.min !== undefined ? ` min="${escAttr(field.min)}"` : ''}${field.max !== undefined ? ` max="${escAttr(field.max)}"` : ''}>`;
    case 'duration': {
      const size = wrState.units[field.id] || Number((WR_UNITS.find(([, u]) => u === wrDuration(value || 0).unit) || WR_UNITS[2])[0]);
      const names = { 86400: t('days'), 3600: t('hours'), 60: t('minutes'), 1: t('seconds') };
      return `<div class="wr-pair"><input type="number" min="0" step="any" class="form-control wr-short" ${wire} data-input="wrSet" value="${escAttr(wrIsEmpty(value) ? '' : value / size)}">`
        + `<select class="form-control wr-short" id="${id}-unit" aria-label="${escAttr(t('Unit'))}" data-change="wrUnit" data-a1="${escAttr(field.id)}" data-a2="$el">`
        + WR_UNITS.map(([n]) => `<option value="${n}"${n === size ? ' selected' : ''}>${escHtml(names[Number(n)])}</option>`).join('') + '</select></div>';
    }
    case 'choice': {
      const blank = field.default !== undefined && field.required !== false ? [] : [['', field.required === false ? t('None') : t('Choose…')]];
      return `<select class="form-control" ${wire} data-change="wrSet">${optionsHtml([...blank, ...field.options.map((o) => [o, wrOptionText(field, o)])], value ?? '')}</select>`;
    }
    default: {
      // A machine, site or anything else there can be a thousand of: a list with a search.
      const list = wrState.lists[field.type];
      if (field.type !== 'host') {
        const said = _wrListProblem(list);
        if (said && !(field.type === 'site' && list && !list.failed)) return said;
      }
      const count = (value || []).length;
      const words = field.type === 'hosts' ? (count ? tn('{n} machine chosen', '{n} machines chosen', count) : t('Choose machines'))
        : wrIsEmpty(value) ? (field.type === 'site' && list.global ? t('Every site') : t('Choose…')) : wrState.names[value] || value;
      return `<div class="wr-pair"><button type="button" class="form-control pick-control" id="${id}" ${aria} data-act="wrPick" data-a1="${escAttr(field.id)}">${escHtml(words)}</button>`
        + (wrIsEmpty(value) || (field.type === 'site' && !list.global) ? '' : `<button type="button" class="btn btn-outline btn-sm" data-act="wrClear" data-a1="${escAttr(field.id)}">${escHtml(t('Clear'))}</button>`) + '</div>';
    }
  }
}

/** What there is to say instead of a list, or '' when there is one. @param {any} list @returns {string} */
function _wrListProblem(list) {
  if (!list) return loadingHtml();
  if (list.failed) return `<div class="logs-meta">${escHtml(t('This list could not be loaded: {why}', { why: list.failed }))}</div>`;
  return list.rows.length ? '' : `<div class="logs-meta">${escHtml(t('There is nothing to choose from yet.'))}</div>`;
}

/** Controls made of several parts: tick lists and the schedule. */
function _wrGroupHtml(field, id, value) {
  if (field.type === 'schedule') return _wrScheduleHtml(field, id, value);
  const list = wrState.lists[field.type];
  if (field.type === 'machines') {
    return list && !list.failed ? targetHtml(value, list) : _wrListProblem(list);
  }
  if (field.type === 'multi_choice') {
    const chosen = new Set(value || []);
    return `<div class="wr-ticks">${field.options.map((o, i) =>
      `<label class="wb-check"><input type="checkbox" id="${id}-${i}" value="${escAttr(o)}" data-change="wrTick" data-a1="${escAttr(field.id)}" data-a2="$el"${chosen.has(o) ? ' checked' : ''}> <span>${escHtml(wrOptionText(field, o))}</span></label>`).join('')}</div>`;
  }
  const said = _wrListProblem(list);
  if (said) return said;
  if (field.type === 'tag') {
    return `<div class="tag-choices">${list.rows.map((r) => `<button class="tag-choice" type="button" data-target-tag="${escAttr(r.value)}" data-act="wrTag" data-a1="${escAttr(field.id)}" data-a2="${escAttr(r.value)}"
      aria-pressed="${r.value === value}">${escHtml(r.text)}</button>`).join('')}</div>`;
  }
  return `<input type="search" class="form-control" id="${id}-search" value="${escAttr(wrState.typed[field.id] || '')}" placeholder="${escAttr(t('Search tasks, such as “restart”'))}" aria-label="${escAttr(t('Search tasks'))}" data-input="wrSearch" data-a1="${escAttr(field.id)}" data-a2="$el" autocomplete="off">
    <div class="wr-tasks" id="${id}-cards">${wrTasksHtml(field.id)}</div>`;
}

/** How many task cards are drawn. The rest is reached by typing. */
const WR_TASKS_SHOWN = 12;

/** The task cards that match the search, the picked one first. @param {string} id @returns {string} */
function wrTasksHtml(id) {
  const words = (wrState.typed[id] || '').toLowerCase().split(/\s+/).filter(Boolean);
  const now = wrState.answers[id];
  const found = wrState.lists.task.rows.filter((/** @type {any} */ r) => r.value === now
    || words.every((word) => `${r.name} ${r.about} ${r.group}`.toLowerCase().includes(word)))
    .sort((/** @type {any} */ a, /** @type {any} */ b) => Number(b.value === now) - Number(a.value === now));
  if (!found.length) return `<p class="field-help">${escHtml(t('No task matches.'))}</p>`;
  return `<div class="builder-cards">${found.slice(0, WR_TASKS_SHOWN).map((/** @type {any} */ r) => taskCardHtml({ ...r, text: r.about },
    `data-act="wrTask" data-a1="${escAttr(id)}" data-a2="${escAttr(r.value)}" aria-pressed="${r.value === now}"`, r.value === now ? t('Chosen') : '')).join('')}</div>
    ${found.length > WR_TASKS_SHOWN ? `<p class="field-help">${escHtml(t('{n} more. Type to find them.', { n: found.length - WR_TASKS_SHOWN }))}</p>` : ''}`;
}

function _wrScheduleHtml(field, id, value) {
  const v = { minute: '0', hour: '3', day: '*', month: '*', weekday: '*', ...(value || {}) };
  const mode = wrState.custom[field.id] ? 'custom' : wrScheduleMode(v);
  const modes = { daily: t('Every day'), weekly: t('Every week'), monthly: t('Every month'), custom: t('Something else (cron)') };
  const part = (key, name, html) => `<label class="wr-part"><span class="logs-meta">${escHtml(name)}</span>${html(`id="${id}-${key}" data-change="wrSchedule" data-a1="${escAttr(field.id)}" data-a2="${key}" data-a3="$el"`)}</label>`;
  const select = (pairs, now) => (attrs) => `<select class="form-control" ${attrs}>${pairs.map(([k, text]) => `<option value="${escAttr(k)}"${String(k) === String(now) ? ' selected' : ''}>${escHtml(text)}</option>`).join('')}</select>`;
  const parts = [part('mode', t('Repeat'), select(Object.entries(modes), mode))];
  if (mode === 'weekly') parts.push(part('weekday', t('On'), select(_wrWeekdays().map((d, i) => [i, d]), v.weekday)));
  if (mode === 'monthly') parts.push(part('day', t('On day'), select(Array.from({ length: 31 }, (_, i) => [i + 1, String(i + 1)]), v.day)));
  if (mode === 'custom') {
    const names = { minute: t('Minute'), hour: t('Hour'), day: t('Day'), month: t('Month'), weekday: t('Weekday') };
    for (const key of WB_CRON) parts.push(part(key, names[key], (attrs) => `<input type="text" class="form-control mono" ${attrs} value="${escAttr(v[key])}">`));
  } else {
    const time = [v.hour, v.minute].map((p) => String(p).padStart(2, '0')).join(':');
    parts.push(part('time', t('At'), (attrs) => `<input type="time" class="form-control" ${attrs} value="${escAttr(time)}">`));
  }
  return `<div class="wr-schedule">${parts.join('')}</div><div class="logs-meta">${escHtml(t('In the Vigil server’s time zone.'))}</div>`;
}

/** The last step: every answer, then what they make. @param {any} plan */
function wrReviewHtml(plan) {
  const rows = plan.steps.map((step, i) => `<section class="wr-recap"><div class="wr-recap-head"><h4>${escHtml(step.title)}</h4>`
    + `<button type="button" class="btn btn-outline btn-xs" data-act="wrGo" data-a1="${i}">${escHtml(t('Change'))}</button></div><dl>`
    + step.fields.map((f) => `<dt>${escHtml(f.label || f.id)}</dt><dd>${escHtml(wrAnswerText(f, wrState.answers[f.id], wrState.names))}</dd>`).join('')
    + '</dl></section>').join('');
  const result = wrState.review;
  let verdict = `<p class="logs-meta">${escHtml(t('Checking…'))}</p>`;
  if (result) {
    const good = result.errors.length === 0;
    const plan = wrState.wizard.target === 'plan' && result.object;
    const reaches = plan && result.hosts !== null && plan.when !== 'later' && !(plan.when === 'event' && plan.event && plan.event.same_host);
    verdict = `<div class="wr-verdict ${good ? 'is-good' : 'is-bad'}" role="status">${escHtml(good
      ? t('Everything is filled in. Makes {things}.', { things: wizardMakes(plan ? { target: 'plan', template: `when: ${plan.when}` } : wrState.wizard) })
      : result.errors.join('\n'))}</div>`
      + (good && reaches ? `<p class="logs-meta">${escHtml(tn('It reaches {n} machine now.', 'It reaches {n} machines now.', result.hosts))}</p>` : '')
      + (good && result.needs_code ? `<p class="logs-meta">${escHtml(t('It has high-risk steps, so you are asked for a two-factor code.'))}</p>` : '')
      + (result.yaml ? `<details class="wr-yaml"><summary>${escHtml(t('Show exactly what is created'))}</summary><pre class="wb-try-object">${highlightYaml(result.yaml)}</pre></details>` : '');
  }
  return `<h3 class="wr-step-title">${escHtml(t('Check'))}</h3>${rows}${verdict}`;
}

function wrMadeHtml() {
  const name = wrState.made.created.name || wrState.wizard.name;
  return `<div class="wr-made"><div class="wr-verdict is-good" role="status">${escHtml(t('Created: {name}', { name }))}</div>`
    + (wrState.wizard.target === 'task' ? `<p>${escHtml(t('It is in your task library. Nothing runs until you deploy it.'))}</p>` : '')
    + `<div class="wr-nav"><button type="button" class="btn btn-mint" id="wizards-run-open" data-act="wrOpenMade">${escHtml(t('Open it'))}</button>`
    + (wrState.wizard.target === 'task' ? `<button type="button" class="btn btn-outline" data-def-deploy="${escAttr(wrState.made.run.created_id)}">${escHtml(t('Deploy it'))}</button>` : '')
    + `<button type="button" class="btn btn-outline" data-act="wizardRun" data-a1="${escAttr(wrState.wizard.id)}">${escHtml(t('Run again'))}</button></div></div>`;
}

/* ── Answering ───────────────────────────────────────────────────────── */

/** @param {string} id @returns {any} */
function _wrField(id) {
  return wrState.wizard.steps.flatMap((s) => s.fields).find((f) => f.id === id);
}

/** Stores an answer. The page is redrawn only when the questions change, so
 *  typing is never interrupted. @param {string} id @param {any} value @param {boolean=} redraw */
function _wrStore(id, value, redraw) {
  const shape = () => JSON.stringify(_wrPlan().steps.map((s) => [s.id, s.fields.map((f) => f.id)]));
  const before = shape();
  wrState.answers[id] = value;
  wrState.review = null;
  wrState.other = [];
  // A later step may hold other questions now, so it is walked through again.
  if (before !== shape()) wrState.reached = Math.min(wrState.reached, wrState.at);
  delete wrState.errors[id];
  if (redraw || before !== shape()) { wrRender(); return; }
  const error = _wbEl(`wizards-run-f-${id}-error`);
  if (error) error.textContent = '';
}

/** @param {string} id @param {any} el */
function wrSet(id, el) {
  const field = _wrField(id);
  if (!field) return;
  if (field.type === 'bool') _wrStore(id, el.checked);
  else if (field.type === 'number' || field.type === 'duration') {
    const size = field.type === 'duration' ? Number(_wbEl(`wizards-run-f-${id}-unit`).value) : 1;
    const n = el.value === '' ? null : Number(el.value) * size;
    if (field.type === 'duration') wrState.units[id] = size;
    _wrStore(id, n !== null && field.type === 'duration' ? Math.round(n) : n);
  } else _wrStore(id, el.value);
}

/** The same number, in the other unit. @param {string} id */
function wrUnit(id) {
  wrSet(id, _wbEl(`wizards-run-f-${id}`));
}

/** @param {string} id @param {any} el */
function wrTick(id, el) {
  const now = (wrState.answers[id] || []).filter((v) => v !== el.value);
  _wrStore(id, el.checked ? [...now, el.value] : now);
}

/** Finds task cards while somebody types; only the cards are drawn again. @param {string} id @param {any} el */
function wrSearch(id, el) {
  wrState.typed[id] = el.value;
  _wbEl(`wizards-run-f-${id}-cards`).innerHTML = wrTasksHtml(id);
}

/** @param {string} id @param {string} value */
function wrTask(id, value) {
  _wrStore(id, value, true);
}

/** One tag, or none when the same one is clicked again. @param {string} id @param {string} value */
function wrTag(id, value) {
  _wrStore(id, wrState.answers[id] === value ? null : value, true);
}

/** @param {string} id @param {string} key @param {any} el */
function wrSchedule(id, key, el) {
  const v = { minute: '0', hour: '3', day: '*', month: '*', weekday: '*', ...(wrState.answers[id] || {}) };
  if (key === 'mode') {
    wrState.custom[id] = el.value === 'custom';
    if (el.value !== 'custom') {
      const plain = (p, or) => (/^\d{1,2}$/.test(p) ? p : or);
      Object.assign(v, { minute: plain(v.minute, '0'), hour: plain(v.hour, '3'), month: '*',
        day: el.value === 'monthly' ? plain(v.day, '1') : '*',
        weekday: el.value === 'weekly' ? (/^[0-6]$/.test(v.weekday) ? v.weekday : '1') : '*' });
    }
  } else if (key === 'time') {
    if (!el.value) return;
    const [hour, minute] = el.value.split(':');
    Object.assign(v, { hour: String(Number(hour)), minute: String(Number(minute)) });
  } else v[key] = el.value.trim() || '*';
  _wrStore(id, v, key === 'mode');
}

/** @param {string} id */
function wrPick(id) {
  const field = _wrField(id);
  const list = wrState.lists[field.type];
  if (field.type === 'hosts') {
    chooseMachines(list, wrState.answers[id] || [], (ids) => _wrStore(id, ids, true));
    return;
  }
  openPicker({
    type: field.type === 'host' ? 'machine' : field.type, title: field.label || field.id, allowAdd: false,
    ...(field.type === 'host' ? {} : { items: list.rows.map((/** @type {any} */ r) => ({ key: r.value, name: r.text, meta: '' })) }),
    onSelect: (item) => {
      wrState.names[item.key] = item.name;
      _wrStore(id, String(item.key), true);
    },
  });
}

/** @param {string} id */
function wrClear(id) {
  _wrStore(id, null, true);
  _wrFocus(id);
}

/* ── Moving, reviewing, creating ─────────────────────────────────────── */

/** @param {string} id */
function _wrFocus(id) {
  const el = _wbEl(`wizards-run-f-${id}`);
  if (el) el.focus();
}

function _wrFocusStep() {
  const el = /** @type {HTMLElement|null} */ (document.querySelector('#wizards-run-body input, #wizards-run-body select, #wizards-run-body button'));
  if (el) el.focus();
}

/** Any step already reached. @param {number|string} index */
function wrGo(index) {
  const to = Number(index);
  if (wrState.busy || to > wrState.reached) return;
  wrState.at = to;
  wrRender();
  if (to === _wrPlan().steps.length) wrReview();
  else _wrFocusStep();
}

function wrBack() {
  wrGo(Math.max(0, wrState.at - 1));
}

function wrNext() {
  const step = _wrPlan().steps[wrState.at];
  if (!step) return;
  const problems = step.fields.map((f) => [f.id, wrProblem(f, wrState.answers[f.id])]).filter(([, why]) => why);
  for (const f of step.fields) delete wrState.errors[f.id];
  if (problems.length) {
    Object.assign(wrState.errors, Object.fromEntries(problems));
    wrRender();
    _wrFocus(problems[0][0]);
    return;
  }
  wrState.reached = Math.max(wrState.reached, wrState.at + 1);
  wrGo(wrState.at + 1);
}

/** Shows a refusal: each message at the question it names, on the first step
 *  that has one; what names no question goes above the buttons. @param {any} err */
function _wrRefused(err) {
  const body = (err && err.body) || {};
  const lines = Array.isArray(body.errors) ? body.errors : [err instanceof Error ? err.message : t('Request failed')];
  const { fields, other } = wrSplitErrors(lines);
  const at = _wrPlan().steps.findIndex((s) => s.fields.some((f) => fields[f.id]));
  wrState.errors = at < 0 ? {} : fields;
  wrState.other = at < 0 ? lines : other;
  if (at >= 0) wrState.at = at;
  wrRender();
  if (at >= 0) {
    const first = _wrPlan().steps[at].fields.find((f) => fields[f.id]);
    if (first) _wrFocus(first.id);
  }
}

/** Asks the server what these answers make. Nothing is saved. */
async function wrReview() {
  const { turn, wizard } = wrState;
  const { answers } = _wrPlan();
  wrState.review = null;
  wrState.other = [];
  wrRender();
  try {
    const result = await apiJson(`/api/v1/wizards/${wizard.id}/preview/`, { method: 'POST', body: JSON.stringify({ answers }) });
    if (turn !== wrState.turn || wrState.at !== _wrPlan().steps.length) return;
    wrState.review = result;
    wrRender();
  } catch (err) {
    if (turn === wrState.turn) _wrRefused(err);
  }
}

/** Creates the object. One that lets high-risk steps run unattended takes a
 *  code, as in its own editor. A code works once, so every try asks anew. */
async function wrCreate() {
  if (wrState.busy || !wrState.review || wrState.review.errors.length) return;
  const { turn, wizard } = wrState;
  const { answers } = _wrPlan();
  wrState.busy = true;
  wrState.other = [];
  wrRender();
  try {
    let ask = !!wrState.review.needs_code;
    while (turn === wrState.turn) {
      const totp = ask ? await totpPrompt(t('{name} has high-risk steps. They run without asking again.', { name: wizard.name })) : '';
      if (ask && !totp) break;
      try {
        const made = await apiJson(`/api/v1/wizards/${wizard.id}/create/`, {
          method: 'POST', body: JSON.stringify(totp ? { answers, totp } : { answers }) });
        if (turn === wrState.turn) wrState.made = made;
        else showToast(t('Created: {name}', { name: made.created.name || wizard.name }), 'success');
        break;
      } catch (err) {
        if (!(/** @type {any} */ (err).body || {}).needs_totp) throw err;
        if (ask) showToast(/** @type {Error} */ (err).message, 'error');
        ask = true;
      }
    }
  } catch (err) {
    if (turn === wrState.turn) { wrState.busy = false; _wrRefused(err); return; }
  }
  if (turn !== wrState.turn) return;
  wrState.busy = false;
  wrRender();
  const open = _wbEl('wizards-run-open');
  if (open) open.focus();
}

/** What the answers made, as a plan the builder can take on. Null when it is none
 *  or this person has no builder. */
function _wrPlanForBuilder() {
  const { wizard, review } = wrState;
  if (!review || !review.object || !mayBuild()) return null;
  if (wizard.target === 'plan') return review.object;
  if (wizard.target !== 'task') return null;
  return { name: review.object.name || '', description: review.object.description || '', steps: [{ kind: 'yaml', yaml: review.yaml, risk: review.object.risk }] };
}

/** Goes on in the builder, where everything can still be changed. */
async function wrToBuilder() {
  const plan = _wrPlanForBuilder();
  if (!plan) return;
  const note = t('Filled in by the wizard “{name}”. Nothing is made yet.', { name: wrState.wizard.name });
  // A whole plan is ready to check; a task still needs its machines.
  await openBuilder({ plan, note, at: wrState.wizard.target === 'plan' ? 4 : 2 });
  if (builder.note === note) _wbClose();
}

/** Opens what was made in its own editor. */
async function wrOpenMade() {
  const { run, created } = wrState.made;
  _wbClose();
  if (wrState.wizard.target === 'plan') {
    navigateTo('playbooks');
    _builderFollow(created);
    return;
  }
  if (run.created_type === 'task_definition') openVigilItem('task', run.created_id);
  else if (run.created_type === 'automation') openVigilItem('automation', run.created_id);
  else {
    navigateTo('policies');
    await fetchPolicies();
    openPolicyEditor(run.created_type === 'app_rule' ? created.policy : run.created_id);
  }
}
