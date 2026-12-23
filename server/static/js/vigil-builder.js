// @ts-check
// vigil-builder.js
// Owns: the builder, one path from a few tasks to something that runs: What, Order,
//   Who, When, Check. It keeps one plan (builder.plan, the shape apps/builder/serializers.py
//   names) and draws the step that is open from it. Other pages hand it a start:
//   openBuilder({plan, note}) or openBuilderFrom(kind, ids).
// HTML: templates/pages/_playbooks.html (#builder-one, #builder-drafts)
// Depends on: vigil-builder-steps.js, vigil-utils.js, vigil-steps.js, vigil-target.js,
//   vigil-baselines.js (checks and drift fields), vigil-pickers.js, vigil-sitepick.js, vigil-nav.js.
// API: /api/v1/builder/{actions,check,make,start,describe,drafts}/ , /api/v1/wave-groups/ , /api/v1/automations/

const BUILDER_API = '/api/v1/builder/';
const BUILDER_STEPS = () => [t('What'), t('Order'), t('Who'), t('When'), t('Check')];

/** @type {{plan: any, at: number, note: string, draft: string, saved: string, last: string, past: string[], typed: string, ready: boolean,
 *   cards: any[], tasks: any[], from: any, events: Record<string, string>, groups: any[], waves: number, providers: any[], drafts: any[], result: any}} */
const builder = { plan: null, at: 0, note: '', draft: '', saved: '', last: '', past: [], typed: '', ready: false,
  cards: [], tasks: [], from: null, events: {}, groups: [], waves: 0, providers: [], drafts: [], result: null };

/** @param {any} [more] @returns {any} */
function builderPlan(more) {
  const plan = { name: '', description: '', steps: [], target: 'all', target_site: null, target_tags: [], target_hosts: [], when: 'now', wave_groups: [],
    checks: [], mode: 'enforce', max_tries: 3, ...more };
  // A plan that came from elsewhere may leave parts of these two out.
  plan.schedule = { minute: '0', hour: '2', dow: '*', dom: '*', month: '*', ...more?.schedule };
  plan.event = { trigger: 'schedule', event: '', min_severity: '', match_text: '', same_host: false, ...more?.event };
  return plan;
}

/* ── In words ────────────────────────────────────────────────────────── */

/** The clock time of a plain schedule, undefined for one written by hand. @param {any} s @returns {string|undefined} */
function builderTime(s) {
  if ((s.dom || '*') !== '*' || (s.month || '*') !== '*') return undefined;
  return /^\d{1,2}$/.test(s.hour) && /^\d{1,2}$/.test(s.minute) ? `${s.hour.padStart(2, '0')}:${s.minute.padStart(2, '0')}` : undefined;
}

/** @param {any} p @returns {string} */
function builderScheduleText(p) {
  const { schedule: s } = p;
  const day = BASELINE_DAYS.find((d) => d[0] === s.dow);
  return builderTime(s) && day ? `${day[1]}, ${builderTime(s)}` : `${s.minute} ${s.hour} ${s.dom} ${s.month} ${s.dow}`;
}

/** The whole plan in a few sentences. @param {any} p @returns {string} */
function builderSentence(p) {
  const steps = p.steps.map((/** @type {any} */ s, /** @type {number} */ i) => (i && s.run !== 'worked'
    ? `${builderStepName(s)} (${BUILDER_RUNS().find((r) => r[0] === s.run)?.[1]})` : builderStepName(s))).join(' → ') || t('nothing yet');
  const machines = targetText(p, builder.from);
  const checks = p.checks.length ? ` ${p.mode === 'enforce' ? t('A machine that drifts gets it again.') : t('You get an alert when a machine drifts.')}` : '';
  const starts = p.event.trigger === 'schedule' ? builderScheduleText(p) : builder.events[p.event.event] || t('something you still have to choose');
  return {
    now: () => t('Runs once, right away: {steps}. On: {machines}.', { steps, machines }),
    waves: () => t('Rolls out one wave after the other: {steps}. On: {machines}.', { steps, machines }),
    always: () => t('Runs once on each machine, and on every new one: {steps}. On: {machines}.', { steps, machines }) + checks,
    event: () => (p.event.trigger === 'event' && p.event.same_host
      ? t('Runs on the machine it happens on: {steps}. Starts when: {starts}.', { steps, starts })
      : t('Runs by itself: {steps}. Starts when: {starts}. On: {machines}.', { steps, starts, machines })),
    later: () => t('Keeps a playbook that does this when you run it: {steps}.', { steps }),
  }[/** @type {'now'} */ (p.when)]();
}

const BUILDER_MAKES = () => ({ now: t('1 playbook, and runs it once'), waves: t('1 playbook and 1 rollout'), always: t('1 playbook and 1 baseline'),
  event: t('1 playbook and 1 automation'), later: t('1 playbook') });
const BUILDER_FINISH = () => ({ now: t('Run it now'), waves: t('Start the rollout'), always: t('Switch it on'), event: t('Switch it on'), later: t('Keep the playbook') });

/* ── Who and When ────────────────────────────────────────────────────── */

/** @param {any} p @returns {string} */
function builderWhoHtml(p) {
  return `<div class="facts-card"><h3 class="section-title">${escHtml(t('Which machines is this for?'))}</h3>${targetHtml(p, builder.from)}</div>`;
}

/** The plan's checks and drift settings as the baseline editor's fields know them. @param {any} p @returns {any} */
function builderDrift(p) {
  return { rules: p.checks, mode: p.mode, max_tries: p.max_tries, playbook: true, cron_dow: p.schedule.dow, time: builderTime(p.schedule) };
}

/** @param {any} p @returns {string} */
function builderWhenHtml(p) {
  const clock = () => (builderTime(p.schedule) === undefined || !BASELINE_DAYS.some((d) => d[0] === p.schedule.dow) ? `<p class="page-note">${escHtml(t('Its schedule is written by hand: {schedule}. You can change it afterwards, on the automation.', { schedule: builderScheduleText(p) }))}</p>` : `<div class="field-row">${builderTime(p.schedule) === undefined ? '' : stepField(t('At'), `<input class="form-control" type="time" name="time" required value="${escAttr(builderTime(p.schedule))}">`)}
    ${stepField(t('On'), `<select class="form-control" name="cron_dow">${optionsHtml(BASELINE_DAYS, p.schedule.dow)}</select>`)}</div>`);
  const alerts = p.event.event.startsWith('alert');
  const more = {
    now: () => '', later: () => '',
    waves: () => `<h3 class="section-title">${escHtml(t('Which waves?'))}</h3>
      ${builder.groups.length ? `<div class="tag-choices"><button class="tag-choice" type="button" data-builder-group="" aria-pressed="${!p.wave_groups.length}">${escHtml(t('Every wave'))}</button>
        ${builder.groups.map((g) => `<button class="tag-choice" type="button" data-builder-group="${escAttr(g.tag)}" aria-pressed="${p.wave_groups.includes(g.tag)}">${escHtml(g.tag)} · ${escHtml(tn('{n} wave', '{n} waves', g.enabled_waves))}</button>`).join('')}</div>` : ''}
      ${builder.waves ? '' : `<p class="page-note">${escHtml(t('You have no waves yet. Save this as a draft, make one in Deployments, under Waves, and carry on.'))}</p>`}
      <p class="field-help">${escHtml(t('The waves run in their order, and stop if too much fails. Several groups run side by side. Waves and their groups are in Deployments, under Waves.'))}</p>`,
    always: () => `<h3 class="section-title">${escHtml(t('Should it stay that way?'))}</h3>${baselineChecksHtml(builderDrift(p))}
      ${p.checks.length ? baselineDriftFields(builderDrift(p)) : ''}`,
    event: () => `${stepField(t('Start it when'), `<select class="form-control" name="starts">${optionsHtml([['schedule', t('It is time: on a schedule')], ...Object.entries(builder.events)],
      p.event.trigger === 'schedule' ? 'schedule' : p.event.event)}</select>`)}
      ${p.event.trigger === 'schedule' ? clock() : `${alerts ? `<div class="field-row">
          ${stepField(t('How serious at least'), `<select class="form-control" name="min_severity">${optionsHtml([['', t('Any alert')], ['warning', t('Warning')], ['critical', t('Critical')]], p.event.min_severity)}</select>`)}
          ${stepField(t('Only when it mentions (optional)'), `<input class="form-control" name="match_text" maxlength="200" value="${escAttr(p.event.match_text)}" placeholder="${escAttr(t('Such as {example}', { example: '/var' }))}" autocomplete="off">`)}</div>` : ''}
        ${choiceTiles('same_host', String(p.event.same_host), [
    { value: 'true', title: t('On the machine it happened on'), text: t('Whichever machine that is.') },
    { value: 'false', title: t('On the machines you chose'), text: targetText(p, builder.from) }])}`}
      <p class="field-help">${escHtml(t('Finer conditions can be added afterwards, on the automation itself.'))}</p>`,
  }[/** @type {'now'} */ (p.when)]();
  return `${choiceTiles('when', p.when, [
    { value: 'now', title: t('Now'), text: t('Once, on all of them.') },
    { value: 'waves', title: t('In waves'), text: t('A few machines first, then more. Stops if something breaks.') },
    { value: 'always', title: t('Always'), text: t('Every matching machine should have this, new ones too. Makes a baseline.') },
    { value: 'event', title: t('When something happens'), text: t('On a schedule, an alert or another event. Makes an automation.') },
    { value: 'later', title: t('Later'), text: t('Keep it as a playbook and run it when you want.') }])}
    ${more ? `<div class="facts-card builder-when">${more}</div>` : ''}`;
}

/** Take a field of Who, When or Check into the plan. @param {string} name @param {string} value */
function builderSet(name, value) {
  const p = builder.plan;
  if (name === 'time') {
    const [hour, minute] = value.split(':').map((n) => String(Number(n)));
    Object.assign(p.schedule, { hour, minute });
  }
  else if (name === 'cron_dow') p.schedule.dow = value;
  else if (name === 'starts') p.event = { ...p.event, trigger: value === 'schedule' ? 'schedule' : 'event', event: value === 'schedule' ? '' : value, same_host: value !== 'schedule', min_severity: '', match_text: '' };
  else if (name === 'same_host') p.event.same_host = value === 'true';
  else if (name === 'min_severity' || name === 'match_text') p.event[name] = value;
  else if (name === 'max_tries') p.max_tries = Number(value);
  else p[name] = value;
}

/* ── Check ───────────────────────────────────────────────────────────── */

/** @param {any} r what the server found, or null while it looks @returns {string} */
function builderResultHtml(r) {
  if (!r) return `<p class="field-help">${escHtml(t('Checking…'))}</p>`;
  const line = (/** @type {string} */ state, /** @type {string} */ word, /** @type {string} */ text) => `<li><span class="state-chip ${state}">${escHtml(word)}</span> ${escHtml(text)}</li>`;
  const wrong = r.problems.map((/** @type {any} */ p) => line('bad', t('Missing'), p.step === null ? p.text : `${p.step + 1}. ${builderStepName(builder.plan.steps[p.step])}: ${p.text}`));
  const good = r.problems.length ? [] : [line('ok', t('Ready'), t('Everything is filled in.'))];
  const reaches = ['later'].includes(builder.plan.when) || (builder.plan.when === 'event' && builder.plan.event.same_host) ? []
    : [line('', t('Machines'), tn('It reaches {n} machine now.', 'It reaches {n} machines now.', r.hosts))];
  const outside = r.outside_waves ? [line('warn', t('Left out'), tn('{n} machine you chose is in none of these waves.', '{n} machines you chose are in none of these waves.', r.outside_waves))] : [];
  const risky = r.risky_steps.length ? [line('warn', t('High risk'), r.risky_steps.map((/** @type {number} */ i) => builderStepName(builder.plan.steps[i])).join(', '))] : [];
  const code = r.needs_code ? [line('', t('Your code'), t('You are asked for a two-factor code.'))] : [];
  return `<ul class="plain-list">${[...wrong, ...good, ...reaches, ...outside, ...risky, ...code].join('')}</ul>`;
}

/** @param {any} p @returns {string} */
function builderCheckHtml(p) {
  return `<p class="page-note">${escHtml(builderSentence(p))}</p>
    <div class="fix-about"><div class="facts-card">
        ${stepField(t('Name'), `<input class="form-control" name="name" maxlength="120" value="${escAttr(p.name)}" autocomplete="off">`, t('Say what is true when it is done, such as “Web servers are hardened”.'))}
        ${stepField(t('What it is for (optional)'), `<input class="form-control" name="description" value="${escAttr(p.description)}" autocomplete="off">`)}
        <label class="form-group" data-site hidden><span class="form-label">${escHtml(t('Site'))}</span><select class="form-control" data-site-pick></select></label></div>
      <div class="facts-card"><h3 class="section-title">${escHtml(t('Before it starts'))}</h3><div id="builder-result">${builderResultHtml(builder.result)}</div>
        <p class="field-help">${escHtml(t('Makes {things}.', { things: BUILDER_MAKES()[/** @type {'now'} */ (p.when)] }))}</p></div></div>`;
}

/* ── The page ────────────────────────────────────────────────────────── */

/** @returns {string[]} what the path says under each step */
function builderCounts() {
  const p = builder.plan;
  const when = { now: t('Now'), waves: t('In waves'), always: t('Always'), event: t('By itself'), later: t('Later') }[/** @type {'now'} */ (p.when)];
  return [tn('{n} step', '{n} steps', p.steps.length), '', targetMissing(p) || tn('{n} machine', '{n} machines', targetHosts(p, builder.from).length), when, ''];
}

/** @returns {string} */
function builderHtml() {
  const { plan: p, at } = builder;
  const names = BUILDER_STEPS();
  const counts = builderCounts();
  const body = [builderWhatHtml, builderOrderHtml, () => builderWhoHtml(p), () => builderWhenHtml(p), () => builderCheckHtml(p)][at]();
  return `<button class="btn btn-ghost btn-sm back-link" type="button" data-builder-close>${escHtml(t('Deployments'))}</button>
    <div class="page-header"><div><div class="page-title">${escHtml(p.name || t('Build something'))}</div>
        <div class="page-sub">${escHtml(builder.note || t('From a single task to something that runs by itself. Stop whenever you have enough.'))}</div></div>
      <div class="right"><button class="btn btn-ghost btn-sm" type="button" data-builder-park>${escHtml(t('Minimise'))}</button>
        <button class="btn btn-outline btn-sm" type="button" data-builder-undo ${builder.past.length ? '' : 'disabled'}>${escHtml(t('Undo'))}</button>
        ${document.getElementById('page-wizards')?.dataset.manage === 'true' ? `<button class="btn btn-outline btn-sm" type="button" data-builder-wizard>${escHtml(t('Save as a wizard'))}</button>` : ''}
        <button class="btn btn-outline btn-sm" type="button" data-builder-save>${escHtml(t('Save as a draft'))}</button></div></div>
    <ol class="steps-path">${names.map((name, i) => `<li><button type="button" data-builder-go="${i}" ${i === at ? 'aria-current="step"' : ''}>
      <span>${escHtml(counts[i] || t('Step {n}', { n: i + 1 }))}</span>${escHtml(name)}</button></li>`).join('')}</ol>
    <div class="builder-body">${body}</div>
    <div class="confirm-actions">${at ? `<button class="btn btn-outline" type="button" data-builder-go="${at - 1}">${escHtml(t('Back'))}</button>` : ''}
      ${at < names.length - 1 ? `<button class="btn btn-accent" type="button" data-builder-go="${at + 1}">${escHtml(t('Next: {step}', { step: names[at + 1] }))}</button>`
    : `<button class="btn btn-mint" type="button" data-builder-make>${escHtml(BUILDER_FINISH()[/** @type {'now'} */ (p.when)])}</button>`}</div>`;
}

/** Draw the open step, keeping the field somebody is in. */
function builderDraw() {
  const page = document.getElementById('builder-one');
  if (!page || !builder.plan) return;
  page.innerHTML = builderHtml();
  const p = builder.plan;
  if (builder.at === 2) targetReady(page, p, builder.from, builderChanged);
  if (builder.at === 3 && p.when === 'always') baselineChecksReady(page, { get rules() { return p.checks; }, set rules(list) { p.checks = list; } }, builderChanged);
  if (builder.at === 4) {
    const field = /** @type {HTMLElement} */ (page.querySelector('[data-site]'));
    const select = /** @type {HTMLSelectElement} */ (field.querySelector('select'));
    sitePickFill(select, field, p.site_id || null).then(() => {
      const picked = () => { const id = sitePickValue(select, field); if (id !== undefined) p.site_id = id; };
      picked();
      select.onchange = () => { picked(); _builderCheck(); };
    });
  }
  _builderCheck();
}

/** The plan is different: remember the one before for Undo, and draw. */
function builderChanged() {
  _builderRemember();
  builderDraw();
}

function _builderRemember() {
  const now = JSON.stringify(builder.plan);
  if (now === builder.last) return;
  builder.past = [...builder.past.slice(-49), builder.last];
  builder.last = now;
  document.querySelector('[data-builder-undo]')?.removeAttribute('disabled');
}

let _builderAsk = 0;
/** Ask the server what is still wrong, shortly after the last change. */
function _builderCheck() {
  const mine = ++_builderAsk;
  setTimeout(async () => {
    if (mine !== _builderAsk || !builder.plan) return;
    let result;
    try {
      result = await apiJson(`${BUILDER_API}check/`, { method: 'POST', body: JSON.stringify(builder.plan) });
    } catch (e) {
      result = { problems: [{ step: null, text: e.message }], hosts: 0, outside_waves: 0, risky_steps: [], needs_code: false };
    }
    if (mine === _builderAsk) _builderShowResult(result);
  }, 400);
}

/** @param {any} result */
function _builderShowResult(result) {
  builder.result = result;
  const box = document.getElementById('builder-result');
  if (box) box.innerHTML = builderResultHtml(result);
  document.querySelectorAll('#builder-one [data-wrong]').forEach((node) => {
    const el = /** @type {HTMLElement} */ (node);
    const said = result.problems.filter((/** @type {any} */ p) => String(p.step) === el.dataset.wrong);
    el.textContent = said.map((/** @type {any} */ p) => p.text).join(' ');
    el.hidden = !said.length;
  });
}

/* ── Opening, keeping and finishing ──────────────────────────────────── */

/** @param {boolean} one whether the builder is shown instead of the tabs */
function _builderShow(one) {
  const page = document.getElementById('builder-one');
  if (!page) return;
  page.hidden = !one;
  /** @type {HTMLElement} */ (document.getElementById('deploy-all')).hidden = one;
  if (!one) page.innerHTML = '';
}

async function _builderLoad() {
  const list = (/** @type {any} */ x) => (Array.isArray(x) ? x : x.results || []);
  const none = (/** @type {any} */ value) => () => value; // state-ok: an extra; the builder works without it
  const [cards, own, shared, from, autos, groups, providers, drafts] = await Promise.all([
    apiJson(`${BUILDER_API}actions/`), apiJson('/api/v1/tasks/definitions/'), apiJson('/api/v1/tasks/definitions/?scope=community').catch(none([])),
    loadTargets(), apiJson('/api/v1/automations/').catch(none({})), apiJson('/api/v1/wave-groups/').catch(none({})),
    apiJson(`${BUILDER_API}describe/`).catch(none([])), apiJson(`${BUILDER_API}drafts/`).catch(none([]))]);
  const mine = list(own).filter((/** @type {any} */ d) => !d.archived_at);
  const known = new Set(mine.map((/** @type {any} */ d) => d.id));
  Object.assign(builder, { cards, from, providers, drafts, events: autos.events || {}, groups: groups.groups || [], waves: (groups.groups || []).length + (groups.ungrouped_waves || 0), ready: true,
    tasks: [...mine, ...list(shared).filter((/** @type {any} */ d) => !known.has(d.id))] });
}

/** Open the builder. @param {{plan?: any, note?: string, draft?: string, at?: number}} [start] */
async function openBuilder(start = {}) {
  const page = document.getElementById('builder-one');
  if (!page) return;
  if (!await pageFree('builder') || !await _builderMayLeave()) return;
  builder.plan = null;
  navigateTo('playbooks');
  _baselineShow(false);
  _builderShow(true);
  page.innerHTML = loadingHtml(t('Loading…'));
  try {
    await _builderLoad();
  } catch (e) {
    showLoadFailure(page, t('the builder'), e, () => openBuilder(start));
    return;
  }
  _builderTake(start);
}

/** @param {{plan?: any, note?: string, draft?: string, at?: number}} start */
function _builderTake(start) {
  const plan = builderPlan(start.plan);
  plan.steps = plan.steps.map((/** @type {any} */ s) => ({ run: 'worked', ...s }));
  const text = JSON.stringify(plan);
  Object.assign(builder, { plan, note: start.note || '', draft: start.draft || '', at: start.at ?? (plan.steps.length ? 1 : 0), past: [], typed: '', result: null,
    last: text, saved: start.note && !start.draft ? '' : text });
  builderDraw();
}

/** Whether this person has a builder: it is for admins. @returns {boolean} */
function mayBuild() { return !!document.getElementById('builder-one'); }

/** A plan made from something that is there. @param {string} kind playbook, library, run, hunt, drift or fixes @param {string[]} ids */
async function openBuilderFrom(kind, ids) {
  let made;
  try {
    made = await apiJson(`${BUILDER_API}start/`, { method: 'POST', body: JSON.stringify({ kind, ids }) });
  } catch (e) { showToast(e.message, 'error'); return; }
  await openBuilder(made);
}

/** @returns {Promise<boolean>} whether what is in the builder may go */
async function _builderMayLeave() {
  const page = document.getElementById('builder-one');
  if (!page || page.hidden || !builder.plan || JSON.stringify(builder.plan) === builder.saved) return true;
  return confirmModal(t('Leave without saving? What you built here is lost.'), { confirmText: t('Leave') });
}

async function _builderClose() {
  if (!await _builderMayLeave()) return;
  builder.plan = null;
  _builderShow(false);
  loadBuilderDrafts();
}

/** Put the builder aside as it is; the dock brings it back. */
function parkBuilder() {
  pagePark('builder', builder.plan.name || t('New deployment'), {
    leave: () => { /** @type {HTMLElement} */ (document.getElementById('builder-one')).hidden = true; /** @type {HTMLElement} */ (document.getElementById('deploy-all')).hidden = false; },
    back: () => { navigateTo('playbooks'); _baselineShow(false); /** @type {HTMLElement} */ (document.getElementById('builder-one')).hidden = false; /** @type {HTMLElement} */ (document.getElementById('deploy-all')).hidden = true; },
  });
}

async function _builderSave() {
  try {
    const kept = await apiJson(`${BUILDER_API}drafts/${builder.draft ? `${builder.draft}/` : ''}`, { method: builder.draft ? 'PUT' : 'POST', body: JSON.stringify({ plan: builder.plan }) });
    builder.draft = kept.id;
    builder.saved = JSON.stringify(builder.plan);
    showToast(t('Draft saved. Only you can see it, and nothing runs.'), 'success');
  } catch (e) { showToast(e.message, 'error'); }
}

function _builderUndo() {
  const before = builder.past.pop();
  if (!before) return;
  builder.plan = JSON.parse(before);
  builder.last = before;
  builderDraw();
}

/** @param {any} button */
async function _builderMake(button) {
  const { plan, result } = builder;
  const send = (/** @type {any} */ more) => apiJson(`${BUILDER_API}make/`, { method: 'POST', body: JSON.stringify({ plan, draft_id: builder.draft || null, ...more }) });
  const finish = BUILDER_FINISH()[/** @type {'now'} */ (plan.when)];
  button.disabled = true;
  try {
    let totp = '';
    if (result?.needs_code && !result.problems.length) {
      totp = await totpPrompt(builderSentence(plan), { title: plan.name, confirmText: finish }) || '';
      if (!totp) return;
    }
    const made = await send({ totp: totp.trim() });
    builder.plan = null;
    _builderShow(false);
    showToast(t('{name} is set', { name: plan.name }), 'success');
    _builderFollow(made);
  } catch (e) {
    if (e.body?.problems) _builderShowResult({ ...(result || { hosts: 0, outside_waves: 0, risky_steps: [], needs_code: false }), problems: e.body.problems });
    showToast(e.message, 'error');
  } finally { button.disabled = false; }
}

/** Show what was just made, where it lives from now on. @param {any} made */
function _builderFollow(made) {
  const tab = { run: 'hist-panel', rollout: 'rollout-panel', baseline: 'base-panel', automation: 'auto-panel', playbook: 'bl-panel' }[/** @type {'run'} */ (made.kind)];
  if (tab === 'bl-panel') loadPlaybooks();
  /** @type {HTMLElement|null} */ (document.querySelector(`#page-playbooks .sub-tab[data-subtab="${tab}"]`))?.click();
  if (made.kind === 'baseline') showBaseline(made.id);
  loadBuilderDrafts();
}

/* ── Starting from something ─────────────────────────────────────────── */

/** @param {string} kind */
async function _builderPickStart(kind) {
  const sources = {
    library: async () => (await apiJson('/api/v1/playbooks/library/')).results.map((/** @type {any} */ x) => ({ key: x.id, name: x.name, meta: x.steps.join(' → ') })),
    playbook: async () => (await apiJson('/api/v1/playbooks/')).map((/** @type {any} */ x) => ({ key: x.id, name: x.name, meta: tn('{n} step', '{n} steps', x.steps.length) })),
    run: async () => (await apiJson('/api/v1/tasks/runs/?page=1')).results.map((/** @type {any} */ x) => ({ key: x.id, name: x.name_snapshot || t('Run'), meta: [timeAgo(x.created_at), tn('{n} machine', '{n} machines', x.host_count)].join(', ') })),
    draft: async () => builder.drafts.map((d) => ({ key: d.id, name: d.name || t('A draft without a name'), meta: timeAgo(d.updated_at) })),
  };
  const titles = { library: t('Start from an example'), playbook: t('Start from a playbook'), run: t('Start from an earlier run'), draft: t('Carry on with a draft') };
  try {
    openPicker({ type: `builder-${kind}`, title: titles[/** @type {'run'} */ (kind)], allowAdd: false, items: await sources[/** @type {'run'} */ (kind)](),
      onSelect: (item) => (kind === 'draft' ? openBuilderDraft(item.key) : openBuilderFrom(kind, [item.key])) });
  } catch (e) { showToast(e.message, 'error'); }
}

/** @param {any} button */
async function _builderDescribe(button) {
  const text = /** @type {HTMLInputElement} */ (document.getElementById('builder-say')).value.trim();
  if (!text) { showToast(t('Say what you want first.'), 'info'); return; }
  button.disabled = true;
  button.textContent = t('Drafting…');
  try {
    const made = await apiJson(`${BUILDER_API}describe/`, { method: 'POST', body: JSON.stringify({ text }) });
    const { plan } = builder;
    // Who and when may be chosen already; the draft only says what.
    _builderTake({ note: made.note, plan: { ...plan, ...made.plan, name: plan.name || made.plan.name } });
  } catch (e) {
    showToast(e.message, 'error');
    builderDraw();
  }
}

/** @param {string} id */
async function openBuilderDraft(id) {
  try {
    const draft = await apiJson(`${BUILDER_API}drafts/${id}/`);
    await openBuilder({ plan: draft.plan, draft: draft.id, note: t('Your draft. Nothing runs until you switch it on.') });
  } catch (e) { showToast(e.message, 'error'); }
}

/** @param {any[]} drafts @returns {string} */
function builderDraftsHtml(drafts) {
  if (!drafts.length) return '';
  return `<div class="page-note"><b>${escHtml(t('Your drafts'))}</b> <span class="chip-line">${drafts.map((d) => `<span class="builder-draft"><button class="name-link" type="button" data-builder-draft="${escAttr(d.id)}">${escHtml(d.name || t('A draft without a name'))}</button>
    <button class="btn btn-ghost btn-sm" type="button" data-builder-toss="${escAttr(d.id)}" aria-label="${escAttr(t('Delete the draft {name}', { name: d.name }))}">×</button></span>`).join('')}</span></div>`;
}

async function loadBuilderDrafts() {
  const box = document.getElementById('builder-drafts');
  if (!box) return;
  try { box.innerHTML = builderDraftsHtml(await apiJson(`${BUILDER_API}drafts/`)); } catch (e) { box.innerHTML = ''; /* state-ok: the tabs below work without the list of drafts */ }
}

/** @param {string} id */
async function _builderToss(id) {
  if (!await confirmModal(t('Delete this draft?'), { confirmText: t('Delete') })) return;
  try { await apiJson(`${BUILDER_API}drafts/${id}/`, { method: 'DELETE' }); loadBuilderDrafts(); } catch (e) { showToast(e.message, 'error'); }
}

/* ── Wiring ──────────────────────────────────────────────────────────── */

delegateClick('[data-builder-new]', (el) => openBuilder(el.dataset.builderNew ? { plan: { when: el.dataset.builderNew } } : {}));
delegateClick('[data-hunt-build]', () => openBuilderFrom('hunt', [String(huntResults.runId)]));
delegateClick('[data-builder-close]', _builderClose);
delegateClick('[data-builder-save]', _builderSave);
delegateClick('[data-builder-undo]', _builderUndo);
delegateClick('[data-builder-park]', parkBuilder);
delegateClick('[data-builder-make]', _builderMake);
delegateClick('[data-builder-describe]', _builderDescribe);
delegateClick('[data-builder-from]', (el) => _builderPickStart(String(el.dataset.builderFrom)));
delegateClick('[data-builder-draft]', (el) => openBuilderDraft(String(el.dataset.builderDraft)));
delegateClick('[data-builder-toss]', (el) => _builderToss(String(el.dataset.builderToss)));
delegateClick('[data-builder-go]', (el) => {
  builder.at = Number(el.dataset.builderGo);
  builderDraw();
  /** @type {HTMLElement} */ (document.querySelector('.main')).scrollTop = 0;
});
delegateClick('[data-builder-add]', (el) => {
  const key = String(el.dataset.builderAdd);
  builderAdd(key);
  if (key === 'yaml:') { builder.at = 1; builderChanged(); return; }
  _builderRemember();
  // Only the cards and the count change, so the search box keeps its place.
  /** @type {HTMLElement} */ (document.getElementById('builder-cards')).innerHTML = builderCardsHtml(builder.typed);
  /** @type {HTMLElement} */ (document.querySelector('#builder-one [data-builder-go="0"] span')).textContent = builderCounts()[0];
});
delegateClick('[data-builder-step]', (el) => {
  builderStepTool(String(el.dataset.builderStep), Number(/** @type {HTMLElement} */ (el.closest('[data-step]')).dataset.step));
  builderChanged();
});
delegateClick('[data-builder-group]', (el) => {
  const tag = String(el.dataset.builderGroup);
  const now = builder.plan.wave_groups;
  builder.plan.wave_groups = !tag ? [] : now.includes(tag) ? now.filter((/** @type {string} */ g) => g !== tag) : [...now, tag];
  builderChanged();
});

const _builderPage = document.getElementById('builder-one');
_builderPage?.addEventListener('input', (ev) => {
  const el = /** @type {any} */ (ev.target);
  if (el.id === 'builder-q') {
    builder.typed = el.value;
    /** @type {HTMLElement} */ (document.getElementById('builder-cards')).innerHTML = builderCardsHtml(el.value);
    return;
  }
  if (!builder.plan || el.id === 'builder-say') return;
  // The checks of a baseline are read by their own part (baselineChecksReady).
  if (!builderReadField(el) && el.name && !el.closest('[data-rule]')) builderSet(el.name, el.value);
  _builderCheck();
});
_builderPage?.addEventListener('change', (ev) => {
  const el = /** @type {any} */ (ev.target);
  if (!builder.plan || el.id === 'builder-q' || el.id === 'builder-say') return;
  // These decide which other fields there are.
  if (['when', 'starts', 'mode', 'target', 'same_host'].includes(el.name)) builderChanged();
  else _builderRemember();
});

const _origNavForBuilder = navigateTo;
window.navigateTo = function (pageName) {
  _origNavForBuilder(pageName);
  if (pageName !== 'playbooks') return;
  // Work that is not saved is still there when somebody comes back to the page.
  _builderShow(!!builder.plan);
  if (builder.plan) builderDraw(); else loadBuilderDrafts();
};
