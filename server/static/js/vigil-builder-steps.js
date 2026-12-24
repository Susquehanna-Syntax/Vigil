// @ts-check
// vigil-builder-steps.js
// Owns: the first two steps of the builder: What (pick tasks, or start from something
//   that is there) and Order (the steps with their fields). Both only change
//   builder.plan; the page around them is vigil-builder.js.
// Depends on: vigil-utils.js, vigil-tasks.js (riskBadgeHtml), vigil-steps.js (stepField, optionsHtml).

/** How many task cards are drawn. The rest is reached by typing. */
const BUILDER_CARDS_SHOWN = 24;
const BUILDER_RUNS = () => [['worked', t('if the step before worked')], ['always', t('even if the step before failed')],
  ['failed', t('only if the step before failed')], ['changed', t('only if the step before changed something')]];

/** @param {any} step @returns {any} the action or saved task a step is made from */
function builderSource(step) {
  return step.kind === 'action' ? builder.cards.find((c) => c.action === step.action)
    : step.kind === 'task' ? builder.tasks.find((d) => d.id === step.definition_id) : undefined;
}

/** @param {any} step @returns {string} */
function builderStepName(step) {
  const source = builderSource(step);
  const written = /^name:\s*["']?(.+?)["']?\s*$/m.exec(step.yaml || '');
  return source?.label || source?.name || step.name || (written ? written[1] : t('A task written as YAML'));
}

/** @param {any} step @returns {string} low, standard or high */
function builderStepRisk(step) {
  const source = builderSource(step);
  return source?.risk || source?.risk_level || step.risk || 'standard';
}

/** What a step still needs in its form. @param {any} step @returns {any[]} */
function builderStepFields(step) {
  const source = builderSource(step);
  if (step.kind === 'action') return source ? source.form : [];
  return (source?.parsed_spec?.inputs || []).map((/** @type {any} */ i) => ({
    name: i.id, label: i.label || i.id, required: !!i.required && !i.default, hint: i.description || '', example: String(i.default ?? ''),
    kind: i.type === 'select' ? 'choice' : i.type === 'boolean' ? 'yesno' : i.type === 'textarea' ? 'long' : 'text',
    choices: (i.choices || []).map((/** @type {any} */ c) => (typeof c === 'object' ? c.value : c)),
  }));
}

/* ── What ────────────────────────────────────────────────────────────── */

/** The task cards that match what is typed: ready actions, then saved tasks.
 *  @param {string} typed @returns {{key: string, name: string, text: string, risk: string, group: string}[]} */
function builderFound(typed) {
  const words = typed.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const all = [
    ...builder.tasks.map((d) => ({ key: `task:${d.id}`, name: d.name, text: d.description || '', risk: d.risk_level, group: d.visibility === 'community' ? t('Ready-made') : t('Your tasks') })),
    ...builder.cards.map((c) => ({ key: `action:${c.action}`, name: c.label, text: c.form.map((/** @type {any} */ f) => f.label).join(', '), risk: c.risk, group: c.group })),
  ];
  return all.filter((c) => { const text = `${c.name} ${c.text} ${c.group}`.toLowerCase(); return words.every((w) => text.includes(w)); });
}

/** A task to pick, in the look of the Tasks page. @param {{name: string, text: string, risk: string, group: string}} c
 *  @param {string} attrs what a click on it means @param {string} said a word on it once it is picked @returns {string} */
function taskCardHtml(c, attrs, said) {
  return `<button class="def-card builder-card" type="button" ${attrs}>
    <span class="def-card-body"><span class="def-card-title">${escHtml(c.name)}</span>
      <span class="def-card-desc">${escHtml(c.text)}</span>
      <span class="def-card-meta">${riskBadgeHtml(c.risk)}<span class="chip chip-muted">${escHtml(c.group)}</span>
        ${said ? `<span class="state-chip ok">${escHtml(said)}</span>` : ''}</span></span></button>`;
}

/** @param {string} typed @returns {string} */
function builderCardsHtml(typed) {
  const found = builderFound(typed);
  if (!found.length) return `<p class="field-help">${escHtml(t('No task matches. You can write one yourself below.'))}</p>`;
  const used = (/** @type {string} */ key) => builder.plan.steps.filter((/** @type {any} */ s) => `${s.kind}:${s.definition_id || s.action}` === key).length;
  const card = (/** @type {any} */ c) => taskCardHtml(c, `data-builder-add="${escAttr(c.key)}"`, used(c.key) ? tn('{n} added', '{n} added', used(c.key)) : '');
  return `<div class="builder-cards">${found.slice(0, BUILDER_CARDS_SHOWN).map(card).join('')}</div>
    ${found.length > BUILDER_CARDS_SHOWN ? `<p class="field-help">${escHtml(t('{n} more. Type to find them.', { n: found.length - BUILDER_CARDS_SHOWN }))}</p>` : ''}`;
}

/** @returns {string} */
function builderWhatHtml() {
  const start = (/** @type {string} */ kind, /** @type {string} */ name) => `<button class="btn btn-outline btn-sm" type="button" data-builder-from="${kind}">${escHtml(name)}</button>`;
  return `<div class="facts-card"><h3 class="section-title">${escHtml(t('Start from something'))}</h3>
      ${builder.providers.length ? `<div class="field-row builder-say"><input class="form-control" id="builder-say" maxlength="2000" aria-label="${escAttr(t('Describe what you want'))}"
          placeholder="${escAttr(t('Such as: keep root sign-in off on all web servers'))}">
        <button class="btn btn-accent" type="button" data-builder-describe>${escHtml(t('Draft it'))}</button></div>
        <p class="field-help">${escHtml(t('Your words go to {name}, the AI provider set up in Vigil. You check every step before anything runs.', { name: builder.providers[0].name }))}</p>` : ''}
      <div class="chip-line">${start('library', t('An example'))}${start('playbook', t('One of your playbooks'))}${start('run', t('An earlier run'))}${builder.drafts.length ? start('draft', t('A draft of yours')) : ''}</div></div>
    <div class="view-head"><h3 class="section-title">${escHtml(t('Or pick what should happen'))}</h3>
      <input type="search" class="form-control" id="builder-q" value="${escAttr(builder.typed)}" placeholder="${escAttr(t('Search tasks, such as “restart”'))}" aria-label="${escAttr(t('Search tasks'))}" autocomplete="off"></div>
    <div id="builder-cards">${builderCardsHtml(builder.typed)}</div>
    <p class="page-end"><button class="btn btn-ghost btn-sm" type="button" data-builder-add="yaml:">${escHtml(t('Write a task as YAML'))}</button></p>`;
}

/** @param {string} key "task:<id>", "action:<name>" or "yaml:" */
function builderAdd(key) {
  const [kind, id] = [key.slice(0, key.indexOf(':')), key.slice(key.indexOf(':') + 1)];
  const step = kind === 'task' ? { kind, definition_id: id, inputs: {} } : kind === 'action' ? { kind, action: id, params: {} }
    : { kind: 'yaml', yaml: 'name: My task\nrisk: standard\nactions:\n  - id: run\n    type: run_command\n    params:\n      command: "uptime"\n' };
  builder.plan.steps.push({ ...step, run: 'worked' });
}

/* ── Order ───────────────────────────────────────────────────────────── */

/** @param {any} field @param {any} value @returns {string} */
function builderFieldHtml(field, value) {
  const now = value === undefined || value === null ? '' : String(value);
  const attrs = `class="form-control" data-field="${escAttr(field.name)}"`;
  const pick = (/** @type {any[][]} */ pairs) => `<select ${attrs}>${optionsHtml([['', field.required ? t('Choose one') : t('Leave as it is')], ...pairs], now)}</select>`;
  const example = field.example ? t('Such as {example}', { example: field.example.split('\n')[0] }) : '';
  // A name picked before may be gone since; it stays, so that the check can say so.
  const names = field.kind === 'name' ? [...new Set([...field.choices, now])].filter(Boolean) : [];
  const control = names.length ? pick(names.map((name) => [name, name])) : field.kind === 'choice' ? pick(field.choices.map((/** @type {string} */ c) => [c, c.replaceAll('_', ' ')]))
    : field.kind === 'yesno' ? pick([['true', t('Yes')], ['false', t('No')]])
      // The parser drops one newline right after the tag; this is the one it drops.
      : field.kind === 'long' ? `<textarea ${attrs} rows="5" spellcheck="false" placeholder="${escAttr(example)}">\n${escHtml(now)}</textarea>`
        : `<input ${attrs} ${field.kind === 'number' ? 'inputmode="numeric"' : ''} value="${escAttr(now)}" placeholder="${escAttr(example)}" autocomplete="off" spellcheck="false">`;
  return stepField(field.required ? field.label : t('{field} (optional)', { field: field.label }), control, field.hint);
}

/** @param {any} step @param {number} i @returns {string} */
function builderStepHtml(step, i) {
  const fields = builderStepFields(step);
  const values = (step.kind === 'action' ? step.params : step.inputs) || {};
  const [needed, extra] = [fields.filter((f) => f.required || values[f.name]), fields.filter((f) => !f.required && !values[f.name])];
  const row = (/** @type {any[]} */ list) => `<div class="field-row">${list.map((f) => builderFieldHtml(f, values[f.name])).join('')}</div>`;
  const tool = (/** @type {string} */ what, /** @type {string} */ sign, /** @type {string} */ name, off = false) =>
    `<button class="btn btn-ghost btn-sm" type="button" data-builder-step="${what}" aria-label="${escAttr(`${name}: ${builderStepName(step)}`)}" title="${escAttr(name)}" ${off ? 'disabled' : ''}>${sign}</button>`;
  return `<li class="facts-card builder-step" data-step="${i}">
    <div class="view-head"><b>${i + 1}. ${escHtml(builderStepName(step))} ${builderStepRisk(step) === 'high' ? riskBadgeHtml('high') : ''}</b>
      <span>${tool('up', '↑', t('Move up'), !i)}${tool('down', '↓', t('Move down'), i === builder.plan.steps.length - 1)}${tool('copy', escHtml(t('Copy')), t('Copy'))}${tool('remove', escHtml(t('Remove')), t('Remove'))}</span></div>
    ${i ? stepField(t('Run it'), `<select class="form-control" data-run>${optionsHtml(BUILDER_RUNS(), step.run)}</select>`, '') : ''}
    ${needed.length ? row(needed) : ''}
    ${step.kind === 'yaml' ? stepField(t('The task'), `<textarea class="form-control mono" data-yaml rows="12" spellcheck="false">\n${escHtml(step.yaml)}</textarea>`, t('The wiki lists every action a task can have.')) : ''}
    ${extra.length ? `<details class="more-options"><summary>${escHtml(t('More options'))}</summary>${row(extra)}</details>` : ''}
    <p class="builder-wrong" data-wrong="${i}" role="status" hidden></p></li>`;
}

/** @returns {string} */
function builderOrderHtml() {
  const { steps } = builder.plan;
  return `${steps.length ? `<ol class="builder-steps">${steps.map(builderStepHtml).join('')}</ol>`
    : `<p class="page-note">${escHtml(t('No steps yet. Pick at least one task first.'))}</p>`}
    <button class="btn btn-outline btn-sm" type="button" data-builder-go="0">${escHtml(steps.length ? t('Add another task') : t('Pick a task'))}</button>`;
}

/** @param {string} what up, down, copy or remove @param {number} i */
function builderStepTool(what, i) {
  const { steps } = builder.plan;
  if (what === 'remove') steps.splice(i, 1);
  else if (what === 'copy') steps.splice(i + 1, 0, JSON.parse(JSON.stringify(steps[i])));
  else steps.splice(what === 'up' ? i - 1 : i + 1, 0, ...steps.splice(i, 1));
}

/** Take what was typed in a step's form into the plan. @param {any} el @returns {boolean} whether it was such a field */
function builderReadField(el) {
  const at = el.closest?.('[data-step]');
  if (!at) return false;
  const step = builder.plan.steps[Number(at.dataset.step)];
  if (el.dataset.field) {
    const key = step.kind === 'action' ? 'params' : 'inputs';
    step[key] = { ...step[key], [el.dataset.field]: el.value };
  } else if (el.dataset.run !== undefined) step.run = el.value;
  else if (el.dataset.yaml !== undefined) step.yaml = el.value;
  return true;
}
