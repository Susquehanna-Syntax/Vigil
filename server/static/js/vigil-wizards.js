// @ts-check
// vigil-wizards.js
// Owns: the Wizards page as people find it: the cards with their search, starting one,
//   importing, copying and deleting, and making a wizard from what is in the builder.
//   Answering one is vigil-wizard-runner.js, writing one by hand vigil-wizard-builder.js.
// HTML: templates/pages/_wizards.html (#wizards-list-view)
// Depends on: vigil-wizard-builder.js (wbState, _wbEl, _wbOpen, _wbGuarded, drafts),
//   vigil-steps.js, vigil-builder.js (openBuilder, mayBuild, BUILDER_MAKES), vigil-builder-steps.js.
// API: /api/v1/wizards/ , /api/v1/wizards/{import,from-plan}/

/* ── The cards ───────────────────────────────────────────────────────── */

/** What a wizard leaves behind, in words. @param {any} row @returns {string} */
function wizardMakes(row) {
  if (row.target !== 'plan') return wbTargetLabel(row.target);
  const when = /^when: *['"]?(now|waves|always|event|later)\b/m.exec(row.template || '');
  return when ? BUILDER_MAKES()[/** @type {'now'} */ (when[1])] : t('1 playbook and what runs it');
}

/** @param {string} target */
function wbTargetLabel(target) {
  switch (target) {
    case 'plan': return t('A playbook and what runs it');
    case 'task': return t('1 task');
    case 'automation': return t('1 automation');
    case 'update_policy': return t('1 update policy');
    case 'app_rule': return t('1 app rule');
    default: return target;
  }
}

/** The wizards that match the search and the page somebody came from.
 *  @param {any[]} rows @param {string} typed @param {string} target @returns {any[]} */
function wizardsFound(rows, typed, target) {
  const words = typed.trim().toLowerCase().split(/\s+/).filter(Boolean);
  // A plan holds an automation too, so who came for one finds both.
  const wanted = target === 'automation' ? ['automation', 'plan'] : [target];
  return rows.filter((row) => (!target || wanted.includes(row.target))
    && words.every((word) => `${row.name} ${row.description} ${wizardMakes(row)}`.toLowerCase().includes(word)));
}

/** One wizard as a card, in the shape of the cards on the Tasks page.
 *  @param {any} row @param {boolean} manage @returns {string} */
function wizardCardHtml(row, manage) {
  const id = escAttr(row.id);
  const tool = (/** @type {string} */ act, /** @type {string} */ name, kind = 'btn-outline') =>
    `<button type="button" class="btn btn-sm ${kind}" data-act="${act}" data-a1="${id}" aria-label="${escAttr(`${name}: ${row.name}`)}">${escHtml(name)}</button>`;
  return `<article class="def-card builder-card wizard-card">
    <div class="def-card-body"><h3 class="def-card-title">${row.can_run
    ? `<button type="button" class="name-link" data-act="wizardRun" data-a1="${id}">${escHtml(row.name)}</button>` : escHtml(row.name)}</h3>
      <p class="def-card-desc">${escHtml(row.description || '')}</p>
      <div class="def-card-meta"><span>${escHtml(t('Makes: {things}', { things: wizardMakes(row) }))}</span>
        ${row.builtin ? '' : `<span class="chip">${escHtml(t('Yours'))}</span>`}${row.enabled ? '' : `<span class="chip chip-muted">${escHtml(t('Off'))}</span>`}</div></div>
    <div class="def-card-footer">${row.can_run ? tool('wizardRun', t('Start'), 'btn-accent') : ''}
      ${manage && !row.builtin ? tool('wizardEdit', t('Edit')) : ''}${manage ? tool('wizardDuplicate', t('Duplicate')) : ''}
      <a class="btn btn-sm btn-outline" href="/api/v1/wizards/${id}/export/" download aria-label="${escAttr(t('Export: {name}', { name: row.name }))}">${escHtml(t('Export'))}</a>
      ${manage && !row.builtin ? tool('wizardDelete', t('Delete'), 'btn-rose') : ''}</div></article>`;
}

/** Draws the cards that match. */
function wbRenderList() {
  const box = _wbEl('wizards-cards');
  if (!box) return;
  const typed = _wbEl('wizards-q').value;
  const rows = wizardsFound(wbState.rows, typed, wbState.filter);
  box.innerHTML = rows.map((row) => wizardCardHtml(row, _wbCanManage())).join('');
  _wbEl('wizards-empty').hidden = rows.length > 0;
  _wbEl('wizards-empty-text').textContent = typed.trim() ? t('No wizard matches what you typed.') : t('No wizards here yet.');
  _wbEl('wizards-filter').hidden = !wbState.filter;
  if (wbState.filter) _wbEl('wizards-filter-text').textContent = t('Only wizards that make: {things}.', { things: wbTargetLabel(wbState.filter) });
}

async function wizardsLoad() {
  try {
    const page = await apiJson('/api/v1/wizards/');
    wbState.rows = page.results || [];
    wbState.loaded = true;
    wbRenderList();
  } catch (err) {
    showToast(err instanceof Error ? err.message : t('Request failed'), 'error');
  }
}

/** The library, narrowed to the wizards that make one kind of object; '' for
 *  all. The "From a wizard" buttons on the other pages land here.
 *  @param {string=} target */
function wizardsFor(target) {
  navigateTo('wizards');
  if (wbState.mode === 'runner') {
    _wbClose();
    wizardsLoad();
  }
  wbState.filter = target || '';
  wbRenderList();
}

/** @param {number|string} id */
function _wbRow(id) {
  return wbState.rows.find((r) => String(r.id) === String(id));
}

/** @param {number|string} id */
function wizardEdit(id) {
  const row = _wbRow(id);
  if (!row || row.builtin) return;
  _wbGuarded(() => _wbOpen(wbDraftFromRow(row), row.id));
}

/** @param {number|string} id */
function wizardDuplicate(id) {
  const row = _wbRow(id);
  if (!row) return;
  const draft = wbDuplicateDraft(row, wbState.rows.map((r) => r.name), wbState.rows.map((r) => r.slug));
  _wbGuarded(async () => {
    try {
      const made = await apiJson('/api/v1/wizards/', { method: 'POST', body: JSON.stringify(wbPayload(draft)) });
      showToast(t('Copied. The copy is ready to edit.'), 'success');
      await wizardsLoad();
      _wbOpen(wbDraftFromRow(made), made.id);
    } catch (err) {
      _wbShowRefusal(err);
    }
  });
}

/** @param {number|string} id */
async function wizardDelete(id) {
  const row = _wbRow(id);
  if (!row || row.builtin) return;
  const ok = await confirmModal(t('Delete the wizard "{name}"? What it has already made stays.', { name: row.name }), {
    title: t('Delete wizard'), confirmText: t('Delete'), danger: true,
  });
  if (!ok) return;
  try {
    await apiJson(`/api/v1/wizards/${encodeURIComponent(row.id)}/`, { method: 'DELETE' });
    showToast(t('Wizard deleted.'), 'success');
    await wizardsLoad();
  } catch (err) {
    showToast(err instanceof Error ? err.message : t('Request failed'), 'error');
  }
}

/* ── A new one ───────────────────────────────────────────────────────── */

/** What the server refused, as one text. @param {any} err @returns {Error} */
function _wizardRefusal(err) {
  const body = err.body || {};
  return new Error(Array.isArray(body.errors) ? body.errors.join('\n') : body.error || err.message);
}

/** Asks how to make one. Most people build it once and tick what to ask. */
function wizardNew() {
  openSteps('wizard-new', {
    title: t('New wizard'), finish: t('Carry on'), values: { how: mayBuild() ? 'build' : 'write' },
    steps: [{ name: t('How'), html: (v) => `<p class="steps-lead">${escHtml(t('A wizard asks a few questions and makes something from the answers. Anyone whose role allows it can use it.'))}</p>
      ${choiceTiles('how', v.how, [
    ...(mayBuild() ? [{ value: 'build', title: t('Build it once'), text: t('Put it together in the builder, then tick what the wizard should ask. No code.') }] : []),
    { value: 'write', title: t('Write it'), text: t('Every question, condition and the YAML it fills in, by hand.') }])}
      <p class="field-help">${escHtml(t('You can also duplicate a wizard that comes close and change the copy.'))}</p>` }],
    save: async (v) => {
      if (v.how === 'build') openBuilder({ note: t('Build it once with your usual values. Then choose “Save as a wizard” and tick what it should ask.') });
      else _wbGuarded(() => _wbOpen(wbNewDraft('plan', wbState.rows.map((r) => r.name), wbState.rows.map((r) => r.slug)), null));
      return true;
    },
  });
}

/** Asks for the YAML of a wizard, from a file or pasted. */
function wizardImport() {
  openSteps('wizard-import', {
    title: t('Import a wizard'), finish: t('Import'), values: { yaml: '' },
    steps: [{ name: t('File'),
      html: (v) => `${stepField(t('Choose a file'), '<input class="form-control" type="file" accept=".yaml,.yml,text/yaml" data-wizard-file>', t('One that was exported here or in another Vigil.'))}
        ${stepField(t('Or paste it'), `<textarea class="form-control mono" name="yaml" rows="10" spellcheck="false">\n${escHtml(v.yaml)}</textarea>`, '')}`,
      ready: (root) => {
        const file = /** @type {HTMLInputElement} */ (root.querySelector('[data-wizard-file]'));
        file.onchange = async () => { if (file.files?.[0]) /** @type {HTMLTextAreaElement} */ (root.querySelector('[name=yaml]')).value = await file.files[0].text(); };
      },
      check: (v) => (v.yaml.trim() ? '' : t('Choose a file or paste the text first.')) }],
    save: async (v) => {
      let made;
      try { made = await apiJson('/api/v1/wizards/import/', { method: 'POST', body: JSON.stringify({ yaml: v.yaml }) }); } catch (err) { throw _wizardRefusal(err); }
      showToast(t('Imported. Check it before anyone uses it.'), 'success');
      await wizardsLoad();
      _wbGuarded(() => _wbOpen(wbDraftFromRow(made), made.id));
      return true;
    },
  });
}

/* ── From the builder ────────────────────────────────────────────────── */

/** What a wizard could ask about a plan. `on` is ticked at first, `must` cannot be
 *  left out because the plan does not say it. @param {any} plan
 *  @returns {{key: string, label: string, group: string, now: string, on: boolean, must: boolean}[]} */
function wizardQuestions(plan) {
  const fields = plan.steps.flatMap((/** @type {any} */ step, /** @type {number} */ i) => {
    const values = (step.kind === 'action' ? step.params : step.inputs) || {};
    return builderStepFields(step).map((f) => {
      const now = String(values[f.name] ?? '');
      return { key: `${i}.${f.name}`, label: f.label, group: `${i + 1}. ${builderStepName(step)}`, now, on: f.required, must: f.required && !now };
    });
  });
  const aimed = plan.when !== 'later' && !(plan.when === 'event' && plan.event.trigger === 'event' && plan.event.same_host);
  const rest = [
    ...(aimed ? [{ key: 'machines', label: t('Which machines'), now: targetText(plan, builder.from), on: true }] : []),
    ...(['now', 'waves', 'always'].includes(plan.when) ? [{ key: 'when', label: t('Now, in waves or always'), now: '', on: false }] : []),
    ...(plan.when === 'event' && plan.event.trigger === 'schedule' ? [{ key: 'clock', label: t('The schedule'), now: builderScheduleText(plan), on: true }] : []),
  ];
  return [...fields, ...rest.map((q) => ({ ...q, group: t('Who and when'), must: false }))];
}

/** @param {any[]} questions @param {any} v @returns {string} */
function wizardQuestionsHtml(questions, v) {
  const groups = [...new Set(questions.map((q) => q.group))];
  return `<p class="steps-lead">${escHtml(t('Tick what the wizard should ask. The rest stays as you filled it in. It always asks for a name.'))}</p>
    ${groups.map((group) => `<fieldset class="ask-group"><legend>${escHtml(group)}</legend>${questions.filter((q) => q.group === group).map((q) =>
    `<label class="machine-choice"><input type="checkbox" name="${escAttr(`ask ${q.key}`)}" ${v[`ask ${q.key}`] ? 'checked' : ''}>
      <span>${escHtml(q.label)}</span><small>${escHtml(q.must ? t('Still empty, so it has to ask') : q.now)}</small></label>`).join('')}</fieldset>`).join('')}`;
}

/** Turns the open plan into a wizard. */
function wizardFromBuilder() {
  const { plan } = builder;
  if (!plan.steps.length) { showToast(t('Add at least one step first.'), 'info'); return; }
  const questions = wizardQuestions(plan);
  const ticked = (/** @type {any} */ v) => questions.filter((q) => v[`ask ${q.key}`]).map((q) => q.key);
  openSteps('wizard-from', {
    title: t('Save as a wizard'), finish: t('Save the wizard'),
    values: { name: plan.name, description: plan.description, ...Object.fromEntries(questions.map((q) => [`ask ${q.key}`, q.on])) },
    steps: [
      { name: t('Questions'), html: (v) => wizardQuestionsHtml(questions, v),
        check: (v) => {
          const missing = questions.find((q) => q.must && !v[`ask ${q.key}`]);
          return missing ? t('“{field}” is still empty. Tick it, or fill it in first.', { field: missing.label }) : '';
        } },
      { name: t('Name'), html: (v) => `${stepField(t('Name'), `<input class="form-control" name="name" maxlength="120" value="${escAttr(v.name)}" autocomplete="off">`, t('What somebody looks for, such as “Restart a service”.'))}
        ${stepField(t('What it does (optional)'), `<input class="form-control" name="description" maxlength="2000" value="${escAttr(v.description)}" autocomplete="off">`)}
        <p class="field-help">${escHtml(t('Everyone who can see wizards can read what you filled in, scripts too.'))}</p>`,
        check: (v) => (v.name.trim() ? '' : t('Give it a name.')) },
    ],
    save: async (v) => {
      try {
        await apiJson('/api/v1/wizards/from-plan/', { method: 'POST', body: JSON.stringify({ plan, ask: ticked(v), name: v.name.trim(), description: v.description.trim() }) });
      } catch (err) { throw _wizardRefusal(err); }
      builder.saved = JSON.stringify(plan);
      showToast(t('Saved. It is on the Wizards page.'), 'success');
      wizardsFor('');
      wizardsLoad();
      return true;
    },
  });
}

delegateClick('[data-builder-wizard]', wizardFromBuilder);
