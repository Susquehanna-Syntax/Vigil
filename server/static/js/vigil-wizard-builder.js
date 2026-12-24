// @ts-check
// vigil-wizard-builder.js
// Owns: the Wizards page — the library list (run, export, duplicate, edit,
//   delete, import) and the builder: steps, fields, show_if conditions, the
//   template editor with placeholder insertion, the Try it pane, the
//   unsaved-changes guard.
// HTML: templates/pages/_wizards.html
// Depends on: vigil-utils.js (apiJson, escHtml, escAttr, confirmModal,
//   showToast, t, tn), vigil-nav.js (navigateTo).
//
// SECURITY: wizard names, labels, help, options and template text are typed by
// a person or come from an imported file. They reach the DOM through escHtml,
// escAttr or textContent, never as markup. The server is the authority on what
// is valid; the builder only shows its refusals where they belong.

/* ── Pure helpers (tested in jstests/wizard-builder.test.mjs) ─────────── */

const WB_TYPES = ['text', 'number', 'duration', 'choice', 'multi_choice', 'bool',
  'host', 'hosts', 'site', 'tag', 'credential', 'task', 'policy', 'schedule'];
const WB_TARGETS = ['task', 'automation', 'update_policy', 'app_rule'];
/** The attributes a picker's placeholder may read, as the renderer allows. */
const WB_PICKER_ATTRS = { host: ['id', 'name', 'hostname'], site: ['id', 'name'],
  credential: ['id', 'name'], tag: ['name'], task: ['id', 'name'], policy: ['id', 'name'],
  schedule: ['minute', 'hour', 'day', 'month', 'weekday'] };
const WB_CRON = ['minute', 'hour', 'day', 'month', 'weekday'];
const WB_LIMITS = { steps: 20, fields: 30 };
const WB_ID_RE = /^[a-z][a-z0-9_]{0,39}$/;
const WB_SLUG_RE = /^[a-z0-9]+(-[a-z0-9]+)*$/;
/** The field a template's $if names, in its one-line and its indented form.
 *  Elsewhere `field:` is the task's own word and is left alone. */
const WB_IF_FIELD = /(\$if:(?:[^\S\n]*\{[^}\n]*?|[^\S\n]*\n(?:[^\S\n]*(?:equals|in|not_empty):[^\n]*\n)?[^\S\n]*)field:[^\S\n]*['"]?)([a-z][a-z0-9_]*)/g;
const WB_INPUTS = ['name', 'slug', 'description', 'icon', 'target', 'enabled', 'template'];
const WB_STEP_PATH = /^steps\[(\d+)\](?:\.fields\[(\d+)\])?(?:\.([a-z_]+))?/;

/** Starter steps and templates, built per call so their labels translate. Each
 *  template passes the server's checks once its answers are given. */
function _wbStarters() {
  return {
    task: {
      steps: [{ id: 'service', title: t('Service'), fields: [
        { id: 'service_name', type: 'text', label: t('Service name'), max_length: 100 }] }],
      template: "name: Check a service\nrisk: low\nactions:\n  - id: check\n    type: check_service\n"
        + "    params:\n      service_name: '{{ answers.service_name }}'\n",
    },
    automation: {
      steps: [{ id: 'basics', title: t('Automation'), fields: [
        { id: 'name', type: 'text', label: t('Name'), max_length: 120 },
        { id: 'task_definition', type: 'task', label: t('Task to run') }] }],
      template: "name: '{{ answers.name }}'\ntrigger: event\nevent: host_approved\naction_kind: task\n"
        + "task_definition: '{{ answers.task_definition }}'\n",
    },
    update_policy: {
      steps: [{ id: 'policy', title: t('Update policy'), fields: [
        { id: 'policy_name', type: 'text', label: t('Policy name'), max_length: 120 }] }],
      template: "name: '{{ answers.policy_name }}'\n",
    },
    app_rule: {
      steps: [{ id: 'rule', title: t('App rule'), fields: [
        { id: 'policy_id', type: 'policy', label: t('Update policy') },
        { id: 'app', type: 'text', label: t('App') }] }],
      template: "policy: '{{ answers.policy_id }}'\napp: '{{ answers.app }}'\nstate: latest\n",
    },
  };
}

/** A value as a fresh copy, so no edit reaches the saved row or the starter. */
function _wbClone(value) {
  return JSON.parse(JSON.stringify(value));
}

/** A field or step id that is free, valid and not in `taken`.
 *  @param {string} base @param {Set<string>} taken @returns {string} */
function wbFreeId(base, taken) {
  let stem = String(base).toLowerCase().replace(/[^a-z0-9_]+/g, '_').replace(/^_+|_+$/g, '');
  if (!stem) stem = 'field';
  if (!/^[a-z]/.test(stem)) stem = 'f_' + stem;
  stem = stem.slice(0, 40);
  if (!taken.has(stem)) return stem;
  for (let n = 2; ; n += 1) {
    const suffix = '_' + n;
    const candidate = stem.slice(0, 40 - suffix.length) + suffix;
    if (!taken.has(candidate)) return candidate;
  }
}

/** A name as a URL slug: lowercase words joined by single hyphens.
 *  @param {string} name @returns {string} */
function wbSlugify(name) {
  const slug = String(name).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
  return slug || 'wizard';
}

/** @param {string} base @param {string[]} taken @returns {string} */
function wbFreeSlug(base, taken) {
  const set = new Set(taken);
  if (!set.has(base)) return base;
  for (let n = 2; ; n += 1) {
    if (!set.has(`${base}-${n}`)) return `${base}-${n}`;
  }
}

/** @param {string} base @param {string[]} taken @returns {string} */
function wbFreeName(base, taken) {
  const set = new Set(taken);
  if (!set.has(base)) return base;
  for (let n = 2; ; n += 1) {
    if (!set.has(`${base} ${n}`)) return `${base} ${n}`;
  }
}

/** Every field id a wizard declares, whichever step holds it.
 *  @param {any[]} steps @returns {Set<string>} */
function wbAllFieldIds(steps) {
  const ids = new Set();
  for (const step of steps) for (const field of step.fields) ids.add(field.id);
  return ids;
}

/** The config a type starts with. Pickers take none, not even a default.
 *  @param {string} type @returns {Record<string, any>} */
function wbTypeDefaults(type) {
  if (type === 'choice' || type === 'multi_choice') return { options: ['Option 1'] };
  return {};
}

/** A new field of `type` with a free id. @param {string} type @param {Set<string>} taken */
function wbNewField(type, taken) {
  const base = type === 'text' ? 'field' : type;
  return { id: wbFreeId(base, taken), type, required: true, ...wbTypeDefaults(type) };
}

/** A new step with a free id and one text field. @param {any[]} steps */
function wbNewStep(steps) {
  const stepIds = new Set(steps.map((s) => s.id));
  return { id: wbFreeId('step', stepIds), title: t('New step'),
    fields: [wbNewField('text', wbAllFieldIds(steps))] };
}

/** @param {any[]} steps @returns {{steps: any[], index: number, problem: string|null}} */
function wbAddStep(steps) {
  if (steps.length >= WB_LIMITS.steps) {
    return { steps, index: -1, problem: t('A wizard holds at most {n} steps', { n: WB_LIMITS.steps }) };
  }
  return { steps: [...steps, wbNewStep(steps)], index: steps.length, problem: null };
}

/** @param {any[]} steps @param {number} si @param {string} type */
function wbAddField(steps, si, type) {
  const step = steps[si];
  if (!step) return { steps, index: -1, problem: null };
  if (step.fields.length >= WB_LIMITS.fields) {
    return { steps, index: -1, problem: t('A step holds at most {n} fields', { n: WB_LIMITS.fields }) };
  }
  const field = wbNewField(type, wbAllFieldIds(steps));
  const next = steps.map((s, i) => (i === si ? { ...s, fields: [...s.fields, field] } : s));
  return { steps: next, index: step.fields.length, problem: null };
}

/** Where focus goes after a removal: the same place, or the one before it.
 *  @param {number} count how many there were before the removal @param {number} index */
function wbSelectionAfterRemove(count, index) {
  if (count <= 1) return -1;
  return Math.min(index, count - 2);
}

/** A list with one item moved; out of range or the same place leaves it as is.
 *  @template T @param {T[]} list @param {number} from @param {number} to @returns {T[]} */
function wbMoveItem(list, from, to) {
  if (from < 0 || to < 0 || from >= list.length || to >= list.length || from === to) return list.slice();
  const out = list.slice();
  const [item] = out.splice(from, 1);
  out.splice(to, 0, item);
  return out;
}

/** The field ids a condition may name: every field of the steps before, and
 *  the fields of this step before the given one. `fi` null means a step-level
 *  condition, which sees only earlier steps.
 *  @param {any[]} steps @param {number} si @param {number|null} fi @returns {string[]} */
function wbFieldIdsBefore(steps, si, fi) {
  const out = [];
  steps.forEach((step, i) => {
    if (i < si) for (const field of step.fields) out.push(field.id);
  });
  if (fi !== null && steps[si]) {
    for (let j = 0; j < fi; j += 1) out.push(steps[si].fields[j].id);
  }
  return out;
}

/** Every condition that names a field not asked before it.
 *  @param {any[]} steps @returns {Array<{stepIndex: number, fieldIndex: number|null, fieldId: string}>} */
function wbOrderProblems(steps) {
  const out = [];
  steps.forEach((step, si) => {
    if (step.show_if && !wbFieldIdsBefore(steps, si, null).includes(step.show_if.field)) {
      out.push({ stepIndex: si, fieldIndex: null, fieldId: step.show_if.field });
    }
    step.fields.forEach((field, fi) => {
      if (!field.show_if) return;
      if (!wbFieldIdsBefore(steps, si, fi).includes(field.show_if.field)) {
        out.push({ stepIndex: si, fieldIndex: fi, fieldId: field.show_if.field });
      }
    });
  });
  return out;
}

/** The moved list, or the list as it was when the move would point a
 *  condition forwards. The reason is for the person, so it names the field.
 *  @param {any[]} before @param {any[]} after */
function _wbRefuseForwardOrder(before, after) {
  const [first] = wbOrderProblems(after);
  if (!first) return { steps: after, problem: null };
  return { steps: before, problem: t('This move would ask a question before the answer it reads: "{ref}".',
    { ref: first.fieldId }) };
}

/** @param {any[]} steps @param {number} from @param {number} to */
function wbMoveStep(steps, from, to) {
  return _wbRefuseForwardOrder(steps, wbMoveItem(steps, from, to));
}

/** @param {any[]} steps @param {number} si @param {number} from @param {number} to */
function wbMoveField(steps, si, from, to) {
  const step = steps[si];
  if (!step) return { steps, problem: null };
  const fields = wbMoveItem(step.fields, from, to);
  return _wbRefuseForwardOrder(steps, steps.map((s, i) => (i === si ? { ...s, fields } : s)));
}

/** Every condition that reads `id` removed, so the steps still save.
 *  @param {any[]} steps @param {string} id */
function wbDropConditionsOn(steps, id) {
  return steps.map((step) => {
    const out = { ...step, fields: step.fields.map((field) => {
      if (!field.show_if || field.show_if.field !== id) return field;
      const cleared = { ...field };
      delete cleared.show_if;
      return cleared;
    }) };
    if (out.show_if && out.show_if.field === id) delete out.show_if;
    return out;
  });
}

/** Removes a field and the conditions that read it. The last field of a step
 *  stays: a step needs one.
 *  @param {any[]} steps @param {number} si @param {number} fi */
function wbRemoveField(steps, si, fi) {
  const step = steps[si];
  if (!step || !step.fields[fi]) return { steps, problem: null };
  if (step.fields.length <= 1) {
    return { steps, problem: t('A step needs at least one field. Add another before removing this one.') };
  }
  const id = step.fields[fi].id;
  const removed = steps.map((s, i) => (i === si ? { ...s, fields: s.fields.filter((_, j) => j !== fi) } : s));
  return { steps: wbDropConditionsOn(removed, id), problem: null };
}

/** A step removed with the conditions that read its fields, unless it is the
 *  only one a wizard has.
 *  @param {any[]} steps @param {number} si */
function wbRemoveStep(steps, si) {
  if (steps.length <= 1) {
    return { steps, problem: t('A wizard needs at least one step.') };
  }
  const gone = steps[si];
  const left = steps.filter((_, i) => i !== si);
  return { steps: gone.fields.reduce((kept, field) => wbDropConditionsOn(kept, field.id), left), problem: null };
}

/** A field's properties changed. An undefined value takes the property away.
 *  @param {any[]} steps @param {number} si @param {number} fi @param {Record<string, any>} patch */
function wbUpdateField(steps, si, fi, patch) {
  return steps.map((step, i) => {
    if (i !== si) return step;
    return { ...step, fields: step.fields.map((field, j) => {
      if (j !== fi) return field;
      const next = { ...field, ...patch };
      for (const key of Object.keys(next)) if (next[key] === undefined) delete next[key];
      return next;
    }) };
  });
}

/** A step's title or help changed. Undefined takes the property away.
 *  @param {any[]} steps @param {number} si @param {Record<string, any>} patch */
function wbUpdateStep(steps, si, patch) {
  return steps.map((step, i) => {
    if (i !== si) return step;
    const next = { ...step, ...patch };
    for (const key of Object.keys(next)) if (next[key] === undefined) delete next[key];
    return next;
  });
}

/** A field of another type: the id, label, help, required flag and condition
 *  stay; the type's own config starts again.
 *  @param {Record<string, any>} field @param {string} type */
function wbChangeFieldType(field, type) {
  const kept = {};
  for (const key of ['id', 'label', 'help', 'required', 'show_if']) {
    if (key in field) kept[key] = field[key];
  }
  return { ...kept, type, ...wbTypeDefaults(type) };
}

/** Coerce a condition's typed value to the type the answer will have. */
function _wbCoerce(type, value) {
  if (type === 'bool') return value === 'true' ? true : value === 'false' ? false : value;
  if (type === 'number' || type === 'duration') {
    const n = Number(value);
    return value !== '' && Number.isFinite(n) ? n : value;
  }
  return value;
}

/** Which of the editor's choices a condition is. @param {any} condition */
function wbConditionOp(condition) {
  if (!condition) return '';
  if ('equals' in condition) return 'equals';
  if ('in' in condition) return 'in';
  return condition.not_empty === false ? 'empty' : 'not_empty';
}

/** The values a question can only take one of, as [value, label]; empty when
 *  it is typed freely. @param {any} field @returns {Array<[string, string]>} */
function wbFixedValues(field) {
  if (field && field.type === 'bool') return [['true', t('Yes')], ['false', t('No')]];
  if (field && field.type === 'choice') return (field.options || []).map((o) => [o, (field.labels && field.labels[o]) || o]);
  return [];
}

/** The condition a show_if editor builds from its three controls.
 *  @param {string} op 'equals' | 'in' | 'not_empty' | 'empty' @param {string} fieldId
 *  @param {string} raw what was typed @param {string} fieldType */
function wbConditionFor(op, fieldId, raw, fieldType) {
  if (op === 'not_empty') return { field: fieldId, not_empty: true };
  if (op === 'empty') return { field: fieldId, not_empty: false };
  if (op === 'in') {
    const values = String(raw).split(',').map((s) => s.trim()).filter(Boolean);
    return { field: fieldId, in: values.map((v) => _wbCoerce(fieldType, v)) };
  }
  return { field: fieldId, equals: _wbCoerce(fieldType, String(raw).trim()) };
}

/** A condition set on a step (fi null) or on one of its fields; null clears it.
 *  @param {any[]} steps @param {number} si @param {number|null} fi @param {any} condition */
function wbSetCondition(steps, si, fi, condition) {
  return steps.map((step, i) => {
    if (i !== si) return step;
    if (fi === null) {
      const out = { ...step };
      if (condition) out.show_if = condition; else delete out.show_if;
      return out;
    }
    return { ...step, fields: step.fields.map((field, j) => {
      if (j !== fi) return field;
      const out = { ...field };
      if (condition) out.show_if = condition; else delete out.show_if;
      return out;
    }) };
  });
}

/** Renames a field and every condition that reads it. Refuses an id the
 *  steps do not accept, and one another field already has.
 *  @param {any[]} steps @param {string} oldId @param {string} newId */
function wbRenameField(steps, oldId, newId) {
  if (oldId === newId) return { steps };
  if (!WB_ID_RE.test(newId)) {
    return { steps, error: t('Use lowercase letters, digits and underscores, starting with a letter (40 characters at most).') };
  }
  if (wbAllFieldIds(steps).has(newId)) {
    return { steps, error: t('Another field already uses the id "{id}".', { id: newId }) };
  }
  const retarget = (obj) => (obj.show_if && obj.show_if.field === oldId
    ? { ...obj, show_if: { ...obj.show_if, field: newId } } : obj);
  const next = steps.map((step) => ({
    ...retarget(step),
    fields: step.fields.map((field) => {
      const renamed = field.id === oldId ? { ...field, id: newId } : field;
      return retarget(renamed);
    }),
  }));
  return { steps: next };
}

/** The ids a template reads: placeholders and $each sources, and the field of
 *  a $if.  @param {string} template @returns {Set<string>} */
function wbTemplateRefs(template) {
  const ids = new Set();
  for (const m of String(template).matchAll(/\banswers\.([a-z][a-z0-9_]*)/g)) ids.add(m[1]);
  for (const m of String(template).matchAll(WB_IF_FIELD)) ids.add(m[2]);
  return ids;
}

/** @param {string} template @param {string} id */
function wbTemplateUses(template, id) {
  return wbTemplateRefs(template).has(id);
}

/** The template with a field's name changed wherever it reads the field.
 *  @param {string} template @param {string} oldId @param {string} newId */
function wbRenameInTemplate(template, oldId, newId) {
  const old = String(oldId).replace(/[^a-z0-9_]/g, '');
  return String(template)
    .replace(new RegExp(`\\banswers\\.${old}(?![a-z0-9_])`, 'g'), `answers.${newId}`)
    .replace(WB_IF_FIELD, (whole, before, id) => (id === old ? before + newId : whole));
}

/** Everything that reads a field: conditions by place, and the template.
 *  @param {any[]} steps @param {string} template @param {string} id */
function wbUsages(steps, template, id) {
  /** @type {any[]} */
  const out = [];
  steps.forEach((step, si) => {
    if (step.show_if && step.show_if.field === id) {
      out.push({ kind: 'condition', stepIndex: si, fieldIndex: null, label: step.title });
    }
    step.fields.forEach((field, fi) => {
      if (field.show_if && field.show_if.field === id) {
        out.push({ kind: 'condition', stepIndex: si, fieldIndex: fi, label: field.label || field.id });
      }
    });
  });
  if (wbTemplateUses(template, id)) out.push({ kind: 'template' });
  return out;
}

/** What the template editor offers to insert, generated from the fields.
 *  @param {any[]} steps @returns {Array<{fieldId: string, label: string, insert: string}>} */
function wbPlaceholders(steps) {
  const out = [];
  for (const step of steps) {
    for (const field of step.fields) {
      out.push({ fieldId: field.id, label: field.label || field.id, insert: `{{ answers.${field.id} }}` });
      for (const attr of WB_PICKER_ATTRS[field.type] || []) {
        out.push({ fieldId: field.id, label: `${field.id}.${attr}`, insert: `{{ answers.${field.id}.${attr} }}` }); // i18n-ignore: an id, not text
      }
    }
  }
  return out;
}

/** The text with a snippet put in place of the selection, and where the cursor goes.
 *  @param {string} text @param {number} start @param {number} end @param {string} snippet */
function wbInsertAt(text, start, end, snippet) {
  const s = String(text);
  const a = Math.max(0, Math.min(start, s.length));
  const b = Math.max(a, Math.min(end, s.length));
  return { text: s.slice(0, a) + snippet + s.slice(b), caret: a + snippet.length };
}

/** One server message placed where it belongs. A path that names a step or a
 *  field the builder shows goes there; a top-level input goes to that input;
 *  anything else stays in the general area, so it is never dropped.
 *  @param {string} raw @param {any[]} steps */
function _wbPlaceError(raw, steps) {
  const at = raw.indexOf(': ');
  const path = at >= 0 ? raw.slice(0, at) : raw;
  const message = at >= 0 ? raw.slice(at + 2) : raw;
  const step = WB_STEP_PATH.exec(path);
  if (step) {
    const si = Number(step[1]);
    const fi = step[2] === undefined ? null : Number(step[2]);
    const key = step[3] || null;
    if (si < steps.length && (fi === null || (steps[si] && fi < steps[si].fields.length))) {
      return { where: fi === null ? 'step' : 'field', stepIndex: si, fieldIndex: fi, key, message };
    }
    return { where: 'general', message: raw };
  }
  const root = /^([a-z_]+)/.exec(path);
  if (root && WB_INPUTS.includes(root[1])) return { where: 'input', input: root[1], message };
  return { where: 'general', message: raw };
}

/** A 400 from the save path as the places the builder shows them.
 *  @param {{errors?: string[], error?: string}} refusal @param {any[]} steps */
function wbMapServerErrors(refusal, steps) {
  if (refusal && typeof refusal.error === 'string' && refusal.error) {
    return [{ where: 'input', input: 'slug', message: refusal.error }];
  }
  const errors = (refusal && Array.isArray(refusal.errors)) ? refusal.errors : [];
  return errors.map((raw) => _wbPlaceError(String(raw), steps));
}

/** The authoring fields a builder edits, in the order the snapshot compares.
 *  @param {Record<string, any>} draft */
function wbSnapshot(draft) {
  return JSON.stringify({ name: draft.name, slug: draft.slug, description: draft.description,
    icon: draft.icon, target: draft.target, enabled: draft.enabled, steps: draft.steps,
    template: draft.template });
}

/** @param {Record<string, any>} draft @param {string} saved */
function wbIsDirty(draft, saved) {
  return wbSnapshot(draft) !== saved;
}

/** A working copy of a saved wizard row; edits never reach the row.
 *  @param {Record<string, any>} row */
function wbDraftFromRow(row) {
  return { name: row.name, slug: row.slug, description: row.description || '', icon: row.icon || '',
    target: row.target, enabled: !!row.enabled, steps: _wbClone(row.steps || []),
    template: row.template || '' };
}

/** The body the create and update endpoints take.
 *  @param {Record<string, any>} draft */
function wbPayload(draft) {
  return JSON.parse(wbSnapshot(draft));
}

/** A copy of a wizard under a new name and a free slug.
 *  @param {Record<string, any>} row @param {string[]} takenNames @param {string[]} takenSlugs */
function wbDuplicateDraft(row, takenNames, takenSlugs) {
  const draft = wbDraftFromRow(row);
  draft.name = wbFreeName(`${row.name} (copy)`, takenNames);
  draft.slug = wbFreeSlug(wbSlugify(draft.name), takenSlugs);
  return draft;
}

/** A starter definition for a target; built fresh, so an edit never reaches another.
 *  @param {string} target */
function wbStarter(target) {
  const all = _wbStarters();
  return /** @type {{steps: any[], template: string}} */ (all[target] || all.task);
}

/** A new wizard for a target, named and slugged so it does not clash.
 *  @param {string} target @param {string[]} [takenNames] @param {string[]} [takenSlugs] */
function wbNewDraft(target, takenNames = [], takenSlugs = []) {
  const tgt = WB_TARGETS.includes(target) ? target : 'task';
  const name = wbFreeName(t('New wizard'), takenNames);
  const starter = wbStarter(tgt);
  return { name, slug: wbFreeSlug(wbSlugify(name), takenSlugs), description: '', icon: '',
    target: tgt, enabled: true, steps: starter.steps, template: starter.template };
}

/** The answers the Try it pane sends, typed as each field's type reads them.
 *  An empty answer is left out, so the server applies the default or refuses.
 *  @param {any[]} steps @param {Record<string, string>} values */
function wbSampleAnswers(steps, values) {
  const types = {};
  for (const step of steps) for (const field of step.fields) types[field.id] = field.type;
  const out = {};
  for (const [id, raw] of Object.entries(values)) {
    const type = types[id];
    const text = String(raw ?? '').trim();
    if (!type || text === '') continue;
    if (type === 'bool') out[id] = text === 'true';
    else if (type === 'number' || type === 'duration') {
      const n = Number(text);
      out[id] = Number.isFinite(n) ? n : text;
    } else if (type === 'multi_choice' || type === 'hosts') {
      out[id] = text.split(',').map((s) => s.trim()).filter(Boolean);
    } else if (type === 'schedule') {
      const parts = text.split(/\s+/);
      out[id] = parts.length === WB_CRON.length
        ? Object.fromEntries(WB_CRON.map((key, i) => [key, parts[i]])) : text;
    } else out[id] = text;
  }
  return out;
}

/** One option per line; "value = words" shows the words instead of the value.
 *  @param {string} text */
function wbParseOptions(text) {
  return _wbOptionLines(text).map(([value]) => value);
}

/** The words given to options, by value; undefined when none has any.
 *  @param {string} text */
function wbParseLabels(text) {
  const pairs = _wbOptionLines(text).filter(([, words]) => words);
  return pairs.length ? Object.fromEntries(pairs) : undefined;
}

/** @param {string} text @returns {string[][]} */
function _wbOptionLines(text) {
  return String(text).split('\n').map((line) => {
    const at = line.indexOf(' = ');
    return (at < 0 ? [line, ''] : [line.slice(0, at), line.slice(at + 3)]).map((s) => s.trim());
  }).filter(([value]) => value);
}

/** @param {string[]} options @param {Record<string, string>=} labels */
function wbOptionsText(options, labels) {
  return (options || []).map((o) => (labels && labels[o] ? `${o} = ${labels[o]}` : o)).join('\n');
}

/* ── Page state ──────────────────────────────────────────────────────── */

/** @type {{rows: any[], mode: string, draft: any, savedId: number|null, saved: string,
 *   dirty: boolean, si: number, fi: number, tab: string, errors: any[],
 *   tryResult: any, bypass: boolean, loaded: boolean, filter: string}} */
const wbState = {
  rows: [], mode: 'list', draft: null, savedId: null, saved: '', dirty: false,
  si: 0, fi: 0, tab: 'template', errors: [], tryResult: null,
  bypass: false, loaded: false, filter: '',
};

/** @param {string} id @returns {any} */
function _wbEl(id) {
  return /** @type {any} */ (document.getElementById(id));
}

/** Whoever may write a wizard sees the builder controls: the page carries the
 *  same rule the server applies. */
function _wbCanManage() {
  const page = _wbEl('page-wizards');
  return !!(page && page.dataset.manage === 'true');
}

/** After steps or fields move, a message would point at the wrong one: the
 *  places the server named are gone, so the messages go until the next save. */
function _wbForgetErrors() {
  if (!wbState.errors.length) return;
  wbState.errors = [];
  wbRenderErrors();
}

function wbMarkDirty() {
  wbState.dirty = !!wbState.draft && wbIsDirty(wbState.draft, wbState.saved);
  const status = _wbEl('wizards-status');
  if (status) status.textContent = wbState.dirty ? t('Unsaved changes') : '';
}

function _wbCurrentStep() {
  return wbState.draft ? wbState.draft.steps[wbState.si] : null;
}

function _wbCurrentField() {
  const step = _wbCurrentStep();
  return step ? step.fields[wbState.fi] : null;
}

/** Which field ids a condition may pick from, in the order they are asked. */
function _wbFieldOptionsHtml(selected, candidates) {
  return candidates.map((id) => `<option value="${escAttr(id)}"${id === selected ? ' selected' : ''}>${escHtml(id)}</option>`).join('');
}

/* ── Leaving with unsaved changes ────────────────────────────────────── */

/** Asks before the builder's changes are lost. True when it is safe to go on. */
async function _wbConfirmLeave() {
  if (!wbState.dirty) return true;
  return confirmModal(t('This wizard has unsaved changes. Leave without saving?'), {
    title: t('Unsaved changes'), confirmText: t('Leave'), danger: true,
  });
}

/** Closes the builder, dropping what is on it. */
function _wbClose() {
  wbState.mode = 'list';
  wbState.draft = null;
  wbState.dirty = false;
  _wbToggleModes();
}

/** Runs `action` once the builder's changes are settled one way or the other. */
async function _wbGuarded(action) {
  if (await _wbConfirmLeave()) {
    wbState.dirty = false;
    await action();
  }
}

window.addEventListener('beforeunload', (ev) => {
  if (!wbState.dirty) return;
  ev.preventDefault();
  /** @type {BeforeUnloadEvent} */ (ev).returnValue = '';
});

// A sidebar entry or section is a navigation, so it waits for the answer. The
// capture phase stops the page moving before the question is settled; the
// click is replayed once the person has said to leave.
document.addEventListener('click', (ev) => {
  if (wbState.bypass || !wbState.dirty) return;
  const target = /** @type {HTMLElement} */ (ev.target);
  const el = target && target.closest && /** @type {HTMLElement|null} */ (target.closest('.sidebar-icon[data-page], [data-sb-goto], .sb-sub'));
  if (!el) return;
  ev.preventDefault();
  ev.stopImmediatePropagation();
  _wbConfirmLeave().then((ok) => {
    if (!ok) return;
    _wbClose();
    wbState.bypass = true;
    try { el.click(); } finally { wbState.bypass = false; }
  });
}, true);

/* ── The library list ────────────────────────────────────────────────── */

/** The library's rows as the list shows them. */
function wbRenderList() {
  const body = _wbEl('wizards-rows');
  if (!body) return;
  const manage = _wbCanManage();
  const rows = wbState.rows.filter((row) => !wbState.filter || row.target === wbState.filter);
  body.innerHTML = rows.map((row) => {
    const actions = [
      row.can_run ? `<button type="button" class="btn btn-sm btn-sky" data-act="wizardRun" data-a1="${escAttr(row.id)}">${escHtml(t('Run'))}</button>` : '',
      `<a class="btn btn-sm btn-outline" href="/api/v1/wizards/${escAttr(row.id)}/export/" download>${escHtml(t('Export'))}</a>`,
    ];
    if (manage) {
      if (!row.builtin) {
        actions.push(`<button type="button" class="btn btn-sm btn-outline" data-act="wizardEdit" data-a1="${escAttr(row.id)}">${escHtml(t('Edit'))}</button>`);
      }
      actions.push(`<button type="button" class="btn btn-sm btn-outline" data-act="wizardDuplicate" data-a1="${escAttr(row.id)}">${escHtml(t('Duplicate'))}</button>`);
      if (!row.builtin) {
        actions.push(`<button type="button" class="btn btn-sm btn-rose" data-act="wizardDelete" data-a1="${escAttr(row.id)}">${escHtml(t('Delete'))}</button>`);
      }
    }
    const badge = row.builtin ? `<span class="chip">${escHtml(t('Built-in'))}</span>` : '';
    const off = row.enabled ? '' : `<span class="chip chip-muted">${escHtml(t('Off'))}</span>`;
    return `<tr><td><div>${escHtml(row.name)}</div>${badge}${off}`
      + `<div class="logs-meta">${escHtml(row.description || '')}</div></td>`
      + `<td>${escHtml(wbTargetLabel(row.target))}</td>`
      + `<td><div class="wb-actions">${actions.join('')}</div></td></tr>`;
  }).join('');
  const empty = _wbEl('wizards-empty');
  if (empty) empty.hidden = rows.length > 0;
  const bar = _wbEl('wizards-filter');
  if (bar) {
    bar.hidden = !wbState.filter;
    _wbEl('wizards-filter-text').textContent = t('Showing the wizards that make: {target}', { target: wbTargetLabel(wbState.filter) });
  }
}

/** @param {string} target */
function wbTargetLabel(target) {
  switch (target) {
    case 'task': return t('Task definition');
    case 'automation': return t('Automation');
    case 'update_policy': return t('Update policy');
    case 'app_rule': return t('App rule');
    default: return target;
  }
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

function wizardNew() {
  _wbGuarded(() => {
    const taken = wbState.rows.map((r) => r.name);
    const slugs = wbState.rows.map((r) => r.slug);
    _wbOpen(wbNewDraft('task', taken, slugs), null);
  });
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

/** Imports the YAML in the paste box, from a file or typed. */
async function wizardImportSubmit() {
  const text = _wbEl('wizards-import-text').value;
  try {
    const made = await apiJson('/api/v1/wizards/import/', { method: 'POST', body: JSON.stringify({ yaml: text }) });
    showToast(t('Imported and saved. Review it before anyone runs it.'), 'success');
    _wbEl('wizards-import-text').value = '';
    await wizardsLoad();
    _wbGuarded(() => _wbOpen(wbDraftFromRow(made), made.id));
  } catch (err) {
    _wbShowRefusal(err);
  }
}

/** A file chosen for import is read into the paste box. @param {any} el */
async function wizardImportFile(el) {
  const file = el.files && el.files[0];
  if (!file) return;
  _wbEl('wizards-import-text').value = await file.text();
}

/* ── The builder ─────────────────────────────────────────────────────── */

/** Opens the builder on a draft. `savedId` is null for a wizard not saved yet.
 *  @param {any} draft @param {number|null} savedId */
function _wbOpen(draft, savedId) {
  wbState.mode = 'builder';
  wbState.draft = draft;
  wbState.savedId = savedId;
  wbState.saved = wbSnapshot(draft);
  wbState.si = 0;
  wbState.fi = 0;
  wbState.errors = [];
  wbState.tryResult = null;
  wbState.tab = 'template';
  _wbToggleModes();
  wbRenderBuilder();
  wbMarkDirty();
}

function _wbToggleModes() {
  const list = _wbEl('wizards-list-view');
  const builder = _wbEl('wizards-builder');
  const runner = _wbEl('wizards-runner');
  if (list) list.hidden = wbState.mode !== 'list';
  if (runner) runner.hidden = wbState.mode !== 'runner';
  if (builder) builder.hidden = wbState.mode !== 'builder';
  const actions = _wbEl('wizards-page-actions');
  if (actions) actions.hidden = wbState.mode !== 'list';
}

/** Back to the library. Only the guard can have asked first. */
function wizardsBackToList() {
  _wbGuarded(() => {
    _wbClose();
    wizardsLoad();
  });
}

/** The whole builder, drawn once when it opens. Typing and structural edits
 *  redraw only the part that changed, so the input keeps its focus. */
function wbRenderBuilder() {
  wbRenderMeta();
  wbRenderSteps();
  wbRenderFields();
  wbRenderTabs();
  wbRenderTryFields();
  wbRenderErrors();
}

function wbRenderMeta() {
  const d = wbState.draft;
  if (!d) return;
  const manage = _wbCanManage();
  const set = (id, value) => { const el = _wbEl(id); if (el) el.value = value; };
  set('wizards-name', d.name);
  set('wizards-slug', d.slug);
  set('wizards-description', d.description);
  set('wizards-target', d.target);
  const enabled = _wbEl('wizards-enabled');
  if (enabled) enabled.checked = !!d.enabled;
  const title = _wbEl('wizards-builder-title');
  if (title) title.textContent = d.name || t('Untitled wizard');
  for (const id of ['wizards-name', 'wizards-slug', 'wizards-description', 'wizards-target', 'wizards-enabled']) {
    const el = _wbEl(id);
    if (el) el.disabled = !manage;
  }
  const save = _wbEl('wizards-save-btn');
  if (save) save.hidden = !manage;
}

/** The step column. */
function wbRenderSteps() {
  const list = _wbEl('wizards-steps');
  if (!list || !wbState.draft) return;
  const steps = wbState.draft.steps;
  const manage = _wbCanManage();
  list.innerHTML = steps.map((step, i) => {
    const current = i === wbState.si;
    const marked = _wbStepErrors(i).length > 0;
    const controls = manage ? `<span class="wb-row-tools">`
      + `<button type="button" class="btn btn-xs btn-ghost" data-act="wbMoveStepBy" data-a1="${i}" data-a2="-1" data-wb-move="step-${i}-up" aria-label="${escAttr(t('Move step up'))}">↑</button>`
      + `<button type="button" class="btn btn-xs btn-ghost" data-act="wbMoveStepBy" data-a1="${i}" data-a2="1" data-wb-move="step-${i}-down" aria-label="${escAttr(t('Move step down'))}">↓</button>`
      + `<button type="button" class="btn btn-xs btn-ghost" data-act="wbDeleteStepAct" data-a1="${i}" aria-label="${escAttr(t('Delete step'))}">×</button>`
      + `</span>` : '';
    return `<li class="wb-row${current ? ' is-current' : ''}${marked ? ' has-error' : ''}"`
      + `${manage ? ' draggable="true"' : ''} data-wb-drag="step" data-index="${i}">`
      + `<button type="button" class="wb-row-select" data-act="wbSelectStep" data-a1="${i}"`
      + ` aria-current="${current ? 'true' : 'false'}"><span class="wb-row-num">${i + 1}</span> `
      + `<span data-wb-step-label="${i}">${escHtml(step.title || step.id)}</span></button>${controls}</li>`;
  }).join('');
  const add = _wbEl('wizards-add-step');
  if (add) add.hidden = !manage || steps.length >= WB_LIMITS.steps;
}

/** The field column and the selected field's editor. */
function wbRenderFields() {
  const list = _wbEl('wizards-fields');
  const step = _wbCurrentStep();
  if (!list || !step) return;
  const manage = _wbCanManage();
  const fieldRows = step.fields.map((field, i) => {
    const current = i === wbState.fi;
    const marked = _wbFieldErrors(wbState.si, i).length > 0;
    const controls = manage ? `<span class="wb-row-tools">`
      + `<button type="button" class="btn btn-xs btn-ghost" data-act="wbMoveFieldBy" data-a1="${i}" data-a2="-1" data-wb-move="field-${i}-up" aria-label="${escAttr(t('Move field up'))}">↑</button>`
      + `<button type="button" class="btn btn-xs btn-ghost" data-act="wbMoveFieldBy" data-a1="${i}" data-a2="1" data-wb-move="field-${i}-down" aria-label="${escAttr(t('Move field down'))}">↓</button>`
      + `<button type="button" class="btn btn-xs btn-ghost" data-act="wbDeleteField" data-a1="${i}" aria-label="${escAttr(t('Delete field'))}">×</button>`
      + `</span>` : '';
    return `<li class="wb-row${current ? ' is-current' : ''}${marked ? ' has-error' : ''}"`
      + `${manage ? ' draggable="true"' : ''} data-wb-drag="field" data-index="${i}">`
      + `<button type="button" class="wb-row-select" data-act="wbSelectField" data-a1="${i}"`
      + ` aria-current="${current ? 'true' : 'false'}"><code>${escHtml(field.id)}</code> `
      + `<span class="logs-meta">${escHtml(wbTypeLabel(field.type))}</span></button>${controls}</li>`;
  }).join('');
  const fullStep = step.fields.length >= WB_LIMITS.fields;
  const typePicker = manage ? `<div class="wb-add-field">`
    + `<label class="form-label" for="wizards-new-field-type">${escHtml(t('New field'))}</label>`
    + `<select class="form-control" id="wizards-new-field-type">${WB_TYPES.map((ty) => `<option value="${ty}">${escHtml(wbTypeLabel(ty))}</option>`).join('')}</select>`
    + `<button type="button" class="btn btn-sm btn-mint" id="wizards-add-field" data-act="wbAddFieldAct"${fullStep ? ' disabled' : ''}>${escHtml(t('Add field'))}</button></div>` : '';
  list.innerHTML = `<h3 class="wb-col-title">${escHtml(t('Fields'))}</h3><ol class="wb-list">${fieldRows}</ol>${typePicker}`;
  const editor = _wbEl('wizards-field-editor');
  if (editor) editor.innerHTML = wbEditorHtml(manage);
}

/** @param {string} type */
function wbTypeLabel(type) {
  const names = {
    text: t('Text'), number: t('Number'), duration: t('Duration'), choice: t('Choice'),
    multi_choice: t('Multiple choice'), bool: t('Yes or no'), host: t('Host'), hosts: t('Hosts'),
    site: t('Site'), tag: t('Tag'), credential: t('Credential'), schedule: t('Schedule'),
    task: t('Task'), policy: t('Update policy'),
  };
  return names[type] || type;
}

/** Options for [value, label] pairs. A value that is none of them is kept as a
 *  choice, so opening a form never changes it. */
function _wbValueOptionsHtml(pairs, selected) {
  const all = pairs.some(([v]) => v === selected) ? pairs : [[selected, selected || t('Choose…')], ...pairs];
  return all.map(([v, label]) => `<option value="${escAttr(v)}"${v === selected ? ' selected' : ''}>${escHtml(label)}</option>`).join('');
}

/** The editor for the selected step and field. Built from the data, so every
 *  value is escaped; the inputs call back by name, never by inline script.
 *  @param {boolean} manage */
function wbEditorHtml(manage) {
  const d = wbState.draft;
  const step = _wbCurrentStep();
  const field = _wbCurrentField();
  if (!d || !step) return '';
  const dis = manage ? '' : ' disabled';
  const stepCands = wbFieldIdsBefore(d.steps, wbState.si, null);
  const fieldCands = wbFieldIdsBefore(d.steps, wbState.si, wbState.fi);
  const stepErrs = _wbStepErrors(wbState.si).filter((e) => e.where === 'step');
  const stepBlock = `<fieldset class="wb-fieldset"><legend>${escHtml(t('Step'))}</legend>`
    + stepErrs.map((e) => `<div class="wb-error">${escHtml(e.message)}</div>`).join('')
    + `<div class="form-group"><label class="form-label" for="wizards-step-title">${escHtml(t('Step title'))}</label>`
    + `<input class="form-control" id="wizards-step-title" maxlength="200" value="${escAttr(step.title || '')}" data-input="wbStepInput" data-a1="title" data-a2="$el"${dis}></div>`
    + `<div class="form-group"><label class="form-label" for="wizards-step-help">${escHtml(t('Help for this step'))}</label>`
    + `<input class="form-control" id="wizards-step-help" maxlength="2000" value="${escAttr(step.help || '')}" data-input="wbStepInput" data-a1="help" data-a2="$el"${dis}></div>`
    + wbConditionHtml('step', step.show_if, stepCands, dis)
    + `</fieldset>`;
  if (!field) return stepBlock;
  const errs = _wbFieldErrors(wbState.si, wbState.fi);
  const err = (key) => errs.filter((e) => e.key === key || (!e.key && key === '_')).map((e) => `<div class="wb-error">${escHtml(e.message)}</div>`).join('');
  const label = (id, text) => `<label class="form-label" for="${id}">${escHtml(text)}</label>`;
  const num = (key, text) => `<div class="form-group">${label(`wizards-f-${key}`, text)}<input class="form-control" id="wizards-f-${key}" type="number" value="${escAttr(field[key] ?? '')}" data-input="wbFieldProp" data-a1="${key}" data-a2="$el"${dis}>${err(key)}</div>`;
  const text = (key, text2) => `<div class="form-group">${label(`wizards-f-${key}`, text2)}<input class="form-control" id="wizards-f-${key}" type="text" value="${escAttr(field[key] ?? '')}" data-input="wbFieldProp" data-a1="${key}" data-a2="$el"${dis}>${err(key)}</div>`;
  let typeOptions = '';
  if (field.type === 'text') {
    typeOptions = num('min_length', t('Minimum length')) + num('max_length', t('Maximum length'))
      + text('regex', t('Pattern (regular expression)'));
  } else if (field.type === 'number' || field.type === 'duration') {
    typeOptions = num('min', t('Minimum')) + num('max', t('Maximum'));
  } else if (field.type === 'choice' || field.type === 'multi_choice') {
    typeOptions = `<div class="form-group">${label('wizards-f-options', t('Options, one per line'))}`
      + `<textarea class="form-control" id="wizards-f-options" rows="4" data-input="wbFieldOptions" data-a1="$el"${dis}>${escHtml(wbOptionsText(field.options, field.labels))}</textarea><div class="logs-meta">${escHtml(t('To show other words than the value, write: value = words'))}</div>${err('options')}</div>`;
  }
  // A default is typed as the field's answer: text for text and choice, a
  // number for number and duration. Other types have none the form can write.
  const defaultRow = field.type === 'text' || field.type === 'choice' ? text('default', t('Default answer'))
    : field.type === 'number' || field.type === 'duration' ? num('default', t('Default answer'))
    : field.type === 'bool' ? `<div class="form-group">${label('wizards-f-default', t('Default answer'))}<select class="form-control" id="wizards-f-default" data-change="wbFieldProp" data-a1="default" data-a2="$el"${dis}>`
      + _wbValueOptionsHtml([['', t('None')], ...wbFixedValues(field)], String(field.default ?? '')) + `</select>${err('default')}</div>` : '';
  const typeSelect = `<div class="form-group">${label('wizards-f-type', t('Type'))}<select class="form-control" id="wizards-f-type" data-change="wbFieldType" data-a1="$el"${dis}>`
    + WB_TYPES.map((ty) => `<option value="${ty}"${ty === field.type ? ' selected' : ''}>${escHtml(wbTypeLabel(ty))}</option>`).join('')
    + `</select></div>`;
  const idRow = `<div class="form-group">${label('wizards-f-id', t('Id (used in placeholders)'))}`
    + `<input class="form-control mono" id="wizards-f-id" maxlength="40" value="${escAttr(field.id)}" data-change="wbFieldId" data-a1="$el"${dis}>`
    + `<div class="wb-error" id="wizards-f-id-problem" role="alert"></div>${err('id')}</div>`;
  const labelRow = `<div class="form-group">${label('wizards-f-label', t('Label'))}<input class="form-control" id="wizards-f-label" maxlength="200" value="${escAttr(field.label || '')}" data-input="wbFieldInput" data-a1="label" data-a2="$el"${dis}>${err('label')}</div>`;
  const helpRow = `<div class="form-group">${label('wizards-f-help', t('Help'))}<input class="form-control" id="wizards-f-help" maxlength="2000" value="${escAttr(field.help || '')}" data-input="wbFieldInput" data-a1="help" data-a2="$el"${dis}>${err('help')}</div>`;
  const requiredRow = `<label class="wb-check"><input type="checkbox" id="wizards-f-required" data-change="wbFieldRequired" data-a1="$el"${field.required === false ? '' : ' checked'}${dis}> ${escHtml(t('Required'))}</label>`;
  const condition = wbConditionHtml('field', field.show_if, fieldCands, dis);
  return stepBlock
    + `<fieldset class="wb-fieldset"><legend>${escHtml(t('Field'))}</legend>`
    + idRow + typeSelect + labelRow + helpRow + requiredRow + typeOptions + defaultRow
    + err('_') + condition + `</fieldset>`;
}

/** A show_if editor: operator, earlier field, and the value it compares with.
 *  @param {'step'|'field'} where @param {any} condition @param {string[]} candidates @param {string} dis */
function wbConditionHtml(where, condition, candidates, dis) {
  const op = wbConditionOp(condition);
  const ref = condition ? condition.field : '';
  const value = condition ? (condition.equals ?? (condition.in ? condition.in.join(', ') : '')) : '';
  const ops = [['', t('Always shown')], ['equals', t('Equals')], ['in', t('One of')], ['not_empty', t('Is answered')], ['empty', t('Is not answered')]];
  const refs = candidates.length
    ? `<select class="form-control" id="wizards-${where}-cond-ref" aria-label="${escAttr(t('Question'))}" data-change="wbCondRef" data-a1="${where}" data-a2="$el"${dis}>`
      + `${_wbFieldOptionsHtml(ref, candidates)}</select>`
    : `<p class="logs-meta">${escHtml(t('Nothing is asked before this, so it cannot depend on an answer.'))}</p>`;
  const showValue = op === 'equals' || op === 'in';
  const fixed = op === 'equals' ? wbFixedValues(_wbFieldById(ref)) : [];
  const valueId = `wizards-${where}-cond-value`;
  const valueHtml = fixed.length
    ? `<select class="form-control" id="${valueId}" aria-label="${escAttr(t('Value'))}" data-change="wbCondValue" data-a1="${where}" data-a2="$el"${dis}>${_wbValueOptionsHtml(fixed, String(value))}</select>`
    : `<input class="form-control" id="${valueId}" aria-label="${escAttr(t('Value'))}" value="${escAttr(value)}" placeholder="${escAttr(op === 'in' ? t('a, b, c') : t('value'))}" data-input="wbCondValue" data-a1="${where}" data-a2="$el"${dis}>`;
  return `<div class="wb-condition"><div class="form-label">${escHtml(t('Show when'))}</div>`
    + `<select class="form-control" id="wizards-${where}-cond-op" aria-label="${escAttr(t('Show when'))}" data-change="wbCondOp" data-a1="${where}" data-a2="$el"${dis}>`
    + ops.map(([v, label]) => `<option value="${v}"${v === op ? ' selected' : ''}>${escHtml(label)}</option>`).join('')
    + `</select>`
    + (op ? refs : '')
    + (showValue ? valueHtml : '')
    + `</div>`;
}

/** The right pane's two tabs. */
function wbRenderTabs() {
  const template = _wbEl('wizards-template');
  if (template && wbState.draft && template.value !== wbState.draft.template) template.value = wbState.draft.template;
  wbRenderPlaceholders();
  const tabs = ['template', 'try'];
  for (const name of tabs) {
    const tab = _wbEl(`wizards-tab-${name}`);
    const panel = _wbEl(`wizards-panel-${name}`);
    if (tab) { tab.classList.toggle('active', wbState.tab === name); tab.setAttribute('aria-selected', String(wbState.tab === name)); }
    if (panel) panel.hidden = wbState.tab !== name;
  }
  wbRenderTryResult();
}

/** The sample-answer inputs of the Try it pane. What was typed survives a
 *  redraw, so a field edit does not clear the answers beside it. */
function wbRenderTryFields() {
  const box = _wbEl('wizards-try-fields');
  if (!box || !wbState.draft) return;
  const typed = {};
  document.querySelectorAll('[data-wb-try]').forEach((el) => {
    typed[/** @type {HTMLElement} */ (el).dataset.wbTry || ''] = /** @type {HTMLInputElement} */ (el).value;
  });
  box.innerHTML = wbState.draft.steps.flatMap((step) => step.fields.map((field) => {
    const id = `wizards-try-${escAttr(field.id)}`;
    const value = typed[field.id] ?? (field.default === undefined || typeof field.default === 'object' ? '' : String(field.default));
    const fixed = wbFixedValues(field);
    const control = fixed.length
      ? `<select class="form-control" id="${id}" data-wb-try="${escAttr(field.id)}">${_wbValueOptionsHtml([['', t('Choose…')], ...fixed], value)}</select>`
      : `<input class="form-control" id="${id}" data-wb-try="${escAttr(field.id)}" value="${escAttr(value)}">`;
    return `<div class="form-group"><label class="form-label" for="${id}">${escHtml(field.label || field.id)}</label>${control}`
      + `<div class="logs-meta">${escHtml(_wbTryHint(field.type))}</div></div>`;
  })).join('');
}

/** How to type a sample answer for a type that has no plain form. */
function _wbTryHint(type) {
  switch (type) {
    case 'host': case 'site': case 'credential': case 'task': case 'policy': return t('{type}: its id', { type: wbTypeLabel(type) });
    case 'hosts': return t('Hosts: ids, separated by commas');
    case 'multi_choice': return t('Multiple choice: separated by commas');
    case 'tag': return t('Tag: its name');
    case 'duration': return t('Duration: seconds');
    case 'schedule': return t('Schedule: minute hour day month weekday, such as 0 3 * * 1');
    default: return wbTypeLabel(type);
  }
}

function wbRenderPlaceholders() {
  const list = _wbEl('wizards-placeholders');
  if (!list || !wbState.draft) return;
  const items = wbPlaceholders(wbState.draft.steps);
  list.innerHTML = items.length
    ? items.map((p, i) => `<button type="button" class="btn btn-xs btn-outline mono" data-act="wbInsertPlaceholder" data-a1="${i}" title="${escAttr(p.insert)}">${escHtml(p.label)}</button>`).join(' ')
    : `<span class="logs-meta">${escHtml(t('Add a field and its placeholder appears here.'))}</span>`;
}

function wbRenderTryResult() {
  const box = _wbEl('wizards-try-result');
  if (!box) return;
  const result = wbState.tryResult;
  if (!result) { box.textContent = ''; return; }
  box.textContent = '';
  const errors = document.createElement('div');
  errors.className = 'wb-error';
  errors.textContent = (result.errors || []).join('\n');
  const pre = document.createElement('pre');
  pre.className = 'wb-try-object';
  pre.textContent = result.object ? JSON.stringify(result.object, null, 2) : '';
  box.append(errors, pre);
}

/** The errors the save path returned. Each one is drawn beside the step or
 *  field it names, and every one is also listed here, so none can be missed
 *  behind a selection. */
function wbRenderErrors() {
  const general = _wbEl('wizards-errors');
  if (!general) return;
  const steps = wbState.draft ? wbState.draft.steps : [];
  const items = wbState.errors.map((e) => {
    if (e.where === 'step' || e.where === 'field') {
      const place = steps[e.stepIndex] ? (steps[e.stepIndex].title || steps[e.stepIndex].id) : '';
      const where = e.where === 'field' && steps[e.stepIndex] && steps[e.stepIndex].fields[e.fieldIndex]
        ? t('Step {step}, field {id}', { step: place, id: steps[e.stepIndex].fields[e.fieldIndex].id })
        : t('Step {step}', { step: place });
      return `<div class="editor-error show"><strong>${escHtml(where)}:</strong> ${escHtml(e.message)}</div>`;
    }
    return `<div class="editor-error show">${escHtml(e.message)}</div>`;
  });
  general.innerHTML = items.join('');
  for (const id of ['name', 'slug', 'description', 'target', 'template']) {
    const el = _wbEl(`wizards-err-${id}`);
    if (!el) continue;
    const own = wbState.errors.filter((e) => e.where === 'input' && e.input === id);
    el.textContent = own.map((e) => e.message).join(' ');
  }
  wbRenderSteps();
  wbRenderFields();
}

/** @param {number} si */
function _wbStepErrors(si) {
  return wbState.errors.filter((e) => (e.where === 'step' || e.where === 'field') && e.stepIndex === si);
}

/** @param {number} si @param {number} fi */
function _wbFieldErrors(si, fi) {
  return wbState.errors.filter((e) => e.where === 'field' && e.stepIndex === si && e.fieldIndex === fi);
}

/** Puts focus on a control that now exists, after a redraw. */
function _wbFocus(selector) {
  const el = /** @type {HTMLElement|null} */ (document.querySelector(selector));
  if (el) el.focus();
}

/* ── Actions on steps and fields ─────────────────────────────────────── */

/** @param {number} i */
function wbSelectStep(i) {
  wbState.si = i;
  wbState.fi = 0;
  wbRenderSteps();
  wbRenderFields();
  _wbFocus(`[data-act="wbSelectStep"][data-a1="${i}"]`);
}

/** @param {number} i */
function wbSelectField(i) {
  wbState.fi = i;
  wbRenderFields();
  _wbFocus(`[data-act="wbSelectField"][data-a1="${i}"]`);
}

function wbAddStepAct() {
  if (!wbState.draft) return;
  const r = wbAddStep(wbState.draft.steps);
  if (r.problem) { showToast(r.problem, 'error'); return; }
  wbState.draft.steps = r.steps;
  wbState.si = r.index;
  wbState.fi = 0;
  wbMarkDirty();
  wbRenderSteps();
  wbRenderFields();
  wbRenderPlaceholders();
  wbRenderTryFields();
  _wbFocus('#wizards-step-title');
}

/** @param {number} i */
function wbDeleteStepAct(i) {
  if (!wbState.draft) return;
  const steps = wbState.draft.steps;
  const r = wbRemoveStep(steps, i);
  if (r.problem) { showToast(r.problem, 'error'); return; }
  // A condition inside the step itself goes with it and is nobody's concern.
  const usages = steps[i].fields.flatMap((f) => wbUsages(steps, wbState.draft.template, f.id))
    .filter((u) => u.stepIndex !== i);
  const go = () => {
    wbState.draft.steps = r.steps;
    wbState.si = wbSelectionAfterRemove(steps.length, i);
    wbState.fi = 0;
    wbState.errors = [];
    wbMarkDirty();
    wbRenderBuilder();
    _wbFocus(`[data-act="wbSelectStep"][data-a1="${Math.max(0, wbState.si)}"]`);
  };
  if (!usages.length) { go(); return; }
  confirmModal([t('Questions in "{step}" are still used by {names}.', { step: steps[i].title || steps[i].id, names: _wbUsageNames(usages) }), _wbUsageAdvice(usages)].join(' '), {
    title: t('Delete step'), confirmText: t('Delete'), danger: true,
  }).then((ok) => { if (ok) go(); });
}

/** @param {number} i @param {number} delta */
function wbMoveStepBy(i, delta) {
  if (!wbState.draft) return;
  const r = wbMoveStep(wbState.draft.steps, i, i + delta);
  if (r.problem) { showToast(r.problem, 'error'); return; }
  wbState.draft.steps = r.steps;
  wbState.si = i + delta;
  wbState.fi = 0;
  _wbForgetErrors();
  wbMarkDirty();
  wbRenderSteps();
  wbRenderFields();
  _wbFocus(`[data-wb-move="step-${i + delta}-${delta < 0 ? 'up' : 'down'}"]`);
}

function wbAddFieldAct() {
  if (!wbState.draft) return;
  const type = /** @type {HTMLSelectElement} */ (_wbEl('wizards-new-field-type')).value || 'text';
  const r = wbAddField(wbState.draft.steps, wbState.si, type);
  if (r.problem) { showToast(r.problem, 'error'); return; }
  wbState.draft.steps = r.steps;
  wbState.fi = r.index;
  wbMarkDirty();
  wbRenderSteps();
  wbRenderFields();
  wbRenderPlaceholders();
  wbRenderTryFields();
  _wbFocus('#wizards-f-id');
}

/** What deleting does about the uses, naming only the kinds there are.
 *  @param {any[]} usages */
function _wbUsageAdvice(usages) {
  const template = usages.some((u) => u.kind === 'template');
  const condition = usages.some((u) => u.kind === 'condition');
  return [condition ? t('Deleting it removes those conditions.') : '',
    template ? t('You will need to change the template yourself.') : ''].filter(Boolean).join(' ');
}

/** @param {any[]} usages */
function _wbUsageNames(usages) {
  const names = usages.map((u) => (u.kind === 'template' ? t('the template')
    : t('a condition on {label}', { label: u.label })));
  return [...new Set(names)].join(', ');
}

/** @param {number} i */
function wbDeleteField(i) {
  if (!wbState.draft) return;
  const steps = wbState.draft.steps;
  const step = steps[wbState.si];
  const field = step && step.fields[i];
  if (!field) return;
  const usages = wbUsages(steps, wbState.draft.template, field.id);
  const go = () => {
    const r = wbRemoveField(wbState.draft.steps, wbState.si, i);
    if (r.problem) { showToast(r.problem, 'error'); return; }
    wbState.draft.steps = r.steps;
    wbState.fi = wbSelectionAfterRemove(step.fields.length, i);
    wbState.errors = [];
    wbMarkDirty();
    wbRenderBuilder();
    _wbFocus(`[data-act="wbSelectField"][data-a1="${Math.max(0, wbState.fi)}"]`);
  };
  if (!usages.length) {
    const r = wbRemoveField(steps, wbState.si, i);
    if (r.problem) { showToast(r.problem, 'error'); return; }
    go();
    return;
  }
  const names = _wbUsageNames(usages);
  confirmModal([t('"{id}" is still used by {names}.', { id: field.id, names }), _wbUsageAdvice(usages)].join(' '), {
    title: t('Delete field'), confirmText: t('Delete'), danger: true,
  }).then((ok) => { if (ok) go(); });
}

/** @param {number} i @param {number} delta */
function wbMoveFieldBy(i, delta) {
  if (!wbState.draft) return;
  const r = wbMoveField(wbState.draft.steps, wbState.si, i, i + delta);
  if (r.problem) { showToast(r.problem, 'error'); return; }
  wbState.draft.steps = r.steps;
  wbState.fi = i + delta;
  _wbForgetErrors();
  wbMarkDirty();
  wbRenderSteps();
  wbRenderFields();
  _wbFocus(`[data-wb-move="field-${i + delta}-${delta < 0 ? 'up' : 'down'}"]`);
}

/** Text in a step's title or help: no redraw, so typing keeps its place.
 *  @param {string} key @param {any} el */
function wbStepInput(key, el) {
  if (!wbState.draft) return;
  const value = String(el.value);
  wbState.draft.steps = wbUpdateStep(wbState.draft.steps, wbState.si, { [key]: value === '' ? undefined : value });
  if (key === 'title') {
    const label = document.querySelector(`[data-wb-step-label="${wbState.si}"]`);
    if (label) label.textContent = value || wbState.draft.steps[wbState.si].id;
  }
  wbMarkDirty();
}

/** Text in a field's label or help, typed live. @param {string} key @param {any} el */
function wbFieldInput(key, el) {
  if (!wbState.draft) return;
  const value = String(el.value);
  wbState.draft.steps = wbUpdateField(wbState.draft.steps, wbState.si, wbState.fi, { [key]: value === '' ? undefined : value });
  wbMarkDirty();
}

/** A number or text property, typed live. Nothing is redrawn: a redraw would
 *  take the input, and the keyboard's place, away.
 *  @param {string} key @param {any} el */
function wbFieldProp(key, el) {
  if (!wbState.draft) return;
  const raw = String(el.value).trim();
  let value;
  if (raw === '') value = undefined;
  else if (['min', 'max', 'min_length', 'max_length'].includes(key)
    || (key === 'default' && ['number', 'duration'].includes(_wbCurrentField().type))) value = Number(raw);
  else if (key === 'default' && _wbCurrentField().type === 'bool') value = raw === 'true';
  else value = raw;
  wbState.draft.steps = wbUpdateField(wbState.draft.steps, wbState.si, wbState.fi, { [key]: value });
  wbMarkDirty();
}

/** @param {any} el */
function wbFieldOptions(el) {
  if (!wbState.draft) return;
  const options = wbParseOptions(el.value);
  wbState.draft.steps = wbUpdateField(wbState.draft.steps, wbState.si, wbState.fi, { options: options.length ? options : undefined, labels: wbParseLabels(el.value) });
  wbMarkDirty();
}

/** @param {any} el */
function wbFieldType(el) {
  if (!wbState.draft) return;
  const field = _wbCurrentField();
  if (!field) return;
  const next = wbChangeFieldType(field, el.value);
  wbState.draft.steps = wbState.draft.steps.map((s, i) => (i === wbState.si
    ? { ...s, fields: s.fields.map((f, j) => (j === wbState.fi ? next : f)) } : s));
  wbMarkDirty();
  wbRenderFields();
  wbRenderPlaceholders();
  _wbFocus('#wizards-f-type');
}

/** @param {any} el */
function wbFieldRequired(el) {
  if (!wbState.draft) return;
  wbState.draft.steps = wbUpdateField(wbState.draft.steps, wbState.si, wbState.fi, { required: !!el.checked });
  wbMarkDirty();
}

/** An id is committed on change: a half-typed id would rename conditions and
 *  placeholders for every keystroke.
 *  @param {any} el */
function wbFieldId(el) {
  if (!wbState.draft) return;
  const field = _wbCurrentField();
  if (!field) return;
  const oldId = field.id;
  const newId = String(el.value).trim();
  const r = wbRenameField(wbState.draft.steps, oldId, newId);
  const problem = _wbEl('wizards-f-id-problem');
  if (problem) problem.textContent = r.error || '';
  if (r.error) {
    el.value = oldId;
    return;
  }
  wbState.draft.steps = r.steps;
  if (newId !== oldId) wbState.draft.template = wbRenameInTemplate(wbState.draft.template, oldId, newId);
  const shown = document.querySelector(`[data-wb-drag="field"][data-index="${wbState.fi}"] code`);
  if (shown) shown.textContent = newId;
  wbMarkDirty();
  wbRenderTabs();
}

/** A condition's operator changed: the value and reference controls follow. */
function _wbCondition(where) {
  if (where === 'step') return wbState.draft.steps[wbState.si].show_if || null;
  const field = _wbCurrentField();
  return field ? field.show_if || null : null;
}

/** @param {'step'|'field'} where @param {any} condition */
function _wbSetCond(where, condition) {
  wbState.draft.steps = wbSetCondition(wbState.draft.steps, wbState.si,
    where === 'step' ? null : wbState.fi, condition);
}

/** @param {'step'|'field'} where @param {any} el */
function wbCondOp(where, el) {
  if (!wbState.draft) return;
  const cands = where === 'step' ? wbFieldIdsBefore(wbState.draft.steps, wbState.si, null)
    : wbFieldIdsBefore(wbState.draft.steps, wbState.si, wbState.fi);
  const op = String(el.value);
  if (!op) { _wbSetCond(where, null); } else {
    // The nearest question before this one is the likeliest to decide it.
    const current = _wbCondition(where);
    const ref = (current && current.field) || cands[cands.length - 1] || '';
    const first = wbFixedValues(_wbFieldById(ref))[0];
    _wbSetCond(where, ref ? wbConditionFor(op, ref, first ? first[0] : '', _wbFieldTypeOf(ref)) : null);
    if (!ref) showToast(t('Nothing is asked before this, so it cannot depend on an answer.'), 'info');
  }
  wbRefreshAfterCondition(el.id);
}

/** @param {string} id @returns {any} */
function _wbFieldById(id) {
  for (const step of (wbState.draft ? wbState.draft.steps : [])) for (const f of step.fields) if (f.id === id) return f;
  return null;
}

/** @param {string} id */
function _wbFieldTypeOf(id) {
  return (_wbFieldById(id) || {}).type || '';
}

/** @param {'step'|'field'} where @param {any} el */
function wbCondRef(where, el) {
  if (!wbState.draft) return;
  const current = _wbCondition(where);
  if (!current) return;
  const op = wbConditionOp(current);
  const ref = String(el.value) || current.field;
  // What another question was compared with says nothing about this one.
  const first = wbFixedValues(_wbFieldById(ref))[0];
  _wbSetCond(where, wbConditionFor(op, ref, first ? first[0] : '', _wbFieldTypeOf(ref)));
  wbRefreshAfterCondition(el.id);
}

/** @param {'step'|'field'} where @param {any} el */
function wbCondValue(where, el) {
  if (!wbState.draft) return;
  const current = _wbCondition(where);
  if (!current || !current.field) return;
  const op = 'in' in current ? 'in' : 'equals';
  _wbSetCond(where, wbConditionFor(op, current.field, String(el.value), _wbFieldTypeOf(current.field)));
  wbMarkDirty();
}

/** @param {string} focusId the control that was used; the redraw replaced it */
function wbRefreshAfterCondition(focusId) {
  wbMarkDirty();
  wbRenderFields();
  _wbFocus('#' + focusId);
}

/** Meta inputs (name, slug, description, icon, enabled). @param {string} key @param {any} el */
function wbMetaInput(key, el) {
  if (!wbState.draft) return;
  const before = wbState.draft.name;
  wbState.draft[key] = key === 'enabled' ? !!el.checked : String(el.value);
  if (key === 'name') {
    const taken = wbState.rows.map((row) => row.slug);
    if (wbState.savedId === null && wbState.draft.slug === wbFreeSlug(wbSlugify(before), taken)) {
      wbState.draft.slug = wbFreeSlug(wbSlugify(wbState.draft.name), taken);
      const slug = _wbEl('wizards-slug');
      if (slug) slug.value = wbState.draft.slug;
    }
    const title = _wbEl('wizards-builder-title');
    if (title) title.textContent = String(el.value) || t('Untitled wizard');
  }
  wbMarkDirty();
}

/** @param {any} el */
function wbTargetChange(el) {
  if (!wbState.draft) return;
  const d = wbState.draft;
  const untouched = JSON.stringify({ steps: d.steps, template: d.template }) === JSON.stringify(wbStarter(d.target));
  d.target = String(el.value);
  if (untouched) {
    // Still the starter: give the one for what it makes now.
    Object.assign(d, wbStarter(d.target));
    wbState.si = 0;
    wbState.fi = 0;
    wbState.errors = [];
    wbRenderBuilder();
  }
  wbMarkDirty();
}

/** The template: typed live, no redraw of the editor itself. @param {any} el */
function wbTemplateInput(el) {
  if (!wbState.draft) return;
  wbState.draft.template = String(el.value);
  wbMarkDirty();
}

/** A placeholder inserted at the cursor, which then moves past it.
 *  @param {number} i */
function wbInsertPlaceholder(i) {
  if (!wbState.draft) return;
  const item = wbPlaceholders(wbState.draft.steps)[i];
  const area = _wbEl('wizards-template');
  if (!item || !area) return;
  const start = area.selectionStart ?? area.value.length;
  const end = area.selectionEnd ?? start;
  const r = wbInsertAt(area.value, start, end, item.insert);
  area.value = r.text;
  area.setSelectionRange(r.caret, r.caret);
  area.focus();
  wbState.draft.template = r.text;
  wbMarkDirty();
}

/** @param {string} name */
function wbTab(name) {
  wbState.tab = name;
  if (name === 'try') wbRenderTryFields();
  wbRenderTabs();
  _wbFocus(`#wizards-tab-${name}`);
}

/** Try it: the unsaved definition and sample answers, judged by the server. */
async function wbTryRun() {
  if (!wbState.draft) return;
  /** @type {Record<string, string>} */
  const values = {};
  document.querySelectorAll('[data-wb-try]').forEach((el) => {
    values[/** @type {HTMLElement} */ (el).dataset.wbTry || ''] = /** @type {HTMLInputElement} */ (el).value;
  });
  const d = wbState.draft;
  const body = { target: d.target, steps: d.steps, template: d.template,
    answers: wbSampleAnswers(d.steps, values) };
  try {
    wbState.tryResult = await apiJson('/api/v1/wizards/try/', { method: 'POST', body: JSON.stringify(body) });
  } catch (err) {
    const data = /** @type {any} */ (err).body || {};
    wbState.tryResult = { object: null, errors: data.errors || [data.error || (err instanceof Error ? err.message : '')] };
  }
  wbRenderTryResult();
}

/* ── Save ────────────────────────────────────────────────────────────── */

/** Shows a refusal from the save path. Inside the builder each message goes
 *  to the step, field or input it names; anywhere else (import, duplicate) the
 *  messages are shown together, so none is lost.
 *  @param {any} err */
function _wbShowRefusal(err) {
  const body = err && err.body;
  const messages = body && Array.isArray(body.errors) ? body.errors
    : body && typeof body.error === 'string' && body.error ? [body.error] : [];
  if (messages.length && wbState.mode === 'builder' && wbState.draft) {
    wbState.errors = wbMapServerErrors(body, wbState.draft.steps);
    const first = wbState.errors.find((e) => e.where === 'step' || e.where === 'field');
    if (first) {
      wbState.si = first.stepIndex;
      wbState.fi = first.fieldIndex === null ? 0 : first.fieldIndex;
    }
    wbRenderBuilder();
    return;
  }
  if (messages.length) {
    showToast(messages.join(' '), 'error');
    return;
  }
  showToast(err instanceof Error ? err.message : t('Request failed'), 'error');
}

/** Saves the draft: a new wizard is created, a saved one updated. */
async function wizardSave() {
  const d = wbState.draft;
  if (!d) return;
  const payload = JSON.stringify(wbPayload(d));
  try {
    const path = wbState.savedId === null ? '/api/v1/wizards/'
      : `/api/v1/wizards/${encodeURIComponent(wbState.savedId)}/`;
    const saved = await apiJson(path, { method: wbState.savedId === null ? 'POST' : 'PUT', body: payload });
    wbState.savedId = saved.id;
    wbState.draft = wbDraftFromRow(saved);
    wbState.saved = wbSnapshot(wbState.draft);
    wbState.errors = [];
    wbState.dirty = false;
    showToast(t('Wizard saved.'), 'success');
    wbRenderBuilder();
    wbMarkDirty();
    await wizardsLoad();
  } catch (err) {
    _wbShowRefusal(err);
  }
}

/* ── Drag to reorder ─────────────────────────────────────────────────── */

/** Steps and fields move by dragging a row onto another row of the same list.
 *  The keyboard buttons do the same job. */
function _wbWireDrag() {
  for (const id of ['wizards-steps', 'wizards-fields']) {
    const list = _wbEl(id);
    if (!list) continue;
    list.addEventListener('dragstart', (/** @type {DragEvent} */ ev) => {
      const row = /** @type {HTMLElement|null} */ (/** @type {HTMLElement} */ (ev.target).closest('[data-wb-drag]'));
      if (!row || !ev.dataTransfer) return;
      ev.dataTransfer.setData('text/plain', `${row.dataset.wbDrag}:${row.dataset.index}`);
      ev.dataTransfer.effectAllowed = 'move';
    });
    list.addEventListener('dragover', (/** @type {DragEvent} */ ev) => {
      if (ev.target && /** @type {HTMLElement} */ (ev.target).closest('[data-wb-drag]')) ev.preventDefault();
    });
    list.addEventListener('drop', (/** @type {DragEvent} */ ev) => {
      const row = /** @type {HTMLElement|null} */ (/** @type {HTMLElement} */ (ev.target).closest('[data-wb-drag]'));
      if (!row || !ev.dataTransfer) return;
      ev.preventDefault();
      const [kind, from] = ev.dataTransfer.getData('text/plain').split(':');
      const to = Number(row.dataset.index);
      if (kind !== row.dataset.wbDrag || from === undefined || Number(from) === to) return;
      if (kind === 'step') wbMoveStepBy(Number(from), to - Number(from));
      else wbMoveFieldBy(Number(from), to - Number(from));
    });
  }
}

/* ── Page entry ──────────────────────────────────────────────────────── */

// The page's entry is wired through navigateTo, which vigil-nav.js owns; a
// script loaded without it (a unit test) has no page to open.
if (typeof navigateTo === 'function') {
  const _wbNavigateTo = navigateTo;
  window.navigateTo = function (page) {
    const shown = _wbEl('page-wizards');
    const here = !!shown && shown.classList.contains('active');
    _wbNavigateTo(page);
    if (page === 'wizards') {
      wbState.filter = '';
      // A wizard being answered waits for someone who went to look something
      // up; the sidebar's own entry, pressed while here, goes to the library.
      if (wbState.mode === 'runner' && !here) return;
      if (wbState.mode !== 'list' && !wbState.dirty) _wbClose();
      if (wbState.mode !== 'builder' && _wbEl('wizards-rows')) wizardsLoad();
    }
  };
}

if (typeof document !== 'undefined' && document.readyState !== 'loading') {
  _wbWireDrag();
} else if (typeof document !== 'undefined') {
  document.addEventListener('DOMContentLoaded', _wbWireDrag);
}
