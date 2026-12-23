// @ts-check
/** One row of GET /api/v1/tasks/editor-templates/, which this page caches in
 *  _editorTemplates: a real task file the server ships, with `label` and `group`
 *  for the picker's two-line row. */
/** @typedef {{id: string, label: string, group: string, filename: string, yaml: string}} EditorTemplate */
// vigil-tasks.js
// Owns: Tasks page — library grid, task editor (YAML + preview), fork,
//   deploy launcher, community-submit (GitHub PR). The Community page's own
//   grids live in vigil-community.js.
// HTML: templates/pages/_tasks.html,
//   templates/pages/_task_editor.html, modals in templates/base.html.
// Depends on: vigil-utils.js (apiJson, showToast, escHtml),
//   vigil-deploy.js (openDeployModal triggered from def cards).
// API: /api/v1/tasks/history/, /api/v1/tasks/definitions/{,validate/,fork/,...}

/* ── Editor: default YAML + canned templates ─────────────────────────── */
const DEFAULT_YAML_TEMPLATE = `name: New Task
description: What this task does, and when to run it.
risk: standard

# Optional: restrict when tasks are dispatched (server timezone).
# schedule:
#   window:
#     start_hour: 8      # 0-23
#     start_minute: 0    # 0-59 (default 0)
#     end_hour: 17       # inclusive; end_minute 0 runs through :59
#     end_minute: 0      # 0-59 (default 0); non-zero ends exactly then
#     days: [mon, tue, wed, thu, fri]

# Optional: retry on failure
# on_failure:
#   retry:
#     attempts: 3
#     delay_seconds: 60

# Optional: require specific output (supports \${{ inputs.x }} variables)
# success_criteria:
#   exit_code: 0
#   output_contains: "restarted"
#   output_regex: "^OK"

actions:
  - id: step1
    type: restart_service
    params:
      service_name: nginx
`;

/* The editor's "Start from a template" list lives on the server: one YAML file
   per template under apps/tasks/editor_templates/, served by
   GET /api/v1/tasks/editor-templates/. Each is a real task file a test can
   prove valid, rather than a string literal kept in sync by hand. Fetched once
   per page load and held here; the picker and the loader read this cache. */
/** @type {EditorTemplate[]|null} */
let _editorTemplates = null;

async function _loadEditorTemplates() {
  if (_editorTemplates) return _editorTemplates;
  try {
    const body = await apiJson('/api/v1/tasks/editor-templates/');
    _editorTemplates = body.results || [];
  } catch (e) {
    showToast(t('Could not load the task templates: {msg}', { msg: e.message }), 'error');
    _editorTemplates = [];
  }
  return _editorTemplates;
}

function _populateTemplatePicker() {
  // One template file per example on the server, so this fetches the list once
  // and opens a search modal over the result rather than an in-page constant.
  const btn = /** @type {HTMLElement|null} */ (document.getElementById('editor-template-btn'));
  if (!btn || btn.dataset.wired) return;
  btn.dataset.wired = '1';
  btn.addEventListener('click', async () => {
    const templates = await _loadEditorTemplates();
    if (!templates.length) return;
    openPicker({
      type: 'editor_template',
      title: t('Start from a template'),
      allowAdd: false,
      items: templates.map(row => ({ key: row.id, name: row.label, meta: row.group })),
      onSelect: (item) => loadEditorTemplate(item.key),
    });
  });
}

/** @param {string|null|undefined} id @returns {void} */
function loadEditorTemplate(id) {
  if (!id) return;
  const tpl = (_editorTemplates || []).find(t => t.id === id);
  if (!tpl) return;
  const ta = /** @type {HTMLTextAreaElement} */ (document.getElementById('editor-yaml'));
  const current = (ta.value || '').trim();
  const isPristine = !current || current === DEFAULT_YAML_TEMPLATE.trim();
  if (!isPristine && !confirm(t('Replace the current YAML with the selected template?'))) return;
  ta.value = tpl.yaml;
  onEditorInput();
}

/** A "relevant" expression as the parser returns it: a fold of probes, so a node
 *  is either an `op` over its `items` or one `probe`. _relevantTreeHtml walks it. */
/** @typedef {{op: string, items: RelevantNode[]} | {probe: {type?: string|null, params: Record<string, unknown>}}} RelevantNode */
/** A step as the editor renders it — an `actions` entry or a `flow` one; a flow
 *  step carries its condition (`when`) and what it declares (`outputs`). */
/** @typedef {{type?: string, label?: string|null, id?: string, when?: string|null, outputs?: string[]|null, script_sha256?: string|null, script_sha256_legacy?: string|null}} EditorAction */
/** A `flow` entry the editor's preview draws: a branch (`if`/`then`/`else`), a
 *  task pulled in by name (`use`), or a plain step. One shape per kind, and
 *  _flowNodeHtml tests for them in that order. */
/** @typedef {{type?: string, label?: string|null, id?: string, when?: string|null, outputs?: string[]|null, script_sha256?: string|null, script_sha256_legacy?: string|null, use?: string, if?: string, then?: object[], else?: object[]}} FlowNode */
/** The editor's preview of one parsed document. `inputs` are the questions the
 *  deploy form asks, and a container step carries `params`, whose values are
 *  whatever YAML put there — this page escapes them all before drawing them. */
/** @typedef {{name?: string|null, description?: string|null, derived_risk?: string, risk?: string, relevant?: RelevantNode|{all?: RelevantNode[]}|null, actions?: EditorAction[], flow?: FlowNode[], inputs?: {id: string, type?: string, label?: string|null, choices?: {value: string}[], default?: unknown}[], warnings?: string[], author?: string, created?: string}} EditorSpec */
/** A definition row of the library or community grid: only what _renderTaskGrid
 *  reads before handing the row on to defCardHtml, which draws from the whole
 *  object and needs no declared fields to do it. */
/** @typedef {{name?: string|null, description?: string|null, relevance?: string|null, parsed_spec?: EditorSpec|null}} TaskGridRow */
/** @typedef {{valid: boolean, error?: string, spec?: EditorSpec|null}} ValidateResponse */
let editorState = {
  definitionId: null,   // null when creating
  lastParsedSpec: null,
  validateTimer: null,
};

/* ── Definition card rendering ───────────────────────────────────────── */
function riskBadgeHtml(risk) {
  const label = { low: t('Low'), standard: t('Standard'), high: t('High') }[risk] || t('Standard');
  return `<span class="risk-badge risk-${risk}">${escHtml(t('{label} risk', { label }))}</span>`;
}

function defCardHtml(def, opts) {
  const actions = def.parsed_spec && def.parsed_spec.actions ? def.parsed_spec.actions.length : def.action_count || 0;
  const updated = def.updated_at ? new Date(def.updated_at).toLocaleDateString() : '';
  // YAML-declared author/created take precedence over local owner_username
  // and updated_at — they're the authoritative attribution from the
  // task's submitter (community PR flow auto-fills both).
  const yamlAuthor = def.parsed_spec && def.parsed_spec.author;
  const yamlCreated = def.parsed_spec && def.parsed_spec.created;
  const authorLabel = yamlAuthor
    ? escHtml(t('by {name}', { name: yamlAuthor }))
    : (opts.showOwner && def.owner_username ? escHtml(t('by {name}', { name: def.owner_username })) : '');
  const dateLabel = yamlCreated ? escHtml(yamlCreated) : escHtml(updated);
  const attribution = (dateLabel || authorLabel)
    ? `<span class="dot-sep">·</span><span>${[dateLabel, authorLabel].filter(Boolean).join(' · ')}</span>`
    : '';
  // Community cards live in vigil-community.js now — this renders the
  // operator's own library only.
  const id = escAttr(def.id);
  const name = def.name || t('Untitled');
  const actions_ = def.archived_at
    ? [{ attrs: `data-def-restore="${id}"`, label: t('Restore'), kind: 'btn-mint' }]
    : [{ attrs: `data-def-deploy="${id}"`, label: t('Deploy'), kind: 'btn-mint' },
      { attrs: `data-def-edit="${id}"`, label: t('Edit'), menu: true },
      { attrs: `data-def-archive="${id}"`, label: t('Archive'), menu: true }];
  return `
    <div class="def-card">
      <input type="checkbox" data-def-tick="${id}" aria-label="${escAttr(t('Select {name}', { name }))}"${opts.ticked ? ' checked' : ''}>
      <div class="def-card-body">
        <button class="name-link def-card-title" type="button" data-def-edit="${id}">${escHtml(name)}</button>
        <div class="def-card-desc">${escHtml(def.description || t('No description provided.'))}</div>
        <div class="def-card-meta">
          ${riskBadgeHtml(def.risk_level || 'standard')}
          <span class="dot-sep">·</span>
          <span>${escHtml(tn('{n} action', '{n} actions', actions))}</span>
          ${(def.parsed_spec || {}).flow ? `<span class="chip">${escHtml(t('branches'))}</span>` : ''}
          ${(def.parsed_spec || {}).relevant ? `<span class="chip">${escHtml(t('applies when…'))}</span>` : ''}
          ${(def.parsed_spec || {}).severity ? `<span class="chip chip-rose" title="${escAttr(t('A detection task: a match is a {severity} finding', { severity: def.parsed_spec.severity }))}">${escHtml(t('detection ·'))} ${escHtml(def.parsed_spec.severity)}</span>` : ''}
          ${def.content_source && def.content_source !== 'organization' ? `<span class="chip chip-muted">${escHtml(def.content_source)}</span>` : ''}
          ${attribution}
        </div>
        ${_defLastRunHtml(def.last_run)}
      </div>
      ${moreActions(name, actions_)}
    </div>`;
}

// The task's most recent run, as a small donut and a line of counts.
function _defLastRunHtml(last) {
  if (!last || !last.hosts || typeof donutHtml !== 'function') return '';
  const segs = stateSegments(last.states);
  const words = segs.map(s => `${s.value} ${s.label}`).join(', ');
  const when = last.created_at ? new Date(last.created_at).toLocaleDateString() : '';
  return `<div class="def-card-run" title="${escAttr(t('Last run: {words}', { words }))}">
    ${donutHtml(segs, { size: 30, legend: false, title: t('Last run') })}
    <span>${escHtml(when ? t('Last run {when}: {words}', { when, words }) : t('Last run: {words}', { words }))}</span>
  </div>`;
}

const LIBRARY_EMPTY_HTML = `
  <div class="empty-state">
    <div class="empty-state-icon">
      <svg viewBox="0 0 24 24"><polyline points="9 11 12 14 22 4"/><path d="M21 12v7a2 2 0 01-2 2H5a2 2 0 01-2-2V5a2 2 0 012-2h11"/></svg>
    </div>
    <div class="empty-state-title">${escHtml(t('No tasks yet'))}</div>
    <div class="empty-state-desc">${escHtml(t('Create your first task — describe what it does and list the actions that run in order.'))}</div>
  </div>`;

// Cached unfiltered list so search is purely client-side and instant.
/** @type {{library: TaskGridRow[]}} */
const taskGridCache = { library: [] };
/** The ticked tasks of the library, and the ones on screen. */
const taskPicks = { ticked: /** @type {Set<string>} */ (new Set()), shown: /** @type {any[]} */ ([]) };

function _renderTaskGrid(scope) {
  const cfg = { gridId: 'task-library-grid', searchId: 'task-library-search', empty: LIBRARY_EMPTY_HTML,
                mode: 'library', showOwner: false };
  const grid = document.getElementById(cfg.gridId);
  if (!grid) return;
  const all = taskGridCache[scope] || [];
  const q = (/** @type {HTMLInputElement} */ (document.getElementById(cfg.searchId))?.value || '').trim().toLowerCase();
  let visible = all;
  if (/** @type {HTMLInputElement} */ (document.getElementById('task-library-detections'))?.checked) {
    visible = visible.filter(d => d.parsed_spec && d.parsed_spec.severity);
  }
  if (q) {
    visible = visible.filter(d => {
      const haystack = [
        d.name, d.description, d.relevance,
        ...(d.parsed_spec?.actions || []).map(a => `${a.type} ${a.label || ''}`)
      ].join(' ').toLowerCase();
      return haystack.includes(q);
    });
  }
  // One that is no longer shown is let go, so an action never reaches a hidden task.
  taskPicks.shown = visible;
  taskPicks.ticked = new Set(visible.map((d) => String(d.id)).filter((id) => taskPicks.ticked.has(id)));
  _drawTaskPicks();
  if (!all.length) { grid.innerHTML = cfg.empty; return; }
  if (!visible.length) {
    const safeQ = escHtml(q);
    grid.innerHTML = `<div class="empty-state"><div class="empty-state-title">${escHtml(t('No matches'))}</div><div class="empty-state-desc">${t('No tasks match “{q}”.', { q: safeQ })}</div></div>`;
    return;
  }
  grid.innerHTML = visible.map(d => defCardHtml(d, { mode: cfg.mode, showOwner: cfg.showOwner, ticked: taskPicks.ticked.has(String(d.id)) })).join('');
}

/* ── Ticked tasks ────────────────────────────────────────────────────── */

/** What can be done with the ticked tasks. @returns {TableAction[]} */
function taskPickActions() {
  const archived = taskPicks.shown.some((d) => d.archived_at);
  return [
    ...(taskPicks.ticked.size === 1 && !archived ? [{ key: 'deploy', label: t('Deploy'), kind: 'btn-mint', run: (/** @type {any[]} */ rows) => openDeployModal(rows[0].id) }] : []),
    ...(archived ? [] : [{ key: 'playbook', label: t('Make a playbook'), kind: 'btn-accent', run: playbookOfTasks }]),
    archived ? { key: 'restore', label: t('Restore'), kind: 'btn-mint', run: (/** @type {any[]} */ rows) => setDefinitionsArchived(rows.map((d) => d.id), false) }
      : { key: 'archive', label: t('Archive'), kind: 'btn-outline', run: (/** @type {any[]} */ rows) => setDefinitionsArchived(rows.map((d) => d.id), true) },
  ];
}

/** The bar at the bottom right, and the box that ticks them all. */
function _drawTaskPicks() {
  const bar = document.getElementById('task-library-bar');
  const all = /** @type {HTMLInputElement|null} */ (document.getElementById('task-library-all'));
  if (!bar || !all) return;
  const count = taskPicks.ticked.size;
  bar.hidden = !count;
  bar.innerHTML = count ? pickBarHtml(tn('{n} task selected', '{n} tasks selected', count), taskPickActions()) : '';
  all.checked = count > 0 && count === taskPicks.shown.length;
}

/** The ticked tasks as the steps of a new playbook, in the order they are listed. @param {any[]} rows */
async function playbookOfTasks(rows) {
  navigateTo('playbooks');
  await loadPlaybooks();
  _openEditor({ steps: rows.map((d) => ({ definition_id: d.id, definition_name: d.name, risk: d.risk_level })) }, null);
}

function filterTaskGrid(scope) { _renderTaskGrid(scope); }

async function refreshTaskLibrary(archived) {
  try {
    taskGridCache.library = await apiJson(
      '/api/v1/tasks/definitions/?scope=mine' + (archived ? '&archived=1' : ''));
    _renderTaskGrid('library');
  } catch (e) {
    showLoadFailure(document.getElementById('task-library-grid'), 'the task library', e, () => refreshTaskLibrary(archived));
  }
}

async function forkDefinition(id) {
  try {
    await apiJson(`/api/v1/tasks/definitions/${id}/fork/`, { method: 'POST' });
    showToast(t('Forked into your library'), 'success');
    refreshTaskLibrary();
    const libTab = /** @type {HTMLElement} */ (document.querySelector('[data-tab="tasks-library"]'));
    if (libTab) libTab.click();
  } catch (e) {
    showToast(t('Fork failed: {msg}', { msg: e.message }), 'error');
  }
}

/** Put the task editor aside as it is; the dock brings it back. */
function parkTaskEditor() {
  const name = /^name:\s*["']?(.+?)["']?\s*$/m.exec(/** @type {HTMLTextAreaElement} */ (document.getElementById('editor-yaml')).value);
  pagePark('task-editor', name ? name[1] : t('New Task'), { leave: () => navigateTo('tasks'), back: () => navigateTo('task-editor') });
}

async function openDefinitionEditor(definitionId, initialYaml = null) {
  if (!await pageFree('task-editor')) return;
  editorState.definitionId = definitionId || null;
  document.getElementById('editor-error').classList.remove('show');
  document.getElementById('editor-page-title').innerHTML = (definitionId ? escHtml(t('Edit Task')) : escHtml(t('New Task'))) + '<span>.</span>';
  _populateTemplatePicker();

  if (definitionId) {
    try {
      const def = await apiJson(`/api/v1/tasks/definitions/${definitionId}/`);
      /** @type {HTMLTextAreaElement} */ (document.getElementById('editor-yaml')).value = def.yaml_source || DEFAULT_YAML_TEMPLATE;
    } catch (e) {
      showToast(t('Failed to load task: {msg}', { msg: e.message }), 'error');
      return;
    }
  } else {
    // initialYaml can be passed by suggestAgentUpdate() or other callers to pre-fill the editor
    /** @type {HTMLTextAreaElement} */ (document.getElementById('editor-yaml')).value = initialYaml || DEFAULT_YAML_TEMPLATE;
  }

  navigateTo('task-editor');
  onEditorInput();
}

function onEditorInput() {
  clearTimeout(editorState.validateTimer);
  editorState.validateTimer = setTimeout(validateEditor, 280);
}

async function validateEditor() {
  const yaml = /** @type {HTMLTextAreaElement} */ (document.getElementById('editor-yaml')).value;
  const errBox = document.getElementById('editor-error');
  try {
    const body = await apiJson('/api/v1/tasks/definitions/validate/', {
      method: 'POST',
      body: JSON.stringify({ yaml_source: yaml }),
    });
    editorState.lastParsedSpec = body.parsed_spec;
    errBox.classList.remove('show');
    document.getElementById('editor-preview').classList.remove('preview-stale');
    renderEditorPreview(body.parsed_spec);
  } catch (e) {
    editorState.lastParsedSpec = null;
    errBox.textContent = e.message;
    errBox.classList.add('show');
    // The preview still shows the last valid version — dim it so it is not
    // mistaken for what the current (invalid) YAML would do.
    document.getElementById('editor-preview').classList.add('preview-stale');
  }
}

function renderEditorPreview(spec) {
  const el = /** @type {HTMLElement} */ (document.getElementById('editor-preview'));
  if (!spec) { el.innerHTML = '<div class="preview-heading">—</div>'; return; }
  // The whole task's steps share ONE pastel — the task's derived risk — so a
  // task reads as a single coloured unit rather than a mixed-colour ladder.
  const taskRisk = spec.derived_risk || spec.risk || 'standard';
  // Every interpolation below is escaped, including the param keys and values.
  // Those are not the operator's own words: Suggest Fix pre-fills this editor
  // from container images, package names and CVE fields an agent reported, so
  // a compromised host could otherwise put script into the preview of the task
  // the operator is about to sign.
  const relevantHtml = spec.relevant
    ? `<div class="preview-relevant">
        <div class="preview-relevant-heading">${escHtml(t('Applies when'))}</div>
        <ul class="preview-relevant-list">${_relevantTreeHtml(spec.relevant)}</ul>
        <div class="preview-relevant-note">${escHtml(t('Hosts where this does not hold report Not applicable and run nothing.'))}</div>
      </div>`
    : '';
  const actionsHtml = spec.flow
    ? _flowStepsHtml(spec, taskRisk)
    : spec.actions.map((a, i) => _previewStepHtml(a, i, taskRisk)).join('');
  const inputs = spec.inputs || [];
  let inputsHtml = '';
  if (inputs.length) {
    const rows = inputs.map(i => {
      const sample = i.type === 'choice'
        ? (i.choices || []).map(c => c.value).join(' | ')
        : (i.default !== undefined && i.default !== '' ? String(i.default) : '');
      return `<div class="preview-input-row">
        <span class="mono preview-input-id">${escHtml(i.id)}</span>
        <span class="preview-input-type">${escHtml(i.type)}</span>
        <span class="preview-input-label">${escHtml(i.label || '')}</span>
        <span class="mono preview-input-sample">${escHtml(sample)}</span>
      </div>`;
    }).join('');
    inputsHtml = `
      <div class="preview-inputs">
        <div class="preview-heading preview-heading-sm">${escHtml(t('Inputs (asked at deploy time)'))}</div>
        <div class="preview-input-list">${rows}</div>
      </div>`;
  }
  const warnings = spec.warnings || [];
  const warningsHtml = warnings.length
    ? `<div class="editor-warnings">${warnings.map(w => `<div>${escHtml(w)}</div>`).join('')}</div>`
    : '';
  const hasInlineScript = spec.actions.some(a => a.script_sha256);
  const scriptNote = hasInlineScript
    ? `<div class="preview-script-note">${escHtml(t('Managed hosts run an inline script only if its hash is approved on the host (vigil-agent allow-script). The hash covers the shell as well as the body, so changing either one needs a fresh approval.'))}</div>`
    : '';
  el.innerHTML = `
    <div class="preview-heading">${escHtml(spec.name)}</div>
    <div class="preview-sub">${escHtml(spec.description || t('No description.'))}</div>
    <div class="preview-meta">
      ${riskBadgeHtml(spec.risk)}
      ${spec.flow ? `<span>${escHtml(t('branches'))}</span>` : ''}
      ${spec.relevant ? `<span>${escHtml(t('applies when…'))}</span>` : ''}
      <span>${escHtml(tn('{n} step', '{n} steps', spec.actions.length))}</span>
      ${inputs.length ? `<span>${escHtml(tn('{n} input', '{n} inputs', inputs.length))}</span>` : ''}
      ${spec.author ? `<span>${escHtml(t('by {name}', { name: spec.author }))}</span>` : ''}
      ${spec.created ? `<span>${escHtml(spec.created)}</span>` : ''}
    </div>
    ${warningsHtml}
    ${relevantHtml}
    ${inputsHtml}
    <div class="preview-actions">${actionsHtml}</div>${scriptNote}`;
  el.querySelectorAll('[data-copy-hash]').forEach((/** @type {HTMLButtonElement} */ btn) => {
    btn.addEventListener('click', () => {
      const hash = btn.dataset.copyHash;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(hash).then(() => {
          showToast(t('Hash copied'), 'success');
        }).catch(() => {
          showToast(t('Copy failed'), 'error');
        });
      } else {
        const span = btn.parentElement.querySelector('span');
        const sel = window.getSelection();
        sel.removeAllRanges();
        const range = document.createRange();
        range.selectNodeContents(span);
        sel.addRange(range);
        showToast(t('Press Ctrl+C to copy'), 'info');
      }
    });
  });
}

function _previewStepHtml(a, i, taskRisk) {
  return `
    <div class="preview-step task-${taskRisk}">
      <div class="preview-step-num">${i + 1}</div>
      <div class="preview-step-body">
        <div class="preview-step-title">${escHtml(a.id)} — ${escHtml(a.label || a.type)}</div>
        <div class="preview-step-action">${escHtml(a.type)}${Object.keys(a.params || {}).length ? ' · ' + Object.entries(a.params).map(([k, v]) => k === 'script' ? escHtml(t('script={n} lines', { n: String(v).replace(/\n+$/, '').split('\n').length })) : `${escHtml(String(k))}=${escHtml(String(v))}`).join(' ') : ''}</div>
        ${a.when ? `<div class="preview-step-outputs">${escHtml(t('runs only when:'))} ${escHtml(a.when)}</div>` : ''}
        ${(a.outputs || []).length ? `<div class="preview-step-outputs">${escHtml(t('outputs:'))} ${a.outputs.map(o => escHtml(o)).join(', ')}</div>` : ''}
        ${a.script_sha256 ? `<div class="preview-step-hash">${a.script_sha256_legacy ? `${escHtml(t('Agents 2027.1+:'))} ` : ''}<span class="mono">${escHtml(a.script_sha256)}</span>
          <button type="button" class="btn btn-xs" data-copy-hash="${escAttr(a.script_sha256)}">${escHtml(t('Copy'))}</button></div>` : ''}
        ${a.script_sha256_legacy ? `<div class="preview-step-hash">${escHtml(t('Older agents:'))} <span class="mono">${escHtml(a.script_sha256_legacy)}</span>
          <button type="button" class="btn btn-xs" data-copy-hash="${escAttr(a.script_sha256_legacy)}">${escHtml(t('Copy'))}</button></div>` : ''}
      </div>
    </div>`;
}

function _relevantItemHtml(item) {
  if (item && item.probe) {
    const params = item.probe.params || {};
    const pairs = Object.entries(params).map(([k, v]) => `${escHtml(String(k))}=${escHtml(String(v))}`).join(' ');
    return `<li><code>${escHtml(item.probe.type)}</code>${pairs ? ' · ' + pairs : ''}</li>`;
  }
  return `<li>${_relevantTreeHtml(item)}</li>`;
}

function _relevantTreeHtml(node) {
  const head = node.op === 'any' ? t('any of:') : node.op === 'not' ? t('none of:') : t('all of:');
  const items = (node.items || []).map(_relevantItemHtml).join('');
  return `<span class="preview-relevant-op">${head}</span><ul class="preview-relevant-list">${items}</ul>`;
}

function _flowGroupHtml(label, nodes, spec, taskRisk) {
  const body = nodes.map(n => _flowNodeHtml(n, spec, taskRisk)).join('');
  return `<div class="preview-branch-group">${label ? `<div class="preview-branch-group-label">${label}</div>` : ''}${body}</div>`;
}

function _flowNodeHtml(node, spec, taskRisk) {
  if (node.step) {
    const idx = spec.actions.findIndex(a => a.id === node.step);
    return idx >= 0 ? _previewStepHtml(spec.actions[idx], idx, taskRisk) : '';
  }
  if (node.use) {
    return `<div class="preview-use"><span class="preview-use-label">${escHtml(t('uses task'))}</span> <code>${escHtml(node.use)}</code> ${escHtml(t('— its current steps are copied in when you deploy'))}</div>`;
  }
  const then = _flowGroupHtml('then', node.then || [], spec, taskRisk);
  const els = (node.else || []).length ? _flowGroupHtml('else', node.else, spec, taskRisk) : '';
  return `<div class="preview-branch">
    <div class="preview-branch-if">${escHtml(t('if'))} <code>${escHtml(node.if)}</code></div>
    <div class="preview-branch-groups">${then}${els}</div>
  </div>`;
}

function _flowStepsHtml(spec, taskRisk) {
  return (spec.flow || []).map(n => _flowNodeHtml(n, spec, taskRisk)).join('');
}

/* ── Community submission (GitHub PR) ────────────────────────────────── */
const COMMUNITY_REPO_URL = 'https://github.com/Susquehanna-Syntax/Vigil-Approved-Scripts';

function _slugifyTaskName(name) {
  return (name || 'task')
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60) || 'task';
}

function _injectCommunityMetadata(yaml) {
  // Inject author + created at the top of the YAML if they aren't already
  // declared. The community-repo policy requires both fields on every
  // accepted PR; auto-injection means the submitter doesn't have to think
  // about it. Existing values are preserved (we only add what's missing).
  const author = (window.VIGIL_CONFIG && window.VIGIL_CONFIG.username) || 'unknown';
  const today = new Date().toISOString().slice(0, 10);  // YYYY-MM-DD
  const hasAuthor = /^author\s*:/m.test(yaml);
  const hasCreated = /^created\s*:/m.test(yaml);
  if (hasAuthor && hasCreated) return yaml;

  const additions = [];
  if (!hasAuthor) additions.push(`author: ${author}`);
  if (!hasCreated) additions.push(`created: ${today}`);

  // Slot the new keys after `name:` so they sit alongside the other header
  // metadata. Fall back to top-of-file if `name:` isn't on its own line.
  const lines = yaml.split('\n');
  const nameIdx = lines.findIndex(l => /^name\s*:/.test(l));
  if (nameIdx >= 0) {
    lines.splice(nameIdx + 1, 0, ...additions);
    return lines.join('\n');
  }
  return additions.join('\n') + '\n' + yaml;
}

function openCommunitySubmit() {
  const rawYaml = (/** @type {HTMLTextAreaElement} */ (document.getElementById('editor-yaml')).value || '').trim();
  if (!rawYaml) { showToast(t('Write some YAML first'), 'error'); return; }
  const yaml = _injectCommunityMetadata(rawYaml);
  const parsed = editorState.lastParsedSpec;
  const nameSlug = parsed && parsed.name ? _slugifyTaskName(parsed.name) : 'task';
  const filename = nameSlug + '.yaml';
  const url = `${COMMUNITY_REPO_URL}/new/main/tasks?filename=${encodeURIComponent(filename)}&value=${encodeURIComponent(yaml)}`;
  const link = /** @type {HTMLAnchorElement} */ (document.getElementById('community-submit-link'));
  link.href = url;
  document.getElementById('community-submit-filename').textContent = filename;
  document.getElementById('community-submit-overlay').classList.add('open');
  document.getElementById('community-submit-modal').classList.add('open');
  window.__pendingCommunityYaml = yaml;
}

function closeCommunitySubmit() {
  document.getElementById('community-submit-overlay').classList.remove('open');
  document.getElementById('community-submit-modal').classList.remove('open');
}

async function copyCommunityYaml() {
  const yaml = window.__pendingCommunityYaml || '';
  if (!yaml) return;
  try {
    await copyText(yaml);
    showToast(t('YAML copied to clipboard'), 'success');
  } catch {
    showToast(t('Clipboard blocked — copy from the editor manually'), 'error');
  }
}

async function saveDefinitionFromEditor() {
  const yaml = /** @type {HTMLTextAreaElement} */ (document.getElementById('editor-yaml')).value;
  const btn = /** @type {HTMLButtonElement} */ (document.getElementById('editor-save-btn'));
  btn.disabled = true; btn.style.opacity = '0.6';
  try {
    const url = editorState.definitionId
      ? `/api/v1/tasks/definitions/${editorState.definitionId}/`
      : '/api/v1/tasks/definitions/';
    const method = editorState.definitionId ? 'PUT' : 'POST';
    await apiJson(url, { method, body: JSON.stringify({ yaml_source: yaml }) });
    showToast(t('Task saved'), 'success');
    await refreshTaskLibrary();
    navigateTo('tasks');
  } catch (e) {
    const errBox = document.getElementById('editor-error');
    errBox.textContent = e.message;
    errBox.classList.add('show');
    showToast(t('Save failed: {msg}', { msg: e.message }), 'error');
  } finally {
    btn.disabled = false; btn.style.opacity = '1';
  }
}

/* ── navigateTo wrapper: lazy-load library/community grids ───────────── */
// Load the library / community grids when their respective pages become visible.
const originalNavigateForTasks = navigateTo;
window.navigateTo = function (pageName) {
  originalNavigateForTasks(pageName);
  if (pageName === 'tasks') refreshTaskLibrary();
};

// Hook tab switches inside the tasks page so the library grid refreshes on demand.
document.querySelectorAll('.tab-bar[data-tab-group="tasks"] .tab').forEach((/** @type {HTMLElement} */ tab) => {
  tab.addEventListener('click', () => {
    if (tab.dataset.tab === 'tasks-library') refreshTaskLibrary();
  });
});

/* ── Task run detail modal ───────────────────────────────────────────── */

const _TASK_STATE_COLORS = {
  completed: 'var(--mint)', failed: 'var(--rose)', rejected: 'var(--rose)',
  pending: 'var(--peach)', dispatched: 'var(--peach)', executing: 'var(--sky)', blocked: 'var(--lemon)',
  skipped: 'var(--lavender)', not_applicable: 'var(--lavender)',
};

function _tdEl(tag, style, text) {
  const el = document.createElement(tag);
  if (style) el.style.cssText = style;
  if (text !== undefined) el.textContent = text;
  return el;
}

/** The dialog of a run. @param {string} runId @param {any} [alone] a history row that belongs to no run */
async function openTaskDetail(runId, alone) {
  if (!alone && (!runId || runId === 'None')) return;
  const overlay = document.getElementById('task-detail-overlay');
  const modal = document.getElementById('task-detail-modal');
  const titleEl = document.getElementById('task-detail-title');
  const metaEl = document.getElementById('task-detail-meta');
  const stepsEl = document.getElementById('task-detail-steps');
  const actionsEl = document.getElementById('task-detail-actions');

  titleEl.textContent = '';   // the steps say Loading; never the last run's title
  stepsEl.innerHTML = loadingHtml();
  metaEl.replaceChildren();
  document.getElementById('task-detail-jackil').style.display = 'none';
  actionsEl.hidden = true;
  modal.dataset.popout = alone ? '' : `#open/run/${runId}`;
  overlay.classList.add('open');
  modal.classList.add('open');

  try {
    const run = alone ? { ...alone, definition_name: alone.step_label || alone.action, finished_at: alone.completed_at, host_count: 1, step_count: 1, tasks: [alone] }
      : await apiJson('/api/v1/tasks/runs/' + runId + '/');

    titleEl.textContent = run.definition_name || run.name_snapshot || t('Task Run');

    const fmt = iso => iso ? new Date(iso).toLocaleString() : '—' /* i18n-ignore */;
    const sep = () => _tdEl('span', 'color:var(--s3);margin:0 4px;', '·');
    const metaParts = [
      run.requested_by_username ? t('by {name}', { name: run.requested_by_username }) : null,
      t('started {when}', { when: fmt(run.created_at) }),
      run.finished_at ? t('finished {when}', { when: fmt(run.finished_at) }) : null,
      t('{hosts}, {steps}', {
        hosts: tn('{n} host', '{n} hosts', run.host_count),
        steps: tn('{n} step', '{n} steps', run.step_count),
      }),
    ].filter(Boolean);
    metaParts.forEach((p, i) => {
      metaEl.appendChild(_tdEl('span', null, p));
      if (i < metaParts.length - 1) metaEl.appendChild(sep());
    });

    const modal = document.getElementById('task-detail-modal');
    modal.dataset.runId = String(runId);
    if (!alone && typeof renderJackilRelated === 'function') {
      renderJackilRelated(document.getElementById('task-detail-jackil'), document.getElementById('task-detail-jackil-body'),
        'run', runId, () => modal.dataset.runId === String(runId));
    }

    if (!run.tasks || run.tasks.length === 0) {
      stepsEl.appendChild(_tdEl('div', 'color:var(--text-3);text-align:center;padding:24px;', t('No step records found.')));
      return;
    }

    // A playbook run draws its flow: give the modal the room the lanes need.
    modal.classList.toggle('modal-flow', !!run.flow_snapshot);
    if (run.summary && typeof runSummaryHtml === 'function') {
      const summaryBox = document.createElement('div');
      summaryBox.innerHTML = runSummaryHtml(run.summary);
      stepsEl.appendChild(summaryBox);
    }
    if (run.flow_snapshot && typeof flowRunHtml === 'function') {
      const flowBox = document.createElement('div');
      flowBox.innerHTML = flowRunHtml(run);
      stepsEl.appendChild(flowBox);
    }

    for (const task of run.tasks) {
      const color = _TASK_STATE_COLORS[task.state] || 'var(--text-3)';
      const output = (task.result_output || '').trim();

      const card = _tdEl('div', 'background:var(--s1);border-radius:var(--r-md);padding:14px 16px;');
      card.dataset.host = String(task.host);

      const hdr = _tdEl('div', 'display:flex;align-items:center;gap:10px;margin-bottom:6px;');
      hdr.appendChild(_tdEl('span', 'font-size:13px;font-weight:600;color:var(--text-1);', task.step_label || task.action));
      if (task.step_label && task.step_label !== task.action) {
        hdr.appendChild(_tdEl('span', "font-size:11px;font-family:'IBM Plex Mono',monospace;color:var(--text-3);", task.action)); // i18n-ignore — a font name
      }
      hdr.appendChild(_tdEl('span', 'margin-left:auto;font-size:11px;font-weight:600;color:' + color + ';', TASK_STATE_LABELS[task.state] || task.state));
      card.appendChild(hdr);

      const hostLine = _tdEl('div', 'font-size:11px;color:var(--text-3);margin-bottom:' + (output ? '8' : '0') + 'px;');
      const hostLink = document.createElement('button');
      hostLink.type = 'button';
      hostLink.className = 'host-run-link';
      hostLink.setAttribute('data-host-run', String(task.host));
      hostLink.textContent = task.host_hostname || String(task.host);
      hostLine.appendChild(hostLink);
      if (task.completed_at) {
        hostLine.appendChild(document.createTextNode(
          ' · ' + new Date(task.completed_at).toLocaleString()));
      }
      card.appendChild(hostLine);

      // Per-step rows first — what happened, in words — and the raw output
      // folded away under them when there are rows to read instead.
      const results = document.createElement('div');
      results.innerHTML = _stepResultsHtml(task.result_data, task.result_output);
      const hasRows = !!results.innerHTML;
      if (hasRows) card.appendChild(results);

      if (output) {
        const pre = _tdEl('pre', "margin:0;padding:10px 12px;background:var(--s0);border-radius:var(--r-sm);" +
          "font-size:11px;font-family:'IBM Plex Mono',monospace;color:var(--text-2);" + // i18n-ignore — a font name
          'white-space:pre-wrap;word-break:break-all;max-height:200px;overflow-y:auto;');
        pre.textContent = output;
        if (hasRows) {
          const more = document.createElement('details');
          more.className = 'step-output-more';
          const summary = document.createElement('summary');
          summary.textContent = t('Full output');
          more.append(summary, pre);
          card.appendChild(more);
        } else {
          card.appendChild(pre);
        }
      } else if (task.state === 'completed' || task.state === 'failed') {
        card.appendChild(_tdEl('div', 'font-size:11px;color:var(--text-3);font-style:italic;', t('No output captured.')));
      }

      stepsEl.appendChild(card);
    }

    if (typeof wireRunSummary === 'function') wireRunSummary(stepsEl, run.summary, run);

    const huntBtn = document.getElementById('task-detail-hunt');
    if (huntBtn) {
      actionsEl.hidden = !_runHasHuntSteps(run);
      huntBtn.onclick = () => {
        closeTaskDetail();
        openHuntResults(run.id);
      };
    }
  } catch (e) {
    showLoadFailure(stepsEl, t('the task run'), e, () => openTaskDetail(runId));
  }
}

function closeTaskDetail() {
  document.getElementById('task-detail-overlay').classList.remove('open');
  document.getElementById('task-detail-modal').classList.remove('open');
}

/* ── Task history (live-polled, paginated) ───────────────────────────── */

const TASK_STATE_LABELS = {
  blocked: t('Blocked'), pending: t('Pending'), dispatched: t('Dispatched'),
  executing: t('Executing'), completed: t('Completed'), failed: t('Failed'),
  rejected: t('Rejected'), expired: t('Expired'), skipped: t('Skipped'),
  not_applicable: t('Not applicable'),
};

/** @type {{page: number, pages: number, interval: any, table: any, rows: any[], drawn: string}} */
const taskHistoryState = { page: 1, pages: 1, interval: null, table: null, rows: [], drawn: '' };

/** @returns {TableColumn[]} */
function taskHistoryColumns() {
  return [
    { key: 'name', label: t('Task'), sort: (r) => r.step_label || r.action, html: (r) => {
      const name = escHtml(r.step_label || r.action);
      return `<button class="name-link" type="button" data-task-row="${escAttr(r.id)}">${name}</button>
        ${r.step_label && r.step_label !== r.action ? `<div class="cell-sub mono">${escHtml(r.action)}</div>` : ''}`; } },
    { key: 'host', label: t('Machine'), sort: (r) => r.host_hostname || '', html: (r) => escHtml(r.host_hostname || '') },
    { key: 'who', label: t('By'), sort: (r) => r.requested_by_username || '', html: (r) => escHtml(r.requested_by_username || t('Vigil')) },
    { key: 'when', label: t('When'), sort: (r) => r.created_at, html: (r) => `<span title="${escAttr(new Date(r.created_at).toLocaleString())}">${escHtml(timeAgo(r.created_at))}</span>` },
    { key: 'state', label: t('State'), sort: (r) => TASK_STATE_LABELS[r.state] || r.state, html: (r) => stateChip(TASK_STATE_LABELS[r.state] || r.state, taskStateKind(r.state)) },
  ];
}

/** @param {string} state @returns {string} the colour of its chip */
function taskStateKind(state) {
  if (state === 'completed') return 'ok';
  if (['failed', 'rejected', 'expired'].includes(state)) return 'bad';
  return ['pending', 'dispatched', 'executing', 'blocked'].includes(state) ? 'warn' : '';
}

/** Deploy the task of the ticked rows once more, to their machines. @param {any[]} rows */
function rerunTasks(rows) {
  const tasks = new Set(rows.map((r) => r.definition));
  if (tasks.has(null)) showToast(t('Some of these ran as part of a playbook or by themselves. Run that again instead.'), 'info');
  else if (tasks.size > 1) showToast(t('Select rows of one task to run it again.'), 'info');
  else openDeployModal(rows[0].definition, { hostIds: [...new Set(rows.map((r) => r.host))] });
}

/** @param {any[]} rows */
function exportTaskHistory(rows) {
  downloadCsv('vigil-task-history', [['task', 'action', 'machine', 'by', 'started', 'finished', 'state', 'output'],
    ...rows.map((r) => [r.step_label, r.action, r.host_hostname, r.requested_by_username, r.created_at, r.completed_at, r.state, r.result_output])]);
}

function _csrfToken() {
  const m = document.cookie.match(/csrftoken=([^;]+)/);
  return m ? decodeURIComponent(m[1]) : '';
}

function _renderTaskHistoryPager() {
  const pager = document.getElementById('task-history-pager');
  if (!pager) return;
  pager.replaceChildren();
  if (taskHistoryState.pages <= 1) { pager.style.display = 'none'; return; }
  pager.style.display = 'flex';
  const p = taskHistoryState.page, n = taskHistoryState.pages;

  const prev = document.createElement('button');
  prev.className = 'btn btn-outline btn-sm';
  prev.textContent = t('‹ Prev');
  prev.disabled = p <= 1;
  prev.addEventListener('click', () => taskHistoryGoto(p - 1));
  pager.appendChild(prev);

  const label = document.createElement('span');
  label.style.fontSize = '12px';
  label.style.color = 'var(--text-3)';
  label.textContent = t('Page {page} of {total}', { page: p, total: n });
  pager.appendChild(label);

  const next = document.createElement('button');
  next.className = 'btn btn-outline btn-sm';
  next.textContent = t('Next ›');
  next.disabled = p >= n;
  next.addEventListener('click', () => taskHistoryGoto(p + 1));
  pager.appendChild(next);
}

/** @param {number} [page] */
async function refreshTaskHistory(page) {
  const list = document.getElementById('task-history-list');
  if (!list) return;
  const p = page || taskHistoryState.page || 1;
  const q = /** @type {HTMLInputElement|null} */ (document.getElementById('task-history-q'))?.value.trim() || '';
  const fromScratch = !taskHistoryState.table;
  if (fromScratch) showLoading(list);
  let body;
  try {
    body = await apiJson(`/api/v1/tasks/history/?page=${p}&q=${encodeURIComponent(q)}`);
  } catch (e) {
    // A poll that fails keeps the last good list on screen.
    if (fromScratch) showLoadFailure(list, t('the task history'), e, () => refreshTaskHistory(p));
    return;
  }
  Object.assign(taskHistoryState, { page: body.page, pages: body.pages, rows: body.results });
  taskHistoryState.table ||= listTable(list, { columns: taskHistoryColumns(), rowKey: (r) => r.id, sortBy: 'when', descending: true,
    empty: t('No task matches, or none has run yet.'), picked: (n) => tn('{n} row selected', '{n} rows selected', n),
    actions: [{ key: 'again', label: t('Run again'), kind: 'btn-mint', run: rerunTasks },
      { key: 'csv', label: t('Download as CSV'), kind: 'btn-outline', run: exportTaskHistory }] });
  // Drawn again only when something changed, so a poll does not take the focus away.
  const now = JSON.stringify(body.results.map((/** @type {any} */ r) => [r.id, r.state]));
  if (fromScratch || now !== taskHistoryState.drawn) taskHistoryState.table.show(body.results);
  taskHistoryState.drawn = now;
  _renderTaskHistoryPager();
}

function taskHistoryGoto(page) {
  if (page < 1 || page > taskHistoryState.pages) return;
  refreshTaskHistory(page);
}

function _taskHistoryTabVisible() {
  const tasks = document.getElementById('page-tasks');
  const hist = document.getElementById('tasks-history');
  return tasks && tasks.classList.contains('active') &&
         hist && hist.classList.contains('active') &&
         !document.hidden;
}

function _startTaskHistoryPolling() {
  if (taskHistoryState.interval) return;
  taskHistoryState.interval = pollingInterval(() => {
    if (_taskHistoryTabVisible()) refreshTaskHistory(taskHistoryState.page);
  }, 5000);
}
_startTaskHistoryPolling();

// Tab click: load history when the user opens the tab.
document.querySelectorAll('.tab-bar[data-tab-group="tasks"] .tab').forEach((/** @type {HTMLElement} */ tab) => {
  tab.addEventListener('click', () => {
    if (tab.dataset.tab === 'tasks-history') refreshTaskHistory(1);
  });
});


/* A definition is never deleted — a playbook or automation still pointing at
   it would lose a step without saying so — so archiving is how one is retired. */
/** @param {string[]} ids @param {boolean} archived */
async function setDefinitionsArchived(ids, archived) {
  if (archived && !(await confirmModal(
    tn('Archive this task? It leaves the list and the pickers. Playbooks and automations already using it keep working.',
      'Archive these {n} tasks? They leave the list and the pickers. Playbooks and automations already using them keep working.', ids.length),
    { confirmText: t('Archive') }))) return;
  let done = 0;
  for (const id of ids) {
    try {
      await apiJson(`/api/v1/tasks/definitions/${id}/archive/`, { method: 'POST', body: JSON.stringify({ restore: !archived }) });
      done += 1;
    } catch (e) { showToast(e.message || t('Could not archive'), 'error'); }
  }
  if (done) showToast(archived ? tn('Task archived', '{n} tasks archived', done) : tn('Task restored', '{n} tasks restored', done), 'success');
  refreshTaskLibrary();
}


delegateClick('[data-def-restore]', (el) => setDefinitionsArchived([String(el.dataset.defRestore)], false));
delegateClick('[data-def-archive]', (el) => setDefinitionsArchived([String(el.dataset.defArchive)], true));
delegateClick('[data-def-edit]', (el) => openDefinitionEditor(el.dataset.defEdit));
delegateClick('[data-def-deploy]', (el) => openDeployModal(el.dataset.defDeploy));
delegateClick('[data-task-row]', (el) => {
  const row = taskHistoryState.rows.find((r) => r.id === el.dataset.taskRow);
  if (row) openTaskDetail(row.run, row.run ? undefined : row);
});

document.getElementById('tasks-library')?.addEventListener('change', (ev) => {
  const box = /** @type {HTMLInputElement} */ (ev.target);
  if (box.id === 'task-library-all') {
    taskPicks.ticked = new Set(box.checked ? taskPicks.shown.map((d) => String(d.id)) : []);
    _renderTaskGrid('library');
  } else if (box.dataset.defTick) {
    if (box.checked) taskPicks.ticked.add(box.dataset.defTick); else taskPicks.ticked.delete(box.dataset.defTick);
    _drawTaskPicks();
  }
});
document.getElementById('task-library-bar')?.addEventListener('click', (ev) => {
  const button = /** @type {HTMLElement|null} */ (/** @type {HTMLElement} */ (ev.target).closest('button'));
  if (!button) return;
  const rows = taskPicks.shown.filter((d) => taskPicks.ticked.has(String(d.id)));
  if (button.dataset.tickNone !== undefined) { taskPicks.ticked.clear(); _renderTaskGrid('library'); }
  else taskPickActions().find((a) => a.key === button.dataset.tableAct)?.run(rows);
});
document.getElementById('task-history-q')?.addEventListener('input', debounce(() => refreshTaskHistory(1), 250));
