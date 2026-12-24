// @ts-check
// vigil-stacks.js
// Owns: Vigil-managed compose stacks on the Containers page
//   (M11) — the list, and the full-screen stack editor page
//   (pages/_stack_editor.html): the compose file with a highlighted editor,
//   live validation, the masked .env, revisions, deploy and take-down.
//   Free, one host at a time.
// HTML: #managed-stacks in templates/pages/_containers.html;
//   #page-stack-editor in templates/pages/_stack_editor.html.
// Depends on: vigil-utils.js (escHtml, escAttr, apiJson, showToast, getCsrf,
//   confirmModal, totpPrompt, yamlToHtml, timeAgo, mountModal), vigil-nav.js
//   (navigateTo — wrapped below, and it needs every .page section to exist, so
//   this file loads after base.html's content block is parsed).
// API: /api/v1/stacks/ (CRUD), /validate/, /<id>/revisions/, /<id>/env/reveal/
//      /update-policies/ (the stack badge)
//      (TOTP), /<id>/deploy/ (TOTP), /<id>/remove/ (TOTP), /<id>/pull/ (Git),
//      /git-credentials/ (list, add with TOTP, delete)

const stackEd = {
  hostId: null, stack: null, env: [], stacks: [], policies: [], listed: new Set(), running: new Set(), revisions: [], dirty: false,
  source: 'editor', gitCreds: null, gitSnapshot: null, empty: false,
  edge: null, domains: [], dnsCreds: null, sdomOnce: {},
};
let _stackCheckSeq = 0;
let _stackCheckTimer = null;

const _NEW_COMPOSE = 'services:\n  app:\n    image: nginx:stable\n    restart: unless-stopped\n';   // i18n-ignore — a YAML sample
const DEPLOY_SAVE_HINT = t('Save first: deploy ships a saved revision');
// The command sample and the markup snippet below are not sentences.
const _GIT_USER_SAMPLE = 'x-access-token';   // i18n-ignore
const _GIT_HOST_SAMPLE = 'github.com';   // i18n-ignore
const KEYSCAN_CODE = '<code>ssh-keyscan github.com</code>';   // i18n-ignore
const SSH_KEY_TEXTAREA = '<textarea class="form-control" id="git-cred-secret" rows="6" spellcheck="false" autocomplete="off" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea>';   // i18n-ignore

async function renderManagedStacks(hostId) {
  const wrap = document.getElementById('managed-stacks');
  if (!wrap) return;
  let rows = [];
  try { rows = (await apiJson(`/api/v1/stacks/?host=${encodeURIComponent(hostId)}`)).results || []; }
  catch { rows = null; }
  if (rows === null) { stackEd.stacks = []; wrap.innerHTML = ''; return; }   // not an admin: nothing to manage
  try { stackEd.policies = (await apiJson('/api/v1/stacks/update-policies/')).policies || []; }
  catch { stackEd.policies = []; /* state-ok: the policy badge is an optional extra */ }
  if (stackEd.hostId !== hostId) { stackEd.listed = new Set(); stackEd.running = new Set(); }
  stackEd.hostId = hostId;
  stackEd.stacks = rows;
  _renderManagedBar();
}

// A managed stack listed below gets its Edit button in its own header, next
// to its name. The bar keeps New stack and the managed stacks with no row
// below (saved, never deployed).
function _renderManagedBar() {
  const wrap = document.getElementById('managed-stacks');
  if (!wrap) return;
  const rest = stackEd.stacks.filter(s => !stackEd.listed.has(s.name));
  // On a host with no containers New stack sits under the empty message
  // instead (vigil-containers.js), so the bar only shows saved stacks.
  if (stackEd.empty && !rest.length) { wrap.innerHTML = ''; return; }
  wrap.innerHTML = `<div class="managed-stacks-bar">
      ${rest.length ? `<span class="managed-stacks-label">${escHtml(t('Managed by Vigil, not deployed'))}</span>` : ''}
      ${rest.map(s => `<button class="chip chip-muted managed-stack-chip" type="button" data-stack-edit="${escAttr(s.id)}">${escHtml(s.name)} <span class="apps-zero">r${s.revision}</span></button>`).join('')}
      ${stackEd.empty ? '' : `<button class="btn btn-xs btn-accent" type="button" data-stack-new>${escHtml(t('New stack'))}</button>`}
    </div>`;
}

/** Whether the host has no containers and no down stacks at all. */
function setContainersEmpty(empty) {
  if (stackEd.empty === empty) return;
  stackEd.empty = empty;
  if (stackEd.stacks) _renderManagedBar();
}

/** The Containers page lists these stacks; their Edit sits in their header. */
function setListedStacks(names, withContainers) {
  stackEd.listed = new Set(names);
  stackEd.running = new Set(withContainers || []);
  if (stackEd.stacks) _renderManagedBar();
}

/** The auto-update policy covering this Vigil-managed stack, or null. */
function managedStackUpdatePolicy(name) {
  const st = (stackEd.stacks || []).find((s) => s.name === name);
  if (!st) return null;
  const p = (stackEd.policies || []).find((x) => x.enabled && x.stack === st.id);
  return p ? { name: p.name, mode: p.mode } : null;
}

/** The Edit button for a stack header, or '' when Vigil does not manage it. */
function managedStackEditButton(name) {
  const s = (stackEd.stacks || []).find(m => m.name === name);
  return s ? `<button class="btn btn-xs btn-outline" type="button" data-stack-edit="${escAttr(s.id)}" title="${escAttr(t('Edit its compose file and .env (revision {revision})', { revision: s.revision }))}">${escHtml(t('Edit'))}</button>` : '';
}

/** The Delete button of a stack that is down, or '' when Vigil does not manage it. */
function managedStackDeleteButton(name) {
  const s = (stackEd.stacks || []).find(m => m.name === name);
  return s ? `<span class="docker-stack-acts"><button class="btn btn-xs btn-outline" type="button" data-stack-delete="${escAttr(s.id)}">${escHtml(t('Delete permanently'))}</button></span>` : '';
}

delegateClick('[data-stack-delete]', async (btn) => {
  const stack = (stackEd.stacks || []).find(s => s.id === btn.dataset.stackDelete);
  if (!stack) return;
  const sure = await confirmModal(
    t('Delete {name} from Vigil, with its compose file, .env, domains and every revision? Its volumes and files on {hostname} stay. This cannot be undone.',
      { name: stack.name, hostname: stack.hostname }),
    { title: t('Delete this stack for good?'), danger: true, confirmText: t('Delete') });
  if (!sure) return;
  try {
    await apiJson(`/api/v1/stacks/${stack.id}/`, { method: 'DELETE' });
    showToast(t('Deleted {name}', { name: stack.name }), 'success');
    refreshContainers();
  } catch (e) { showToast(e.message, 'error'); }
});

function _renderStackEnv() {
  const wrap = /** @type {HTMLElement} */ (document.getElementById('stack-env'));
  // Values go in as .value after the markup is built: never interpolate one
  // into an attribute — a revealed secret must not become markup.
  wrap.innerHTML = stackEd.env.map((e, i) => `<div class="stack-env-row" data-env-row="${i}">
      <input class="form-control" data-env-field="key" value="${escAttr(e.key)}" placeholder="${escAttr(t('KEY'))}" aria-label="${escAttr(t('Variable name'))}" autocomplete="off">
      <input class="form-control" data-env-field="value" type="${e.revealed ? 'text' : 'password'}"
        placeholder="${e.stored ? escAttr(t('•••••• (unchanged)')) : escAttr(t('value'))}" aria-label="${escAttr(t('Value of {key}', { key: e.key || 'variable' }))}" autocomplete="off">
      <button class="btn btn-ghost btn-xs" type="button" data-env-remove="${i}" aria-label="${escAttr(t('Remove'))}">${escHtml(t('Remove'))}</button>
    </div>`).join('') || `<div class="apps-empty-state">${escHtml(t('No variables.'))}</div>`;
  // Show values only when there are saved values to show.
  const reveal = /** @type {HTMLElement} */ (document.querySelector('.sted [data-stack-env-reveal]'));
  if (reveal) reveal.hidden = !stackEd.env.some(e => e.stored && !e.revealed);
  wrap.querySelectorAll('[data-env-row]').forEach((/** @type {HTMLElement} */ row) => {
    const entry = stackEd.env[parseInt(row.dataset.envRow, 10)];
    if (!entry) return;
    /** @type {HTMLInputElement} */ (row.querySelector('[data-env-field="key"]')).value = entry.key || '';
    /** @type {HTMLInputElement} */ (row.querySelector('[data-env-field="value"]')).value = entry.value || '';
  });
}

/* ── Import a .env file ──────────────────────────────────────────────── */
// The server's own limit for a stack's .env (apps/stacks/validation.py).
const _ENV_FILE_MAX = 64000;

/** The variables in a .env file's text, by the server's rules plus what such
 * files commonly carry: a leading `export`, a byte-order mark, Windows line ends.
 * A name given twice keeps its last value. Throws an Error naming the first line
 * that cannot be used, so a file is taken whole or not at all.
 * @param {string} text @returns {Map<string, string>} */
function parseEnvFile(text) {
  const vars = new Map();
  text.replace(/^\uFEFF/, '').split(/\r\n|\r|\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith('#')) return;
    const m = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]{0,127})\s*=\s*(.*)$/.exec(line);
    if (!m) throw new Error(t('Line {n} is not KEY=value. Nothing was imported.', { n: i + 1 }));
    const value = m[2];
    const quote = value[0];
    if ((quote === '"' || quote === "'") && value.indexOf(quote, 1) < 0) {
      throw new Error(t('Line {n}: a value cannot span lines. Nothing was imported.', { n: i + 1 }));
    }
    vars.set(m[1], value);
  });
  return vars;
}

/** *rows* with *vars* filled in: a name already listed gets the file's value in
 * place, a new one goes to the end, and blank rows are dropped.
 * @param {StackEnvRow[]} rows @param {Map<string, string>} vars
 * @returns {{rows: StackEnvRow[], added: number, replaced: number}} */
function mergeEnvFile(rows, vars) {
  const left = new Map(vars);
  const merged = rows.filter(e => e.key.trim() || e.value).map((e) => {
    const key = e.key.trim();
    if (!left.has(key)) return e;
    const value = left.get(key);
    left.delete(key);
    // No longer the stored value, so an empty one is saved as empty, not kept.
    return { key, value, stored: false };
  });
  const replaced = vars.size - left.size;
  left.forEach((value, key) => merged.push({ key, value, stored: false }));
  return { rows: merged, added: left.size, replaced };
}

/** Fill the rows from a file the operator picked. It is read here and stays in
 * the form, values hidden, until the stack is saved.
 * @param {HTMLInputElement} input */
async function importStackEnv(input) {
  const file = input.files && input.files[0];
  input.value = '';   // so picking the same file again is a change
  if (!file) return;
  if (file.size > _ENV_FILE_MAX) { showToast(t('That file is too large for a .env'), 'error'); return; }
  const stack = stackEd.stack;
  let vars;
  try {
    vars = parseEnvFile(await file.text());
  } catch (e) { showToast(e.message, 'error'); return; }
  if (stackEd.stack !== stack) return;   // another stack was opened meanwhile
  if (!vars.size) { showToast(t('That file has no variables'), 'error'); return; }
  const { rows, added, replaced } = mergeEnvFile(stackEd.env, vars);
  stackEd.env = rows;
  _renderStackEnv();
  _markStackDirty();
  _scheduleStackCheck();
  showToast(t('Imported: {added} new, {replaced} replaced. Save the stack to keep them.', { added, replaced }), 'success');
}

/** @param {string} id @returns {HTMLElement} */
function _stedEl(id) { return /** @type {HTMLElement} */ (document.getElementById(id)); }

/** @typedef {{key: string, value?: string, stored?: boolean, revealed?: boolean}} StackEnvRow */
/** The Git settings a save sends, and the `git` block of an API stack row. */
/** @typedef {{url?: string, branch?: string, pin?: string, path?: string, credential_id?: string|null}} StackGitFields */
/* One saved-stack request body: POSTed to create, PUT to change. Only
   _newGitStackBody and _gitSettingsBody add `git`, only saveStack adds a `totp`
   once the operator answers the 2FA prompt, and a stored secret nobody revealed
   goes as `keep` instead of a value — so saveStack's one `body` variable needs
   every shape it takes in reach. */
/** @typedef {{host_id?: any, name?: string, compose_yaml?: string, note?: string, totp?: string,
 *  env: StackEnvRow[], git?: StackGitFields}} StackSaveBody */

function _stedHostLabel(stack) {
  if (stack && stack.hostname) return stack.hostname;
  if (stackEd.hostId && typeof containersHostLabel === 'function') return containersHostLabel(stackEd.hostId);
  return '';
}

function _stedGutter(lines) {
  let out = '';
  for (let i = 1; i <= lines; i += 1) {
    out += `<div class="sted-ln${i === stackEd.errorLine ? ' is-error' : ''}">${i}</div>`;
  }
  return out;
}

function _syncStackEditor() {
  const ta = /** @type {HTMLTextAreaElement} */ (_stedEl('stack-compose'));
  const hl = _stedEl('sted-hl');
  const gutter = _stedEl('sted-gutter');
  if (!ta || !hl || !gutter) return;
  hl.innerHTML = yamlToHtml(ta.value) + '\n';   // trailing NL keeps last line visible
  gutter.innerHTML = _stedGutter(ta.value.split('\n').length);
  _mirrorStackScroll();
}

function _mirrorStackScroll() {
  const ta = /** @type {HTMLTextAreaElement} */ (_stedEl('stack-compose'));
  const hl = _stedEl('sted-hl');
  const gutter = _stedEl('sted-gutter');
  if (!ta || !hl || !gutter) return;
  hl.scrollTop = ta.scrollTop; hl.scrollLeft = ta.scrollLeft;
  gutter.scrollTop = ta.scrollTop;
}

const STACK_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,62}$/;   // apps/stacks/validation.py NAME_RE

/** Why a new stack cannot take this name, or '' when it can. */
function _stackNameProblem(name) {
  const host = _stedHostLabel(null) || t('This host');
  if (!name) return t('Give the stack a name.');
  if (!STACK_NAME_RE.test(name)) {
    return /[A-Z]/.test(name) && STACK_NAME_RE.test(name.toLowerCase())
      ? t('Use lowercase letters only.')
      : t('Use lowercase letters, digits, _ and -, starting with a letter or digit (e.g. media or my-app-2).');
  }
  if (stackEd.stacks.some(s => s.name === name)) return t('{host} already has a stack called {name}.', { host, name });
  if (stackEd.running.has(name)) {
    return t('{host} already runs a compose stack called {name}. Adopt it from the Containers page to manage it.', { host, name });
  }
  return '';
}

/** Live check of a new stack's name, as you type. ``force`` shows the
 *  problem even before the field was touched (a Save click).
 *  @param {boolean} force @returns {boolean} */
function _checkStackName(force) {
  const input = /** @type {HTMLInputElement} */ (_stedEl('stack-name'));
  const out = /** @type {HTMLElement} */ (_stedEl('stack-name-error'));
  const save = /** @type {HTMLButtonElement} */ (document.querySelector('.sted [data-stack-save]'));
  if (stackEd.stack) {   // an existing stack's name is fixed
    input.classList.remove('is-invalid');
    out.textContent = '';
    save.disabled = false;
    return true;
  }
  const problem = _stackNameProblem(input.value.trim());
  const show = problem && (force || stackEd.nameTouched);
  input.classList.toggle('is-invalid', !!show);
  input.setAttribute('aria-invalid', show ? 'true' : 'false');
  out.textContent = show ? problem : '';
  save.disabled = !!problem && !!stackEd.nameTouched;
  save.title = save.disabled ? problem : '';
  return !problem;
}

function _stedButtons() {
  const editing = !!stackEd.stack;
  /** @type {HTMLButtonElement} */ (document.querySelector('.sted [data-stack-deploy]')).hidden = !editing;
  /** @type {HTMLButtonElement} */ (document.querySelector('.sted [data-stack-remove]')).hidden = !editing;
  _stedEl('stack-revisions-field').hidden = !editing;
  _stedEl('stack-name-field').hidden = editing;
  _checkStackName(false);
  _updateDeployButton();
}

function _updateDeployButton() {
  const btn = /** @type {HTMLButtonElement} */ (document.querySelector('.sted [data-stack-deploy]'));
  if (!btn || btn.hidden) return;   // a new stack has no Deploy to disable
  btn.disabled = stackEd.dirty;
  btn.title = stackEd.dirty ? DEPLOY_SAVE_HINT : '';
}

function _markStackDirty() {
  stackEd.dirty = true;
  _updateDeployButton();
}

function _clearStackDirty() {
  stackEd.dirty = false;
  _updateDeployButton();
}

async function openStackEditor(stackId) {
  const stack = stackId ? stackEd.stacks.find(s => s.id === stackId) : null;
  stackEd.stack = stack;
  stackEd.env = stack ? stack.env.map(e => ({ key: e.key, value: '', stored: true })) : [];
  stackEd.revisions = [];
  stackEd.gitSnapshot = null;
  stackEd.errorLine = null;
  stackEd.source = (stack && stack.git) ? 'git' : 'editor';
  _clearStackDirty();
  _stedEl('sted-host').textContent = _stedHostLabel(stack);
  _stedEl('sted-name-label').textContent = stack ? stack.name : t('New stack');
  const name = /** @type {HTMLInputElement} */ (_stedEl('stack-name'));
  name.value = stack ? stack.name : '';
  name.disabled = !!stack;
  stackEd.nameTouched = false;
  /** @type {HTMLTextAreaElement} */ (_stedEl('stack-compose')).value = stack ? stack.compose_yaml : _NEW_COMPOSE;
  _applyStackSource();
  // A new stack starts from blank Git fields, not the last stack opened.
  _fillGitFields((stack && stack.git) || {});
  if (!(stack && stack.git)) stackEd.gitSnapshot = null;
  const err = _stedEl('stack-error');
  err.textContent = '';
  err.classList.remove('show');
  const report = (stack && stack.adopt_report) || {};
  const recreate = report.recreate || [];
  if (stack && stack.adopted) {
    err.textContent = recreate.length
      ? t('Adopted from {path}. Deploying this file would recreate: {services} — their running config differs from the file.', { path: `${stack.working_dir}/${stack.compose_file}`, services: recreate.join(', ') })
      : t('Adopted from {path}. Deploying it unchanged recreates nothing.', { path: `${stack.working_dir}/${stack.compose_file}` });
    err.classList.add('show');
  }
  _renderStackEnv();
  _stedButtons();
  _syncStackEditor();
  _setStackStatus(null);
  navigateTo('stack-editor');
  (stack ? /** @type {HTMLTextAreaElement} */ (_stedEl('stack-compose')) : name).focus();
  _sdomReset(!!stack);
  if (stack) _loadStackRevisions();
  _loadGitCredentials();   // fills #sted-git-cred; _renderGitCredentials() re-selects from gitSnapshot
  _validateStack();
}

async function closeStackEditor() {
  if (stackEd.dirty) {
    const discard = await confirmModal(t('Discard unsaved changes to this stack?'),
      { danger: true, confirmText: t('Discard') });
    if (!discard) return;
  }
  stackEd.env = [];   // forget any revealed values
  _clearStackDirty();
  navigateTo('containers');
  if (stackEd.hostId) renderManagedStacks(stackEd.hostId);
}

function _stackError(message) {
  const el = _stedEl('stack-error');
  el.textContent = message;
  el.classList.add('show');
}

/* ── Live validation (QA-19: POST /api/v1/stacks/validate/) ─────────── */
function _scheduleStackCheck() {
  clearTimeout(_stackCheckTimer);
  _stackCheckTimer = setTimeout(_validateStack, 400);
}

function _setStackStatus(problems) {
  const pill = _stedEl('sted-status');
  if (!pill) return;
  if (problems === null) {
    pill.className = 'sted-status';
    pill.textContent = t('checking…');
    return;
  }
  pill.className = 'sted-status ' + (problems ? 'is-bad' : 'is-good');
  pill.textContent = problems ? tn('{n} problem', '{n} problems', problems) : t('valid');
}

function _renderStackCheck(r) {
  const wrap = _stedEl('sted-check');
  if (!wrap) return;
  const problems = (r.ok ? 0 : 1) + (r.missing_env || []).length;
  let html = '';
  if (r.ok) {
    const services = r.services || [];
    html += `<div class="sted-check-ok">✓ ${escHtml(t('valid'))} · ${escHtml(tn('{n} service', '{n} services', services.length))}</div>`;
    if (services.length) {
      html += `<div class="sted-services">${services.map(s => `<span class="chip chip-muted sted-service">${escHtml(s.name)}`
        + `<span class="sted-service-img">${escHtml(s.build ? 'build' : (s.image || ''))}</span></span>`).join('')}</div>`;
    }
  } else {
    html += `<div class="sted-check-bad">✕ ${escHtml(r.error || t('This file does not validate.'))}`
      + (r.line ? `<span class="sted-check-line">${escHtml(t('line {line}', { line: r.line }))}</span>` : '') + '</div>';
  }
  (r.missing_env || []).forEach((v) => {
    html += `<div class="sted-missing">${escHtml(t('{var} is used but not set', { var: v }))}`
      + `<button class="btn btn-ghost btn-xs" type="button" data-sted-add-env="${escAttr(v)}"`
      + ` aria-label="${escAttr(t('Add {var} to the .env', { var: v }))}">${escHtml(t('Add {var}', { var: v }))}</button></div>`;
  });
  wrap.innerHTML = html;
  stackEd.errorLine = r.ok ? null : (r.line || null);
  _syncStackEditor();
  _setStackStatus(problems);
}

async function _validateStack() {
  clearTimeout(_stackCheckTimer);
  const ta = /** @type {HTMLTextAreaElement} */ (_stedEl('stack-compose'));
  if (!ta) return;
  const pill = _stedEl('sted-status');
  if (/** @type {HTMLElement} */ (ta.closest('.sted-editor')).hidden) {   // a new Git stack: nothing to check until it is fetched
    ++_stackCheckSeq;
    if (pill) { pill.className = 'sted-status'; pill.textContent = ''; }
    return;
  }
  const seq = ++_stackCheckSeq;
  _setStackStatus(null);
  let r;
  try {
    r = await apiJson('/api/v1/stacks/validate/', {
      method: 'POST',
      body: JSON.stringify({ compose_yaml: ta.value, env_keys: stackEd.env.map(e => e.key.trim()).filter(Boolean) }),
    });
  } catch { return; /* state-ok: the next keystroke re-checks the compose file */ }
  if (seq !== _stackCheckSeq) return;                       // a newer keystroke already answered
  if (!_stedEl('sted-check')) return;
  _renderStackCheck(r);
}

async function _loadStackRevisions() {
  const wrap = _stedEl('stack-revisions');
  if (!stackEd.stack) { wrap.innerHTML = ''; return; }   // saved-and-closed beats the in-flight fetch
  try {
    const revs = (await apiJson(`/api/v1/stacks/${stackEd.stack.id}/revisions/`)).results || [];
    const isGit = !!stackEd.stack.git;
    wrap.innerHTML = revs.map(r => `<div class="apps-detail-item sted-rev">
        <span class="apps-name">r${r.number}${r.name ? ` <span class="sted-rev-name">${escHtml(r.name)}</span>` : ''}${r.git_commit ? ` <code class="sted-git-chip">${escHtml(r.git_commit.slice(0, 12))}</code>` : ''}</span><span class="apps-detail-scope">${escHtml(r.note || '')} · ${escHtml(r.created_by || '')} · ${escHtml(timeAgo(r.created_at) || '')}</span>
        <span class="sted-rev-acts">
          ${r.current ? `<span class="chip chip-mint">${escHtml(t('current'))}</span>` : ''}
          ${r.deployed ? `<span class="chip chip-muted">${escHtml(t('deployed'))}</span>` : ''}
          <button class="btn btn-ghost btn-xs" type="button" data-stack-rev-name="${r.number}">${r.name ? escHtml(t('Rename')) : escHtml(t('Name'))}</button>
          ${r.current || isGit ? '' : `<button class="btn btn-ghost btn-xs" type="button" data-stack-load-rev="${r.number}">${escHtml(t('Load this file'))}</button>`}
        </span>
      </div>`).join('');
    stackEd.revisions = revs;
  } catch { wrap.innerHTML = ''; }
}

async function nameStackRevision(number) {
  const rev = stackEd.revisions.find(r => r.number === number);
  const name = await promptModal(t('Name revision r{number}', { number }), {
    value: rev ? rev.name : '', placeholder: t('e.g. before the 2.0 upgrade') });
  if (name === null) return;
  try {
    await apiJson(`/api/v1/stacks/${stackEd.stack.id}/revisions/${number}/`,
      { method: 'PATCH', body: JSON.stringify({ name: name.trim() }) });
    _loadStackRevisions();
  } catch (e) { showToast(e.message, 'error'); }
}

async function pruneStackRevisions() {
  const total = stackEd.revisions.length;
  const raw = await promptModal(
    t('Keep the newest how many of {name}\'s {total} revisions? Named revisions, the current one and the one last deployed always stay.',
      { name: stackEd.stack.name, total }),
    { value: '10', placeholder: '10' });
  if (raw === null) return;
  const keep = parseInt(raw, 10);
  if (!(keep >= 1)) { showToast(t('Keep at least one revision'), 'error'); return; }
  try {
    const res = await apiJson(`/api/v1/stacks/${stackEd.stack.id}/revisions/prune/`,
      { method: 'POST', body: JSON.stringify({ keep }) });
    showToast(res.deleted.length ? tn('Deleted {n} revision', 'Deleted {n} revisions', res.deleted.length)
      : t('Nothing to prune'), res.deleted.length ? 'success' : 'info');
    _loadStackRevisions();
  } catch (e) { showToast(e.message, 'error'); }
}

delegateClick('[data-stack-rev-name]', (el) => nameStackRevision(Number(el.dataset.stackRevName)));
delegateClick('[data-stack-rev-prune]', () => pruneStackRevisions());

/* ── Source: written here, or a Git repository ───────────────────────── */

/* The five Git fields a save sends, read in the one place they are touched.
   @returns {StackGitFields} */
function _gitFields() {
  const pick = (/** @type {string} */ id) => /** @type {HTMLInputElement} */ (_stedEl(id)).value.trim();
  const credential = /** @type {HTMLSelectElement} */ (_stedEl('sted-git-cred')).value;
  return {
    url: pick('sted-git-url'),
    branch: pick('sted-git-branch') || 'main',
    pin: pick('sted-git-pin'),
    path: pick('sted-git-path') || 'compose.yaml',
    credential_id: credential || null,
  };
}

/* A new Git stack POSTs this instead of compose_yaml: git: { url, branch,
   pin, path, credential_id }. The .env is still Vigil's own — only the compose
   file belongs to the repository. */
function _newGitStackBody(name, env) {
  return { host_id: stackEd.hostId, name, git: _gitFields(), env };
}

/* An existing Git stack PUTs nothing but its .env, unless the repository
   settings changed — then git: { … } (with the .env) takes effect by pulling it. */
function _gitSettingsBody(env) {
  return { git: _gitFields(), env, note: t('Git settings changed') };
}

function _applyStackSource() {
  const git = stackEd.source === 'git';
  const stack = stackEd.stack;
  document.querySelectorAll('[data-sted-source]').forEach(
    (/** @type {HTMLElement} */ b) => b.setAttribute('aria-checked', String(b.dataset.stedSource === stackEd.source)));
  _stedEl('sted-source').hidden = !!stack;      // an existing stack's source is fixed
  _stedEl('sted-git').hidden = !git;
  // A Git stack shows the repository's compose file so its folders can be
  // understood here; a new one has no file to show until the first fetch.
  const showEditor = !git || !!stack;
  const editor = /** @type {HTMLElement} */ (/** @type {HTMLTextAreaElement} */ (_stedEl('stack-compose')).closest('.sted-editor'));
  editor.hidden = !showEditor;
  /** @type {HTMLElement} */ (editor.previousElementSibling).hidden = !showEditor;
  _stedEl('sted-check').hidden = !showEditor;
  const ta = /** @type {HTMLTextAreaElement} */ (_stedEl('stack-compose'));
  ta.readOnly = git;                            // the repository is the source of truth
  ta.classList.toggle('is-readonly', git);
  _renderGitState();
}

function _renderGitState() {
  const git = stackEd.stack && stackEd.stack.git;
  const state = _stedEl('sted-git-state');
  const pull = /** @type {HTMLButtonElement} */ (document.querySelector('.sted [data-sted-git-pull]'));
  state.hidden = pull.hidden = !git;
  if (!git) return;
  // "Commit abc123def456 · tracking main" / "· pinned to v1.2". The commit is
  // the span's only <code>, so a repository string never becomes markup.
  state.querySelector('code').textContent = (git.commit || '').slice(0, 12);
  state.querySelector('[data-sted-git-ref]').textContent = ' · ' + (git.pin ? t('pinned to {pin}', { pin: git.pin }) : t('tracking {branch}', { branch: git.branch || 'main' }));
}

function _fillGitFields(git) {
  /** @type {HTMLInputElement} */ (_stedEl('sted-git-url')).value = git.url || '';
  /** @type {HTMLInputElement} */ (_stedEl('sted-git-branch')).value = git.branch || 'main';
  /** @type {HTMLInputElement} */ (_stedEl('sted-git-pin')).value = git.pin || '';
  /** @type {HTMLInputElement} */ (_stedEl('sted-git-path')).value = git.path || 'compose.yaml';
  stackEd.gitSnapshot = { url: git.url || '', branch: git.branch || 'main', pin: git.pin || '',
                          path: git.path || 'compose.yaml', credential_id: git.credential_id || '' };
}

function _gitSettingsChanged() {
  const was = stackEd.gitSnapshot, fresh = _gitFields();
  if (!was) return true;
  return ['url', 'branch', 'pin', 'path', 'credential_id'].some(k => (was[k] || '') !== (fresh[k] || ''));
}

function _setStackSource(source) {
  if (stackEd.stack || stackEd.source === source) return;   // fixed once the stack exists
  stackEd.source = source;
  _applyStackSource();
  _validateStack();
}

async function _loadGitCredentials() {
  if (stackEd.gitCreds === null) {
    stackEd.gitCreds = [];
    try {
      stackEd.gitCreds = (await apiJson('/api/v1/stacks/git-credentials/')).results || [];
    } catch (e) {
      _stackError(e.message);
    }
  }
  _renderGitCredentials();
}

function _renderGitCredentials() {
  const sel = /** @type {HTMLSelectElement} */ (_stedEl('sted-git-cred'));
  const wanted = stackEd.gitSnapshot ? stackEd.gitSnapshot.credential_id : '';
  sel.innerHTML = `<option value="">${escHtml(t('None (public repo)'))}</option>`
    + stackEd.gitCreds.map(c => `<option value="${escAttr(c.id)}">${escHtml(c.name)}</option>`).join('')
    + `<option value="__add__">${escHtml(t('Add a credential…'))}</option>`;
  // A credential that vanishes between the list and now (another tab deleted
  // it) leaves the field empty rather than throwing.
  sel.value = wanted && stackEd.gitCreds.some(c => c.id === wanted) ? wanted : '';
}

function _pickGitCredential() {
  const sel = /** @type {HTMLSelectElement} */ (_stedEl('sted-git-cred'));
  if (sel.value !== '__add__') return;
  sel.value = stackEd.gitSnapshot ? stackEd.gitSnapshot.credential_id || '' : '';
  addGitCredential();
}

function addGitCredential() {
  const m = mountModal('git-cred', { variant: 'm-pop' });
  let kind = 'token';

  const close = () => {
    // The secret leaves the page on close, saved or not: it is only ever sent.
    const field = /** @type {HTMLInputElement|null} */ (m.modal.querySelector('#git-cred-secret'));
    if (field) field.value = '';      // the secret is only ever sent, never kept on screen
    m.close();
  };

  const save = async () => {
    const pick = (/** @type {string} */ id) => { const el = /** @type {HTMLInputElement|null} */ (m.modal.querySelector(id)); return el ? el.value : ''; };
    const name = pick('#git-cred-name').trim();
    const username = pick('#git-cred-user').trim();
    const pass = pick('#git-cred-secret');
    const hosts = pick('#git-cred-hosts');
    const gitHost = pick('#git-cred-host').trim().toLowerCase();
    if (!name) { showToast(t('Give the credential a name'), 'warn'); return; }
    if (!gitHost) { showToast(t('Name the Git server the credential is for'), 'warn'); return; }
    if (!pass.trim()) { showToast(t('The secret is empty'), 'warn'); return; }
    if (kind === 'ssh_key' && !hosts.trim()) {
      showToast(t('An SSH deploy key needs the host key'), 'warn');
      return;
    }
    const siteId = sitePickValue(m.modal.querySelector('#git-cred-site'), m.modal.querySelector('#git-cred-site-field'));
    const code = await totpPrompt(t('Adding a Git credential'));
    if (!code) { close(); return; }
    const body = { name, kind, git_host: gitHost, username, secret: pass, known_hosts: hosts, totp: code.trim() };
    if (siteId !== undefined) body.site_id = siteId;
    try {
      const created = await apiJson('/api/v1/stacks/git-credentials/', {
        method: 'POST',
        body: JSON.stringify(body),
      });
      stackEd.gitCreds.push(created);
      _renderGitCredentials();
      stackEd.gitSnapshot = { ...(stackEd.gitSnapshot || {}), credential_id: created.id };
      /** @type {HTMLSelectElement} */ (_stedEl('sted-git-cred')).value = created.id;
      showToast(t('Added {name}', { name: created.name }), 'success');
    } catch (e) {
      _stackError(e.message);
    }
    close();   // clears the secret whether the save landed or not
  };

  // The host the repository URL names, so the usual case needs no typing.
  const urlHost = (() => {
    const url = /** @type {HTMLInputElement} */ (_stedEl('sted-git-url')).value.trim();
    const m2 = url.match(/^https:\/\/([^/:@]+)/i) || url.match(/^[^@\s]+@([^:/\s]+):/);
    return m2 ? m2[1].toLowerCase() : '';
  })();

  const render = () => {
    const ssh = kind === 'ssh_key';
    // Switching kind re-renders: keep the name and server already typed.
    const keep = (id, fallback) => { const el = m.modal.querySelector(id); return el ? el.value : fallback; };
    const keptName = keep('#git-cred-name', ''), keptHost = keep('#git-cred-host', urlHost);
    const keptSite = keep('#git-cred-site', null);
    // The fields a kind needs, then the one that holds its key. Field ids in
    // markup strings; only the kind buttons interpolate.
    const extra = ssh ? `
      <div class="form-group">
        <label class="form-label" for="git-cred-hosts">${escHtml(t('Known hosts'))}</label>
        <textarea class="form-control" id="git-cred-hosts" rows="3" spellcheck="false"></textarea>
        <div class="bl-hint">${t('The output of {scan} — Vigil does not trust an unknown host key.', { scan: KEYSCAN_CODE })}</div>
      </div>` : `
      <div class="form-group">
        <label class="form-label" for="git-cred-user">${escHtml(t('Username'))}</label>
        <input class="form-control" id="git-cred-user" maxlength="255" placeholder="${_GIT_USER_SAMPLE}"
          autocomplete="off" autocapitalize="off" spellcheck="false">
      </div>`;
    const holder = ssh ? SSH_KEY_TEXTAREA : '<input class="form-control" id="git-cred-secret" type="password" autocomplete="new-password">';  // i18n-ignore
    const holderHint = ssh ? t('Paste the private key Vigil should authenticate with.')
                           : t('The token Vigil should authenticate with.');
    m.setBody(`
      <div class="modal-title">
        <span>${escHtml(t('A Git credential'))}</span>
        <button class="modal-close" data-cred-x aria-label="${escAttr(t('Close'))}">
          <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
        </button>
      </div>
      <div class="sted-git-kinds" role="radiogroup" aria-label="${escAttr(t('Credential kind'))}">
        <button class="btn btn-sm" type="button" data-cred-kind="token" aria-pressed="${!ssh}">${escHtml(t('HTTPS token'))}</button>
        <button class="btn btn-sm" type="button" data-cred-kind="ssh_key" aria-pressed="${ssh}">${escHtml(t('SSH deploy key'))}</button>
      </div>
      <div class="form-group">
        <label class="form-label" for="git-cred-name">${escHtml(t('Name'))}</label>
        <input class="form-control" id="git-cred-name" maxlength="120" placeholder="${escAttr(t('GitHub deploy token'))}">
      </div>
      <div class="form-group" id="git-cred-site-field" hidden>
        <label class="form-label" for="git-cred-site">${escHtml(t('Site'))}</label>
        <select class="form-control" id="git-cred-site"></select>
        <div class="bl-hint">${escHtml(t("Who may see and use it. A site's credential serves that site's stacks only."))}</div>
      </div>
      <div class="form-group">
        <label class="form-label" for="git-cred-host">${escHtml(t('Git server'))}</label>
        <input class="form-control" id="git-cred-host" maxlength="253" placeholder="${_GIT_HOST_SAMPLE}"
          autocomplete="off" autocapitalize="off" spellcheck="false">
        <div class="bl-hint">${escHtml(t('The credential is only ever sent to this server.'))}</div>
      </div>
      ${extra}
      <div class="form-group">
        <label class="form-label" for="git-cred-secret">${escHtml(t('Secret'))}</label>
        ${holder}
        <div class="bl-hint">${escHtml(holderHint)}</div>
      </div>
      <div class="confirm-actions">
        <button class="btn btn-outline btn-sm" data-cred-x>${escHtml(t('Cancel'))}</button>
        <button class="btn btn-mint btn-sm" data-cred-save>${escHtml(t('Save'))}</button>
      </div>`);
    m.overlay.onclick = close;
    m.modal.querySelectorAll('[data-cred-x]').forEach((/** @type {HTMLElement} */ b) => { b.onclick = close; });
    m.modal.querySelectorAll('[data-cred-kind]').forEach((/** @type {HTMLElement} */ b) => {
      b.onclick = () => { if (kind === b.dataset.credKind) return; kind = b.dataset.credKind; render(); };
    });
    /** @type {HTMLElement} */ (m.modal.querySelector('[data-cred-save]')).onclick = save;
    /** @type {HTMLInputElement} */ (m.modal.querySelector('#git-cred-name')).value = keptName;
    /** @type {HTMLInputElement} */ (m.modal.querySelector('#git-cred-host')).value = keptHost;
    sitePickFill(/** @type {HTMLSelectElement} */ (m.modal.querySelector('#git-cred-site')), /** @type {HTMLElement} */ (m.modal.querySelector('#git-cred-site-field')), keptSite);
  };

  render();
  requestAnimationFrame(() => { m.open(); /** @type {HTMLInputElement} */ (m.modal.querySelector('#git-cred-name')).focus(); });
}

async function pullStackFromGit() {
  const stack = stackEd.stack;
  if (!stack) return;
  try {
    const res = await apiJson(`/api/v1/stacks/${stack.id}/pull/`, { method: 'POST', body: '{}' });
    if (!res.changed) {
      showToast(t('Already at the latest commit'), 'info');
      return;
    }
    const commit = ((res.stack.git || {}).commit || '').slice(0, 12);
    await renderManagedStacks(stackEd.hostId);   // the chip's r-number changed too
    showToast(t('New commit {commit} is revision {revision} — deploy it to apply', { commit, revision: res.stack.revision }), 'info');
    openStackEditor(res.stack.id);
  } catch (e) {
    _stackError(e.message);
  }
}

function _gitFetchedToast(saved) {
  const git = saved.git || {};
  return t('Fetched {commit} from {ref} — deploy it to run', { commit: (git.commit || '').slice(0, 12), ref: git.pin || git.branch || 'main' });
}

async function saveStack() {
  const editing = stackEd.stack;
  if (!editing && !_checkStackName(true)) {
    /** @type {HTMLInputElement} */ (_stedEl('stack-name')).focus();
    return;
  }
  const gitStack = !!(editing && editing.git);
  const gitChanged = gitStack && _gitSettingsChanged();
  const env = stackEd.env.filter(e => e.key.trim()).map(e => (e.stored && !e.value && !e.revealed)
    ? { key: e.key.trim(), keep: true } : { key: e.key.trim(), value: e.value || '' });
  /** @type {StackSaveBody} */
  let body;
  if (gitStack && gitChanged) body = _gitSettingsBody(env);
  else if (gitStack) body = { env, note: 'edited' };   // the compose file comes from Git, not from here
  else if (stackEd.source === 'git') body = _newGitStackBody(/** @type {HTMLInputElement} */ (_stedEl('stack-name')).value.trim(), env);
  else if (editing) body = { compose_yaml: /** @type {HTMLTextAreaElement} */ (_stedEl('stack-compose')).value, env, note: 'edited' };
  else body = { host_id: stackEd.hostId, name: /** @type {HTMLInputElement} */ (_stedEl('stack-name')).value.trim(),
                compose_yaml: /** @type {HTMLTextAreaElement} */ (_stedEl('stack-compose')).value, env };
  const wasNew = !editing;
  if (body.git && body.git.credential_id) {
    // Using a credential decides which server a secret goes to: the server asks for TOTP.
    const code = await totpPrompt(t('Fetching with a Git credential'));
    if (!code) return;
    body.totp = code.trim();
  }
  try {
    const saved = await apiJson(editing ? `/api/v1/stacks/${editing.id}/` : '/api/v1/stacks/',
      { method: editing ? 'PUT' : 'POST', body: JSON.stringify(body) });
    await renderManagedStacks(stackEd.hostId);
    if (wasNew && stackEd.source === 'git') showToast(_gitFetchedToast(saved), 'success');
    else showToast(gitChanged ? t('Repository settings updated — pulled what it holds now')
                              : t('Saved {name} as revision {revision} — deploy it to apply', { name: saved.name, revision: saved.revision }), 'success');
    // Reopen the saved row — but only if the editor is still on screen. An
    // async Ctrl+S can land after the operator has moved on, and dragging
    // them back to the page they left would be worse than a stale view.
    if (document.getElementById('page-stack-editor')?.classList.contains('active')) openStackEditor(saved.id);
  } catch (e) { _stackError(e.message); }
}

async function _stackTotpAction(path, payload) {
  const code = await totpPrompt(t('This change runs on the host.'));
  if (!code) return null;
  try {
    return await apiJson(path, { method: 'POST', body: JSON.stringify({ ...payload, totp: code.trim() }) });
  } catch (e) { _stackError(e.message); return null; }
}

async function revealStackEnv() {
  if (!stackEd.stack) return;
  if (!stackEd.env.some(e => e.stored)) {
    showToast(t('{name} has no saved variables to show', { name: stackEd.stack.name }), 'info');
    return;
  }
  const code = await totpPrompt(t('Showing the .env values in the clear.'),
    { title: t('Show values'), confirmText: t('Show values') });
  if (!code) return;
  let body;
  try {
    body = await apiJson(`/api/v1/stacks/${stackEd.stack.id}/env/reveal/`,
      { method: 'POST', body: JSON.stringify({ totp: code.trim() }) });
  } catch (e) {
    // Said where the button is: the editor's error line sits below the
    // compose file, out of sight of the .env card.
    showToast(e.message, 'error');
    return;
  }
  const values = Object.fromEntries(body.env.map(e => [e.key, e.value]));
  stackEd.env = stackEd.env.map(e => (e.stored && e.key in values) ? { ...e, value: values[e.key], revealed: true } : e);
  _renderStackEnv();
  const shown = stackEd.env.filter(e => e.revealed).length;
  showToast(shown ? tn('Showing {n} value', 'Showing {n} values', shown) : t('No saved values matched these variables'), shown ? 'success' : 'info');
}

async function deployStack() {
  const body = await _stackTotpAction(`/api/v1/stacks/${stackEd.stack.id}/deploy/`, {});
  if (body) _deployedToast(stackEd.stack.name, body);
}

// rebuilds is false only for a Git stack on an agent too old to run up --build:
// the new source lands on the host, but the old image keeps running.
function _deployedToast(name, body) {
  if (body.rebuilds === false) {
    showToast(t('Deploying {name}, but its host\'s agent predates 2026.15.1 and will keep running the old image — update the agent to rebuild', { name }), 'warn');
  } else {
    showToast(t('Deploying {name} — the agent picks it up at its next check-in', { name }), 'success');
  }
}

/** A stack Vigil manages from Git, by name, or null. */
function managedGitStack(name) {
  const s = (stackEd.stacks || []).find(m => m.name === name);
  return s && s.git ? s : null;
}

/** Update for a stack from Git: a deploy, which fetches the branch's latest
 *  commit and rebuilds the images from it. Pulling images alone would leave
 *  an image built from the old source running. */
async function updateGitStack(stackId) {
  const s = (stackEd.stacks || []).find(m => m.id === stackId);
  if (!s) return;
  const code = await totpPrompt(t('Fetching {name}\'s latest commit, rebuilding its images and redeploying it.', { name: s.name }));
  if (!code) return;
  try {
    const body = await apiJson(`/api/v1/stacks/${s.id}/deploy/`,
      { method: 'POST', body: JSON.stringify({ totp: code.trim() }) });
    _deployedToast(s.name, body);
    renderManagedStacks(s.host_id);   // a new commit is a new revision
  } catch (e) { showToast(e.message, 'error'); }
}

async function removeStack() {
  const stack = stackEd.stack;
  const sure = await confirmModal(t('Take down {name}?', { name: stack.name }),
    { title: t('Take down this stack?'), danger: true, confirmText: t('Take down') });
  if (!sure) return;
  // An adopted stack's folder belongs to someone else — matching the server,
  // there is nothing to delete, so the editor never offers to.
  let wipe = false;
  if (!stack.adopted) {
    // Cancel means keep the files; the server refuses to delete an adopted
    // stack's folder anyway, so adopted stacks are never asked.
    wipe = await confirmModal(t('Also delete {name}\'s folder on {hostname}?', { name: stack.name, hostname: stack.hostname }),
      { title: t('Delete its files too?'), danger: true, confirmText: t('Delete the folder') });
  }
  const body = await _stackTotpAction(`/api/v1/stacks/${stack.id}/remove/`, { delete_files: wipe });
  if (!body) return;
  showToast(t('Taking down {name}', { name: stack.name }), 'success');
  stackEd.env = [];
  _clearStackDirty();
  navigateTo('containers');
  if (stackEd.hostId) renderManagedStacks(stackEd.hostId);
}


/* ── Domains tab: the host's managed edge proxy (dom.1) ───────────────── */

function composeServices(text) {
  const names = [];
  let inServices = false;
  for (const line of String(text || '').split('\n')) {
    if (!line.trim() || line.trim().startsWith('#')) continue;
    const indent = line.length - line.trimStart().length;
    const body = line.replace(/#.*$/, '').trim();
    if (indent === 0) { inServices = body === 'services:'; continue; }
    if (inServices && indent === 2) {
      const m = body.match(/^([A-Za-z0-9_.-]+):$/);
      if (m && !names.includes(m[1])) names.push(m[1]);
    }
  }
  return names;
}

const SDOM_CERT = {
  issued: { cls: 'sdom-ok', label: () => t('certificate issued') },
  pending: { cls: 'sdom-wait', label: () => t('certificate pending') },
  dns: { cls: 'sdom-bad', label: () => t('waiting on DNS') },
  none: { cls: 'sdom-off', label: () => t('plain HTTP') },
  off: { cls: 'sdom-off', label: () => t('proxy off') },
};

/** The pills one domain row carries: DNS and certificate first, then one per
 *  dom.2 option that is actually on. Pure, so the jstests can see what a row
 *  would say without a browser. */
function sdomPills(domain) {
  const dns = domain.dns_ok === true
    ? { cls: 'sdom-ok', label: t('DNS points here') }
    : domain.dns_ok === false
      ? { cls: 'sdom-bad', label: t('DNS is elsewhere') }
      : { cls: 'sdom-off', label: t('DNS unchecked') };
  const cert = SDOM_CERT[domain.cert_state] || { cls: 'sdom-off', label: domain.cert_state };
  const pills = [dns, { cls: cert.cls, label: typeof cert.label === 'function' ? cert.label() : cert.label }];
  if (domain.tls_mode === 'dns01') pills.push({ cls: 'sdom-off', label: t('DNS-01 issuance') });
  else if (domain.tls_mode === 'internal') pills.push({ cls: 'sdom-off', label: t('internal CA') });
  if (domain.wildcard) pills.push({ cls: 'sdom-off', label: t('wildcard') });
  if (domain.needs_edge_image) {
    pills.push({ cls: 'sdom-bad', label: t('needs edge image with {provider}', { provider: domain.needs_edge_image }) });
  }
  if ((domain.basic_auth_usernames || []).length) pills.push({ cls: 'sdom-off', label: t('basic auth') });
  const allowed = (domain.ip_allowlist || []).length;
  if (allowed) pills.push({ cls: 'sdom-off', label: t('allowlist') + ' ' + allowed });
  return pills;
}

function _domainsListHtml(rows, once) {
  if (!rows.length) {
    return '<div class="bl-hint">' + escHtml(t('No domains yet — the one you add below gets a route within seconds.')) + '</div>';
  }
  const seen = once || {};
  return rows.map((d) => {
    const pills = sdomPills(d)
      .map((pill) => `<span class="sdom-pill ${pill.cls}">${escHtml(pill.label)}</span>`).join('');
    const host = d.wildcard ? '*.' + escHtml(d.hostname) : escHtml(d.hostname);
    const prefix = d.path_prefix ? `<span class="sdom-prefix">${escHtml(d.path_prefix)}</span>` : '';
    const err = d.last_error ? `<div class="sdom-lasterr">${escHtml(d.last_error)}</div>` : '';
    const users = (d.basic_auth_usernames || []).map((u) => `<span class="sdom-pill sdom-off">${escHtml(u)} `
      + `<button class="btn btn-ghost btn-xs" type="button" data-sdom-deluser="${escAttr(d.id)}" `
      + `data-sdom-deluser-name="${escAttr(u)}" aria-label="${escAttr(t('Remove {user}', { user: u }))}">×</button></span>`).join('');
    const addBtn = `<button class="btn btn-ghost btn-xs" type="button" data-sdom-user="${escAttr(d.id)}">${escHtml(t('Add user'))}</button>`;
    const shownOnce = seen[d.id]
      ? `<div class="bl-hint">${escHtml(t('Basic-auth password for {user} — shown once, copy it now:', { user: seen[d.id].user }))} `
        + `<code>${escHtml(seen[d.id].password)}</code></div>`
      : '';
    return `<div class="sdom-row">
      <div class="sdom-head">
        <span class="sdom-host">${host}${prefix}</span>
        <span class="sdom-target">${escHtml(String(d.service))}:${d.port}</span>${pills}
        <button class="btn btn-ghost btn-xs" type="button" data-sdom-remove="${escAttr(d.id)}">${escHtml(t('Remove'))}</button>
      </div>
      <div class="sdom-head">${users}${addBtn}</div>
      <div class="sdom-hint">${escHtml(d.dns_hint || '')}</div>${shownOnce}${err}
    </div>`;
  }).join('');
}

function _sdomError(message) {
  const el = _stedEl('sdom-error');
  if (!el) return;
  el.textContent = message || '';
  el.classList.toggle('show', !!message);
}

function _renderDomainServices() {
  const sel = _stedEl('sdom-service');
  if (!sel) return;
  const services = composeServices(/** @type {HTMLTextAreaElement} */ (_stedEl('stack-compose')).value);
  sel.innerHTML = services.length
    ? services.map((name) => `<option value="${escAttr(name)}">${escHtml(name)}</option>`).join('')
    : `<option value="">${escHtml(t('(no services in this compose file)'))}</option>`;
}

async function loadEdgeStatus() {
  if (!stackEd.stack) return null;
  let st;
  try {
    st = await apiJson(`/api/v1/stacks/edge/${stackEd.stack.host_id}/`);
  } catch (e) { _sdomError(e.message); return null; }
  stackEd.edge = st;
  _stedEl('sdom-off').hidden = st.enabled;
  _stedEl('sdom-live').hidden = !st.enabled;
  if (!st.enabled) {
    const enable = /** @type {HTMLElement} */ (document.querySelector('.sted [data-sdom-enable]'));
    enable.hidden = !!st.needs_agent || (st.ports_taken || []).length > 0;
    _stedEl('sdom-off-hint').textContent = st.needs_agent
      ? t("{hostname}'s agent predates 2027.1 — update it before enabling domains", { hostname: stackEd.stack.hostname })
      : (st.ports_taken || []).length
        ? t('Ports already published — {list}. Stop those containers before enabling domains.',
          { list: st.ports_taken.map((pt) => `${pt.container} (${pt.port})`).join(', ') })
        : t('Vigil runs one managed proxy on this host, in its own stack called vigil-edge. It takes ports 80 and 443 and serves HTTPS for every domain you add below.');
  } else {
    _stedEl('sdom-dns-hint').textContent = st.dns_hint
      ? t('Domains go live once they resolve here — {hint}.', { hint: st.dns_hint })
      : '';
  }
  return st;
}

async function loadDomains() {
  if (!stackEd.stack) return;
  let body;
  try {
    body = await apiJson(`/api/v1/stacks/${stackEd.stack.id}/domains/`);
  } catch (e) { _sdomError(e.message); return; }
  stackEd.domains = body.results || [];
  _renderDomainServices();
  // A one-time basic-auth password rides along to this one render, then is
  // dropped — the server bcrypts it and never sends it again.
  _stedEl('sdom-list').innerHTML = _domainsListHtml(stackEd.domains, stackEd.sdomOnce);
  stackEd.sdomOnce = {};
}

/* The DNS-01 credential picker (dom.2). A host whose edge image predates the
   DNS modules, or an install that never made one, returns a 404 — tolerated by
   leaving the select empty rather than failing the whole Domains tab. */
async function _loadSdomCredentials() {
  if (stackEd.dnsCreds === null) {
    stackEd.dnsCreds = [];
    try {
      stackEd.dnsCreds = (await apiJson('/api/v1/stacks/dns-credentials/')).results || [];
    } catch { /* state-ok: no DNS credentials endpoint, or none yet — empty picker */ stackEd.dnsCreds = []; }
  }
  _renderSdomCredentials();
}

function _renderSdomCredentials() {
  const sel = _stedEl('sdom-credential');
  if (!sel) return;
  sel.innerHTML = `<option value="">${escHtml(t('(no DNS credential)'))}</option>`
    + (stackEd.dnsCreds || []).map((c) => `<option value="${escAttr(c.id)}">${escHtml(c.name)} — ${escHtml(c.provider)}</option>`).join('');
}

/** TLS mode drives the two dependent fields: only DNS-01 has a credential to
 *  pick, and only DNS-01 or the internal CA can issue a wildcard. */
function _sdomTlsChange() {
  const mode = /** @type {HTMLSelectElement} */ (_stedEl('sdom-tls')).value;
  const credField = _stedEl('sdom-credential-field');
  if (credField) credField.hidden = mode !== 'dns01';
  const wildcard = /** @type {HTMLInputElement} */ (_stedEl('sdom-wildcard'));
  if (wildcard) {
    wildcard.disabled = !(mode === 'dns01' || mode === 'internal');
    if (wildcard.disabled) wildcard.checked = false;
  }
}

async function sdomRefresh() {
  await loadEdgeStatus();
  await _loadSdomCredentials();
  _sdomTlsChange();
  await loadDomains();
}

async function enableEdgeDomains() {
  const code = await totpPrompt(
    t('vigil-edge opens ports 80 and 443 on {hostname} and runs as root.', { hostname: stackEd.stack.hostname }),
    { title: t('Enable domains'), confirmText: t('Enable domains') });
  if (!code) return;
  try {
    await apiJson(`/api/v1/stacks/edge/${stackEd.stack.host_id}/`,
      { method: 'POST', body: JSON.stringify({ totp: code.trim() }) });
    showToast(t('Enabling the proxy — the agent picks it up at its next check-in'), 'success');
    await sdomRefresh();
  } catch (e) { _sdomError(e.message); }
}

async function addStackDomain() {
  if (!stackEd.stack) return;
  const service = /** @type {HTMLSelectElement} */ (_stedEl('sdom-service')).value;
  const port = parseInt(/** @type {HTMLInputElement} */ (_stedEl('sdom-port')).value, 10);
  const hostname = /** @type {HTMLInputElement} */ (_stedEl('sdom-hostname')).value.trim();
  const pathPrefix = /** @type {HTMLInputElement} */ (_stedEl('sdom-prefix')).value.trim();
  const tlsMode = /** @type {HTMLSelectElement} */ (_stedEl('sdom-tls')).value;
  const credential = _stedEl('sdom-credential') ? /** @type {HTMLSelectElement} */ (_stedEl('sdom-credential')).value : '';
  const wildcard = /** @type {HTMLInputElement} */ (_stedEl('sdom-wildcard')).checked;
  const allowlist = /** @type {HTMLInputElement} */ (_stedEl('sdom-allowlist')).value
    .split(',').map((s) => s.trim()).filter(Boolean);
  const maxBody = parseInt(/** @type {HTMLInputElement} */ (_stedEl('sdom-maxbody')).value, 10);
  const headers = _sdomHeaders();
  _sdomError('');
  if (!service) { _sdomError(t('Pick the service this domain routes to.')); return; }
  if (!port || port < 1 || port > 65535) { _sdomError(t('The container port must be between 1 and 65535.')); return; }
  if (!hostname) { _sdomError(t('Enter the hostname, like app.example.com.')); return; }
  if (tlsMode === 'dns01' && !credential) { _sdomError(t('DNS-01 needs a DNS credential — add one first.')); return; }
  const code = await totpPrompt(
    t('This rewrites the whole host\'s proxy config, as root on {hostname}.', { hostname: stackEd.stack.hostname }),
    { title: t('Add domain'), confirmText: t('Add') });
  if (!code) return;
  // The dom.1 keys stay first and `totp` last, so a request that turns on none
  // of the dom.2 options is byte-identical to the one dom.1 sent.
  /** @type {Record<string, any>} */
  const payload = {
    service, port, hostname, path_prefix: pathPrefix,
    https: /** @type {HTMLInputElement} */ (_stedEl('sdom-https')).checked,
    redirect_http: /** @type {HTMLInputElement} */ (_stedEl('sdom-redirect')).checked,
  };
  if (tlsMode !== 'http01') payload.tls_mode = tlsMode;
  if (wildcard) payload.wildcard = true;
  if (tlsMode === 'dns01' && credential) payload.dns_credential = credential;
  if (allowlist.length) payload.ip_allowlist = allowlist;
  if (Object.keys(headers).length) payload.headers = headers;
  if (maxBody > 0) payload.max_body_bytes = maxBody * 1024 * 1024;
  payload.totp = code.trim();
  try {
    await apiJson(`/api/v1/stacks/${stackEd.stack.id}/domains/`, { method: 'POST', body: JSON.stringify(payload) });
    _sdomResetAddForm();
    showToast(t('Adding {hostname} — the routes reload at the next check-in', { hostname }), 'success');
    await loadDomains();
  } catch (e) { _sdomError(e.message); }
}

/** The four security-header toggles, or an empty object when none is on. */
function _sdomHeaders() {
  const on = (/** @type {string} */ id) => {
    const el = _stedEl(id);
    return !!el && /** @type {HTMLInputElement} */ (el).checked;
  };
  const headers = { hsts: on('sdom-hsts'), frame: on('sdom-frame'), nosniff: on('sdom-nosniff'), referrer: on('sdom-referrer') };
  return Object.values(headers).some(Boolean) ? headers : {};
}

/** Back to a blank add-domain form, dom.1 fields and the dom.2 options alike. */
function _sdomResetAddForm() {
  /** @type {HTMLInputElement} */ (_stedEl('sdom-hostname')).value = '';
  /** @type {HTMLInputElement} */ (_stedEl('sdom-prefix')).value = '';
  /** @type {HTMLSelectElement} */ (_stedEl('sdom-tls')).value = 'http01';
  if (_stedEl('sdom-credential')) /** @type {HTMLSelectElement} */ (_stedEl('sdom-credential')).value = '';
  /** @type {HTMLInputElement} */ (_stedEl('sdom-wildcard')).checked = false;
  /** @type {HTMLInputElement} */ (_stedEl('sdom-allowlist')).value = '';
  /** @type {HTMLInputElement} */ (_stedEl('sdom-maxbody')).value = '';
  ['sdom-hsts', 'sdom-frame', 'sdom-nosniff', 'sdom-referrer'].forEach((id) => {
    /** @type {HTMLInputElement} */ (_stedEl(id)).checked = false;
  });
  /** @type {HTMLInputElement} */ (_stedEl('sdom-authuser')).value = '';
  _sdomTlsChange();
}

async function addSdomUser(domainId) {
  if (!stackEd.stack) return;
  const username = /** @type {HTMLInputElement} */ (_stedEl('sdom-authuser')).value.trim();
  _sdomError('');
  if (!username) { _sdomError(t('Enter the basic-auth username to add.')); return; }
  const code = await totpPrompt(
    t('This rewrites the whole host\'s proxy config, as root on {hostname}.', { hostname: stackEd.stack.hostname }),
    { title: t('Add basic-auth user'), confirmText: t('Add') });
  if (!code) return;
  try {
    const res = await apiJson(`/api/v1/stacks/${stackEd.stack.id}/domains/${domainId}/auth/`,
      { method: 'POST', body: JSON.stringify({ username, totp: code.trim() }) });
    // The plaintext password exists only in this response; it rides into the
    // next render and is then dropped, so it is shown exactly once.
    stackEd.sdomOnce[domainId] = { user: res.username || username, password: res.password || '' };
    /** @type {HTMLInputElement} */ (_stedEl('sdom-authuser')).value = '';
    showToast(t('Added {user} — the password is shown once, copy it now', { user: username }), 'success');
    await loadDomains();
  } catch (e) { _sdomError(e.message); }
}

async function removeSdomUser(domainId, username) {
  if (!stackEd.stack) return;
  const go = await confirmModal(
    t('Stop {user} from signing in to this route?', { user: username }),
    { danger: true, confirmText: t('Remove') });
  if (!go) return;
  const code = await totpPrompt(t('This rewrites the whole host\'s proxy config, as root.'));
  if (!code) return;
  try {
    await apiJson(`/api/v1/stacks/${stackEd.stack.id}/domains/${domainId}/auth/${encodeURIComponent(username)}/`,
      { method: 'DELETE', body: JSON.stringify({ totp: code.trim() }) });
    showToast(t('Removed {user}', { user: username }), 'success');
    await loadDomains();
  } catch (e) { _sdomError(e.message); }
}

async function removeStackDomain(domainId) {
  const d = (stackEd.domains || []).find((x) => x.id === domainId);
  const go = await confirmModal(
    t('Stop serving {hostname}? The proxy drops its route on the next reload.', { hostname: d ? d.hostname : domainId }),
    { danger: true, confirmText: t('Remove') });
  if (!go) return;
  const code = await totpPrompt(t('This rewrites the whole host\'s proxy config, as root.'));
  if (!code) return;
  try {
    await apiJson(`/api/v1/stacks/${stackEd.stack.id}/domains/${domainId}/`,
      { method: 'DELETE', body: JSON.stringify({ totp: code.trim() }) });
    showToast(t('Route removed — the proxy reloads at the next check-in'), 'success');
    await loadDomains();
  } catch (e) { _sdomError(e.message); }
}

function _sdomReset(editing) {
  stackEd.edge = null;
  stackEd.domains = [];
  stackEd.sdomOnce = {};
  _stedEl('sdom-off').hidden = true;
  _stedEl('sdom-live').hidden = true;
  _sdomError('');
  _sdomResetAddForm();
  /** @type {HTMLElement} */ (_stedEl('sted-domains-tab')).hidden = !editing;
  // The other tabs load when they are clicked, and still hold the last stack.
  if (!_stedEl('sted-pane-compose').classList.contains('active')) {
    /** @type {HTMLElement} */ (document.querySelector('.sted [data-tab="sted-pane-compose"]')).click();
  }
  sbakReset(editing);
}

/* ── Wiring ──────────────────────────────────────────────────────────── */
delegateClick('[data-stack-new]', () => openStackEditor(null));
delegateClick('[data-stack-edit]', (el) => openStackEditor(el.dataset.stackEdit));
delegateClick('[data-sted-back]', () => closeStackEditor());
delegateClick('[data-stack-save]', () => saveStack());
delegateClick('[data-stack-deploy]', () => deployStack());
delegateClick('[data-stack-remove]', () => removeStack());
delegateClick('[data-sted-source]', (el) => _setStackSource(el.dataset.stedSource));
delegateClick('[data-sted-git-pull]', () => pullStackFromGit());
delegateClick('[data-stack-env-reveal]', () => revealStackEnv());
delegateClick('[data-tab="sted-pane-domains"]', () => { if (stackEd.stack) sdomRefresh(); });
delegateClick('[data-sdom-enable]', () => enableEdgeDomains());
delegateClick('[data-sdom-add]', () => addStackDomain());
delegateClick('[data-sdom-remove]', (el) => removeStackDomain(el.dataset.sdomRemove));
delegateClick('[data-sdom-user]', (el) => addSdomUser(el.dataset.sdomUser));
delegateClick('[data-sdom-deluser]', (el) => removeSdomUser(el.dataset.sdomDeluser, el.dataset.sdomDeluserName));
delegateClick('[data-stack-env-add]', () => {
  stackEd.env.push({ key: '', value: '', stored: false });
  _renderStackEnv();
  _markStackDirty();
  _scheduleStackCheck();
});
delegateClick('[data-stack-env-import]', () => _stedEl('stack-env-file').click());
document.addEventListener('change', (ev) => {
  const input = /** @type {HTMLInputElement} */ (ev.target);
  if (input.id === 'stack-env-file') importStackEnv(input);
});
delegateClick('[data-env-remove]', (el) => {
  stackEd.env.splice(parseInt(el.dataset.envRemove, 10), 1);
  _renderStackEnv();
  _markStackDirty();
  _scheduleStackCheck();
});
delegateClick('[data-sted-add-env]', (el) => {
  stackEd.env.push({ key: el.dataset.stedAddEnv, value: '', stored: false });
  _renderStackEnv();
  _markStackDirty();
  _scheduleStackCheck();
});
delegateClick('[data-stack-load-rev]', (el) => {
  const rev = (stackEd.revisions || []).find(r => r.number === parseInt(el.dataset.stackLoadRev, 10));
  if (!rev) return;
  /** @type {HTMLTextAreaElement} */ (_stedEl('stack-compose')).value = rev.compose_yaml;
  _syncStackEditor();
  _markStackDirty();
  _scheduleStackCheck();
  showToast(t('Loaded r{number}\'s compose file — Save makes it the next revision', { number: rev.number }), 'success');
});
document.addEventListener('input', (ev) => {
  const row = /** @type {HTMLElement} */ (ev.target).closest && /** @type {HTMLElement} */ (ev.target).closest('[data-env-row]');
  if (row) {
    const entry = stackEd.env[parseInt(/** @type {HTMLElement} */ (row).dataset.envRow, 10)];
    if (!entry) return;
    entry[/** @type {HTMLInputElement} */ (ev.target).dataset.envField] = /** @type {HTMLInputElement} */ (ev.target).value;
    _markStackDirty();
    if (/** @type {HTMLInputElement} */ (ev.target).dataset.envField === 'key') _scheduleStackCheck();
    return;
  }
  if (/** @type {HTMLElement} */ (ev.target).id === 'stack-compose') {
    _syncStackEditor();
    _markStackDirty();
    _scheduleStackCheck();
  } else if (/** @type {HTMLElement} */ (ev.target).id === 'stack-name') {
    stackEd.nameTouched = true;
    _checkStackName(false);
    _markStackDirty();
  }
});
document.addEventListener('scroll', (ev) => {
  if (ev.target && /** @type {HTMLElement} */ (ev.target).id === 'stack-compose') _mirrorStackScroll();
}, true);
document.addEventListener('keydown', (ev) => {
  const ta = /** @type {HTMLTextAreaElement} */ (_stedEl('stack-compose'));
  const inEditor = ev.target === ta;
  if ((ev.metaKey || ev.ctrlKey) && inEditor && ev.key.toLowerCase() === 's') {
    ev.preventDefault();
    saveStack();
    return;
  }
  if (inEditor && ev.key === 'Tab') {
    // Two-space soft tab, and Shift+Tab takes up to two back — the editor is
    // the page's only place to type YAML, so the Tab key must not leave it.
    ev.preventDefault();
    const start = ta.selectionStart, end = ta.selectionEnd;
    if (ev.shiftKey) {
      const lineStart = ta.value.lastIndexOf('\n', start - 1) + 1;
      let cut = 0;
      while (cut < 2 && ta.value[lineStart + cut] === ' ') cut += 1;
      if (cut) {
        ta.value = ta.value.slice(0, lineStart) + ta.value.slice(lineStart + cut);
        ta.selectionStart = ta.selectionEnd = Math.max(lineStart, start - cut);
      }
    } else {
      ta.value = ta.value.slice(0, start) + '  ' + ta.value.slice(end);
      ta.selectionStart = ta.selectionEnd = start + 2;
    }
    _syncStackEditor();
    _markStackDirty();
    _scheduleStackCheck();
    return;
  }
  if (ev.key === 'Escape' && document.getElementById('page-stack-editor')?.classList.contains('active')) {
    // vigil-modal.js stops the event while a dialog is open, so Escape
    // reaching here means the editor is the topmost thing on screen.
    closeStackEditor();
  }
});

/* A <select> answers to 'change', not a click — the dispatcher's idiom is
   built for buttons, so this one wires itself. Typing in a focused <select>
   can select an option too, which is why the handler stops at the sentinel. */
(function () {
  const wire = () => {
    const sel = /** @type {HTMLSelectElement} */ (_stedEl('sted-git-cred'));
    if (sel) sel.addEventListener('change', () => _pickGitCredential());
    const tls = /** @type {HTMLSelectElement} */ (_stedEl('sdom-tls'));
    if (tls) tls.addEventListener('change', () => _sdomTlsChange());
  };
  document.addEventListener('DOMContentLoaded', wire);
  if (document.readyState !== 'loading') wire();
})();

/* ── navigateTo wrapper: leaving the editor with unsaved edits asks first ─ */
(function () {
  const previous = window.navigateTo;
  if (typeof previous !== 'function') return;
  let navigating = false;
  window.navigateTo = function (pageName) {
    if (!navigating && pageName !== 'stack-editor'
        && document.getElementById('page-stack-editor')?.classList.contains('active')
        && stackEd.dirty) {
      navigating = true;
      confirmModal(t('Discard unsaved changes to this stack?'), { danger: true, confirmText: t('Discard') })
        .then((go) => {
          navigating = false;
          if (!go) return;
          _clearStackDirty();
          stackEd.env = [];
          previous.apply(window, arguments);
        });
      return;
    }
    previous.apply(this, arguments);
  };
})();
