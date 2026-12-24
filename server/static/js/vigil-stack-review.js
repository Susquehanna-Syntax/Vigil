/* The stack editor's Changes and Deployment tabs: what differs between the
   files as they stand here and a saved revision, and how a deploy is going.
   vigil-stacks.js owns the editor and its state (stackEd). */

/** Unchanged lines kept around each change. */
const REVIEW_CONTEXT = 3;
/** Past this many cells the exact comparison would stall the page, so what lies
 *  between the first and the last change is shown as one replaced block. */
const REVIEW_MAX_CELLS = 4e6;
const DEPLOY_POLL_MS = 3000;

/* ── Comparing ───────────────────────────────────────────────────────── */

/** The longest run of lines *a* and *b* share, as [kind, line] steps. */
function _diffMiddle(a, b) {
  if (a.length * b.length > REVIEW_MAX_CELLS) return [...a.map(line => ['-', line]), ...b.map(line => ['+', line])];
  const width = b.length + 1;
  const best = new Uint32Array((a.length + 1) * width);
  for (let i = a.length - 1; i >= 0; i -= 1) {
    for (let j = b.length - 1; j >= 0; j -= 1) {
      best[i * width + j] = a[i] === b[j] ? best[(i + 1) * width + j + 1] + 1
        : Math.max(best[(i + 1) * width + j], best[i * width + j + 1]);
    }
  }
  const steps = [];
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && a[i] === b[j]) { steps.push([' ', a[i]]); i += 1; j += 1; }
    else if (j >= b.length || (i < a.length && best[(i + 1) * width + j] >= best[i * width + j + 1])) { steps.push(['-', a[i]]); i += 1; }
    else { steps.push(['+', b[j]]); j += 1; }
  }
  return steps;
}

/** *before* and *after* side by side: rows of {left, right}, each {n, text} or
 *  null, where a changed line faces the one that replaced it. */
function sideBySide(before, after) {
  const a = before.split('\n');
  const b = after.split('\n');
  const { from, removed, added } = changedLines(a, b);
  const same = (start, end, shift) => a.slice(start, end).map((text, i) => ({
    same: true, left: { n: start + i + 1, text }, right: { n: start + i + 1 + shift, text } }));
  const rows = same(0, from, 0);
  let left = from;
  let right = from;
  let gone = [];
  let come = [];
  const flush = () => {
    for (let i = 0; i < Math.max(gone.length, come.length); i += 1) {
      rows.push({ same: false, left: gone[i] || null, right: come[i] || null });
    }
    gone = [];
    come = [];
  };
  for (const [kind, text] of _diffMiddle(a.slice(from, from + removed), b.slice(from, from + added))) {
    if (kind === '-') gone.push({ n: left += 1, text });
    else if (kind === '+') come.push({ n: right += 1, text });
    else { flush(); rows.push({ same: true, left: { n: left += 1, text }, right: { n: right += 1, text } }); }
  }
  flush();
  return rows.concat(same(from + removed, a.length, added - removed));
}

/** What happened to each variable since *rev*. Names only: the server says
 *  which stored values differ, and nothing here ever shows one.
 *  @param {StackEnvRow[]} rows
 *  @param {{env_keys: string[], env_changed: string[]}} rev */
function envChanges(rows, rev) {
  const left = new Set(rev.env_keys);
  const changes = [];
  for (const row of rows) {
    const key = row.key.trim();
    if (!key) continue;
    const kept = row.stored && (row.revealed ? row.value === row.original : !row.value);
    if (!left.delete(key)) changes.push([key, 'added']);
    else if (!kept || rev.env_changed.includes(key)) changes.push([key, 'changed']);
  }
  return changes.concat([...left].map(key => [key, 'removed']));
}

/* ── The Changes tab ─────────────────────────────────────────────────── */

function _reviewSide(side, cls) {
  return `<span class="srev-n">${side ? side.n : ''}</span><span class="srev-text${side ? cls : ' is-none'}">${side ? escHtml(side.text) || ' ' : ''}</span>`;
}

function _reviewRows(rows) {
  const near = rows.map((_, i) => rows.slice(Math.max(0, i - REVIEW_CONTEXT), i + REVIEW_CONTEXT + 1).some(r => !r.same));
  let html = '';
  let hidden = 0;
  rows.forEach((row, i) => {
    // One line is shown as itself: saying it is hidden takes as much room.
    const alone = near[i - 1] !== false && near[i + 1] !== false;
    if (!near[i] && !alone) { hidden += 1; return; }
    if (hidden) html += _reviewGap(hidden);
    hidden = 0;
    html += `<div class="srev-row">${_reviewSide(row.left, row.same ? '' : ' is-old')}${_reviewSide(row.right, row.same ? '' : ' is-new')}</div>`;
  });
  return html + (hidden ? _reviewGap(hidden) : '');
}

function _reviewGap(n) {
  return `<div class="srev-gap">${escHtml(tn('{n} unchanged line', '{n} unchanged lines', n))}</div>`;
}

function _envWord(change) {
  return { added: t('added'), changed: t('value changed'), removed: t('removed') }[change];
}

/** Fill the list of revisions to compare with, keeping the choice if it can. */
function fillReviewRevisions() {
  const pick = /** @type {HTMLSelectElement} */ (_stedEl('srev-against'));
  const revs = stackEd.revisions;
  const wanted = revs.find(r => String(r.number) === pick.value) || revs.find(r => r.deployed) || revs.find(r => r.current);
  pick.innerHTML = revs.map(r => {
    const tags = [r.name, r.deployed && t('deployed'), r.current && t('current')].filter(Boolean).join(', ');
    return `<option value="${r.number}">r${r.number}${tags ? ` (${escHtml(tags)})` : ''}</option>`;
  }).join('');
  if (wanted) pick.value = String(wanted.number);
}

/** The two ways back to *rev*: its file into the editor, or both its files
 *  saved again. Neither is for the current one, or for a stack Git decides. */
function _reviewButtons(rev) {
  const buttons = /** @type {HTMLButtonElement[]} */ ([document.querySelector('[data-stack-load-rev]'), document.querySelector('[data-stack-rev-back]')]);
  buttons[0].dataset.stackLoadRev = buttons[1].dataset.stackRevBack = rev ? rev.number : '';
  for (const button of buttons) button.hidden = !rev || rev.current || !!(stackEd.stack && stackEd.stack.git);
}

function renderReview() {
  const out = _stedEl('srev-out');
  const rev = stackEd.revisions.find(r => String(r.number) === /** @type {HTMLSelectElement} */ (_stedEl('srev-against')).value);
  _reviewButtons(rev);
  if (!rev) { out.innerHTML = `<div class="sted-card">${escHtml(t('Nothing is saved yet, so there is nothing to compare with.'))}</div>`; return; }
  const rows = sideBySide(rev.compose_yaml, /** @type {HTMLTextAreaElement} */ (_stedEl('stack-compose')).value);
  const env = envChanges(stackEd.env, rev);
  const head = (label) => `<div class="srev-head"><span>${escHtml(label)}</span><span>${escHtml(t('In the editor'))}</span></div>`;
  out.innerHTML = `<div class="sted-label">${escHtml(t('compose.yaml'))}</div>`
    + (rows.every(r => r.same) ? `<div class="sted-card">${escHtml(t('No changes to the compose file.'))}</div>`
      : `<div class="srev-diff" tabindex="0" role="region" aria-label="${escAttr(t('Changes to the compose file'))}">${head(`r${rev.number}`)}${_reviewRows(rows)}</div>`)
    + `<div class="sted-label">${escHtml(t('.env'))}</div><div class="sted-card">${env.length
      ? `<ul class="srev-env">${env.map(([key, change]) => `<li><code>${escHtml(key)}</code> <span class="srev-${change}">${escHtml(_envWord(change))}</span></li>`).join('')}</ul>`
      : escHtml(t('No changes to the variables.'))}</div>`;
}

/** Save *number*'s compose file and .env as the next revision. */
async function goBackToRevision(number) {
  const stack = stackEd.stack;
  const sure = await confirmModal(
    t('Save r{number}\'s compose file and .env as the next revision of {name}? Nothing on the host changes until you deploy it.', { number, name: stack.name })
      + (stackEd.dirty ? ` ${t('Your unsaved changes are discarded.')}` : ''),
    { title: t('Go back to r{number}?', { number }), confirmText: t('Go back') });
  if (!sure || stackEd.stack !== stack) return;
  try {
    const saved = await apiJson(`/api/v1/stacks/${stack.id}/revisions/${number}/restore/`, { method: 'POST' });
    _clearStackDirty();
    await renderManagedStacks(stackEd.hostId);
    showToast(t('Saved {name} as revision {revision} — deploy it to apply', { name: saved.name, revision: saved.revision }), 'success');
    if (stackEd.stack === stack && _stackEditorShown()) openStackEditor(saved.id);
  } catch (e) { showToast(e.message, 'error'); }
}

/* ── The Deployment tab ──────────────────────────────────────────────── */

/** The deploy being followed, or null.
 *  @type {{stackId: string, revision: number, taskId: string, task: any, error: string, timer: any, ask: () => any}|null} */
let _deployFollowed = null;

const _DEPLOY_WAITING = ['blocked', 'pending'];
const _DEPLOY_RUNNING = ['dispatched', 'executing'];

/** What compose said about each container, network, volume and image: its last
 *  word on it wins. @param {string} output */
function composeResults(output) {
  const seen = new Map();
  for (const line of output.split('\n')) {
    const match = /^\s*(?:[✔✘⠿⠋]\s*)?(Container|Network|Volume|Image)\s+(\S+)\s+([A-Z][A-Za-z ]*?)\s*(?:[\d.]+s)?\s*$/.exec(line);
    if (match) seen.set(`${match[1]} ${match[2]}`, { kind: match[1], name: match[2].replace(/^"|"$/g, ''), state: match[3] });
  }
  return [...seen.values()];
}

/** Follow the task of a deploy until it ends. */
function followDeploy(stack, taskId) {
  if (_deployFollowed) clearTimeout(_deployFollowed.timer);
  const deploy = _deployFollowed = { stackId: stack.id, revision: stack.revision, taskId, task: null, error: '', timer: null, ask: () => {} };
  let asking = false;
  const ask = async () => {
    if (asking) return;
    asking = true;
    clearTimeout(deploy.timer);
    try {
      deploy.task = await apiJson(`/api/v1/tasks/${encodeURIComponent(taskId)}/`);
      deploy.error = '';
    } catch (e) { deploy.error = e.message; }
    asking = false;
    if (_deployFollowed !== deploy) return;
    renderDeployment();
    const state = deploy.task && deploy.task.state;
    const going = !state || [..._DEPLOY_WAITING, ..._DEPLOY_RUNNING].includes(state);
    // Leaving the editor ends the watch; opening the tab again resumes it.
    if (going && _stackEditorShown()) deploy.timer = setTimeout(ask, DEPLOY_POLL_MS);
    else { deploy.timer = null; if (!going) _loadStackRevisions(); }
  };
  deploy.ask = ask;
  _stedEl('sted-deploy-tab').hidden = false;
  renderDeployment();
  ask();
}

function _deployWords(deploy) {
  const state = deploy.task && deploy.task.state;
  if (!state || _DEPLOY_WAITING.includes(state)) return ['', t('Waiting for the host to check in')];
  if (_DEPLOY_RUNNING.includes(state)) return ['', t('Running on the host')];
  if (state === 'completed') return ['is-good', t('Deployed')];
  if (state === 'expired') return ['is-bad', t('Expired: the host never checked in')];
  return ['is-bad', t('Failed')];
}

function renderDeployment() {
  const out = _stedEl('sdep-out');
  const deploy = _deployFollowed;
  if (!deploy || !stackEd.stack || deploy.stackId !== stackEd.stack.id) return;
  const [cls, words] = _deployWords(deploy);
  const output = String((deploy.task && deploy.task.result_output) || '');
  const results = composeResults(output);
  out.innerHTML = `<div class="sted-card">
      <div class="sdep-head"><span class="sted-card-title">${escHtml(t('Revision {revision}', { revision: deploy.revision }))}</span>
        <span class="sted-status ${cls}" role="status">${escHtml(words)}</span></div>
      ${deploy.error ? `<div class="sted-check-bad">${escHtml(deploy.error)}</div>` : ''}
      ${results.length ? `<ul class="sdep-list">${results.map(r => `<li><span class="sdep-kind">${escHtml(_composeKind(r.kind))}</span>
        <span class="sdep-name">${escHtml(r.name)}</span><span class="${/error/i.test(r.state) ? 'sdep-bad' : 'sdep-state'}">${escHtml(r.state)}</span></li>`).join('')}</ul>` : ''}
    </div>
    ${output ? `<div class="sted-label">${escHtml(t('Output'))}</div><pre class="sdep-output" tabindex="0">${escHtml(output)}</pre>` : ''}`;
}

function _composeKind(kind) {
  return { Container: t('Container'), Network: t('Network'), Volume: t('Volume'), Image: t('Image') }[kind];
}

/** A stack was opened: its own deploy stays on show, any other's goes. */
function resetReview() {
  const own = !!_deployFollowed && !!stackEd.stack && _deployFollowed.stackId === stackEd.stack.id;
  _stedEl('sted-changes-tab').hidden = !stackEd.stack;
  _stedEl('sted-deploy-tab').hidden = !own;
  /** @type {HTMLSelectElement} */ (_stedEl('srev-against')).innerHTML = '';
}

/** Open one of the editor's tabs. */
function showStackTab(id) {
  /** @type {HTMLElement} */ (document.querySelector(`.tab-bar[data-tab-group="stack-editor"] [data-tab="${id}"]`)).click();
}

delegateClick('[data-tab="sted-pane-changes"]', () => { fillReviewRevisions(); renderReview(); });
delegateClick('[data-tab="sted-pane-deploy"]', () => {
  renderDeployment();
  const task = _deployFollowed && _deployFollowed.task;
  if (_deployFollowed && !_deployFollowed.timer && (!task || [..._DEPLOY_WAITING, ..._DEPLOY_RUNNING].includes(task.state))) _deployFollowed.ask();
});
delegateClick('[data-stack-rev-review]', (el) => {
  fillReviewRevisions();
  /** @type {HTMLSelectElement} */ (_stedEl('srev-against')).value = el.dataset.stackRevReview;
  showStackTab('sted-pane-changes');
});
delegateClick('[data-stack-rev-back]', (el) => goBackToRevision(Number(el.dataset.stackRevBack)));
document.addEventListener('change', (ev) => {
  if (/** @type {HTMLElement} */ (ev.target).id === 'srev-against') renderReview();
});
