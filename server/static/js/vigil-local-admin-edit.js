// @ts-check
// vigil-local-admin-edit.js
// Owns: the dialog that adds an account whose password Vigil looks after, or changes one.
// Depends on: vigil-steps.js (openSteps, stepField, choiceTiles), vigil-target.js,
//   vigil-pickers.js (openPicker), vigil-local-admin.js (loadLocalAdminPage),
//   vigil-utils.js.
//
// API: GET /api/v1/local-admin/accounts/ and …/policies/ , POST …/policies/ , PATCH …/policies/<id>/

/** The two systems, and the name a new account gets there unless another is typed. */
const LOCAL_ADMIN_SYSTEMS = { windows: 'vigiladmin', linux: 'vigiladmin' };

/** @param {any} [policy] undefined for a new one @param {any} [start] what a new one starts from */
async function editLocalAdmin(policy, start) {
  let known, from, answer;
  try {
    [known, from, answer] = await Promise.all([
      apiJson(`${LOCAL_ADMIN_API}/accounts/`), loadTargets(), apiJson(`${LOCAL_ADMIN_API}/policies/`)]);
  } catch (e) {
    showToast(t('Could not load the accounts: {message}', { message: e.message }), 'error');
    return;
  }
  const v = localAdminValues(policy, answer.defaults, start);
  openSteps('local-admin-edit', {
    title: policy ? policy.name : t('Add an account'), values: v, finish: policy ? t('Save') : t('Start'),
    steps: [
      { name: t('Account'), html: localAdminAccountHtml, ready: (root, x, redraw) => _accountReady(root, x, redraw, known),
        check: (x) => (x.windows_account.trim() || x.linux_account.trim() ? '' : t('Choose an account for Windows, for Linux or for both.')) },
      { name: t('Machines'), html: (x) => targetHtml(x, from), ready: (root, x, redraw) => targetReady(root, x, from, redraw), check: targetMissing },
      { name: t('Schedule'), html: _scheduleHtml, check: (x) => (Number(x.rotate_days) >= 1 && Number(x.rotate_days) <= 365 ? '' : t('Choose from 1 to 365 days.')) },
      { name: t('Check'), html: (x) => _localAdminCheckHtml(x, from), check: (x) => (x.name.trim() ? '' : t('Give it a name.')) },
    ],
    save: (x) => _saveLocalAdmin(policy, x),
  });
}

/** What the dialog starts from. The two yes-or-no questions are asked as tiles, so
 *  their answers are words. */
function localAdminValues(policy, defaults, start = {}) {
  const p = policy || { ...defaults, name: '', windows_account: '', linux_account: '', target: 'all', ...start };
  return { ...p, target_tags: [...p.target_tags], target_hosts: [...p.target_hosts], new_windows: false, new_linux: false,
    word: p.same_everywhere ? 'same' : 'own', missing: p.create_if_missing ? 'create' : 'skip', look: p.change_after_reveal ? 'change' : 'keep' };
}

/* ── Account ─────────────────────────────────────────────────────────── */

function localAdminAccountHtml(v) {
  const one = (/** @type {string} */ system, /** @type {string} */ label) => {
    const name = `${system}_account`;
    return stepField(label, v[`new_${system}`]
      ? `<input class="form-control" name="${name}" value="${escAttr(v[name])}" maxlength="32" autocomplete="off" spellcheck="false">`
      : `<button class="form-control pick-control" type="button" data-account="${system}">${escHtml(v[name] || t('Leave these machines alone'))}</button>`,
    v[`new_${system}`] ? t('The name of the new account.') : '');
  };
  return `<p class="steps-lead">${escHtml(t('Which local admin account should Vigil look after? It sets the password, changes it on a schedule and keeps it for you.'))}</p>
    <div class="steps-pair">${one('windows', t('On Windows machines'))}${one('linux', t('On Linux machines'))}</div>
    <div class="form-group"><span class="form-label">${escHtml(t('If a machine does not have it'))}</span>
      ${choiceTiles('missing', v.missing, [
        { value: 'skip', title: t('Leave the machine alone'), text: t('Nothing is added. The machine is listed as failed.') },
        { value: 'create', title: t('Create it'), text: t('As an admin, so you have a way in on every machine.') }])}</div>
    <div class="form-group"><span class="form-label">${escHtml(t('Password'))}</span>
      ${choiceTiles('word', v.word, [
        { value: 'own', title: t('A different one on every machine'), text: t('Safest: a password that leaks opens one machine only.') },
        { value: 'same', title: t('The same one everywhere'), text: t('Easier to type, but whoever has it can open all of these machines.') }])}</div>`;
}

function _accountReady(root, v, redraw, known) {
  root.querySelectorAll('[data-account]').forEach((/** @type {HTMLElement} */ el) => {
    const system = String(el.dataset.account);
    const set = (/** @type {string} */ name, /** @type {boolean} */ fresh) => {
      v[`${system}_account`] = name;
      v[`new_${system}`] = fresh;
      if (fresh) v.missing = 'create';
      redraw();
    };
    el.onclick = () => openPicker({ type: 'account', title: system === 'windows' ? t('Account on Windows') : t('Account on Linux'), allowAdd: false,
      items: localAdminChoices(known, system), onSelect: (item) => {
        // The dialog reads its fields before it is drawn again, so set the tile too.
        if (item.key === 'new') root.querySelectorAll('[name=missing]').forEach((/** @type {HTMLInputElement} */ box) => { box.checked = box.value === 'create'; });
        if (item.key === 'new') set(LOCAL_ADMIN_SYSTEMS[system], true);
        else set(item.key === 'none' ? '' : item.name, false);
      } });
  });
}

/** What the account box offers: a new one, none, and the admins machines report. @returns {PickerItem[]} */
function localAdminChoices(known, system) {
  return [{ key: 'new', name: t('Create an account'), meta: t('An admin account of its own, on every machine you choose') },
    { key: 'none', name: t('Leave these machines alone'), meta: '' },
    ...known.filter((/** @type {any} */ a) => a.system === system).map((/** @type {any} */ a) => ({ key: `name:${a.name}`, name: a.name,
      meta: tn('Admin on {n} machine', 'Admin on {n} machines', a.hosts) }))];
}

/* ── Schedule and check ──────────────────────────────────────────────── */

function _scheduleHtml(v) {
  return `${stepField(t('Change the password every … days'), `<input class="form-control" type="number" name="rotate_days" min="1" max="365" value="${escAttr(String(v.rotate_days))}">`,
    t('30 days suits most teams.'))}
    <div class="form-group"><span class="form-label">${escHtml(t('After somebody looks it up'))}</span>
      ${choiceTiles('look', v.look, [
        { value: 'change', title: t('Change it within 8 hours'), text: t('A password that was read soon stops working.') },
        { value: 'keep', title: t('Keep it'), text: t('Until its next change.') }])}</div>
    ${stepField(t('Password length'), `<input class="form-control" type="number" name="length" min="14" max="64" value="${escAttr(String(v.length))}">`,
    t('From 14 to 64 characters. None that look alike, such as 0 and O.'))}`;
}

function _localAdminCheckHtml(v, from) {
  if (!v.name) v.name = localAdminNames(v).slice(0, 120);
  const row = (/** @type {string} */ label, /** @type {string} */ value) => `<dt>${escHtml(label)}</dt><dd class="wrap-any">${escHtml(value)}</dd>`;
  const machines = targetHosts(v, from), closed = machines.length;
  const sites = new Set(machines.map((/** @type {any} */ h) => h.site_id).filter(Boolean)).size;
  return `<dl class="facts">${row(t('Account'), localAdminNames(v))}${row(t('Machines'), targetText(v, from))}
      ${row(t('Password'), v.word === 'same' ? t('The same on every machine') : t('A different one on every machine'))}
      ${row(t('Changes'), tn('Every day', 'Every {n} days', Number(v.rotate_days)))}
      ${row(t('After a look'), v.look === 'change' ? t('Changed within 8 hours') : t('Stays until its next change'))}
      ${row(t('If it is missing'), v.missing === 'create' ? t('Created as an admin') : t('The machine is left alone'))}</dl>
    ${v.word === 'same' && sites > 1 ? `<p class="page-note">${escHtml(t('These machines belong to {n} sites. An admin of one of them could take the shared password from a machine and open the machines of the others. Add the account once for each site, or give every machine its own password.', { n: sites }))}</p>` : ''}
    ${stepField(t('Name'), `<input class="form-control" name="name" value="${escAttr(v.name)}" maxlength="120" autocomplete="off">`, t('What you will see in the list.'))}
    ${v.id ? `<label class="form-check"><input type="checkbox" name="enabled" ${v.enabled ? 'checked' : ''}> ${escHtml(t('Change these passwords on schedule'))}</label>`
    : `<p class="page-note">${escHtml(t('One machine is tried first. The others follow within the hour once it has confirmed. Only machines whose agent.yml says allow_local_admin: true are changed.'))}</p>`}
    ${closed ? '' : `<p class="field-help">${escHtml(t('No machine matches yet. It starts when one does.'))}</p>`}`;
}

/** What is sent. @returns {any} */
function localAdminBody(v) {
  return {
    name: v.name.trim(), enabled: v.enabled !== false, windows_account: v.windows_account.trim(), linux_account: v.linux_account.trim(),
    target: v.target, target_site: v.target === 'site' ? v.target_site : null, target_tags: v.target === 'tags' ? v.target_tags : [],
    target_hosts: v.target === 'hosts' ? v.target_hosts : [], rotate_days: Number(v.rotate_days), length: Number(v.length),
    create_if_missing: v.missing === 'create', same_everywhere: v.word === 'same', change_after_reveal: v.look === 'change',
  };
}

async function _saveLocalAdmin(policy, v) {
  const code = await totpPrompt(t('Vigil will set admin passwords on these machines.'), { title: policy ? t('Save') : t('Start'), confirmText: policy ? t('Save') : t('Start') });
  if (!code) return false;
  try {
    await apiJson(`${LOCAL_ADMIN_API}/policies/${policy ? `${policy.id}/` : ''}`, {
      method: policy ? 'PATCH' : 'POST', body: JSON.stringify({ ...localAdminBody(v), totp: code.trim() }) });
  } catch (e) {
    throw new Error(firstProblem(e));
  }
  showToast(policy ? t('Saved') : t('Vigil looks after this account now'), 'success');
  loadLocalAdminPage();
  return true;
}

/** The first thing wrong in an answer that names its fields. @returns {string} */
function firstProblem(e) {
  const wrong = e.body && !e.body.detail && Object.values(e.body).flat().find((/** @type {any} */ x) => typeof x === 'string');
  return wrong || e.message;
}
