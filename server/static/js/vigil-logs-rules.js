// @ts-check
// vigil-logs-rules.js
// Owns: the Logs page's "What gets collected" tab: ready-made rules, the list of
//   rules, the dialog that makes or changes one, and how long lines are kept.
// HTML: templates/pages/_logs.html | Styles: css/vigil/18-logs.css
// Depends on: vigil-utils.js, vigil-steps.js (openSteps, stepField, choiceTiles),
//   vigil-target.js (loadTargets, targetHtml, targetReady, targetMissing, targetText),
//   vigil-local-admin.js (isInstallAdmin), vigil-logs.js (_logsFieldErrors).
//
// API: /api/v1/logs/rules/ , /api/v1/logs/rules/<id>/ , /api/v1/logs/retention/

const logRules = {
  all: /** @type {any[]} */ ([]),
  from: /** @type {TargetChoices} */ ({ hosts: [], sites: [], tags: [] }),
};

/** The kinds of log a machine can send. @returns {{value: string, label: string}[]} */
function logKinds() {
  return [{ value: 'journald', label: t('Linux system journal') }, { value: 'syslog', label: t('Files in /var/log') },
    { value: 'eventlog', label: t('Windows event log') }, { value: 'container', label: t('Containers') }];
}

/** How much a rule sends, in words. @param {number} level a syslog severity @returns {string} */
function logLevelText(level) {
  if (level >= 7) return t('Everything');
  if (level === 4) return t('Warnings and worse');
  if (level === 3) return t('Only errors');
  if (level === 6) return t('All but debug lines');
  const name = _logsSevName(level);
  return t('{level} and worse', { level: name.charAt(0).toUpperCase() + name.slice(1) });
}

/** What a rule sends, as one sentence. @param {any} v @param {TargetChoices} [from] @returns {string} */
function logRuleText(v, from) {
  const kinds = logKinds().filter((k) => v.sources.includes(k.value)).map((k) => k.label);
  return t('{level} from {logs}, on: {machines}', { level: logLevelText(Number(v.min_severity)),
    logs: kinds.length ? kinds.join(', ') : t('every log'), machines: targetText(v, from) });
}

/** Rules most teams want, ready to look over and save.
 *  @returns {{key: string, name: string, text: string, rule: any}[]} */
function logSuggestions() {
  return [
    { key: 'errors', name: t('Errors everywhere'), text: t('A good first rule: only errors, from every log of every machine.'),
      rule: { sources: [], streams: [], min_severity: 3 } },
    { key: 'signins', name: t('Sign-ins'), text: t('Who signed in or failed to, on Linux and Windows. Windows machines also need allow_security_log: true in their agent.yml.'),
      rule: { sources: ['journald', 'eventlog'], streams: ['ssh*', 'systemd-logind*', 'Security'], min_severity: 6 } },
    { key: 'web', name: t('Web servers'), text: t('Requests and errors of nginx, Apache, Caddy and Traefik, as a service or in a container.'),
      rule: { sources: ['journald', 'syslog', 'container'], min_severity: 6,
        streams: ['nginx*', 'apache2*', 'httpd*', 'caddy*', 'traefik*', '/var/log/nginx/*', '/var/log/apache2/*', '/var/log/httpd/*'] } },
    { key: 'containers', name: t('Containers'), text: t('What your containers print, readable even after one was removed.'),
      rule: { sources: ['container'], streams: [], min_severity: 6 } },
    { key: 'windows', name: t('Windows problems'), text: t('Warnings and errors of Windows and its programs.'),
      rule: { sources: ['eventlog'], streams: ['System', 'Application'], min_severity: 4 } },
    { key: 'disks', name: t('Disks and hardware'), text: t('Warnings from the Linux kernel and from disk checks, often the first sign of a dying disk.'),
      rule: { sources: ['journald'], streams: ['kernel', 'smartd*', 'mdmonitor*', 'zed*'], min_severity: 4 } },
  ];
}

/* ── Lines to leave out: text as typed, or /a pattern/ ───────────────── */

/** @param {string} text @returns {string} */
function _skipLiteral(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** @param {string} line what somebody typed @returns {string} the pattern an agent gets */
function logSkipPattern(line) {
  return line.length > 2 && line.startsWith('/') && line.endsWith('/') ? line.slice(1, -1) : _skipLiteral(line);
}

/** And back. @param {string} pattern @returns {string} */
function logSkipLine(pattern) {
  const plain = pattern.replace(/\\([.*+?^${}()|[\]\\])/g, '$1');
  return _skipLiteral(plain) === pattern && logSkipPattern(plain) === pattern ? plain : `/${pattern}/`;
}

/* ── The dialog ──────────────────────────────────────────────────────── */

/** @param {any} [rule] what it starts from; without an id it is a new one */
function logRuleValues(rule) {
  const r = { name: '', target: 'all', target_site: null, target_tags: [], target_hosts: [], sources: [], streams: [], min_severity: 4,
    exclude_patterns: [], max_lines_per_minute: 600, enabled: true, ...rule };
  return { ...r, target_tags: [...r.target_tags], target_hosts: [...r.target_hosts], sources: [...r.sources], min_severity: String(r.min_severity),
    only: r.streams.join('\n'), skip: r.exclude_patterns.map(logSkipLine).join('\n'), more: r.streams.length > 0 };
}

/** What is sent. The site that owns a rule is asked for only when a site's admin
 *  makes one: the server gives an install admin's rule to nobody.
 *  @returns {any} */
function logRuleBody(v) {
  const lines = (/** @type {string} */ text) => text.split('\n').map((s) => s.trim()).filter(Boolean);
  return {
    name: v.name.trim(), enabled: !!v.enabled, target: v.target, target_site: v.target === 'site' ? v.target_site : null,
    target_tags: v.target === 'tags' ? v.target_tags : [], target_hosts: v.target === 'hosts' ? v.target_hosts : [],
    sources: v.sources, streams: lines(v.only), min_severity: Number(v.min_severity),
    exclude_patterns: lines(v.skip).map(logSkipPattern), max_lines_per_minute: Number(v.max_lines_per_minute),
  };
}

/** The site a site's admin makes a rule for, or null when it has to be chosen first.
 *  @param {any} v @param {TargetChoices} from @returns {string|null} */
function logRuleSite(v, from) {
  if (v.target === 'site') return v.target_site;
  return from.sites.length === 1 ? from.sites[0].id : null;
}

function _logRuleHtml(v, from) {
  const level = Number(v.min_severity);
  const levels = [{ value: '3', title: t('Only errors'), text: t('Little to store, and it still shows what broke.') },
    { value: '4', title: t('Warnings and worse'), text: t('A good start for most machines.') },
    { value: '7', title: t('Everything'), text: t('Can be a lot of lines. Best for a few machines or one service.') }];
  if (![3, 4, 7].includes(level)) levels.splice(2, 0, { value: String(level), title: logLevelText(level), text: t('What this rule is set to.') });
  return `<p class="page-note" role="status">${escHtml(logRuleText(v, from))}</p>
    ${stepField(t('Name'), `<input class="form-control" name="name" value="${escAttr(v.name)}" maxlength="120" autocomplete="off" placeholder="${escAttr(t('Such as Web servers'))}">`, '')}
    <div class="form-group"><span class="form-label">${escHtml(t('Which logs'))}</span>
      <div class="tag-choices">${logKinds().map((k) => `<button class="tag-choice" type="button" data-log-kind="${k.value}" aria-pressed="${v.sources.includes(k.value)}">${escHtml(k.label)}</button>`).join('')}</div>
      <p class="field-help">${escHtml(v.sources.length ? t('A machine that has none of these sends nothing.') : t('None chosen means every log a machine has.'))}</p></div>
    <div class="form-group"><span class="form-label">${escHtml(t('How serious'))}</span>${choiceTiles('min_severity', String(level), levels)}</div>
    <div class="form-group"><span class="form-label">${escHtml(t('From which machines'))}</span>${targetHtml(v, from)}</div>
    ${stepField(t('Leave out lines with'), `<textarea class="form-control" name="skip" rows="2" spellcheck="false" placeholder="${escAttr(t('Such as health-check'))}">${escHtml(v.skip)}</textarea>`,
    t('For noise you never want to see. One text per line, capitals matter. Between slashes it is a regular expression, such as /GET .* 200/.'))}
    <details class="more-options" ${v.more ? 'open' : ''}><summary>${escHtml(t('More options'))}</summary>
      ${stepField(t('Only from these services, files or containers'), `<textarea class="form-control" name="only" rows="3" spellcheck="false" placeholder="${escAttr(t('Such as {example}', { example: 'nginx*' }))}">${escHtml(v.only)}</textarea>`,
    t('One per line, where * stands for anything. Empty means all of them.'))}
      ${stepField(t('Lines per minute, at most'), `<input class="form-control" type="number" name="max_lines_per_minute" min="1" max="100000" value="${escAttr(String(v.max_lines_per_minute))}">`,
    t('Each machine sends no more than this. If several rules reach it, the lowest number counts.'))}
      <label class="form-check"><input type="checkbox" name="enabled" ${v.enabled ? 'checked' : ''}> ${escHtml(t('Collect these lines'))}</label></details>`;
}

function _logRuleReady(root, v, redraw, from) {
  root.querySelectorAll('[data-log-kind]').forEach((/** @type {HTMLElement} */ el) => {
    el.onclick = () => {
      const kind = String(el.dataset.logKind);
      v.sources = v.sources.includes(kind) ? v.sources.filter((/** @type {string} */ one) => one !== kind) : [...v.sources, kind];
      redraw();
    };
  });
  root.querySelectorAll('[name=min_severity]').forEach((/** @type {HTMLElement} */ el) => { el.onchange = redraw; });
  const more = /** @type {HTMLDetailsElement|null} */ (root.querySelector('.more-options'));
  if (more) more.ontoggle = () => { v.more = more.open; };
  targetReady(root, v, from, redraw);
}

/** @param {any} [rule] a rule to change, or what a new one starts from */
async function _openLogRule(rule) {
  let from;
  try {
    from = await loadTargets();
  } catch (e) {
    showToast(t('Could not load the machines: {message}', { message: e.message }), 'error');
    return;
  }
  const own = rule && rule.id;
  openSteps('log-rule', {
    title: own ? rule.name : t('Collect logs'), values: logRuleValues(rule), finish: own ? t('Save') : t('Start collecting'),
    steps: [{ name: t('Rule'), html: (v) => _logRuleHtml(v, from), ready: (root, v, redraw) => _logRuleReady(root, v, redraw, from),
      check: (v) => _logRuleMissing(v, from, own) }],
    save: (v) => _saveLogRule(v, from),
  });
}

/** @returns {string} what is still missing, or "" */
function _logRuleMissing(v, from, own) {
  if (!v.name.trim()) return t('Give it a name.');
  if (!own && !isInstallAdmin() && !targetMissing(v) && !logRuleSite(v, from)) return t('You look after several sites, so choose A site.');
  return targetMissing(v);
}

async function _saveLogRule(v, from) {
  const body = logRuleBody(v);
  if (!v.id && !isInstallAdmin()) body.site_id = logRuleSite(v, from);
  try {
    await apiJson(`/api/v1/logs/rules/${v.id ? `${encodeURIComponent(v.id)}/` : ''}`, { method: v.id ? 'PUT' : 'POST', body: JSON.stringify(body) });
  } catch (e) {
    throw new Error(e.status === 400 ? Object.values(_logsFieldErrors(e.body))[0] || e.message : e.message);
  }
  showToast(v.id ? t('Saved') : t('Machines start sending at their next check-in'), 'success');
  loadLogRules();
  return true;
}

/** @param {string} id */
function openLogRule(id) {
  _openLogRule(logRules.all.find((r) => r.id === id));
}

/** @param {string} key */
function openLogSuggestion(key) {
  const found = logSuggestions().find((s) => s.key === key);
  if (found) _openLogRule({ ...found.rule, name: found.name });
}

/** @param {string} id */
async function deleteLogRule(id) {
  const rule = logRules.all.find((r) => r.id === id);
  if (!await confirmModal(t('Machines stop sending these lines. The ones Vigil already has stay until their time is up.'),
    { title: t('Delete {name}?', { name: rule ? rule.name : '' }), confirmText: t('Delete'), danger: true })) return;
  try {
    await apiJson(`/api/v1/logs/rules/${encodeURIComponent(id)}/`, { method: 'DELETE' });
  } catch (e) {
    showToast(e.message, 'error');
  }
  loadLogRules();
}

/* ── The tab ─────────────────────────────────────────────────────────── */

/** @param {any[]} rules @param {TargetChoices} from @param {boolean} wholeInstall whether the caller may change every rule @returns {string} */
function logRulesHtml(rules, from, wholeInstall) {
  return rules.map((r) => {
    const mine = wholeInstall || !!r.site_id, id = escAttr(r.id);
    const kinds = logKinds().filter((k) => r.sources.includes(k.value)).map((k) => k.label).join(', ') || t('Every log');
    return `<tr>
      <td>${mine ? `<button class="name-link" type="button" data-act="openLogRule" data-a1="${id}">${escHtml(r.name)}</button>` : `<b>${escHtml(r.name)}</b><div class="cell-sub">${escHtml(t('Set by an install admin'))}</div>`}</td>
      <td>${escHtml(logLevelText(r.min_severity))}</td>
      <td class="logs-col-sources">${escHtml(kinds)}${r.streams.length ? `<div class="cell-sub wrap-any">${escHtml(r.streams.slice(0, 4).join(', '))}${r.streams.length > 4 ? '…' : ''}</div>` : ''}</td>
      <td class="logs-col-scope">${escHtml(targetText(r, from))}</td>
      <td><span class="state-chip ${r.enabled ? 'ok' : ''}">${escHtml(r.enabled ? t('On') : t('Off'))}</span></td>
      <td class="row-actions">${mine ? `<button class="btn btn-sm btn-danger" type="button" data-act="deleteLogRule" data-a1="${id}">${escHtml(t('Delete'))}</button>` : ''}</td></tr>`;
  }).join('') || `<tr><td colspan="6" class="muted">${escHtml(t('No rule yet, so no machine sends its logs here. Start with one of the ready-made ones above.'))}</td></tr>`;
}

/** The ready-made rules nobody has yet. @param {any[]} rules @returns {string} */
function logSuggestionsHtml(rules) {
  const have = new Set(rules.map((r) => r.name));
  return logSuggestions().filter((s) => !have.has(s.name)).map((s) => `<button class="choice-tile suggestion" type="button" data-act="openLogSuggestion" data-a1="${s.key}">
    <b>${escHtml(s.name)}</b><span>${escHtml(s.text)}</span></button>`).join('');
}

async function loadLogRules() {
  const rows = document.getElementById('logs-rule-rows');
  if (!rows) return;
  try {
    const [body, from] = await Promise.all([apiJson('/api/v1/logs/rules/'), loadTargets()]);
    logRules.all = body.rules;
    logRules.from = from;
  } catch (e) {
    showToast(e.message, 'error');
    return;
  }
  rows.innerHTML = logRulesHtml(logRules.all, logRules.from, isInstallAdmin());
  const ready = logSuggestionsHtml(logRules.all);
  /** @type {HTMLElement} */ (document.getElementById('logs-suggestions')).innerHTML = ready;
  /** @type {HTMLElement} */ (document.getElementById('logs-suggestions-title')).hidden = !ready;
}

/* ── How long lines are kept ─────────────────────────────────────────── */

const _retentionDays = () => /** @type {HTMLInputElement} */ (document.getElementById('logs-retention-days'));

async function loadLogRetention() {
  try {
    _retentionDays().value = String((await apiJson('/api/v1/logs/retention/')).days);
  } catch (e) {
    showToast(e.message, 'error');
  }
}

/** Only an install admin gets the button, and the server refuses anyone else.
 *  @param {Event} ev */
async function saveLogRetention(ev) {
  ev.preventDefault();
  const error = /** @type {HTMLElement} */ (document.getElementById('logs-retention-error'));
  error.textContent = '';
  try {
    const body = await apiJson('/api/v1/logs/retention/', { method: 'PUT', body: JSON.stringify({ days: Number(_retentionDays().value) }) });
    _retentionDays().value = String(body.days);
    showToast(t('Saved'), 'success');
  } catch (e) {
    error.textContent = e.status === 400 ? t('Choose from 1 to 365 days.') : e.message;
  }
}
