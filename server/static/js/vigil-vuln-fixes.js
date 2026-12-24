// @ts-check
// vigil-vuln-fixes.js
// Owns: the "By fix" tab of the Vulnerabilities page, and the page of one fix: what is
//   wrong, how it is fixed, and every machine that needs it.
// HTML: templates/pages/_vulns.html
// Depends on: vigil-utils.js, vigil-table.js (listTable, stateChip), vigil-deploy.js
//   (openDeployModal), vigil-ai.js (suggestMitigationsForFixGroup),
//   vigil-host-cards.js (openHostPage), vigil-vulns.js (VULN_SEVERITY, showVulnPart).
// API: GET /api/v1/vulns/fix-groups/?q= ; POST /api/v1/vulns/fix-groups/deploy/

/** `open` is the key of the fix whose page is shown. `count` can be more than was sent.
 *  @type {{rows: any[], count: number, filter: string, open: string|null, seq: number, list: any}} */
const fixState = { rows: [], count: 0, filter: '', open: null, seq: 0, list: null };

const FIX_FILTERS = {
  critical: (g) => g.severity === 'critical',
  high: (g) => g.severity === 'critical' || g.severity === 'high',
  used: (g) => g.kev,
  none: (g) => g.fix.kind === 'none',
};

/** How sure Vigil is that a machine has the problem. */
const FIX_CERTAINTY = {
  urgent: ['bad', t('Installed and in use')], confirmed: ['warn', t('Installed')],
  file: ['', t('A file was found')], reported: ['', t('A scanner said so')],
};

function _fixQuery() { return (/** @type {HTMLInputElement|null} */ (document.getElementById('vuln-fix-q'))?.value || '').trim(); }

/** The most severe first; then what attackers use, what is running, and what is on the most machines. */
function fixWeight(g) {
  return VULN_SEVERITY[g.severity].rank * 1e8 + Number(g.kev) * 1e7 + Number(g.running) * 1e6 + Math.min(g.host_count, 999999);
}

function fixName(g) { return g.fix.kind === 'none' ? g.package : g.fix.label; }

/** What the fix clears, in words. */
function fixClears(g) {
  if (g.fix.kind === 'none') return g.fix.label;
  return g.cves.length ? tn('Clears {n} known problem', 'Clears {n} known problems', g.cves.length)
    : tn('Clears {n} finding', 'Clears {n} findings', g.finding_count);
}

function fixColumns() {
  return [
    { key: 'name', label: t('What to fix'), sort: fixName,
      html: (g) => `<button class="name-link" type="button" data-fix-open="${escAttr(g.fix_key)}">${escHtml(fixName(g))}</button><div class="cell-sub">${escHtml(fixClears(g))}</div>` },
    { key: 'bad', label: t('How bad'), sort: fixWeight,
      html: (g) => `<span class="chip-line">${severityChip(g.severity)}${g.kev ? stateChip(t('Attackers use it'), 'bad') : ''}</span>` },
    { key: 'hosts', label: t('Machines'), sort: (g) => g.host_count,
      html: (g) => `${g.host_count}${g.running ? `<div class="cell-sub">${escHtml(t('In use on some'))}</div>` : ''}` },
    { key: 'due', label: t('Fix before'), sort: (g) => g.due_date || '9999', html: (g) => escHtml(g.due_date ? _fixDate(g.due_date) : '—') },
  ];
}

/** A date without a time, in the reader's own way of writing it. */
function _fixDate(day) { return new Date(`${day}T00:00:00`).toLocaleDateString(undefined, { dateStyle: 'medium' }); }

function fixHostColumns() {
  return [
    { key: 'name', label: t('Machine'), sort: (h) => h.hostname, html: (h) => `<button class="name-link" type="button" data-vuln-machine="${escAttr(h.host_id)}">${escHtml(h.hostname)}</button>` },
    { key: 'version', label: t('Version there'), sort: (h) => h.installed_version || '', html: (h) => escHtml(h.installed_version || '—') },
    { key: 'sure', label: t('How sure'), sort: (h) => Object.keys(FIX_CERTAINTY).indexOf(h.confidence), html: (h) => stateChip(FIX_CERTAINTY[h.confidence][1], FIX_CERTAINTY[h.confidence][0]) },
    { key: 'why', label: t('What was seen'), html: (h) => escHtml(h.evidence_text.join('. ') || '—') },
  ];
}

/* ── Drawing ─────────────────────────────────────────────────────────── */

function drawFixes() {
  const fix = fixState.rows.find((g) => g.fix_key === fixState.open);
  showVulnPart(fix ? 'vulns-one' : 'vulns-all');
  if (fix) { drawFix(fix); return; }
  document.querySelectorAll('[data-fix-filter]').forEach((el) => {
    el.setAttribute('aria-pressed', String(/** @type {HTMLElement} */ (el).dataset.fixFilter === fixState.filter));
  });
  const place = document.getElementById('vuln-fixes');
  if (!place) return;
  fixState.list ||= listTable(place, { columns: fixColumns(), rowKey: (g) => g.fix_key, sortBy: 'bad', descending: true,
    empty: t('Nothing to fix here.'), canPick: (g) => g.fix.kind !== 'none', picked: (n) => tn('{n} fix selected', '{n} fixes selected', n),
    actions: mayBuild() ? [{ key: 'fix', label: t('Fix these together'), kind: 'btn-mint', run: (rows) => openBuilderFrom('fixes', rows.map((g) => g.fix_key)) }] : [] });
  fixState.list.show(fixState.filter ? fixState.rows.filter(FIX_FILTERS[fixState.filter]) : fixState.rows);
  const more = document.getElementById('vuln-fixes-more');
  if (more) more.textContent = fixState.count > fixState.rows.length ? t('Showing the {shown} worst of {all}. Search to find another.', { shown: fixState.rows.length, all: fixState.count }) : '';
}

/** The page of one fix. */
function drawFix(g) {
  const page = /** @type {HTMLElement} */ (document.getElementById('vulns-one'));
  page.innerHTML = fixPageHtml(g);
  const search = /** @type {HTMLInputElement} */ (document.getElementById('fix-hosts-q'));
  const fixable = g.fix.kind !== 'none';
  const table = listTable(/** @type {HTMLElement} */ (document.getElementById('fix-hosts')), {
    columns: fixHostColumns(), rowKey: (h) => h.host_id, sortBy: 'name', empty: t('No machine has that name.'),
    picked: (n) => tn('{n} machine selected', '{n} machines selected', n),
    actions: fixable ? [{ key: 'fix', label: t('Fix these'), kind: 'btn-mint', run: (rows) => deployFix(g.fix_key, rows.map((h) => h.host_id)) }] : [],
  });
  const show = () => table.show(g.hosts.filter((h) => h.hostname.toLowerCase().includes(search.value.trim().toLowerCase())));
  search.oninput = show;
  show();
}

/** @param {any} g @returns {string} */
function fixPageHtml(g) {
  const fixable = g.fix.kind !== 'none';
  const versions = [...new Set(g.hosts.map((h) => h.installed_version).filter(Boolean))];
  const facts = [
    [t('What'), escHtml([g.package, g.affected_path].filter(Boolean).join(', '))],
    [t('Found version'), escHtml(versions.slice(0, 4).join(', ') + (versions.length > 4 ? ` ${t('and {n} more', { n: versions.length - 4 })}` : ''))],
    [t('Fixed in'), escHtml(g.fixed_version || (g.vendor_status ? t('Not fixed. The maker says: {status}', { status: g.vendor_status.replace(/_/g, ' ') }) : t('Not fixed yet')))],
    [t('How bad'), `<span class="chip-line">${severityChip(g.severity)}${g.kev ? stateChip(t('Attackers use it'), 'bad') : ''}</span>`],
    [t('Risk score'), g.cvss === null ? '' : escHtml(t('{score} out of 10 (CVSS)', { score: g.cvss }))],
    [t('Chance of an attack'), g.epss === null ? '' : escHtml(t('{percent}% in the next 30 days (EPSS)', { percent: (g.epss * 100).toFixed(1) }))],
    [t('Fix before'), g.due_date ? escHtml(_fixDate(g.due_date)) : ''],
    [t('Found by'), escHtml(g.scanners.map(scannerName).join(', '))],
    [t('Known as'), g.cves.length < 2 ? escHtml(g.cves[0] || '') : `<details class="more-options"><summary>${escHtml(tn('{n} CVE', '{n} CVEs', g.cves.length))}</summary><span class="wrap-any">${escHtml(g.cves.join(', '))}</span></details>`],
  ].filter(([, value]) => value);
  return `<button class="name-link back-link" type="button" data-vuln-back>${escHtml(t('Vulnerabilities'))}</button>
    <div class="page-header"><div><div class="page-title">${escHtml(fixName(g))}<span>.</span></div>
      <div class="page-sub">${escHtml(tn('Needed on {n} machine', 'Needed on {n} machines', g.host_count))}. ${escHtml(fixClears(g))}.</div></div>
      <div class="right">${fixable
        ? `<button class="btn btn-mint btn-sm" type="button" data-fix-all>${escHtml(tn('Fix {n} machine', 'Fix all {n} machines', g.host_count))}</button>`
        : `<button class="btn btn-accent btn-sm" type="button" data-fix-mitigate>${escHtml(t('Suggest what to do instead'))}</button>`}</div></div>
    <div class="fix-about">
      <div class="facts-card"><dl class="facts">${facts.map(([name, value]) => `<dt>${escHtml(name)}</dt><dd class="wrap-any">${value}</dd>`).join('')}</dl></div>
      <div class="facts-card"><h3 class="section-title">${escHtml(t('How to fix it'))}</h3><ol class="plain-steps">${fixStepsText(g).map((text) => `<li>${escHtml(text)}</li>`).join('')}</ol></div>
    </div>
    <div class="view-head"><h3 class="section-title">${escHtml(t('Machines that need it'))}</h3>
      <input type="search" class="form-control" id="fix-hosts-q" placeholder="${escAttr(t('Search machines'))}" aria-label="${escAttr(t('Search machines'))}" autocomplete="off"></div>
    <div id="fix-hosts"></div>`;
}

/** What happens when this fix is sent, one sentence at a time. */
function fixStepsText(g) {
  if (g.fix.kind === 'none') {
    return [g.fixed_version ? t('Vigil has no task for this one. Update it by hand, or with a task of your own.') : t('There is no update to install yet.'),
      t('Until then you can lower the risk, such as by turning the program off or closing its port. The button above asks your AI provider for ideas.'),
      t('Vigil keeps checking, and offers the fix here once there is one.')];
  }
  const what = { upgrade: t('Vigil updates {name} with the machine’s own package manager.', { name: g.package }),
    kb: t('Windows Update installs {name}. The machine may need a restart.', { name: g.fixed_version }),
    detection: t('Vigil runs the task that fixes this.') }[g.fix.kind];
  return [t('Choose all machines, or tick some below.'), t('You see the task, and choose when it runs, before anything is sent.'), what,
    t('A machine leaves this list once its next report shows the problem is gone.')];
}

/* ── Loading and acting ──────────────────────────────────────────────── */

async function refreshFixGroups() {
  const seq = ++fixState.seq;
  const q = _fixQuery();
  const place = document.getElementById('vuln-fixes');
  if (!fixState.rows.length && !fixState.open) showLoading(place, t('Loading fixes…'));
  let body;
  try {
    body = await apiJson(`/api/v1/vulns/fix-groups/${q ? `?q=${encodeURIComponent(q)}` : ''}`);
  } catch (e) {
    if (seq === fixState.seq) showLoadFailure(place, t('the fixes'), e, refreshFixGroups);
    return;
  }
  if (seq !== fixState.seq) return;            // a newer search has been sent
  fixState.rows = body.results;
  fixState.count = body.count;
  if (!vulnMachine.open) drawFixes();
}

/** @param {string} fixKey @param {string[]} [only] these machines, or every one that needs it */
async function deployFix(fixKey, only) {
  try {
    const body = await apiJson('/api/v1/vulns/fix-groups/deploy/', { method: 'POST', body: JSON.stringify({ fix_key: fixKey }) });
    openDeployModal(body.definition_id, { hostIds: only ? body.host_ids.filter((id) => only.includes(id)) : body.host_ids });
  } catch (e) { showToast(e.message, 'error'); }
}

function _openFix() { return fixState.rows.find((g) => g.fix_key === fixState.open); }

delegateClick('[data-fix-filter]', (el) => { fixState.filter = el.dataset.fixFilter; drawFixes(); });
delegateClick('[data-fix-open]', (el) => { fixState.open = el.dataset.fixOpen; drawFixes(); window.scrollTo(0, 0); });
delegateClick('[data-fix-all]', () => deployFix(fixState.open));
delegateClick('[data-fix-mitigate]', () => suggestMitigationsForFixGroup(_openFix()));
document.addEventListener('DOMContentLoaded', () => {
  let timer = 0;
  document.getElementById('vuln-fix-q')?.addEventListener('input', () => { clearTimeout(timer); timer = window.setTimeout(refreshFixGroups, 250); });
});
