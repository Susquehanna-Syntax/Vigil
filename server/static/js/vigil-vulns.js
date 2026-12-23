// @ts-check
// vigil-vulns.js
// Owns: the Vulnerabilities page: the fleet's score, the "By machine" tab, the page of
//   one machine's findings, recent scans, and the badges on the dashboard's host cards.
//   "By fix" is vigil-vuln-fixes.js.
// HTML: templates/pages/_vulns.html
// Depends on: vigil-utils.js, vigil-table.js (listTable, stateChip), vigil-vuln-fixes.js
//   (fixState, drawFixes, refreshFixGroups), vigil-ai.js (suggestFixForVuln). Also writes
//   badges into .host-card elements rendered by vigil-host-cards.js.
// API: GET /api/v1/vulns/, /vulns/score/, /vulns/findings/?host=…,
//      /vulns/scans/, POST /vulns/scans/<host_id>/

// ── Score → SVG face ─────────────────────────────────────────────────────
// Mouth path's quadratic control-point Y picks the expression. The face
// circle, eye dots, and color all switch with the tier. Coordinate system
// is a 80×80 viewBox with the face centered at (40, 40).
//
// Lower controlY = bigger smile; higher controlY = bigger frown. Score
// is no longer floored — negative scores get progressively sadder tiers:
//   90+ smile, 70–89 small smile, 50–69 flat, 30–49 frown, 10–29 deep
//   frown, 0–9 distraught, –1..–39 single tear, –40..–99 crying + brow,
//   ≤ –100 X eyes + open mouth (meter broken).
//
// Returns an SVG markup string. The content is entirely numeric +
// CSS-variable literals (no user input ever flows in), parsed via
// DOMParser by the caller — same pattern vigil-host-cards.js uses for
// OS logos.
function _faceFor(score) {
  let mouthY, color, extras = '', eyes;
  const eyeDot = (cx, cy) => `<circle cx="${cx}" cy="${cy}" r="3" fill="${color}"/>`;
  if (score <= -100) {
    color = 'var(--coral-ink)';
    eyes = `
      <line x1="25" y1="29" x2="33" y2="37" stroke="${color}" stroke-width="2.5" stroke-linecap="round"/>
      <line x1="33" y1="29" x2="25" y2="37" stroke="${color}" stroke-width="2.5" stroke-linecap="round"/>
      <line x1="47" y1="29" x2="55" y2="37" stroke="${color}" stroke-width="2.5" stroke-linecap="round"/>
      <line x1="55" y1="29" x2="47" y2="37" stroke="${color}" stroke-width="2.5" stroke-linecap="round"/>`;
    extras = `<ellipse cx="40" cy="55" rx="9" ry="6" fill="none" stroke="${color}" stroke-width="2.5"/>`;
    return _faceSvg(color, eyes, '', extras);
  }
  if (score <= -40) {
    color = 'var(--coral-ink)';
    mouthY = 26;
    extras = `
      <path d="M30,40 L34,46 L27,46 Z" fill="${color}" opacity="0.7"/>
      <line x1="22" y1="22" x2="30" y2="26" stroke="${color}" stroke-width="2" stroke-linecap="round"/>
      <line x1="58" y1="22" x2="50" y2="26" stroke="${color}" stroke-width="2" stroke-linecap="round"/>`;
    eyes = eyeDot(29, 33) + eyeDot(51, 33);
  } else if (score <= -1) {
    color = 'var(--rose-ink)';
    mouthY = 28;
    extras = `<path d="M30,40 L34,46 L27,46 Z" fill="${color}" opacity="0.7"/>`;
    eyes = eyeDot(29, 33) + eyeDot(51, 33);
  } else if (score <= 9) {
    color = 'var(--rose-ink)';
    mouthY = 32;
    extras = `
      <line x1="24" y1="27" x2="32" y2="29" stroke="${color}" stroke-width="2" stroke-linecap="round"/>
      <line x1="56" y1="27" x2="48" y2="29" stroke="${color}" stroke-width="2" stroke-linecap="round"/>`;
    eyes = eyeDot(29, 34) + eyeDot(51, 34);
  } else if (score <= 29) {
    color = 'var(--rose-ink)';
    mouthY = 38;
    eyes = eyeDot(29, 33) + eyeDot(51, 33);
  } else if (score <= 49) {
    color = 'var(--peach-ink)';
    mouthY = 44;
    eyes = eyeDot(29, 33) + eyeDot(51, 33);
  } else if (score <= 69) {
    color = 'var(--lemon-ink)';
    mouthY = 50;
    eyes = eyeDot(29, 33) + eyeDot(51, 33);
  } else if (score <= 89) {
    color = 'var(--mint-ink)';
    mouthY = 56;
    eyes = eyeDot(29, 33) + eyeDot(51, 33);
  } else {
    color = 'var(--mint-ink)';
    mouthY = 62;
    eyes = eyeDot(29, 33) + eyeDot(51, 33);
  }
  const mouth = `<path d="M 25 50 Q 40 ${mouthY} 55 50" fill="none" stroke="${color}" stroke-width="3" stroke-linecap="round"/>`;
  return _faceSvg(color, eyes, mouth, extras);
}

function _faceSvg(color, eyes, mouth, extras) {
  return `<svg viewBox="0 0 80 80" width="80" height="80" xmlns="http://www.w3.org/2000/svg">
    <circle cx="40" cy="40" r="32" fill="none" stroke="${color}" stroke-width="3"/>
    ${eyes}
    ${mouth}
    ${extras}
  </svg>`;
}

// Parse the SVG string and attach to a host element. Same pattern as
// vigil-host-cards.js osLogo() — no innerHTML on user-touchable nodes.
function _renderFaceInto(el, score) {
  if (!el) return;
  el.replaceChildren();
  const svgDoc = new DOMParser().parseFromString(_faceFor(score), 'image/svg+xml');
  el.appendChild(document.adoptNode(svgDoc.documentElement));
}

// Mirrors _scoreColor in vigil-host-cards.js — keep in sync.
function _scoreColorLocal(score) {
  if (score <= -40) return 'var(--coral-ink)';
  if (score <= 29) return 'var(--rose-ink)';
  if (score <= 49) return 'var(--peach-ink)';
  if (score <= 69) return 'var(--lemon-ink)';
  return 'var(--mint-ink)';
}

async function _renderFleetHeadline() {
  try {
    const d = await apiJson('/api/v1/vulns/score/');
    _renderFaceInto(document.getElementById('vuln-fleet-face'), d.score);
    const scoreEl = document.getElementById('vuln-fleet-score');
    const worstEl = document.getElementById('vuln-fleet-worst');
    if (scoreEl) {
      scoreEl.textContent = d.score;
      scoreEl.style.color = _scoreColorLocal(d.score);
    }
    if (worstEl) {
      worstEl.replaceChildren();
      if (d.worst) {
        worstEl.append(t('Worst offender: '));
        const name = document.createElement('strong');
        name.style.color = 'var(--text-1)';
        name.textContent = d.worst.hostname;
        worstEl.append(name, t(' · score {score}', { score: d.worst.score }));
      } else if (d.host_count) {
        worstEl.textContent = tn('{n} host scanned · nothing flagged', '{n} hosts scanned · nothing flagged', d.host_count);
      } else {
        worstEl.textContent = t('No scanned hosts yet.');
      }
    }
  } catch { /* state-ok: the headline is a summary card, not a list; the placeholder scores stay and the page still renders */ }
}

async function refreshVulns() {
  const btn = /** @type {HTMLButtonElement} */ (document.getElementById('vulns-refresh-btn'));
  if (btn) { btn.disabled = true; btn.style.opacity = '0.5'; }
  const place = document.getElementById('vulns-machines');
  if (!vulnMachine.rows.length) showLoading(place, t('Loading machines…'));
  try {
    renderVulns(await apiJson('/api/v1/vulns/'));
    refreshFixGroups();           // remediation by fix (M9)
    refreshVulnScans();           // also refresh scan history
    _renderFleetHeadline();       // fleet face + score + worst offender
  } catch (e) {
    showLoadFailure(place, t('the scan results'), e, refreshVulns);
  } finally {
    if (btn) { btn.disabled = false; btn.style.opacity = '1'; }
  }
}

function pickAnvilRecord() {
  document.getElementById('vulns-anvil-file').click();
}

async function uploadAnvilRecord(input) {
  const file = input.files[0];
  if (!file) return;

  const formData = new FormData();
  formData.append('record', file);
  try {
    const resp = await fetch('/api/v1/vulns/anvil/', {
      method: 'POST',
      headers: { 'X-CSRFToken': getCsrf() },
      body: formData,
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || t('Import failed'));
    let msg = t('Imported {n} finding(s)', { n: data.imported });
    if (data.false_positive > 0) msg += t(', {n} false positive(s) skipped', { n: data.false_positive });
    if (data.no_host > 0) msg += t(', {n} with no matching host', { n: data.no_host });
    showToast(msg, 'success');
    refreshVulns();
  } catch (e) {
    showToast(t('Anvil import failed: {message}', { message: e.message }), 'error');
  } finally {
    input.value = '';
  }
}

const _VULN_SCAN_DOT = {
  requested: 'pending', launched: 'pending', running: 'pending',
  completed: 'online', failed: 'offline', aborted: 'offline',
};

function _buildVulnScanRow(s) {
  const row = document.createElement('div');
  row.className = 'task-item';

  const dot = document.createElement('div');
  dot.className = 'status-dot ' + (_VULN_SCAN_DOT[s.state] || '');
  dot.style.width = '8px';
  dot.style.height = '8px';
  row.appendChild(dot);

  const content = document.createElement('div');
  content.className = 'task-content';

  const title = document.createElement('div');
  title.className = 'task-action-name';
  const engineNames = { nessus: 'Nessus', greenbone: 'Greenbone', trivy: 'Trivy' }; // i18n-ignore — product names
  const engineLabel = engineNames[s.scanner] || t('Network');
  title.textContent = t('{engine} scan · {host}', { engine: engineLabel, host: s.host_hostname || '' });
  content.appendChild(title);

  const detail = document.createElement('div');
  detail.className = 'task-detail';
  const requester = s.requested_via_task
    ? t('requested by agent task')
    : (s.requested_by_username ? t('by {name}', { name: s.requested_by_username }) : t('by system'));
  const when = s.requested_at ? new Date(s.requested_at).toLocaleString() : '';
  detail.textContent = t('{requester} · {when}', { requester, when }) + (s.target ? t(' · target {target}', { target: s.target }) : '');
  content.appendChild(detail);

  row.appendChild(content);

  const badge = document.createElement('span');
  badge.className = 'state-badge state-' + s.state;
  badge.textContent = s.state;
  row.appendChild(badge);
  return row;
}

async function refreshVulnScans() {
  const section = document.getElementById('vuln-scans-section');
  const list = document.getElementById('vuln-scans-list');
  if (!section || !list) return;
  let scans;
  try {
    scans = await apiJson('/api/v1/vulns/scans/');
  } catch (e) {
    section.style.display = '';
    showLoadFailure(list, t('the recent scans'), e, refreshVulnScans);
    return;
  }
  list.replaceChildren();
  if (!scans.length) { section.style.display = 'none'; return; }
  section.style.display = '';
  for (const s of scans) list.appendChild(_buildVulnScanRow(s));
}

async function startVulnScan(hostId, btn) {
  const totp = await totpPrompt('Launch a vulnerability scan.');
  if (!totp) return;
  try {
    btn.disabled = true; btn.style.opacity = '0.5';
    await apiJson(`/api/v1/vulns/scans/${hostId}/`, {
      method: 'POST',
      body: JSON.stringify({ totp }),
    });
    showToast(t('Scan queued — the scanner will pick it up shortly'), 'success');
    setTimeout(refreshVulnScans, 600);
  } catch (e) {
    showToast(t('Scan request failed: {message}', { message: e.message }), 'error');
  } finally {
    btn.disabled = false; btn.style.opacity = '1';
  }
}

/* ── By machine ──────────────────────────────────────────────────────── */

/** The severities, worst first: how each is called and coloured. */
const VULN_SEVERITY = {
  critical: { rank: 4, label: t('Critical'), chip: 'bad' }, high: { rank: 3, label: t('High'), chip: 'warn' },
  medium: { rank: 2, label: t('Medium'), chip: '' }, low: { rank: 1, label: t('Low'), chip: '' }, info: { rank: 0, label: t('Info'), chip: '' },
};
const VULN_SCANNERS = { vigil: 'Vigil', trivy: 'Trivy', nessus: 'Nessus', greenbone: 'Greenbone', anvil: 'Anvil' }; // i18n-ignore: product names

function scannerName(key) { return VULN_SCANNERS[key] || key; }
function severityChip(severity) { return stateChip(VULN_SEVERITY[severity].label, VULN_SEVERITY[severity].chip); }

/** `open` is the machine whose findings are shown. @type {{rows: any[], open: string|null, list: any}} */
const vulnMachine = { rows: [], open: null, list: null };

/** Shows one part of the page: the tabs, or the page of one fix or machine. */
function showVulnPart(id) {
  for (const part of ['vulns-all', 'vulns-one']) {
    const el = document.getElementById(part);
    if (el) el.hidden = part !== id;
  }
}

function vulnMachineColumns() {
  const count = (/** @type {string} */ key, /** @type {string} */ label, /** @type {string} */ kind) => ({ key, label, sort: (/** @type {any} */ s) => s[key] ?? 0,
    html: (/** @type {any} */ s) => (s[key] ? stateChip(String(s[key]), kind) : '0') });
  return [
    { key: 'name', label: t('Machine'), sort: (s) => s.host_hostname, html: (s) => `<button class="name-link" type="button" data-vuln-machine="${escAttr(s.host)}">${escHtml(s.host_hostname)}</button>` },
    { key: 'score', label: t('Score'), sort: (s) => s.score, html: (s) => stateChip(String(s.score), s.score <= 29 ? 'bad' : s.score <= 69 ? 'warn' : 'ok') },
    count('critical', t('Critical'), 'bad'), count('high', t('High'), 'warn'), count('medium', t('Medium'), ''), count('low', t('Low'), ''),
    count('overdue_count', t('Overdue'), 'bad'),
    { key: 'seen', label: t('Last scan'), sort: (s) => s.last_scan_at || '', html: (s) => escHtml(timeAgo(s.last_scan_at) || '—') },
  ];
}

/** @param {any[]} summaries one for each machine */
function renderVulns(summaries) {
  vulnMachine.rows = summaries;
  const sum = (/** @type {string} */ key) => summaries.reduce((n, s) => n + s[key], 0);
  const put = (/** @type {string} */ id, /** @type {number} */ value) => {
    const el = document.getElementById(id);
    if (el) el.textContent = String(value);
  };
  put('vuln-stat-critical-hosts', summaries.filter((s) => s.critical > 0).length);
  put('vuln-stat-total-critical', sum('critical'));
  put('vuln-stat-total-high', sum('high'));
  drawVulnMachines();
  updateHostCardVulnBadges(summaries);
}

function drawVulnMachines() {
  const place = document.getElementById('vulns-machines');
  if (!place) return;
  const text = (/** @type {HTMLInputElement|null} */ (document.getElementById('vuln-machine-q'))?.value || '').trim().toLowerCase();
  vulnMachine.list ||= listTable(place, { columns: vulnMachineColumns(), rowKey: (s) => s.host, sortBy: 'score',
    empty: t('No scan results yet. Vigil checks installed software by itself. For more, run a Trivy scan task or connect Nessus or Greenbone.') });
  vulnMachine.list.show(vulnMachine.rows.filter((s) => s.host_hostname.toLowerCase().includes(text)));
}

/** When a finding has to be fixed: [text, is it late]. @returns {[string, boolean]} */
function vulnDue(f) {
  if (f.due_date === null) return ['—', false];
  if (f.overdue) return [tn('{n} day late', '{n} days late', Math.abs(f.days_remaining)), true];
  return [f.days_remaining === 0 ? t('Today') : tn('In {n} day', 'In {n} days', f.days_remaining), false];
}

function vulnFindingColumns() {
  return [
    { key: 'title', label: t('Problem'), sort: (f) => f.title || '',
      html: (f) => `<b>${escHtml(f.title || t('(no title)'))}</b><div class="cell-sub wrap-any">${escHtml([f.cve_id || f.plugin_id_or_oid, t('found by {scanner}', { scanner: scannerName(f.scanner) })].join(', '))}</div>
        ${f.exception ? `<div class="cell-sub">${escHtml(t('{kind}: {reason} (until {expires})', { kind: f.exception.kind, reason: f.exception.reason, expires: f.exception.expires_on }))}</div>` : ''}` },
    { key: 'bad', label: t('How bad'), sort: (f) => VULN_SEVERITY[f.severity].rank, html: (f) => severityChip(f.severity) },
    { key: 'version', label: t('Version'), sort: (f) => f.package_name || '',
      html: (f) => `${escHtml([f.package_name, f.installed_version].filter(Boolean).join(' ') || '—')}${f.fixed_version ? `<div class="cell-sub">${escHtml(t('Fixed in {version}', { version: f.fixed_version }))}</div>` : ''}` },
    { key: 'due', label: t('Fix before'), sort: (f) => f.days_remaining ?? 99999, html: (f) => { const [text, late] = vulnDue(f); return late ? stateChip(text, 'bad') : escHtml(text); } },
    { key: 'fix', label: '', html: (f) => `<button class="btn btn-outline btn-sm" type="button" data-finding-fix="${escAttr(f.id)}">${escHtml(t('Suggest a fix'))}</button>` },
  ];
}

/** The page of one machine: everything open on it. @param {string} hostId */
async function openVulnMachine(hostId) {
  const summary = vulnMachine.rows.find((s) => s.host === hostId);
  const page = document.getElementById('vulns-one');
  if (!page) return;
  vulnMachine.open = hostId;
  showVulnPart('vulns-one');
  window.scrollTo(0, 0);
  showLoading(page, t('Loading findings…'));
  let findings;
  try {
    findings = await apiJson(`/api/v1/vulns/findings/?host=${encodeURIComponent(hostId)}&state=open`);
  } catch (e) {
    if (vulnMachine.open === hostId) showLoadFailure(page, t('the findings'), e, () => openVulnMachine(hostId));
    return;
  }
  if (vulnMachine.open !== hostId) return;     // another page was opened meanwhile
  page.innerHTML = vulnMachineHtml(summary ? summary.host_hostname : findings[0]?.host_hostname || '', findings);
  const search = /** @type {HTMLInputElement} */ (document.getElementById('machine-findings-q'));
  const table = listTable(/** @type {HTMLElement} */ (document.getElementById('machine-findings')), {
    columns: vulnFindingColumns(), rowKey: (f) => f.id, sortBy: 'bad', descending: true, empty: t('Nothing open here.') });
  const show = () => table.show(vulnFindingsFound(findings, search.value));
  search.oninput = show;
  show();
  const scan = /** @type {HTMLButtonElement} */ (page.querySelector('[data-machine-scan]'));
  scan.onclick = () => startVulnScan(hostId, scan);
  page.onclick = (event) => {
    const id = /** @type {HTMLElement|null} */ (/** @type {HTMLElement} */ (event.target).closest('[data-finding-fix]'))?.dataset.findingFix;
    const finding = id && findings.find((/** @type {any} */ f) => String(f.id) === id);
    if (!finding) return;
    // One update can clear several findings, so the suggestion says how many.
    const others = finding.package_name ? findings.filter((/** @type {any} */ f) => f.package_name === finding.package_name).length - 1 : 0;
    suggestFixForVuln({ ...finding, sibling_count: others });
  };
}

/** @param {any[]} findings @param {string} text @returns {any[]} */
function vulnFindingsFound(findings, text) {
  const find = text.trim().toLowerCase();
  return findings.filter((f) => [f.title, f.cve_id, f.package_name].some((value) => (value || '').toLowerCase().includes(find)));
}

function vulnMachineHtml(name, findings) {
  return `<button class="name-link back-link" type="button" data-vuln-back>${escHtml(t('Vulnerabilities'))}</button>
    <div class="page-header"><div><div class="page-title">${escHtml(name)}<span>.</span></div>
      <div class="page-sub">${escHtml(tn('{n} open problem', '{n} open problems', findings.length))}</div></div>
      <div class="right"><button class="btn btn-accent btn-sm" type="button" data-machine-scan title="${escAttr(t('Scans this machine with Nessus or Greenbone, whichever is set up'))}">${escHtml(t('Scan now'))}</button></div></div>
    <div class="view-head"><p>${escHtml(t('To fix one problem on every machine at once, use the By fix tab.'))}</p>
      <input type="search" class="form-control" id="machine-findings-q" placeholder="${escAttr(t('Search a name, app or CVE'))}" aria-label="${escAttr(t('Search a name, app or CVE'))}" autocomplete="off"></div>
    <div id="machine-findings"></div>`;
}

delegateClick('[data-vuln-machine]', (el) => openVulnMachine(el.dataset.vulnMachine));
/* Back goes to the fix a machine was opened from, then to the lists. */
delegateClick('[data-vuln-back]', () => {
  if (vulnMachine.open) vulnMachine.open = null; else fixState.open = null;
  drawFixes();
  window.scrollTo(0, 0);
});
document.addEventListener('DOMContentLoaded', () => document.getElementById('vuln-machine-q')?.addEventListener('input', drawVulnMachines));

/** Opens the page on its lists, not on what was open last time. */
function openVulnsPage() {
  vulnMachine.open = null;
  fixState.open = null;
  showVulnPart('vulns-all');
  return refreshVulns();
}

function updateHostCardVulnBadges(summaries) {
  const byHost = {};
  summaries.forEach(s => { byHost[s.host] = s; });

  document.querySelectorAll('.host-card').forEach((/** @type {HTMLElement} */ card) => {
    const hostId = card.dataset.id;
    if (!hostId) return;
    const prev = card.querySelector('.host-vuln-badge');
    if (prev) prev.remove();

    const s = byHost[hostId];
    if (!s) return;

    let badge = null;
    if (s.critical > 0) {
      badge = document.createElement('span');
      badge.className = 'host-vuln-badge vuln-badge vuln-critical';
      badge.textContent = `${s.critical}C`; // i18n-ignore
      badge.title = t('{n} critical, {high} high vulnerabilities', { n: s.critical, high: s.high });
    } else if (s.high > 0) {
      badge = document.createElement('span');
      badge.className = 'host-vuln-badge vuln-badge vuln-high';
      badge.textContent = s.high + 'H';
      badge.title = tn('{n} high vulnerability', '{n} high vulnerabilities', s.high);
    }
    if (badge) {
      // Sits in the name row beside the mode badge (the card has no
      // footer element — a .host-footer selector here matches nothing).
      const row = card.querySelector('.host-card-id-row');
      if (row) row.appendChild(badge);
    }
  });
}

// Badges appear once a scanner has reported; with no answer the cards simply
// carry none, so this prefetch stays quiet rather than failing an open list.
(async () => {
  try {
    const resp = await fetch('/api/v1/vulns/', { credentials: 'same-origin' });
    if (resp.ok) updateHostCardVulnBadges(await resp.json());
  } catch { /* state-ok: a badge is a prefetch; the vulns page loads its own list */ }
})();
