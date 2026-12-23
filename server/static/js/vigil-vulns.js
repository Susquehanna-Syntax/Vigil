// @ts-check
// vigil-vulns.js
// Owns: Vulnerabilities page — fleet face headline, per-host summary table
//   with score column + inline-expandable findings rows, scan history, and
//   host card vuln badges on the dashboard.
// HTML: templates/pages/_vulns.html
// Depends on: vigil-utils.js (escHtml, apiJson, showToast). Also writes
//   badges into .host-card elements rendered by vigil-host-cards.js.
// API: GET /api/v1/vulns/, /vulns/score/, /vulns/findings/?host=…,
//      /vulns/scans/, POST /vulns/scans/<host_id>/

let vulnsLoaded = false;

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

/** The failed-load block's own box at the top of the results, so the loading
 *  row and the rendered sections around it survive a retry.
 *  @param {HTMLElement|null} content @returns {HTMLElement|null} */
function _vulnsFailedBox(content) {
  if (!content) return null;
  let box = document.getElementById('vulns-failed');
  if (!box) {
    box = document.createElement('div');
    box.id = 'vulns-failed';
    content.prepend(box);
  }
  return box;
}

async function refreshVulns() {
  const btn = /** @type {HTMLButtonElement} */ (document.getElementById('vulns-refresh-btn'));
  if (btn) { btn.disabled = true; btn.style.opacity = '0.5'; }

  const loadingEl = document.getElementById('vulns-loading');
  const content = document.getElementById('vulns-content');
  const notConfEl = document.getElementById('vulns-not-configured');
  if (loadingEl) loadingEl.style.display = 'block';
  if (notConfEl) notConfEl.style.display = 'none';

  try {
    const resp = await fetch('/api/v1/vulns/', { credentials: 'same-origin' });
    if (!resp.ok) throw new Error('Request failed');
    const data = await resp.json();
    const failed = document.getElementById('vulns-failed');
    if (failed) failed.remove();
    renderVulns(data);
    refreshFixGroups();           // remediation by fix (M9)
    refreshVulnScans();           // also refresh scan history
    _renderFleetHeadline();       // fleet face + score + worst offender
    vulnsLoaded = true;
  } catch (e) {
    if (loadingEl) loadingEl.style.display = 'none';
    showLoadFailure(_vulnsFailedBox(content), t('the scan results'), e, refreshVulns);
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

function _vulnCountCell(value, colorClass) {
  const td = document.createElement('td');
  const span = document.createElement('span');
  span.className = 'vuln-count ' + (value > 0 ? colorClass : 'c-dim');
  span.textContent = value;
  td.appendChild(span);
  return td;
}

function _cell(text, opts) {
  const td = document.createElement('td');
  if (opts && opts.bold) td.style.fontWeight = '600';
  if (opts && opts.mono) { td.className = 'mono'; td.style.color = 'var(--text-2)'; }
  if (opts && opts.muted) { td.style.color = 'var(--text-3)'; td.style.fontSize = '12px'; }
  td.textContent = text;
  return td;
}

function renderVulns(summaries) {
  const loadingEl = document.getElementById('vulns-loading');
  const content   = document.getElementById('vulns-content');
  if (loadingEl) loadingEl.style.display = 'none';

  const hostsWithCrit  = summaries.filter(s => s.critical > 0).length;
  const totalCritical  = summaries.reduce((n, s) => n + s.critical, 0);
  const totalHigh      = summaries.reduce((n, s) => n + s.high, 0);

  const e = id => document.getElementById(id);
  if (e('vuln-stat-critical-hosts'))  e('vuln-stat-critical-hosts').textContent  = hostsWithCrit;
  if (e('vuln-stat-total-critical'))  e('vuln-stat-total-critical').textContent  = totalCritical;
  if (e('vuln-stat-total-high'))      e('vuln-stat-total-high').textContent      = totalHigh;

  content.replaceChildren();

  if (!summaries.length) {
    const empty = document.createElement('div');
    empty.style.cssText = 'background:var(--s1);border-radius:var(--r-md);padding:40px;text-align:center;color:var(--text-3);font-size:13px;';
    empty.textContent = t('No scan results yet. Run a Trivy scan from the Tasks tab, or configure Nessus or Greenbone and results appear after the next hourly sync.');
    content.appendChild(empty);
    return;
  }

  const table = document.createElement('table');
  table.className = 'vuln-table';

  const thead = document.createElement('thead');
  const headRow = document.createElement('tr');
  const headers = [
    ['', null],                            // expander chevron column
    [t('Host'), null], [t('IP'), null],
    [t('Score'), null],
    [t('Critical'), 'var(--rose-ink)'], [t('High'), 'var(--coral-ink)'],
    [t('Medium'), 'var(--lemon-ink)'], [t('Low'), 'var(--sky-ink)'],
    [t('Info'), 'var(--text-3)'],
    [t('Overdue'), 'var(--rose-ink)'], [t('Due soon'), 'var(--lemon-ink)'],
    [t('Last Scan'), null], ['', null],
  ];
  for (const [label, color] of headers) {
    const th = document.createElement('th');
    th.textContent = label;
    if (color) th.style.color = color;
    headRow.appendChild(th);
  }
  thead.appendChild(headRow);
  table.appendChild(thead);

  const tbody = document.createElement('tbody');
  for (const s of summaries) {
    const tr = document.createElement('tr');
    tr.dataset.hostId = s.host;
    tr.style.cursor = 'pointer';

    // Expander chevron — click anywhere on the row toggles.
    const chevTd = document.createElement('td');
    chevTd.style.width = '20px';
    chevTd.style.color = 'var(--text-3)';
    chevTd.textContent = '›';
    chevTd.className = 'vuln-row-chev';
    tr.appendChild(chevTd);

    tr.appendChild(_cell(s.host_hostname, { bold: true }));
    tr.appendChild(_cell(s.host_ip || '—', { mono: true }));

    // Score cell — numeric, color-coded by tier. Negative scores display
    // as-is (e.g. -47) so the meter being broken is visible at a glance.
    const scoreTd = document.createElement('td');
    const scoreSpan = document.createElement('span');
    scoreSpan.className = 'mono';
    scoreSpan.style.fontWeight = '600';
    scoreSpan.style.color = _scoreColorLocal(s.score);
    scoreSpan.textContent = s.score;
    scoreTd.appendChild(scoreSpan);
    tr.appendChild(scoreTd);

    tr.appendChild(_vulnCountCell(s.critical, 'c-rose'));
    tr.appendChild(_vulnCountCell(s.high,     'c-coral'));
    tr.appendChild(_vulnCountCell(s.medium,   'c-lemon'));
    tr.appendChild(_vulnCountCell(s.low,      'c-sky'));
    tr.appendChild(_vulnCountCell(s.info,     'c-dim'));
    tr.appendChild(_vulnCountCell(s.overdue_count ?? 0, 'c-rose'));
    tr.appendChild(_vulnCountCell(s.due_soon_count ?? 0, 'c-lemon'));
    tr.appendChild(_cell(
      s.last_scan_at ? new Date(s.last_scan_at).toLocaleDateString() : '—',
      { muted: true }
    ));
    const actTd = document.createElement('td');
    actTd.style.textAlign = 'right';
    const btn = document.createElement('button');
    btn.className = 'btn btn-outline btn-sm';
    btn.textContent = t('Scan now');
    btn.title = t('Launch a network scan against this host (Nessus or Greenbone, whichever is configured)');
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();         // don't expand the row
      startVulnScan(s.host, btn);
    });
    actTd.appendChild(btn);
    tr.appendChild(actTd);

    // Click row → toggle findings drawer underneath.
    tr.addEventListener('click', () => _toggleFindingsRow(tr, s));

    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  content.appendChild(table);

  const note = document.createElement('div');
  note.className = 'vuln-sync-note';
  note.textContent = t('Last synced: {when}', {
    when: summaries[0]?.synced_at ? new Date(summaries[0].synced_at).toLocaleString() : t('Unknown'),
  });
  content.appendChild(note);

  updateHostCardVulnBadges(summaries);
}

// ── Inline-expandable findings rows ──────────────────────────────────────
// Each summary row has a click handler that opens (or closes) a second
// <tr> right beneath it carrying the findings list for that host. One
// expanded row at a time keeps the table scannable.

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const SEVERITY_LABEL = {
  critical: 'CRIT', high: 'HIGH', medium: 'MED', low: 'LOW', info: 'INFO',
};
const SEVERITY_COLOR = {
  critical: 'var(--rose-ink)', high: 'var(--coral-ink)', medium: 'var(--lemon-ink)',
  low: 'var(--sky-ink)', info: 'var(--text-3)',
};

function _toggleFindingsRow(tr, summary) {
  const next = tr.nextElementSibling;
  // If the next row is already this host's findings drawer, close it.
  if (next && next.classList.contains('vuln-findings-row') && next.dataset.hostId === summary.host) {
    next.remove();
    const chev = tr.querySelector('.vuln-row-chev');
    if (chev) chev.textContent = '›';
    return;
  }
  // Close any other open drawer first.
  document.querySelectorAll('.vuln-findings-row').forEach(r => r.remove());
  document.querySelectorAll('.vuln-row-chev').forEach(c => { c.textContent = '›'; });

  const drawer = document.createElement('tr');
  drawer.className = 'vuln-findings-row';
  drawer.dataset.hostId = summary.host;
  const td = document.createElement('td');
  td.colSpan = 13;
  td.style.background = 'var(--s2)';
  td.style.padding = '14px 18px';
  const loading = document.createElement('div');
  loading.innerHTML = loadingHtml(t('Loading findings…'));
  td.appendChild(loading);
  drawer.appendChild(td);
  tr.parentNode.insertBefore(drawer, tr.nextSibling);

  const chev = tr.querySelector('.vuln-row-chev');
  if (chev) chev.textContent = '⌄';

  _loadFindingsInto(td, summary);
}

async function _loadFindingsInto(container, summary) {
  let findings;
  try {
    findings = await apiJson(`/api/v1/vulns/findings/?host=${summary.host}&state=open`);
  } catch (e) {
    showLoadFailure(container, t('the findings'), e, () => _loadFindingsInto(container, summary));
    return;
  }

  container.replaceChildren();

  if (!findings.length) {
    const empty = document.createElement('div');
    empty.style.color = 'var(--text-3)';
    empty.style.fontSize = '12px';
    empty.textContent = t('No open findings for this host yet. Network-scanner detail lands on the next sync cycle; Trivy findings arrive as soon as a scan task completes.');
    container.appendChild(empty);
    return;
  }

  findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);

  const list = document.createElement('div');
  list.style.display = 'flex';
  list.style.flexDirection = 'column';
  list.style.gap = '6px';

  for (const f of findings) {
    const row = document.createElement('div');
    row.style.display = 'grid';
    row.style.gridTemplateColumns = '60px minmax(80px, 150px) minmax(0, 1fr) 96px auto';
    row.style.gap = '12px';
    row.style.alignItems = 'center';
    row.style.padding = '6px 0';
    row.style.borderBottom = '1px solid var(--s3)';
    // Overdue findings are visually distinct — rose row tint + rose due
    // cell. Same --rose value as .vuln-critical's existing rgba in the
    // stylesheet, at a lighter alpha — no new colour literal.
    if (f.overdue) row.style.background = 'rgba(var(--rgb-rose), var(--tint-a))';

    const sev = document.createElement('span');
    sev.className = 'mono';
    sev.style.fontSize = '10px';
    sev.style.fontWeight = '700';
    sev.style.letterSpacing = '0.5px';
    sev.style.color = SEVERITY_COLOR[f.severity] || 'var(--text-3)';
    sev.textContent = SEVERITY_LABEL[f.severity] || f.severity;
    row.appendChild(sev);

    const scanner = document.createElement('span');
    scanner.className = 'mono';
    scanner.style.fontSize = '11px';
    scanner.style.color = 'var(--text-3)';
    scanner.style.overflowWrap = 'anywhere';
    scanner.textContent = `${f.scanner}#${f.plugin_id_or_oid}`; // i18n-ignore: a scanner/plugin id, not a sentence
    row.appendChild(scanner);

    const title = document.createElement('div');
    title.style.display = 'flex';
    title.style.alignItems = 'center';
    title.style.gap = '8px';
    title.style.minWidth = '0';
    const titleText = f.title || t('(no title)');
    const text = document.createElement('span');
    text.style.fontSize = '12px';
    text.style.color = 'var(--text-1)';
    text.style.overflow = 'hidden';
    text.style.textOverflow = 'ellipsis';
    text.style.whiteSpace = 'nowrap';
    text.title = f.title || '';
    text.textContent = f.cve_id ? t('{cve} · {title}', { cve: f.cve_id, title: titleText }) : titleText;
    title.appendChild(text);
    // reason is user-supplied free text — always through escHtml, never
    // interpolated raw into innerHTML.
    if (f.exception) {
      const chip = document.createElement('span');
      chip.className = 'mono';
      chip.style.fontSize = '10px';
      chip.style.color = 'var(--sky-ink)';
      chip.style.flexShrink = '0';
      chip.title = t('{kind}: {reason} (until {expires})', { kind: f.exception.kind, reason: f.exception.reason, expires: f.exception.expires_on });
      chip.innerHTML =
        `<span class="vuln-exception-kind">${escHtml(f.exception.kind)} ·</span> ` +
        `${escHtml(f.exception.reason)}`;
      title.appendChild(chip);
    }
    row.appendChild(title);

    const due = document.createElement('span');
    due.className = 'mono';
    due.style.fontSize = '11px';
    if (f.due_date === null) {
      due.style.color = 'var(--text-3)';
      due.textContent = '—';
    } else if (f.overdue) {
      due.style.color = 'var(--rose-ink)';
      due.style.fontWeight = '600';
      due.textContent = tn('{n}d overdue', '{n}d overdue', Math.abs(f.days_remaining));
    } else {
      due.style.color = f.days_remaining <= 14 ? 'var(--lemon-ink)' : 'var(--text-3)';
      due.textContent = f.days_remaining === 0 ? t('due today') : tn('due in {n}d', 'due in {n}d', f.days_remaining);
    }
    row.appendChild(due);

    const fix = document.createElement('button');
    fix.className = 'btn btn-sm btn-outline';
    fix.textContent = t('Suggest Fix');
    // Count the siblings the same upgrade would clear, so the built-in task
    // can say so — one update_package fixes every CVE open against a package.
    const siblings = f.package_name
      ? findings.filter(o => o.package_name === f.package_name && o.id !== f.id).length
      : 0;
    fix.title = siblings
      ? t('Suggest a fix — also clears {n} other finding(s) against {pkg}', { n: siblings, pkg: f.package_name })
      : t('Suggest a remediation task for this finding');
    fix.addEventListener('click', () => {
      if (typeof suggestFixForVuln !== 'function') return;
      suggestFixForVuln({ ...f, sibling_count: siblings });
    });
    row.appendChild(fix);

    list.appendChild(row);
  }

  container.appendChild(list);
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


/* ── Remediation by fix (M9) ─────────────────────────────────────────── */
const fixState = { rows: [], open: {}, seq: 0 };
const _VFIX_CONF = { urgent: 'chip-rose', confirmed: 'apps-chip-warn', file: 'chip-muted', reported: 'chip-muted' };

function _fixSkeleton() {
  const row = w => `<div class="vfix-row vfix-skeleton" aria-hidden="true"><div class="sk-line sk-w${w}"></div><div class="sk-line sk-w40"></div></div>`;
  return `<div role="status" aria-label="${escAttr(t('Loading fixes'))}">${[80, 60, 80, 60, 80].map(row).join('')}</div>`;
}

async function refreshFixGroups() {
  const seq = ++fixState.seq;
  const q = (/** @type {HTMLInputElement} */ (document.getElementById('vuln-fix-q'))?.value || '').trim();
  const wrap = document.getElementById('vuln-fixes');
  if (!fixState.rows.length) {
    if (wrap) wrap.innerHTML = _fixSkeleton();
  }
  let body;
  try {
    body = await apiJson(`/api/v1/vulns/fix-groups/${q ? `?q=${encodeURIComponent(q)}` : ''}`);
  } catch (e) {
    if (seq !== fixState.seq) return;
    if (wrap) showLoadFailure(wrap, t('the fixes'), e, refreshFixGroups);
    return;
  }
  if (seq !== fixState.seq) return;
  fixState.rows = body.results || [];
  renderFixGroups(q);
}

function _vfixHeadline(g) {
  const cves = g.cves.length ? tn('fixes {n} CVE', 'fixes {n} CVEs', g.cves.length)
    : tn('fixes {n} finding', 'fixes {n} findings', g.finding_count);
  const where = tn('{n} host', '{n} hosts', g.host_count);
  if (g.fix.kind === 'none') return `${escHtml(g.package)} ${t('on {where} — {label}', { where, label: escHtml(g.fix.label.toLowerCase()) })}`;
  return t('{label} on {where}: {cves}', { label: escHtml(g.fix.label), where, cves });
}

function renderFixGroups(q) {
  const wrap = document.getElementById('vuln-fixes');
  if (!wrap) return;
  wrap.innerHTML = fixState.rows.map(g => {
    const chips = [
      `<span class="chip ${g.severity === 'critical' ? 'chip-rose' : g.severity === 'high' ? 'apps-chip-warn' : 'chip-muted'}">${escHtml(g.severity)}</span>`,
      g.kev ? `<span class="chip chip-rose" title="${escAttr(t("On CISA's Known Exploited Vulnerabilities list"))}">${escHtml(t('KEV'))}</span>` : '',
      g.running ? `<span class="chip chip-rose" title="${escAttr(t('Installed and running or listening on at least one host'))}">${escHtml(t('running'))}</span>` : '', // i18n-ignore
      g.epss != null ? `<span class="chip chip-muted" title="${escAttr(t('FIRST EPSS: chance of exploitation in 30 days'))}">EPSS ${(g.epss * 100).toFixed(1)}%</span>` : '', // i18n-ignore: an EPSS score, not a sentence
      g.cvss != null ? `<span class="chip chip-muted">CVSS ${g.cvss}</span>` : '', // i18n-ignore: a CVSS score, not a sentence
    ].join('');
    const deploy = g.fix.kind === 'detection'
      ? `<button class="btn btn-accent btn-xs" type="button" data-vfix-deploy="${escAttr(g.fix_key)}">${escHtml(t('Deploy detection task'))}</button>`
      : g.fix.kind === 'none'
      ? `<button class="btn btn-lav btn-xs" type="button" data-vfix-mitigate="${escAttr(g.fix_key)}">${escHtml(t('Suggest mitigations'))}</button>`
      : `<button class="btn btn-accent btn-xs" type="button" data-vfix-deploy="${escAttr(g.fix_key)}">${escHtml(t('Deploy fix'))}</button>`;
    let detail = '';
    if (fixState.open[g.fix_key]) {
      const hosts = g.hosts.map(h => `<div class="apps-detail-item">
          <span class="apps-name">${escHtml(h.hostname)}</span>
          <span class="chip ${_VFIX_CONF[h.confidence] || 'chip-muted'}">${escHtml(h.confidence === 'file' ? t('file evidence') : h.confidence)}</span>
          <span class="apps-detail-scope">${escHtml(h.evidence_text.join(' · '))}</span>
        </div>`).join('');
      detail = `<div class="vfix-detail">
        <div><div class="vfix-k">${escHtml(t('What'))}</div><div>${escHtml(g.package)}${g.installed_version ? ` <span class="apps-mono">${escHtml(g.installed_version)}</span>` : ''}${g.affected_path ? `<div class="apps-detail-pkg">${escHtml(g.affected_path)}</div>` : ''}</div></div>
        <div><div class="vfix-k">${escHtml(t('Why'))}</div><div>${escHtml(g.title || '')}<div class="vfix-cves">${g.cves.map(c => `<span class="chip chip-muted apps-src">${escHtml(c)}</span>`).join('')}</div></div></div>
        <div><div class="vfix-k">${escHtml(t('Fix'))}</div><div>${escHtml(g.fix.label)}${g.vendor_status ? ` <span class="apps-zero">${escHtml(t('(vendor: {status})', { status: g.vendor_status.replace(/_/g, ' ') }))}</span>` : ''}${g.due_date ? `<div class="apps-zero">${escHtml(t('due {date}', { date: g.due_date }))}</div>` : ''}</div></div>
        <div class="vfix-where"><div class="vfix-k">${escHtml(t('Where'))}</div>${hosts}</div>
      </div>`;
    }
    return `<div class="vfix-row" data-vfix-row="${escAttr(g.fix_key)}">
        <div class="vfix-line"><span class="vfix-title">${_vfixHeadline(g)}</span><span class="vfix-chips">${chips}</span>${deploy}</div>
        ${detail}
      </div>`;
  }).join('') || `<div class="apps-empty-state">${q ? escHtml(t('No open findings match.')) : escHtml(t('No open findings — nothing to fix.'))}</div>`;
}

async function deployFixGroup(fixKey) {
  try {
    const body = await apiJson('/api/v1/vulns/fix-groups/deploy/', { method: 'POST', body: JSON.stringify({ fix_key: fixKey }) });
    openDeployModal(body.definition_id, { hostIds: body.host_ids });
  } catch (e) { showToast(e.message, 'error'); }
}

delegateClick('[data-vfix-mitigate]', (el, ev) => {
  ev.stopPropagation();
  const group = fixState.rows.find(g => g.fix_key === el.dataset.vfixMitigate);
  if (group && typeof suggestMitigationsForFixGroup === 'function') suggestMitigationsForFixGroup(group);
});
delegateClick('[data-vfix-deploy]', (el, ev) => { ev.stopPropagation(); deployFixGroup(el.dataset.vfixDeploy); });
delegateClick('[data-vfix-row]', (el, ev) => {
  if (ev.target.closest('button, a, .vfix-detail')) return;
  const key = el.dataset.vfixRow;
  fixState.open[key] = !fixState.open[key];
  renderFixGroups((/** @type {HTMLInputElement} */ (document.getElementById('vuln-fix-q'))?.value || '').trim());
});
document.addEventListener('DOMContentLoaded', () => {
  const q = document.getElementById('vuln-fix-q');
  let timer = null;
  if (q) q.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(refreshFixGroups, 250); });
});
