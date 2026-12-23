// @ts-check
// The stack editor's Backups tab: the backups of this stack's Docker volumes. Making,
// changing and restoring them is the Backups page's own code (vigil-backups.js).
//
// API: /api/v1/stacks/<id>/backups/ (GET everything about the stack's backups)

/** @type {{seq: number, data: any}} */
const sbak = { seq: 0, data: null };

function sbakReset(editing) {
  sbak.seq++;
  sbak.data = null;
  _stedEl('sted-backups-tab').hidden = !editing;
  _stedEl('sbak-root').innerHTML = '';
}

async function sbakLoad() {
  const seq = ++sbak.seq, root = _stedEl('sbak-root');
  try {
    const data = await apiJson(`/api/v1/stacks/${stackEd.stack.id}/backups/`);
    if (seq !== sbak.seq) return;
    sbak.data = data;
    root.innerHTML = sbakHtml(data);
  } catch (e) {
    if (seq === sbak.seq) root.innerHTML = `<div class="steps-error" role="alert">${escHtml(e.message)}</div>`;
    return;
  }
  // A copy knows its plan, which says what a restore of it may do.
  root.querySelectorAll('[data-file-restore]').forEach((node) => {
    const el = /** @type {HTMLElement} */ (node);
    const row = sbak.data.backups.find((b) => b.id === el.dataset.fileRestore);
    el.onclick = () => restoreBackup(sbak.data.policies.find((p) => p.id === row.policy), row.id, sbakLoad);
  });
  root.querySelectorAll('[data-file-download]').forEach((node) => {
    const el = /** @type {HTMLElement} */ (node);
    el.onclick = () => downloadBackup(el.dataset.fileDownload);
  });
}

/** @returns {string} */
function sbakHtml(d) {
  const flags = [d.can_back_up ? '' : 'allow_volume_backup: true', d.can_restore ? '' : 'allow_volume_restore: true'].filter(Boolean).join(', ');
  return `${flags ? `<p class="page-note">${escHtml(t('This machine does not allow all of it yet. Its agent.yml needs: {flags}. Restart the agent afterwards.', { flags }))}</p>` : ''}
    <div class="view-head"><p>${escHtml(t("Copies of this stack's Docker volumes, encrypted and sent to storage you choose."))}</p>
      <button class="btn btn-accent btn-sm" type="button" data-sbak-new>${escHtml(t('New backup'))}</button></div>
    ${d.policies.map(_sbakPlanHtml).join('') || `<p class="empty-hint">${escHtml(t("The stack's volumes are not backed up yet."))}</p>`}
    ${backupFilesHtml(d.backups, d.restores, d.can_restore)}`;
}

function _sbakPlanHtml(p) {
  const id = escAttr(p.id);
  return `<section class="card facts-card"><div class="view-head"><h3>${escHtml(p.name)} ${backupChip(p.state)}</h3><div class="row-actions">
      <button class="btn btn-outline btn-xs" type="button" data-sbak-run="${id}">${escHtml(t('Back up now'))}</button>
      <button class="btn btn-outline btn-xs" type="button" data-sbak-edit="${id}">${escHtml(t('Edit'))}</button>
      <button class="btn btn-ghost btn-xs" type="button" data-sbak-delete="${id}">${escHtml(t('Delete'))}</button></div></div>
    <dl class="facts"><dt>${escHtml(t('Copies'))}</dt><dd class="wrap-any">${escHtml(planSource(p))}</dd><dt>${escHtml(t('To'))}</dt><dd class="wrap-any">${escHtml(storeName(p))}</dd>
      <dt>${escHtml(t('When'))}</dt><dd>${escHtml(cronText(p.cron))}</dd></dl></section>`;
}

/* ── Wiring ──────────────────────────────────────────────────────────── */
function _sbakPlan(id) { return sbak.data.policies.find((p) => p.id === id); }
delegateClick('[data-tab="sted-pane-backups"]', () => { if (stackEd.stack) sbakLoad(); });
delegateClick('[data-sbak-new]', () => openBackupDialog({ stack: stackEd.stack }, sbakLoad));
delegateClick('[data-sbak-run]', (el) => runBackup(_sbakPlan(el.dataset.sbakRun), sbakLoad));
delegateClick('[data-sbak-edit]', (el) => openBackupDialog({ plan: _sbakPlan(el.dataset.sbakEdit) }, sbakLoad));
delegateClick('[data-sbak-delete]', (el) => deleteBackup(_sbakPlan(el.dataset.sbakDelete), sbakLoad));
