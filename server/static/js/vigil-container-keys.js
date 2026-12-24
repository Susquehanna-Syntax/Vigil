// @ts-check
// vigil-container-keys.js
// Owns: the keyboard shortcuts of the Containers page.
//   The current row is the one that holds the focus, so Tab, a screen reader and
//   these keys always agree on it.
// HTML: templates/pages/_containers.html
// Depends on: vigil-containers.js (ctrState, CTR_OPS, _ctrCanAct, _ctrDo), vigil-utils.js
//   (confirmModal), vigil-local-admin.js (smallDialog)

/** What each key does, and the line about it under "?". */
/** @type {{[key: string]: {says: () => string, run?: () => void}}} */
const CTR_KEYS = {
  j: { says: () => t('Next container'), run: () => _ctrMoveRow(1) },
  k: { says: () => t('Previous container'), run: () => _ctrMoveRow(-1) },
  // No `run`: the name in focus is a button, so the browser opens it.
  Enter: { says: () => t('Open the container (on a live host)') },
  x: { says: () => t('Tick or untick it'), run: () => _ctrClickInRow('.ctr-pick') },
  l: { says: () => t('Read its log'), run: () => _ctrClickInRow('[data-ctr-logs]') },
  r: { says: () => t('Restart it, after a question'), run: () => _ctrRestartRow() },
  // No `run`: vigil-containers.js has it, since every tab there has the filter.
  '/': { says: () => t('Go to the filter') },
  '?': { says: () => t('Show this list'), run: () => showContainerKeys() },
};

/** Whether a key pressed now is meant for the list of containers. */
function _ctrKeysApply(ev) {
  if (ev.ctrlKey || ev.altKey || ev.metaKey) return false;
  const at = /** @type {HTMLElement} */ (ev.target);
  if (at && (at.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(at.tagName)) && !at.classList.contains('ctr-pick')) return false;
  if (document.querySelector('.modal-overlay.open')) return false;
  const page = document.getElementById('page-containers');
  return !!page && page.classList.contains('active') && !page.classList.contains('is-viewing')
    && ctrState.tab === 'containers' && !!containersHostId;
}

/** @returns {HTMLElement|null} */
function _ctrRowInFocus() {
  const at = document.activeElement;
  return at ? /** @type {HTMLElement|null} */ (at.closest('.ctr-row')) : null;
}

/** Focus the row *by* places away; the first one when none has the focus. */
function _ctrMoveRow(by) {
  const rows = /** @type {HTMLElement[]} */ ([...document.querySelectorAll('.ctr-row')]);
  const next = rows[Math.max(0, Math.min(rows.length - 1, rows.indexOf(_ctrRowInFocus()) + by))];
  if (!next) return;
  // The name is a button only on a live host; elsewhere it is the row's first one.
  const button = /** @type {HTMLElement|null} */ (next.querySelector('.ctr-open') || next.querySelector('button'));
  if (button) button.focus();
}

function _ctrClickInRow(selector) {
  const row = _ctrRowInFocus();
  const button = row && /** @type {HTMLElement|null} */ (row.querySelector(selector));
  if (button) button.click();
}

async function _ctrRestartRow() {
  const row = _ctrRowInFocus();
  if (!row) return;
  const acts = /** @type {HTMLButtonElement[]} */ ([...row.querySelectorAll('[data-ctr-act]')]);
  const button = acts.find((b) => b.dataset.ctrAct === CTR_OPS.restart.task);
  if (!button || button.disabled) return;
  // Elsewhere the button opens a task, whose own dialog asks.
  if (!_ctrCanAct()) { button.click(); return; }
  const name = button.dataset.name;
  if (!await confirmModal(t('It stops and starts again.'),
    { title: t('Restart {name}?', { name }), confirmText: t('Restart') })) return;
  if (_ctrCanAct()) _ctrDo('restart', name);
}

function showContainerKeys() {
  const lines = Object.entries(CTR_KEYS).map(([key, { says }]) =>
    `<div class="ctr-key"><dt><kbd>${escHtml(key)}</kbd></dt><dd>${escHtml(says())}</dd></div>`);
  smallDialog('ctr-keys', t('Keyboard shortcuts'), `<dl class="ctr-keys">${lines.join('')}</dl>`).open();
}

document.addEventListener('keydown', (ev) => {
  const shortcut = Object.hasOwn(CTR_KEYS, ev.key) ? CTR_KEYS[ev.key] : null;
  if (!shortcut || !shortcut.run || !_ctrKeysApply(ev)) return;
  ev.preventDefault();
  shortcut.run();
});
delegateClick('#ctr-keys-btn', showContainerKeys);
