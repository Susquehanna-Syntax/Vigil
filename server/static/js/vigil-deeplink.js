// @ts-check
// vigil-deeplink.js
// Opens '#open/<type>/<id>' — the link shape Vigil mints for itself, and the
// one a Jackil helpdesk ticket hands to an agent clicking "Open in Vigil".
// Nothing here decides what is visible: each opener calls exactly what the
// page's own UI calls, so a link to a row you cannot see fails the way
// clicking through the page would fail, with that page's own error.
// HTML: none — it runs over whatever the SPA already has mounted.
// Depends on: vigil-utils.js (showToast), and the page modules' globals
// (navigateTo, openHostPage, openDefinitionEditor, _startEdit,
// openTaskDetail, loadAutomations, _openAutoEditor), each guarded with a
// typeof test because script order in base.html is not a contract.

const DEEP_LINK = /^#open\/(host|device|task|playbook|run|automation|page)\/([0-9A-Za-z-]{1,64})$/;

/** Parses '#open/<type>/<id>'; returns {type, id} or null. */
/** @param {string} hash @returns {{type: string, id: string}|null} */
function parseDeepLink(hash) {
  const match = DEEP_LINK.exec(hash || '');
  return match ? { type: match[1], id: match[2] } : null;
}

/** @param {string} type @param {string} id @returns {Promise<void>} */
async function openVigilItem(type, id) {
  switch (type) {
    case 'page':
      // Such as '#open/page/compliance', where /compliance/ now leads.
      if (typeof navigateTo === 'function' && document.getElementById('page-' + id)) navigateTo(id);
      break;
    case 'host':
      if (typeof openHostPage === 'function') await openHostPage(id);
      break;
    case 'device': {
      // The Inventory page's device modal holds a whole row, and finds the
      // one it needs in the fetched list — so load the devices first.
      if (typeof navigateTo === 'function') navigateTo('inventory');
      if (typeof openDeviceModal !== 'function') break;
      if (typeof loadDevices === 'function') await loadDevices();
      openDeviceModal(id);
      break;
    }
    case 'task':
      if (typeof openDefinitionEditor === 'function') openDefinitionEditor(id);
      break;
    case 'playbook':
      if (typeof navigateTo === 'function') navigateTo('playbooks');
      if (typeof _startEdit === 'function') _startEdit(id);
      break;
    case 'run':
      if (typeof navigateTo === 'function') navigateTo('tasks');
      if (typeof openTaskDetail === 'function') openTaskDetail(id);
      break;
    case 'automation': {
      // An automation has no page of its own: the editor is opened from the
      // row in the Playbooks pane's Automation sub-tab, and the editor needs
      // the whole row rather than an id. So: reveal the tab, load the list,
      // find the one named in the link.
      if (typeof navigateTo === 'function') navigateTo('playbooks');
      const tab = /** @type {HTMLElement} */ (document.querySelector('#page-playbooks .sub-tab[data-subtab="auto-panel"]'));
      if (tab) tab.click();
      if (typeof loadAutomations !== 'function') break;
      const automations = /** @type {any[]} */ ((await loadAutomations()) || []);
      const found = automations.find((a) => String(a.id) === String(id));
      if (!found) { showToast(t('That automation is not available'), 'error'); break; }
      if (typeof _openAutoEditor === 'function') _openAutoEditor(found);
      break;
    }
    default:
      break;
  }
}

/** Opens what the hash names and then drops the hash, so a reload does not
    reopen the same thing over whatever the user navigated to next. */
/** @returns {Promise<void>} */
async function _runDeepLink() {
  const link = parseDeepLink(location.hash);
  if (!link) return;
  history.replaceState(null, '', location.pathname + location.search);
  await openVigilItem(link.type, link.id);
}

document.addEventListener('DOMContentLoaded', _runDeepLink);
window.addEventListener('hashchange', _runDeepLink);
