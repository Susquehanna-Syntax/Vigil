// @ts-check
// vigil-cards.js
// Owns: what the things in a list share. thingCard() draws one as a card whose name
//   opens it, moreActions() puts its other actions under three dots, and
//   openMoreMenu() is the one menu they open (containers use it too).
// Depends on: vigil-utils.js (escHtml, escAttr, delegateClick, t).

/** One action. `attrs` is what the page's click handlers look for; `menu` puts it
 *  under the three dots.
 *  @typedef {{attrs: string, label: string, kind?: string, menu?: boolean, danger?: boolean}} CardAction */

/** @param {string} name of the thing, for screen readers @param {CardAction[]} actions @returns {string} */
function moreActions(name, actions) {
  const button = (/** @type {CardAction} */ a) => `<button class="btn btn-xs ${a.kind || 'btn-outline'}" type="button" ${a.attrs}${a.danger ? ' data-danger' : ''}${a.menu ? ' hidden' : ''}>${escHtml(a.label)}</button>`;
  return `<div class="card-actions">${actions.map(button).join('')}${actions.some((a) => a.menu) ? `<button class="btn btn-xs btn-outline" type="button" data-more-dots
    aria-haspopup="menu" aria-expanded="false" aria-label="${escAttr(t('More actions for {name}', { name }))}">⋯</button>` : ''}</div>`;
}

/** A card. `chips`, `text` and `body` are HTML; `open` is the attribute that opens the thing.
 *  @param {{name: string, open: string, chips?: string, text?: string, body?: string, actions: CardAction[]}} card @returns {string} */
function thingCard({ name, open, chips = '', text = '', body = '', actions }) {
  return `<div class="bl-card">
    <div class="bl-card-head"><div class="bl-card-about"><button class="name-link bl-name" type="button" ${open}>${escHtml(name)}</button> ${chips}
      ${text ? `<div class="muted-note bl-desc-line">${text}</div>` : ''}</div>${moreActions(name, actions)}</div>
    ${body}</div>`;
}

/* ── The menu under the three dots ─────────────────────────────────────
   It holds copies of the hidden buttons beside the dots, so the page's own click
   handlers act on them. It hangs off <body>: a table cell would cut it off. */
/** @type {{el: HTMLElement, dots: HTMLElement, top: number}|null} */
let moreMenu = null;

function closeMoreMenu() {
  if (!moreMenu) return;
  const { el, dots } = moreMenu;
  moreMenu = null;
  const focused = el.contains(document.activeElement);
  el.remove();
  dots.setAttribute('aria-expanded', 'false');
  if (focused) dots.focus({ preventScroll: true });
}

/** @param {HTMLElement} dots */
function openMoreMenu(dots) {
  closeMoreMenu();
  const el = document.createElement('div');
  el.className = 'more-menu';
  el.setAttribute('role', 'menu');
  for (const child of /** @type {HTMLElement} */ (dots.parentElement).children) {
    const button = /** @type {HTMLElement} */ (child);
    if (!button.hidden || button === dots) continue;
    const item = /** @type {HTMLElement} */ (button.cloneNode(true));
    item.hidden = false;
    item.className = 'more-menu-item';
    item.setAttribute('role', 'menuitem');
    el.appendChild(item);
  }
  document.body.appendChild(el);
  const at = dots.getBoundingClientRect();
  const below = at.bottom + 4 + el.offsetHeight <= window.innerHeight;
  el.style.top = `${below ? at.bottom + 4 : Math.max(4, at.top - 4 - el.offsetHeight)}px`;
  el.style.left = `${Math.max(4, at.right - el.offsetWidth)}px`;
  dots.setAttribute('aria-expanded', 'true');
  moreMenu = { el, dots, top: at.top };
  // Closed before the page's handlers run, so one that moves the focus has the last word.
  el.addEventListener('click', closeMoreMenu);
  el.addEventListener('keydown', _moreMenuKey);
  /** @type {HTMLElement} */ (el.firstElementChild).focus();
}

/** @param {KeyboardEvent} ev */
function _moreMenuKey(ev) {
  if (!moreMenu) return;
  const items = /** @type {HTMLElement[]} */ ([...moreMenu.el.children]);
  const i = items.indexOf(/** @type {HTMLElement} */ (document.activeElement));
  const to = { ArrowDown: i + 1, ArrowUp: i - 1, Home: 0, End: -1 }[ev.key];
  if (to !== undefined) {
    ev.preventDefault();
    items[(to + items.length) % items.length].focus();
  } else if (ev.key === 'Escape' || ev.key === 'Tab') {
    ev.preventDefault();
    ev.stopPropagation();
    closeMoreMenu();
  }
}

delegateClick('[data-more-dots]', (dots) => {
  if (moreMenu && moreMenu.dots === dots) closeMoreMenu();
  else openMoreMenu(dots);
});
document.addEventListener('click', (ev) => {
  if (moreMenu && !(/** @type {HTMLElement} */ (ev.target).closest('[data-more-dots]'))) closeMoreMenu();
});
window.addEventListener('resize', closeMoreMenu);
// The menu does not follow its row, so it goes when the row does.
document.addEventListener('scroll', () => {
  if (moreMenu && Math.abs(moreMenu.dots.getBoundingClientRect().top - moreMenu.top) > 8) closeMoreMenu();
}, true);
