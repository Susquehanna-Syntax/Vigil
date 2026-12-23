/* Shared by the SQSY apps. Change it in the design-language repo, not here. sha256 729311306c63b946badb64649b4b24df7604560881293ccdc65de053a0151f9c */
// @ts-check
/* The box that opens from a field: the calendar of a date, the list of a choice.
 *
 * One is open at a time. It sits beside its field in the page, so a dialog around
 * the field still has it inside, and in the browser's top layer, so nothing cuts
 * it off. It closes on Escape, a click elsewhere, a scroll, or when the field goes. */
const SqPopup = (() => {
  /** @type {HTMLElement|null} */
  let box = null;
  /** @type {any} */
  let field = null;
  /** @type {((event: KeyboardEvent) => void)|null} */
  let onKey = null;

  /** @param {boolean=} back give the field the focus again */
  function close(back) {
    if (!box) return;
    const from = field;
    box.remove();
    box = null;
    field = null;
    onKey = null;
    from.setAttribute('aria-expanded', 'false');
    if (back && from.isConnected) from.focus();
  }

  /** Under the field, or above it where there is more room. */
  function place() {
    const at = field.getBoundingClientRect();
    const size = box.getBoundingClientRect();
    const fits = at.bottom + 6 + size.height <= innerHeight;
    const above = !fits && at.top >= size.height + 6;
    const top = above ? at.top - size.height - 6 : Math.min(at.bottom + 6, innerHeight - size.height - 8);
    box.style.top = `${Math.max(8, top)}px`;
    box.style.left = `${Math.max(8, Math.min(at.left, innerWidth - size.width - 8))}px`;
  }

  /** Open an empty box for *input*. Fill it, then call place().
   * @param {any} input @param {{label: string, className: string, key: (event: KeyboardEvent) => void}} options
   * @returns {HTMLElement} */
  function open(input, { label, className, key }) {
    close();
    field = input;
    onKey = key;
    box = document.createElement('div');
    box.className = `sq-popup ${className}`;
    box.setAttribute('role', 'dialog');
    box.setAttribute('aria-label', label);
    /** @type {any} */ (box).popover = 'manual';
    input.after(box);
    /** @type {any} */ (box).showPopover();
    input.setAttribute('aria-expanded', 'true');
    return box;
  }

  /** Tell the page the field has a new value, as if it was typed. @param {any} input */
  function changed(input) {
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
    // The page may have drawn itself again, without this field.
    if (box && !box.isConnected) close();
  }

  const inside = (/** @type {Event} */ event) => !!box && box.contains(/** @type {Node} */ (event.target));

  // First of all listeners, so Escape closes this and not the dialog around it.
  addEventListener('keydown', (event) => {
    if (!box) return;
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopImmediatePropagation();
      close(true);
    } else if (inside(event) && event.key !== 'Tab') {
      onKey(event);
      event.stopPropagation();
    }
  }, true);
  addEventListener('mousedown', (event) => { if (box && !inside(event) && event.target !== field) close(); }, true);
  addEventListener('focusin', (event) => { if (box && !inside(event) && event.target !== field) close(); });
  addEventListener('scroll', (event) => { if (box && !inside(event)) close(); }, true);
  addEventListener('resize', () => close());

  return { open, place, close, changed, isOpen: (/** @type {any} */ input) => !!box && box.isConnected && field === input };
})();
