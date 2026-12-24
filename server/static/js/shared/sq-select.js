/* Shared by the SQSY apps. Change it in the design-language repo, not here. sha256 2bad576e4189c38f9b3b035a2c5353cbd6a8a54b29b55350c761cfcacafd0436 */
// @ts-check
/* A list of our own for every <select>, with a search when it is long.
 *
 * The select stays the browser's: forms, scripts and screen readers read and set
 * it as always. Only the list that opens from it is ours. On a touch screen the
 * phone's own list stays, which is made for fingers. Needs sq-popup.js. */
(() => {
  /** From how many choices there is a search. */
  const SEARCH_FROM = 8;
  /** How many are drawn at once. The rest is reached by typing. */
  const SHOWN = 200;
  const t = (/** @type {string} */ text, /** @type {any=} */ values) => {
    const say = /** @type {any} */ (globalThis).t;
    return say ? say(text, values) : text.replace(/\{(\w+)\}/g, (_, name) => values[name]);
  };

  /** @type {any} */
  let box = null;
  /** @type {any} */
  let field = null;
  let typed = '';
  /** @type {any} */
  let typing = null;

  const rows = () => /** @type {HTMLElement[]} */ ([...box.querySelectorAll('.sq-option:not([aria-disabled="true"])')]);

  /** Make *row* the one that Enter picks. @param {HTMLElement|undefined} row */
  function point(row) {
    const old = box.querySelector('.is-at');
    if (old) old.classList.remove('is-at');
    const reader = box.querySelector('input') || box.querySelector('.sq-options');
    if (!row) {
      reader.removeAttribute('aria-activedescendant');
      return;
    }
    row.classList.add('is-at');
    reader.setAttribute('aria-activedescendant', row.id);
    row.scrollIntoView({ block: 'nearest' });
  }

  /** @param {any} option @param {number} index */
  function row(option, index) {
    const node = document.createElement('div');
    node.className = 'sq-option';
    node.id = `sq-option-${index}`;
    node.dataset.index = String(index);
    node.setAttribute('role', 'option');
    node.setAttribute('aria-selected', String(option.selected));
    if (option.disabled) node.setAttribute('aria-disabled', 'true');
    node.textContent = option.textContent.trim() || '—';
    return node;
  }

  /** Draw the choices that have *text* in them. @param {string} text */
  function draw(text) {
    const words = text.trim().toLowerCase();
    const list = box.querySelector('.sq-options');
    /** @type {any} */
    let group = null;
    let count = 0;
    const nodes = [];
    [...field.options].forEach((option, index) => {
      if (option.hidden || !option.textContent.toLowerCase().includes(words)) return;
      count += 1;
      if (count > SHOWN) return;
      const parent = option.parentElement;
      if (parent.tagName === 'OPTGROUP' && parent !== group) {
        const head = document.createElement('div');
        head.className = 'sq-group';
        head.textContent = parent.label;
        nodes.push(head);
      }
      group = parent;
      nodes.push(row(option, index));
    });
    list.replaceChildren(...nodes);
    const note = box.querySelector('.sq-note');
    note.hidden = count > 0 && count <= SHOWN;
    note.textContent = count ? t('{shown} of {all} shown. Type to find the others.', { shown: SHOWN, all: count }) : t('Nothing matches.');
    point(words ? rows()[0] : list.querySelector('[aria-selected="true"]') || rows()[0]);
  }

  /** @param {HTMLElement|null} node */
  function choose(node) {
    if (!node || node.getAttribute('aria-disabled') === 'true') return;
    const select = field;
    const index = Number(node.dataset.index);
    SqPopup.close(true);
    if (select.selectedIndex === index) return;
    select.selectedIndex = index;
    SqPopup.changed(select);
  }

  /** A letter jumps to the next choice that begins with what was typed. @param {string} letter */
  function jump(letter) {
    clearTimeout(typing);
    typing = setTimeout(() => { typed = ''; }, 700);
    typed += letter.toLowerCase();
    point(rows().find((node) => node.textContent.toLowerCase().startsWith(typed)) || box.querySelector('.is-at'));
  }

  /** @param {KeyboardEvent} event */
  function key(event) {
    const all = rows();
    const at = all.findIndex((node) => node.classList.contains('is-at'));
    const to = { ArrowDown: at + 1, ArrowUp: at - 1, PageDown: at + 8, PageUp: at - 8 }[event.key];
    if (to !== undefined) {
      event.preventDefault();
      point(all[Math.max(0, Math.min(all.length - 1, to))]);
    } else if (event.key === 'Enter' || (event.key === ' ' && !box.querySelector('input'))) {
      event.preventDefault();
      choose(all[at] || null);
    } else if (event.key.length === 1 && !box.querySelector('input')) {
      jump(event.key);
    }
  }

  /** @param {any} select */
  function open(select) {
    field = select;
    typed = '';
    const label = select.getAttribute('aria-label') || (select.labels && select.labels[0] ? select.labels[0].textContent.trim() : t('Choose one'));
    box = SqPopup.open(select, { label, className: 'sq-select', key });
    box.style.minWidth = `${select.getBoundingClientRect().width}px`;
    const list = document.createElement('div');
    list.className = 'sq-options';
    list.setAttribute('role', 'listbox');
    list.setAttribute('aria-label', label);
    list.tabIndex = -1;
    const note = document.createElement('div');
    note.className = 'sq-note';
    note.setAttribute('role', 'status');
    box.append(list, note);
    let first = list;
    if (select.options.length >= SEARCH_FROM) {
      const search = document.createElement('input');
      search.type = 'search';
      search.className = 'sq-search';
      search.placeholder = t('Search');
      search.setAttribute('aria-label', t('Search'));
      search.autocomplete = 'off';
      // What is typed here is not a change of the form around it.
      ['input', 'change'].forEach((name) => search.addEventListener(name, (event) => event.stopPropagation()));
      search.addEventListener('input', () => draw(search.value));
      box.prepend(search);
      first = search;
    }
    draw('');
    SqPopup.place();
    first.focus({ preventScroll: true });
    point(box.querySelector('.is-at') || undefined);
    list.addEventListener('click', (event) => choose(/** @type {HTMLElement} */ (event.target).closest('.sq-option')));
    list.addEventListener('mousemove', (event) => {
      const node = /** @type {HTMLElement} */ (event.target).closest('.sq-option:not([aria-disabled="true"])');
      if (node && !node.classList.contains('is-at')) point(/** @type {HTMLElement} */ (node));
    });
  }

  /** The select an event is for, when its list is ours to show. @param {any} event */
  function selectOf(event) {
    const select = event.target.closest ? event.target.closest('select') : null;
    return select && !select.disabled && !select.multiple && select.size < 2 ? select : null;
  }

  document.addEventListener('mousedown', (event) => {
    const select = event.button === 0 && matchMedia('(pointer: fine)').matches ? selectOf(event) : null;
    if (!select) return;
    event.preventDefault();
    if (SqPopup.isOpen(select)) SqPopup.close(true);
    else open(select);
  });
  document.addEventListener('keydown', (event) => {
    const select = selectOf(event);
    if (!select) return;
    const opens = event.key === ' ' || event.key === 'Enter' || event.key === 'F4' || (event.altKey && /^Arrow(Up|Down)$/.test(event.key));
    if (!opens) return;
    event.preventDefault();
    open(select);
  });
})();
