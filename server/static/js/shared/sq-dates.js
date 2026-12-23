/* Shared by the SQSY apps. Change it in the design-language repo, not here. sha256 da8592b6b54910f5765dfbbe6a109c196a94d8b9caab9e91dca2a67fe8776be4 */
// @ts-check
/* A calendar and clock of our own for date and time fields.
 *
 * The field stays the browser's: it can be typed in, and its value, limits and
 * checks work as always. Only what opens from it is ours, for every
 * input[type=date], [type=time] and [type=datetime-local], also ones added later.
 * Needs sq-popup.js. */
(() => {
  const FIELD = 'input[type="date"], input[type="time"], input[type="datetime-local"]';
  const DAY_KEYS = { ArrowLeft: -1, ArrowRight: 1, ArrowUp: -7, ArrowDown: 7 };
  const t = (/** @type {string} */ text) => (/** @type {any} */ (globalThis).t || String)(text);
  const pad = (/** @type {number} */ number) => String(number).padStart(2, '0');
  const isoDay = (/** @type {Date} */ date) => `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
  const lang = () => document.documentElement.lang || undefined;

  /** @type {any} what is open, and the field it belongs to */
  let box = null;
  /** @type {any} */
  let field = null;
  /** @type {Date} the first day of the month on show */
  let month = new Date();
  let day = ''; // the chosen day, 2026-12-23
  let time = ''; // the chosen time, 14:30

  const hasDay = () => field.type !== 'time';
  const hasTime = () => field.type !== 'date';

  /** The first day of a week here: 0 for Sunday, 1 for Monday. */
  function weekStart() {
    try {
      const locale = /** @type {any} */ (new Intl.Locale(navigator.language));
      return (locale.getWeekInfo ? locale.getWeekInfo() : locale.weekInfo).firstDay % 7;
    } catch (err) {
      return 1;
    }
  }

  /** @param {string} tag @param {string=} className @param {string|number=} text @returns {any} */
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = String(text);
    if (tag === 'button') /** @type {HTMLButtonElement} */ (node).type = 'button';
    return node;
  }

  /** Whether the field takes *iso*, a day, going by its min and max. @param {string} iso */
  function allowed(iso) {
    const from = field.min.slice(0, 10);
    const to = field.max.slice(0, 10);
    return (!from || iso >= from) && (!to || iso <= to);
  }

  function write() {
    let value = day;
    if (field.type === 'time') value = time;
    else if (hasTime()) value = day && `${day}T${time || '09:00'}`;
    if (field.value === value) return;
    field.value = value;
    SqPopup.changed(field);
  }

  function calendar() {
    const part = el('div', 'sq-calendar');
    const head = el('div', 'sq-month');
    const back = el('button', 'sq-step', '‹');
    const next = el('button', 'sq-step', '›');
    back.setAttribute('aria-label', t('Previous month'));
    next.setAttribute('aria-label', t('Next month'));
    back.dataset.month = '-1';
    next.dataset.month = '1';
    const name = el('b', '', month.toLocaleDateString(lang(), { month: 'long', year: 'numeric' }));
    name.setAttribute('aria-live', 'polite');
    head.append(back, name, next);

    const grid = el('div', 'sq-days');
    const first = weekStart();
    const lead = (month.getDay() - first + 7) % 7;
    for (let i = 0; i < 7; i += 1) {
      // 1 January 2023 was a Sunday.
      grid.append(el('span', 'sq-weekday', new Date(2023, 0, 1 + first + i).toLocaleDateString(lang(), { weekday: 'short' })));
    }
    const today = isoDay(new Date());
    for (let i = 0; i < 42; i += 1) {
      const date = new Date(month.getFullYear(), month.getMonth(), 1 - lead + i);
      if (i >= 35 && i % 7 === 0 && date.getMonth() !== month.getMonth()) break;
      const iso = isoDay(date);
      const button = el('button', 'sq-day', date.getDate());
      button.dataset.day = iso;
      button.setAttribute('aria-label', date.toLocaleDateString(lang(), { dateStyle: 'full' }));
      button.classList.toggle('is-other', date.getMonth() !== month.getMonth());
      button.classList.toggle('is-today', iso === today);
      if (iso === day) button.setAttribute('aria-pressed', 'true');
      button.disabled = !allowed(iso);
      button.tabIndex = -1;
      grid.append(button);
    }
    part.append(head, grid);
    return part;
  }

  function clock() {
    const part = el('div', 'sq-clock');
    part.setAttribute('role', 'listbox');
    part.setAttribute('aria-label', t('Time'));
    const times = [];
    for (let minutes = 0; minutes < 24 * 60; minutes += 30) times.push(`${pad(Math.floor(minutes / 60))}:${pad(minutes % 60)}`);
    // One that was typed, 09:10, has its place in the list as well.
    if (time && !times.includes(time)) times.push(time);
    times.sort().forEach((value) => {
      const [hours, minutes] = value.split(':').map(Number);
      const words = new Date(2023, 0, 1, hours, minutes).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
      const button = el('button', 'sq-time', words);
      button.dataset.time = value;
      button.setAttribute('role', 'option');
      button.setAttribute('aria-selected', String(value === time));
      button.tabIndex = -1;
      part.append(button);
    });
    return part;
  }

  function foot() {
    const part = el('div', 'sq-foot');
    if (!field.required) {
      const clear = el('button', 'btn btn-ghost btn-sm', t('Clear'));
      clear.dataset.clear = '';
      part.append(clear);
    }
    if (hasDay() && allowed(isoDay(new Date()))) {
      const today = el('button', 'btn btn-outline btn-sm', t('Today'));
      today.dataset.day = isoDay(new Date());
      part.append(today);
    }
    if (hasDay() && hasTime()) {
      const done = el('button', 'btn btn-mint btn-sm', t('Done'));
      done.dataset.done = '';
      part.append(done);
    }
    return part;
  }

  /** Draw it, and give the keyboard the day or time it starts from. @param {string=} focusDay */
  function draw(focusDay) {
    const before = box.querySelector('.sq-clock');
    const scrolled = before ? before.scrollTop : null;
    const parts = el('div', 'sq-parts');
    if (hasDay()) parts.append(calendar());
    if (hasTime()) parts.append(clock());
    const end = foot();
    box.replaceChildren(parts, ...(end.children.length ? [end] : []));
    const list = box.querySelector('.sq-clock');
    if (list) {
      const start = list.querySelector('[aria-selected="true"]') || list.querySelector('[data-time="09:00"]');
      start.tabIndex = 0;
      list.scrollTop = scrolled ?? start.offsetTop - list.clientHeight / 2;
    }
    if (hasDay()) {
      const start = box.querySelector(`.sq-day[data-day="${focusDay || day || isoDay(new Date())}"]`)
        || box.querySelector('.sq-day:not(.is-other)');
      start.tabIndex = 0;
      if (focusDay) start.focus();
    }
  }

  /** @param {any} input @param {boolean} keyboard */
  function open(input, keyboard) {
    field = input;
    day = input.type === 'time' ? '' : input.value.slice(0, 10);
    time = input.type === 'date' ? '' : input.value.slice(-5);
    const start = day ? new Date(`${day}T00:00`) : new Date();
    month = new Date(start.getFullYear(), start.getMonth(), 1);
    box = SqPopup.open(input, { label: hasDay() ? t('Choose a date') : t('Choose a time'), className: 'sq-dates', key });
    box.addEventListener('click', (/** @type {any} */ event) => {
      const button = event.target.closest('button');
      if (button) choose(button);
    });
    draw();
    SqPopup.place();
    if (keyboard) box.querySelector('[tabindex="0"]').focus();
  }

  /** @param {HTMLElement} button */
  function choose(button) {
    const data = button.dataset;
    if (data.month) {
      month = new Date(month.getFullYear(), month.getMonth() + Number(data.month), 1);
      draw();
      box.querySelector(`[data-month="${data.month}"]`).focus();
      return;
    }
    if ('clear' in data) {
      day = '';
      time = '';
    }
    if (data.day) {
      day = data.day;
      month = new Date(`${day.slice(0, 7)}-01T00:00`);
      if (hasTime() && !time) time = '09:00';
    }
    if (data.time) {
      time = data.time;
      if (hasDay() && !day) day = isoDay(new Date());
    }
    // With a day and a time there may be more to choose.
    const more = hasDay() && hasTime() && !('done' in data) && !('clear' in data);
    write();
    if (!SqPopup.isOpen(field)) return;
    if (more) draw(data.day);
    else SqPopup.close(true);
  }

  /** @param {any} event */
  function key(event) {
    const at = event.target;
    if (at.dataset.time && (event.key === 'ArrowUp' || event.key === 'ArrowDown')) {
      event.preventDefault();
      const next = event.key === 'ArrowUp' ? at.previousElementSibling : at.nextElementSibling;
      if (next) next.focus();
      return;
    }
    const step = DAY_KEYS[event.key];
    if (!at.classList.contains('sq-day') || !(step || event.key === 'PageUp' || event.key === 'PageDown')) return;
    event.preventDefault();
    const to = new Date(`${at.dataset.day}T00:00`);
    if (step) to.setDate(to.getDate() + step);
    else to.setMonth(to.getMonth() + (event.key === 'PageUp' ? -1 : 1));
    if (!allowed(isoDay(to))) return;
    month = new Date(to.getFullYear(), to.getMonth(), 1);
    draw(isoDay(to));
  }

  /** The date field an event is for, if it can be changed. @param {any} event */
  function fieldOf(event) {
    const input = event.target.closest ? event.target.closest(FIELD) : null;
    return input && !input.disabled && !input.readOnly ? input : null;
  }

  // The browser's own calendar opens from a click, a space or alt+down: ours does instead.
  document.addEventListener('click', (event) => {
    const input = fieldOf(event);
    if (!input) return;
    event.preventDefault();
    if (!SqPopup.isOpen(input)) open(input, false);
  });
  document.addEventListener('keydown', (event) => {
    const input = fieldOf(event);
    if (!input) return;
    if (event.key === ' ' || event.key === 'F4' || (event.altKey && event.key === 'ArrowDown')) {
      event.preventDefault();
      open(input, true);
    } else if (SqPopup.isOpen(input)) {
      SqPopup.close(); // typing instead
    }
  });
})();
