// @ts-check
// vigil-steps.js
// Owns: openSteps(), a dialog that asks one thing at a time and ends with a check, and
//   pageDialog(), which gives the same look to a dialog that is already in the page.
//   Anything with more than a handful of fields uses one of the two.
// Depends on: vigil-utils.js (escHtml, escAttr, mountModal, t).

/** One step. `html` draws it from the values so far. Fields with a `name` are read
 *  into the values when the step is left; `ready` wires up anything else. `check`
 *  answers with what is still missing, or "". `skip` leaves the step out.
 *  @typedef {{name: string, html: (v: any) => string, ready?: (root: HTMLElement, v: any, redraw: () => void) => void,
 *    check?: (v: any) => string, skip?: (v: any) => boolean}} Step */

/** @param {string} id @param {{title: string, steps: Step[], values: any, finish: string,
 *    save: (v: any) => Promise<boolean>}} opts `save` answers whether to close. */
function openSteps(id, { title, steps, values, finish, save }) {
  const m = mountModal(id, { wide: true, variant: 'm-pop' });
  let at = 0;
  const shown = () => steps.filter((s) => !(s.skip && s.skip(values)));

  const read = () => {
    m.modal.querySelectorAll('.steps-body [name]').forEach((node) => {
      const el = /** @type {HTMLInputElement} */ (node);
      if (el.type === 'radio') { if (el.checked) values[el.name] = el.value; }
      else values[el.name] = el.type === 'checkbox' ? el.checked : el.value;
    });
  };
  const complain = (/** @type {string} */ text) => {
    const box = /** @type {HTMLElement} */ (m.modal.querySelector('.steps-error'));
    box.textContent = text;
    box.hidden = !text;
  };
  const go = (/** @type {number} */ to) => {
    read();
    // Back is always free; forward only past steps that are complete.
    for (let i = at; i < to; i++) {
      const wrong = shown()[i].check?.(values);
      if (wrong) {
        at = i;
        draw();
        complain(wrong);
        return;
      }
    }
    at = to;
    draw();
  };

  function draw() {
    const list = shown(), last = at === list.length - 1;
    m.setBody(stepsHtml(title, list.map((s) => s.name), at, list[at].html(values), last ? finish : t('Next')));
    const on = (/** @type {string} */ sel, /** @type {(el: HTMLElement) => void} */ run) =>
      m.modal.querySelectorAll(sel).forEach((el) => {
        /** @type {HTMLElement} */ (el).onclick = () => run(/** @type {HTMLElement} */ (el));
      });
    on('[data-steps-close]', m.close);
    on('[data-steps-go]', (el) => go(Number(el.dataset.stepsGo)));
    on('[data-steps-back]', () => go(at - 1));
    on('[data-steps-next]', async (el) => {
      if (!last) { go(at + 1); return; }
      read();
      const wrong = list[at].check?.(values) || '';
      complain(wrong);
      if (wrong) return;
      /** @type {HTMLButtonElement} */ (el).disabled = true;
      try {
        if (await save(values)) m.close();
      } catch (e) {
        complain(e.message);
      } finally {
        /** @type {HTMLButtonElement} */ (el).disabled = false;
      }
    });
    // What was wrong is being put right, so the message has had its use.
    m.modal.querySelector('.steps-body').addEventListener('input', () => complain(''));
    list[at].ready?.(/** @type {HTMLElement} */ (m.modal.querySelector('.steps-body')), values, () => { read(); draw(); });
  }

  // A click beside it must not throw away what was filled in.
  m.overlay.onclick = null;
  draw();
  m.open();
  return m;
}

/** @returns {string} */
function stepsHtml(title, names, at, body, next) {
  return `<div class="modal-title"><span>${escHtml(title)}</span>
      <button class="modal-close" type="button" data-steps-close aria-label="${escAttr(t('Close'))}">
        <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button></div>
    ${names.length < 2 ? '' : `<ol class="steps-path">${stepsPathHtml(names, at)}</ol>`}
    <div class="steps-body">${body}</div>
    <div class="steps-error" role="alert" hidden></div>
    <div class="confirm-actions">
      ${at ? `<button class="btn btn-outline btn-sm" type="button" data-steps-back>${escHtml(t('Back'))}</button>` : ''}
      <button class="btn btn-mint btn-sm" type="button" data-steps-next>${escHtml(next)}</button></div>`;
}

/** @param {string[]} names @param {number} at @returns {string} */
function stepsPathHtml(names, at) {
  return names.map((name, i) => `<li><button type="button" data-steps-go="${i}" ${i === at ? 'aria-current="step"' : ''}>
      <span>${escHtml(t('Step {n}', { n: i + 1 }))}</span>${escHtml(name)}</button></li>`).join('');
}

/* ── A dialog that is already in the page, one part at a time ──────────
   Its parts are marked data-form-step="Name"; a field with data-needed="Name" has to
   be filled in before going on; `missing` answers for anything else, with what is wrong
   or "". Its own button still saves: `finish` finds it. */

/** Which part each paged dialog shows. @type {WeakMap<HTMLElement, {next: () => boolean}>} */
const pagedDialogs = new WeakMap();

/** Call it each time the dialog opens, once its fields are filled.
 *  @param {HTMLElement} modal @param {{finish: string, anytime?: boolean, moved?: (part: HTMLElement) => void,
 *    missing?: (part: HTMLElement) => string}} opts
 *    `anytime`: something that exists already can be saved from every part. `moved` hears which part is shown.
 *  @returns {{reveal: (el: Element) => void}} `reveal` shows the part something is in. */
function pageDialog(modal, { finish, anytime = false, moved, missing = () => '' }) {
  modal.querySelectorAll('[data-page-made]').forEach((el) => el.remove());
  const all = /** @type {HTMLElement[]} */ ([...modal.querySelectorAll('[data-form-step]')]);
  const parts = all.filter((el) => el.dataset.stepOff === undefined);
  const save = /** @type {HTMLButtonElement} */ (modal.querySelector(finish));
  const make = (/** @type {string} */ tag, /** @type {string} */ cls) => {
    const el = document.createElement(tag);
    el.className = cls;
    el.dataset.pageMade = '';
    return el;
  };
  const small = save.classList.contains('btn-sm') ? ' btn-sm' : '';
  const path = make('ol', 'steps-path'), error = make('div', 'steps-error');
  const back = /** @type {HTMLButtonElement} */ (make('button', `btn btn-outline${small}`)), next = /** @type {HTMLButtonElement} */ (make('button', `btn btn-accent${small}`));
  error.setAttribute('role', 'alert');
  back.type = next.type = 'button';
  back.textContent = t('Back');
  next.textContent = t('Next');
  parts[0].before(path);
  parts[parts.length - 1].after(error);
  save.before(back, next);
  modal.classList.add('is-paged');
  let at = 0;
  const show = (/** @type {number} */ to, wrong = '') => {
    at = to;
    const last = at === parts.length - 1;
    all.forEach((el) => { el.hidden = el !== parts[at]; });
    modal.scrollTop = 0;
    path.innerHTML = stepsPathHtml(parts.map((el) => String(el.dataset.formStep)), at);
    back.hidden = !at;
    next.hidden = last;
    save.hidden = !last && !anytime;
    error.textContent = wrong;
    error.hidden = !wrong;
    moved?.(parts[at]);
  };
  const wrongIn = (/** @type {HTMLElement} */ part) => stepMissing(part) || missing(part);
  /** Go to a part, or stop at the first one before it that is not complete. */
  const go = (/** @type {number} */ to) => {
    for (let i = 0; i < to; i++) {
      const wrong = wrongIn(parts[i]);
      if (wrong) { show(i, wrong); return false; }
    }
    show(Math.min(to, parts.length - 1));
    return true;
  };
  path.onclick = (ev) => {
    const el = /** @type {HTMLElement|null} */ (/** @type {HTMLElement} */ (ev.target).closest('[data-steps-go]'));
    if (el) go(Number(el.dataset.stepsGo));
  };
  back.onclick = () => show(at - 1);
  next.onclick = () => go(at + 1);
  if (!pagedDialogs.has(modal)) {
    // Before the dialog's own handler, and also when Enter in a field presses its button.
    modal.addEventListener('click', (ev) => {
      if (!(/** @type {HTMLElement} */ (ev.target).closest(finish)) || pagedDialogs.get(modal)?.next()) return;
      ev.preventDefault();
      ev.stopPropagation();
    }, true);
  }
  pagedDialogs.set(modal, { next: () => {
    if (save.hidden) { go(at + 1); return false; }
    for (let i = 0; i < parts.length; i++) {
      const wrong = wrongIn(parts[i]);
      if (wrong) { show(i, wrong); return false; }
    }
    return true;
  } });
  show(0);
  return { reveal: (el) => {
    const i = parts.findIndex((part) => part.contains(el));
    if (i >= 0) show(i);
  } };
}

/** @param {HTMLElement} part @returns {string} the first thing in it that still has to be filled in, or "" */
function stepMissing(part) {
  const empty = /** @type {HTMLInputElement[]} */ ([...part.querySelectorAll('[data-needed]')])
    .find((el) => !String(el.value ?? '').trim() && (el.parentElement?.closest('[hidden]') || part) === part);
  return empty ? t('Fill in “{field}”.', { field: String(empty.dataset.needed) }) : '';
}

/** A field with its label and one line of help. @returns {string} */
function stepField(label, control, hint) {
  return `<div class="form-group"><label><span class="form-label">${escHtml(label)}</span>${control}</label>
    ${hint ? `<p class="field-help">${escHtml(hint)}</p>` : ''}</div>`;
}

/** The options of a select. @param {any[][]} pairs [value, name] @param {any} now @returns {string} */
function optionsHtml(pairs, now) {
  return pairs.map(([value, name]) => `<option value="${escAttr(value)}"${String(value) === String(now) ? ' selected' : ''}>${escHtml(name)}</option>`).join('');
}

/** Large choices, one of which is picked. @param {string} name @param {string} picked
 *  @param {{value: string, title: string, text: string, off?: boolean}[]} options @returns {string} */
function choiceTiles(name, picked, options) {
  return `<div class="choice-tiles">${options.map((o) => `<label class="choice-tile">
    <input type="radio" name="${escAttr(name)}" value="${escAttr(o.value)}" ${o.value === picked ? 'checked' : ''} ${o.off ? 'disabled' : ''}>
    <b>${escHtml(o.title)}</b><span>${escHtml(o.text)}</span></label>`).join('')}</div>`;
}
