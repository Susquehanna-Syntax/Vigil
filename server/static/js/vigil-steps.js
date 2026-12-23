// @ts-check
// vigil-steps.js
// Owns: openSteps(), a dialog that asks one thing at a time and ends with a check.
//   Anything with more than a handful of fields uses it.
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
    ${names.length < 2 ? '' : `<ol class="steps-path">${names.map((name, i) => `<li><button type="button" data-steps-go="${i}" ${i === at ? 'aria-current="step"' : ''}>
      <span>${escHtml(t('Step {n}', { n: i + 1 }))}</span>${escHtml(name)}</button></li>`).join('')}</ol>`}
    <div class="steps-body">${body}</div>
    <div class="steps-error" role="alert" hidden></div>
    <div class="confirm-actions">
      ${at ? `<button class="btn btn-outline btn-sm" type="button" data-steps-back>${escHtml(t('Back'))}</button>` : ''}
      <button class="btn btn-mint btn-sm" type="button" data-steps-next>${escHtml(next)}</button></div>`;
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
