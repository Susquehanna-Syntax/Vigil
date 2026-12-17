// @ts-check
// vigil-stepper.js
// Owns: the row of numbered steps (.uw-step-btn) and the panels beside it
//   (.uw-step-panel), as the upgrade wizard and the wizard runner show them.
// HTML: any element that holds them; .uw-* in css/vigil/09-settings-pages.css.
// Depends on: nothing.

/** Show one step: its button and panel gain .active, the others lose it.
 *  @param {any} root @param {number} index @returns {void} */
function stepperShow(root, index) {
  root.querySelectorAll('.uw-step-btn').forEach((/** @type {any} */ b, /** @type {number} */ i) => {
    b.classList.toggle('active', i === index);
    b.setAttribute('aria-selected', String(i === index));
  });
  root.querySelectorAll('.uw-step-panel').forEach((/** @type {any} */ p, /** @type {number} */ i) =>
    p.classList.toggle('active', i === index));
}

/** Next or previous from the step shown, stopping at both ends.
 *  @param {any} root @param {number} delta @returns {void} */
function stepperMove(root, delta) {
  const btns = [...root.querySelectorAll('.uw-step-btn')];
  const at = btns.findIndex((/** @type {any} */ b) => b.classList.contains('active'));
  if (at < 0) return;
  stepperShow(root, Math.min(btns.length - 1, Math.max(0, at + delta)));
}
