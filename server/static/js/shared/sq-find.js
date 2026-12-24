/* Shared by the SQSY apps. Change it in the design-language repo, not here. sha256 aac90d6d0eca6ae50cd9352e85f2320f6375d54b567dfc613b4ace33aed6c084 */
// @ts-check
/* A search that hides rows: <input type="search" data-sq-find="#the-list">.
 * What does not have the text in it is hidden. For lists that are all on the page. */
document.addEventListener('input', (event) => {
  const input = /** @type {HTMLInputElement} */ (event.target);
  if (!input.dataset || !input.dataset.sqFind) return;
  const text = input.value.trim().toLowerCase();
  [...document.querySelector(input.dataset.sqFind).children].forEach((row) => {
    /** @type {HTMLElement} */ (row).hidden = !row.textContent.toLowerCase().includes(text);
  });
});
