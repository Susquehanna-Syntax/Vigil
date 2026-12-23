// @ts-check
// vigil-table.js
// Owns: tables you can sort by any heading and tick rows of, with the bar at the
//   bottom right that says what can be done with the ticked ones. Also CSV downloads.
// CSS: static/css/vigil/21-steps.css (.sort-by, .pick-bar)
// Depends on: vigil-utils.js (escHtml, escAttr, t, tn).

/** Rows drawn at once. The rest come with "Show more". */
const TABLE_STEP = 200;

/**
 * @typedef {{key: string, label: string, html: (row: any) => string, sort?: (row: any) => string|number}} TableColumn
 * @typedef {{key: string, label: string, kind: string, run: (rows: any[]) => void}} TableAction
 */

/**
 * A table inside *place*. Call `show(rows)` whenever the rows change; a ticked row
 * that is no longer among them is let go, so an action never reaches a hidden row.
 *
 * @param {HTMLElement} place
 * @param {{columns: TableColumn[], rowKey: (row: any) => string, empty: string, sortBy: string,
 *   descending?: boolean, canPick?: (row: any) => boolean, actions?: TableAction[],
 *   picked?: (count: number) => string, card?: (row: any) => string}} options
 *   `card` is the HTML inside a row's card. With it the rows are cards, and only `sortBy` orders them.
 */
function listTable(place, { columns, rowKey, empty, sortBy, descending = false, canPick = () => true, actions = [], picked, card }) {
  const state = { rows: /** @type {any[]} */ ([]), ticked: /** @type {Set<string>} */ (new Set()), sortBy, descending, shown: TABLE_STEP };
  const pickable = () => state.rows.filter(canPick);

  function draw() {
    const rows = sortRows(state.rows, columns.find((c) => c.key === state.sortBy), state.descending);
    const ticks = actions.length > 0;
    const all = ticks && pickable().length > 0 && pickable().every((row) => state.ticked.has(rowKey(row)));
    const drawn = rows.slice(0, state.shown);
    const left = rows.length - state.shown;
    place.innerHTML = `${card ? cardsHtml(drawn, ticks, all) : tableHtml(drawn, ticks, all)}
      ${left > 0 ? `<button class="btn btn-outline btn-sm" type="button" data-table-more>${escHtml(t('Show more ({left} left)', { left }))}</button>` : ''}
      <div class="pick-bar" role="status"></div>`;
    drawBar();
  }

  /** The box that ticks a row, or nothing when it cannot be picked. @param {any} row @returns {string} */
  function tickHtml(row) {
    if (!canPick(row)) return '';
    const key = rowKey(row);
    return `<input type="checkbox" data-tick="${escAttr(key)}" aria-label="${escAttr(t('Select'))}"${state.ticked.has(key) ? ' checked' : ''}>`;
  }

  /** @param {any[]} rows @param {boolean} ticks @param {boolean} all every row is ticked @returns {string} */
  function tableHtml(rows, ticks, all) {
    const head = columns.map((c) => tableHeadHtml(c, state.sortBy, state.descending)).join('');
    const body = rows.map((row) => `<tr>${ticks ? `<td class="tick-cell">${tickHtml(row)}</td>` : ''}${columns.map((c) => `<td>${c.html(row)}</td>`).join('')}</tr>`).join('')
      || `<tr><td class="muted" colspan="${columns.length + 1}">${escHtml(empty)}</td></tr>`;
    return `<div class="table-wrap"><table class="hunt-table table-roomy">
        <thead><tr>${ticks ? `<th class="tick-cell"><input type="checkbox" data-tick-all aria-label="${escAttr(t('Select all'))}"${all ? ' checked' : ''}></th>` : ''}${head}</tr></thead>
        <tbody>${body}</tbody></table></div>`;
  }

  /** The same rows as cards. @param {any[]} rows @param {boolean} ticks @param {boolean} all @returns {string} */
  function cardsHtml(rows, ticks, all) {
    if (!rows.length) return `<div class="empty-state"><div class="empty-state-title">${escHtml(empty)}</div></div>`;
    return `${ticks ? `<div class="tick-line"><label class="setting-check"><input type="checkbox" data-tick-all${all ? ' checked' : ''}> ${escHtml(t('Select all'))}</label></div>` : ''}
      <div class="task-list">${rows.map((row) => `<div class="task-item">${ticks ? tickHtml(row) : ''}${/** @type {(row: any) => string} */ (card)(row)}</div>`).join('')}</div>`;
  }

  function drawBar() {
    const bar = /** @type {HTMLElement|null} */ (place.querySelector('.pick-bar'));
    if (!bar) return;
    const count = state.ticked.size;
    bar.hidden = !count;
    bar.innerHTML = pickBarHtml(picked ? picked(count) : tn('{n} selected', '{n} selected', count), actions);
  }

  place.addEventListener('change', (event) => {
    const box = /** @type {HTMLInputElement} */ (event.target);
    if (box.dataset.tickAll !== undefined) {
      state.ticked = new Set(box.checked ? pickable().map(rowKey) : []);
      draw();
    } else if (box.dataset.tick !== undefined) {
      if (box.checked) state.ticked.add(box.dataset.tick); else state.ticked.delete(box.dataset.tick);
      drawBar();
    }
  });

  place.addEventListener('click', (event) => {
    const button = /** @type {HTMLElement|null} */ (/** @type {HTMLElement} */ (event.target).closest('button'));
    if (!button) return;
    const { sort, tableAct } = button.dataset;
    if (sort) {
      state.descending = state.sortBy === sort && !state.descending;
      state.sortBy = sort;
      draw();
    } else if (button.dataset.tableMore !== undefined) {
      state.shown += TABLE_STEP;
      draw();
    } else if (button.dataset.tickNone !== undefined) {
      state.ticked.clear();
      draw();
    } else if (tableAct) {
      actions.find((a) => a.key === tableAct)?.run(state.rows.filter((row) => state.ticked.has(rowKey(row))));
    }
  });

  return {
    /** @param {any[]} rows */
    show(rows) {
      state.rows = rows;
      const here = new Set(pickable().map(rowKey));
      state.ticked = new Set([...state.ticked].filter((key) => here.has(key)));
      draw();
    },
    clear() {
      state.ticked.clear();
      draw();
    },
  };
}

/** What the bar for ticked things holds. @param {string} text @param {TableAction[]} actions @returns {string} */
function pickBarHtml(text, actions) {
  return `<span>${escHtml(text)}</span>
    ${actions.map((a) => `<button class="btn btn-sm ${a.kind}" type="button" data-table-act="${escAttr(a.key)}">${escHtml(a.label)}</button>`).join('')}
    <button class="btn btn-sm btn-ghost" type="button" data-tick-none>${escHtml(t('Clear'))}</button>`;
}

/** Rows as CSV. A value that a spreadsheet would run as a formula gets a ' in front:
 *  some of them come from machines. @param {any[][]} rows @returns {string} */
function csvText(rows) {
  const cell = (/** @type {any} */ value) => {
    const text = String(value ?? '');
    return `"${(/^[=+\-@\t\r]/.test(text) ? `'${text}` : text).replace(/"/g, '""')}"`;
  };
  return rows.map((row) => row.map(cell).join(',')).join('\r\n');
}

/** @param {string} name of the file, without .csv @param {any[][]} rows the first one names the columns */
function downloadCsv(name, rows) {
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([csvText(rows)], { type: 'text/csv' }));
  link.download = `${name}.csv`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(link.href);
}

/** A small coloured label. @param {string} text @param {string} [kind] ok, warn, bad or none @returns {string} */
function stateChip(text, kind = '') { return `<span class="state-chip ${kind}">${escHtml(text)}</span>`; }

/** *rows* in the order of one column. Text sorts the way people read it: web-2 before web-10.
 *  @param {any[]} rows @param {TableColumn|undefined} column @param {boolean} descending @returns {any[]} */
function sortRows(rows, column, descending) {
  const value = column?.sort;
  if (!value) return [...rows];
  const order = [...rows].sort((a, b) => {
    const [x, y] = [value(a), value(b)];
    return typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true });
  });
  return descending ? order.reverse() : order;
}

/** @param {TableColumn} column @param {string} sortBy @param {boolean} descending @returns {string} */
function tableHeadHtml(column, sortBy, descending) {
  if (!column.sort) return `<th>${escHtml(column.label)}</th>`;
  const on = column.key === sortBy;
  return `<th${on ? ` aria-sort="${descending ? 'descending' : 'ascending'}"` : ''}><button class="sort-by" type="button" data-sort="${escAttr(column.key)}">${escHtml(column.label)}</button></th>`;
}
