// @ts-check
/* Widget dashboards — the grid on the Dashboard page.
 *
 * The layout lives server-side (/api/v1/dashboards/), Gridstack owns the drag
 * and resize, and each widget kind has a renderer in WIDGET_RENDERERS below.
 *
 * Two modes. In *view* mode the grid is static and widgets refresh on a poll.
 * In *edit* mode Gridstack is unlocked, widgets grow a remove control, and the
 * layout is saved when you leave the mode — one PUT for the whole grid rather
 * than one request per nudge, because dragging a widget across a row emits
 * dozens of change events and every one of them is a layout nobody asked to
 * keep.
 */

const DASH = {
  boards: [],        // every dashboard visible to this user
  current: null,     // the one on screen
  catalog: null,     // widget registry from the server
  grid: null,        // the Gridstack instance
  editing: false,
  dirty: false,
  pollTimer: null,
};

//: The card title for a stat tile its operator never named, from the number it
//: counts. Four of them sit on every new dashboard and all four were titled
//: "Stat tile" (issue #80). These are the tile body's own captions — see
//: STAT_LABELS in apps/dashboards/widgets.py, the server-side copy that puts
//: stat_label on the wire for a widget already saved. This is the fallback for
//: one just added, which has never been through the server.
const _STAT_TITLE = {
  hosts: t('Total hosts'), online: t('Online'), offline: t('Offline'),
  alerts_firing: t('Alerts firing'), pending: t('Pending approval'),
};

//: The stat setting's value as the server would clean it: a blank or unknown
//: choice falls back to "hosts", so a tile is never left with no title at all.
function _statTileTitle(kind, settings) {
  if (kind !== 'stat_tile') return '';
  const stat = String((settings || {}).stat || 'hosts');
  return _STAT_TITLE[stat] || _STAT_TITLE.hosts;
}

/* ── Data ──────────────────────────────────────────────────────────────── */

async function _dashLoadAll() {
  const [boards, catalog] = await Promise.all([
    apiJson('/api/v1/dashboards/'),
    DASH.catalog ? Promise.resolve(DASH.catalog)
                 : apiJson('/api/v1/dashboards/catalog/'),
  ]);
  DASH.boards = boards;
  DASH.catalog = catalog;
  // Land on the default, or whatever is first — the server guarantees at
  // least one, so there is no empty state to design around.
  const wanted = DASH.current && boards.find(b => b.id === DASH.current.id);
  DASH.current = wanted || boards.find(b => b.is_default && b.is_mine) || boards[0];
}

/* ── Chrome ────────────────────────────────────────────────────────────── */

function _dashToolbar() {
  const opts = DASH.boards.map(b =>
    `<option value="${escAttr(b.id)}"${b.id === DASH.current.id ? ' selected' : ''}>`
    + `${escHtml(b.name)}${b.is_mine ? '' : ` (${escHtml(b.owner)})`}</option>`).join('');
  const mine = DASH.current.is_mine;
  const board = DASH.current;
  return `
    <div class="dash-toolbar">
      <select class="form-control dash-switch" id="dash-switch" aria-label="${escAttr(t('Dashboard'))}">${opts}</select>
      ${mine ? `
        <button class="btn btn-${DASH.editing ? 'mint' : 'sky'} btn-sm" id="dash-edit">
          ${DASH.editing ? escHtml(t('Done')) : escHtml(t('Edit layout'))}</button>
        ${DASH.editing ? `<button class="btn btn-lav btn-sm" id="dash-add">${escHtml(t('+ Add widget'))}</button>` : ''}
        <span class="dash-toolbar-spacer"></span>
        <button class="btn btn-accent btn-sm" id="dash-new" title="${escAttr(t('New dashboard'))}">${escHtml(t('+ New'))}</button>
        <button class="btn btn-sky btn-sm" id="dash-rename">${escHtml(t('Rename'))}</button>
        <button class="btn btn-${board.is_default ? 'lemon' : 'peach'} btn-sm" id="dash-default"
                ${board.is_default ? `disabled title="${escAttr(t('This is already your landing dashboard'))}"` : ''}>
          ${board.is_default ? escHtml(t('Default')) : escHtml(t('Make default'))}</button>
        <button class="btn btn-${board.shared ? 'lemon' : 'lav'} btn-sm" id="dash-share">
          ${board.shared ? escHtml(t('Stop sharing')) : escHtml(t('Share'))}</button>
        <button class="btn btn-rose btn-sm" id="dash-delete">${escHtml(t('Delete'))}</button>
      ` : `<span class="chip">${escHtml(t('shared by {owner} · read-only', { owner: board.owner }))}</span>`}
    </div>`;
}

// Returns what goes *inside* Gridstack's own .grid-stack-item-content. Emitting
// a second element with that class nested one inside the other, and only the
// outer one is stretched to the cell — so every widget collapsed to the height
// of its content and left dead space below it.

//: The card title a widget is drawn with. An operator-set title wins over the
//: widget's own name: a dashboard may hold three metric charts, and "Metric
//: chart" three times names none of them. A stat tile with no title is named by
//: the number it counts — four starter tiles all saying "Stat tile" name nothing
//: either (issue #80). The title comes from the settings being drawn, so a tile
//: whose metric was just changed is renamed at once; stat_label (the server's
//: copy, from the settings as last saved) is only a fallback.
function _widgetTitle(widget, settings) {
  const chosen = settings || widget.settings || {};
  const spec = (DASH.catalog.widgets || {})[widget.kind] || {};
  return ((chosen.title || '').trim()
    || _statTileTitle(widget.kind, chosen) || String(widget.stat_label || '')
    || spec.label || widget.kind);
}

function _widgetShell(widget) {
  return `
    <div class="dash-widget" data-kind="${escAttr(widget.kind)}">
      <div class="dash-widget-head">
        <span class="dash-widget-title">${escHtml(_widgetTitle(widget))}</span>
        <span class="dash-widget-actions">
          <button class="btn btn-lav btn-xs dash-w-settings" data-id="${escAttr(widget.id)}"
                  title="${escAttr(t('Widget settings'))}">${escHtml(t('Settings'))}</button>
          <button class="btn btn-rose btn-xs dash-w-remove" data-id="${escAttr(widget.id)}"
                  title="${escAttr(t('Remove widget'))}">${REMOVE_GLYPH}</button>
        </span>
      </div>
      <div class="dash-widget-body" data-widget-body="${escAttr(widget.id)}">
        ${loadingHtml()}
      </div>
    </div>`;
}

/* ── Shared grid (Dashboard and Reports) ───────────────────────────────── */

// The grid both pages use: 90px rows, 8px gaps, and gravity off. With
// float:false Gridstack pulls every widget up to fill the space above it, so a
// gap cannot be made and cannot be saved: drop a card at row 6 with empty rows
// above and it is back at row 0 before the change event fires. What was saved
// was never what was placed. A grid is a layout someone arranged, and
// whitespace is part of arranging it.
function gridBaseOptions() {
  return { cellHeight: 90, margin: 8, animate: true, float: true };
}

// Gridstack's default renderCB assigns widget content with textContent, so a
// markup string arrives on screen as literal angle brackets. Ours is built with
// every interpolated value already through escHtml/escAttr (see _widgetShell),
// so innerHTML is the correct assignment. Set here rather than at each call
// site, so whichever page draws a grid first gets it.
function gridMake(el, options) {
  GridStack.renderCB = (node, w) => { node.innerHTML = w.content || ''; };
  return GridStack.init({ ...gridBaseOptions(), ...options }, el);
}

// Each item's geometry from the live nodes (never save(): see _dashCollectLayout).
function gridLayoutOf(grid) {
  return grid.getGridItems().map(el => el.gridstackNode).filter(Boolean)
    .map(n => ({ id: String(n.id), x: n.x, y: n.y, w: n.w, h: n.h }));
}

/* ── Render ────────────────────────────────────────────────────────────── */

function _dashRender() {
  const page = document.getElementById('page-dashboard');
  if (!page) return;
  const host = document.getElementById('dash-root');
  if (!host) return;

  host.innerHTML = _dashToolbar()
    + '<div class="grid-stack" id="dash-grid"></div>';

  // Gridstack rewrites the container, so it is rebuilt rather than reused.
  // gridMake carries the shared base (cellHeight, margin, animate, float) and
  // the renderCB override both pages need.
  DASH.grid = gridMake(document.getElementById('dash-grid'), {
    column: DASH.catalog.grid_columns || 12,
    disableDrag: !DASH.editing || !DASH.current.is_mine,
    disableResize: !DASH.editing || !DASH.current.is_mine,
  });

  for (const w of DASH.current.widgets) {
    DASH.grid.addWidget({
      x: w.x, y: w.y, w: w.w, h: w.h,
      minW: (DASH.catalog.widgets[w.kind] || {}).min_w || 1,
      minH: (DASH.catalog.widgets[w.kind] || {}).min_h || 1,
      id: w.id,
      content: _widgetShell(w),
    });
  }

  DASH.grid.on('change', () => { DASH.dirty = true; });
  _dashBindChrome(host);
  _dashPaintAll();
}

function _dashBindChrome(host) {
  host.classList.toggle('dash-editing', DASH.editing);

  const sw = /** @type {HTMLSelectElement} */ (document.getElementById('dash-switch'));
  if (sw) sw.onchange = async () => {
    if (DASH.editing) await _dashSaveLayout();
    DASH.editing = false;
    DASH.current = DASH.boards.find(b => b.id === sw.value) || DASH.current;
    _dashRender();
  };

  const edit = document.getElementById('dash-edit');
  if (edit) edit.onclick = async () => {
    if (DASH.editing) {
      await _dashSaveLayout();
      DASH.editing = false;
    } else {
      DASH.editing = true;
    }
    _dashRender();
  };

  const add = document.getElementById('dash-add');
  if (add) add.onclick = () => openWidgetCatalog();

  const on = (id, fn) => {
    const el = document.getElementById(id);
    if (el) el.onclick = fn;
  };

  on('dash-new', async () => {
    const name = await promptModal(t('Name the new dashboard'), { placeholder: t('NOC wall') });
    if (!name) return;
    try {
      const board = await apiJson('/api/v1/dashboards/', {
        method: 'POST', body: JSON.stringify({ name }) });
      DASH.boards.push(board);
      DASH.current = board;
      DASH.editing = false;
      _dashRender();
      showToast(t('Created {name}', { name: board.name }), 'success');
    } catch (e) { showToast(e.message || t('Could not create it'), 'error'); }
  });

  on('dash-rename', async () => {
    const name = await promptModal(t('Rename this dashboard'), { value: DASH.current.name });
    if (!name || name === DASH.current.name) return;
    await _dashPatch({ name }, t('Renamed to {name}', { name }));
  });

  on('dash-default', () =>
    _dashPatch({ is_default: true }, t('This is now the dashboard you land on')));

  on('dash-share', async () => {
    const turningOn = !DASH.current.shared;
    if (turningOn && !(await confirmModal(
      t('Share this dashboard with everyone on this Vigil? They will be able to see it but not change it.'),
      { confirmText: t('Share') }))) return;
    try {
      DASH.current = await apiJson(`/api/v1/dashboards/${DASH.current.id}/share/`, {
        method: 'POST', body: JSON.stringify({ shared: turningOn }) });
      _dashReplaceCurrent();
      _dashRender();
      showToast(turningOn ? t('Shared') : t('No longer shared'), 'success');
    } catch (e) {
      // A 402 here is the Business gate, and its body explains itself.
      showToast(e.message || t('Sharing needs SQSY Business'), 'error');
    }
  });

  on('dash-delete', async () => {
    if (DASH.boards.filter(b => b.is_mine).length < 2) {
      showToast(t('This is your only dashboard — make another first'), 'error');
      return;
    }
    if (!(await confirmModal(
      t('Delete "{name}"? Its widgets and layout go with it.', { name: DASH.current.name }),
      { confirmText: t('Delete'), danger: true }))) return;
    const gone = DASH.current.id;
    try {
      await apiJson(`/api/v1/dashboards/${gone}/`, { method: 'DELETE' });
    } catch (e) { showToast(e.message || t('Could not delete it'), 'error'); return; }
    DASH.boards = DASH.boards.filter(b => b.id !== gone);
    DASH.current = DASH.boards.find(b => b.is_default && b.is_mine) || DASH.boards[0];
    DASH.editing = false;
    _dashRender();
    showToast(t('Dashboard deleted'), 'success');
  });

  host.querySelectorAll('.dash-w-remove').forEach(btn => btn.onclick = () => {
    const el = btn.closest('.grid-stack-item');
    if (el) { DASH.grid.removeWidget(el); DASH.dirty = true; }
  });
  host.querySelectorAll('.dash-w-settings').forEach(btn => btn.onclick = () => {
    openWidgetSettings(btn.dataset.id);
  });
}

function _dashReplaceCurrent() {
  const i = DASH.boards.findIndex(b => b.id === DASH.current.id);
  if (i >= 0) DASH.boards[i] = DASH.current;
}

async function _dashPatch(body, okMessage) {
  try {
    DASH.current = await apiJson(`/api/v1/dashboards/${DASH.current.id}/`, {
      method: 'PATCH', body: JSON.stringify(body) });
  } catch (e) {
    showToast(e.message || t('Could not save that'), 'error');
    return;
  }
  // is_default is exclusive per owner, so the others in the list are stale.
  if ('is_default' in body) {
    DASH.boards.forEach(b => { if (b.is_mine) b.is_default = false; });
  }
  _dashReplaceCurrent();
  _dashRender();
  showToast(okMessage, 'success');
}

/* ── Persistence ───────────────────────────────────────────────────────── */

function _dashCollectLayout() {
  // Read geometry back off Gridstack rather than trusting our own copy: the
  // library reflows neighbours when one widget moves, and those neighbours
  // never fired an event of their own.
  //
  // Off the live nodes, not off save(). Gridstack's save() runs every node
  // through removeInternalForSave (gridstack-all.js, v12.4.0), which ends
  //   1!==e.w && e.w!==e.minW || delete e.w
  // — it deletes w when the width is 1 OR equal to the node's minW, and h on
  // the same rule. _dashRender passes the catalogue's minW/minH into every
  // addWidget, so every widget sitting at its minimum comes back from save()
  // carrying no size at all. Filling that hole from DASH.current.widgets —
  // the geometry the *server* last sent — meant a resize down to the minimum
  // was thrown away and replaced by the size the widget had before it, and
  // with float:true the restored, larger widget then collided on the next
  // load and shoved its neighbours down. One discarded resize scrambled the
  // board. el.gridstackNode is the node Gridstack is actually laying out, and
  // its x/y/w/h are always complete.
  const byId = new Map(DASH.current.widgets.map(w => [String(w.id), w]));
  return DASH.grid.getGridItems().map((el) => {
    // An item Gridstack has already detached carries no node. Skipping it
    // beats throwing: the alternative is one stray element failing the whole
    // save, which is the scrambled-layout-without-a-message case again.
    const node = el.gridstackNode;
    if (!node) return {};
    const original = byId.get(String(node.id)) || {};
    return {
      // The widget's own id, so a save moves widgets instead of destroying and
      // recreating them. Without it layout_update deleted every row and minted
      // fresh UUIDs, so anything keyed by widget id was invalidated on every
      // save — and _dashCollectLayout recovers kind and settings by looking up
      // exactly that id, so a miss dropped the widget from the payload
      // entirely: a save that deleted a widget rather than moving it.
      id: original.id,
      // Gridstack knows nothing about either, so they keep coming from our
      // own copy of the widget.
      kind: original.kind,
      settings: original.settings || {},
      x: node.x, y: node.y, w: node.w, h: node.h,
    };
  }).filter(w => w.kind);
}

async function _dashSaveLayout() {
  if (!DASH.dirty || !DASH.current.is_mine) return;
  const widgets = _dashCollectLayout();
  try {
    DASH.current = await apiJson(
      `/api/v1/dashboards/${DASH.current.id}/layout/`,
      { method: 'PUT', body: JSON.stringify({ widgets }) });
    const i = DASH.boards.findIndex(b => b.id === DASH.current.id);
    if (i >= 0) DASH.boards[i] = DASH.current;
    DASH.dirty = false;
    showToast(t('Layout saved'), 'success');
  } catch (e) {
    showToast(e.message || t('Could not save the layout'), 'error');
  }
}

/* ── Widget bodies ─────────────────────────────────────────────────────── */

function _dashPaintAll() {
  for (const w of DASH.current.widgets) {
    const body = document.querySelector(`[data-widget-body="${CSS.escape(String(w.id))}"]`);
    if (!body) continue;
    const render = (String(w.kind).startsWith('jackil:') && typeof _renderJackilWidget === 'function')
      ? _renderJackilWidget
      : WIDGET_RENDERERS[w.kind];
    if (!render) {
      body.innerHTML = `<span class="muted-note">${escHtml(t('No renderer for this widget yet.'))}</span>`;
      continue;
    }
    Promise.resolve()
      .then(() => render(body, w.settings || {}, w))
      .catch((e) => {
        body.innerHTML = `<span class="bad">${escHtml(e.message || t('Failed to load'))}</span>`;
      });
  }
}

/* ── Entry ─────────────────────────────────────────────────────────────── */

async function loadDashboards() {
  const host = document.getElementById('dash-root');
  if (!host) return;
  try {
    await _dashLoadAll();
  } catch (e) {
    host.innerHTML = `<div class="empty-block"><h4>${escHtml(t("Couldn't load your dashboard"))}</h4>`
      + `<p>${escHtml(e.message)}</p></div>`;
    return;
  }
  _dashRender();

  // Refresh widget contents on a poll, but never while the layout is being
  // edited — repainting under a drag is how a widget ends up somewhere nobody
  // dropped it.
  if (DASH.pollTimer) clearPollingInterval(DASH.pollTimer);
  DASH.pollTimer = pollingInterval(() => {
    if (!DASH.editing && document.getElementById('dash-root')) _dashPaintAll();
  }, 15000);
}


/* ── Add-widget rail ───────────────────────────────────────────────────── */

//: Group → SQSY accent. Sky for the everyday fleet widgets and peach for
//: security were chosen; the rest follow the design language's own meanings —
//: mint is healthy, lavender is information, lemon is a caution, rose is the
//: one that costs money.
const GROUP_ACCENT = {
  fleet: 'sky', health: 'mint', work: 'lav',
  security: 'peach', utility: 'lemon', business: 'rose', jackil: 'lav',
};
const GROUP_LABEL = {
  fleet: t('Fleet'), health: t('Health'), work: t('Work in flight'),
  security: t('Security'), utility: t('Utility'), business: t('Business'), jackil: t('Jackil'),
};
const GROUP_ORDER = ['fleet', 'health', 'work', 'security', 'utility', 'business', 'jackil'];

// The cross that removes a widget is the multiplication sign, which HTML writes
// as an entity rather than a character: a glyph, not a word. It sits in a const
// because the string checker reads text between tags only when it has a line to
// itself.
const REMOVE_GLYPH = '&times;'; // i18n-ignore: the multiplication sign, not a word

function _railHtml() {
  const widgets = DASH.catalog.widgets || {};
  const byGroup = new Map(GROUP_ORDER.map(g => [g, []]));
  for (const [kind, spec] of Object.entries(widgets)) {
    const bucket = byGroup.get(spec.group) || byGroup.get('utility');
    bucket.push([kind, spec]);
  }
  const sections = GROUP_ORDER.map((group) => {
    const items = (byGroup.get(group) || []).sort((a, b) =>
      a[1].label.localeCompare(b[1].label));
    if (!items.length) return '';
    return `
      <div class="rail-group rail-${escAttr(group)}">
        <div class="rail-group-label">${escHtml(GROUP_LABEL[group] || group)}</div>
        ${items.map(([kind, spec]) => `
          <div class="rail-card" data-add-kind="${escAttr(kind)}"
               title="${escAttr(spec.description || '')}">
            <div class="rail-card-name">${escHtml(spec.label)}</div>
            <div class="rail-card-desc">${escHtml(spec.description || '')}</div>
            <button class="rail-add btn-${escAttr(GROUP_ACCENT[group] || 'sky')}"
                    data-add-kind="${escAttr(kind)}"
                    aria-label="Add ${escAttr(spec.label)}">+</button>
          </div>`).join('')}
      </div>`;
  }).join('');
  return `<aside class="dash-rail" id="dash-rail">
    <div class="rail-head">
      <span>${escHtml(t('Add a widget'))}</span>
      <button class="modal-close" id="rail-close" aria-label="${escAttr(t('Close'))}">
        <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>
    <div class="rail-body">${sections}</div>
  </aside>`;
}

function _addWidgetOfKind(kind) {
  const spec = (DASH.catalog.widgets || {})[kind];
  if (!spec) return;
  // No x/y: Gridstack finds the first free slot, which is what "add" means
  // when the operator has not chosen a position.
  const id = `new-${kind}-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
  const widget = {
    id, kind,
    w: spec.w, h: spec.h,
    settings: Object.fromEntries(
      Object.entries(spec.settings || {}).map(([k, f]) => [k, f.default])),
  };
  DASH.current.widgets.push(widget);
  DASH.grid.addWidget({
    w: spec.w, h: spec.h, minW: spec.min_w, minH: spec.min_h,
    id, content: _widgetShell(widget),
  });
  DASH.dirty = true;
  _dashBindChrome(document.getElementById('dash-root'));
  _dashPaintAll();
  showToast(t('{label} added', { label: spec.label }), 'success');
}

//: The rail is fixed-position, so it has to hang off <body>. #dash-root
//: carries .fade-in, whose `both` fill mode leaves transform: translateY(0)
//: on the element permanently — and a transformed ancestor becomes the
//: containing block for its fixed children. Mounted inside #dash-root the
//: rail sized itself to the dashboard's box instead of the viewport, so on a
//: near-empty layout it collapsed to the header plus a sliver of cards.
function closeWidgetCatalog(remove) {
  const el = document.getElementById('dash-rail');
  if (!el) return;
  el.classList.remove('open');
  if (remove) el.remove();
}

function openWidgetCatalog() {
  const rail = document.getElementById('dash-rail');
  if (rail) { rail.classList.toggle('open'); return; }
  if (!document.getElementById('dash-root')) return;
  document.body.insertAdjacentHTML('beforeend', _railHtml());
  const el = document.getElementById('dash-rail');
  requestAnimationFrame(() => el.classList.add('open'));
  /** @type {HTMLElement} */ (el.querySelector('#rail-close')).onclick = () => closeWidgetCatalog();
  el.querySelectorAll('[data-add-kind]').forEach((/** @type {HTMLElement} */ node) => {
    node.addEventListener('click', (ev) => {
      ev.stopPropagation();
      _addWidgetOfKind(node.dataset.addKind);
    });
  });
}

/* The dashboard is the landing page, so it loads on boot as well as on every
   later navigation back to it — the wrap-navigateTo idiom the other feature
   files use (see vigil-nav.js). */
(function () {
  const previous = window.navigateTo;
  window.navigateTo = function (pageName) {
    previous.apply(this, arguments);
    // Body-mounted, so it no longer disappears with the page that owns it.
    if (pageName !== 'dashboard') closeWidgetCatalog(true);
    if (pageName === 'dashboard') loadDashboards();
  };
  document.addEventListener('DOMContentLoaded', () => {
    if (document.getElementById('dash-root')) loadDashboards();
  });
})();
