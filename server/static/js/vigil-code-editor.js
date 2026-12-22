/* A small code editor: a textarea with its text coloured behind it and line
   numbers beside it. Typing re-reads only the lines that changed, so a file of
   thousands of lines stays quick. Used by the stack editor (vigil-stacks.js). */

/* ── Colouring, one line at a time ───────────────────────────────────── */

const _CE_VARIABLE = /\$\{[A-Za-z_][^}]{0,1000}\}|\$[A-Za-z_][A-Za-z0-9_]*/g;

/** *text* as one coloured piece, with the variables in it standing out. */
function _cePiece(cls, text) {
  let html = '';
  let from = 0;
  for (const match of text.matchAll(_CE_VARIABLE)) {
    if (text[match.index - 1] === '$') continue;   // $$ is a plain dollar sign
    html += escHtml(text.slice(from, match.index)) + `<span class="y-var">${escHtml(match[0])}</span>`;
    from = match.index + match[0].length;
  }
  html += escHtml(text.slice(from));
  return cls && text ? `<span class="${cls}">${html}</span>` : html;
}

/** The parts a YAML value is made of, tried in this order at each place.
 *  @type {[string, RegExp][]} */
const _CE_VALUE = [
  ['y-comment', /#.*/y],
  ['y-str', /"(?:\\.|[^"\\])*"?|'(?:''|[^'])*'?/y],
  ['y-anchor', /[&*][\w.-]+|![\w!:/.-]*/y],
  ['y-punc', /[[\]{},]/y],
  ['', /\s+/y],
  ['word', /[^\s,[\]{}]+/y],
];

function _ceWord(word) {
  if (/^[-+]?\d+(\.\d+)?$/.test(word)) return 'y-num';
  return /^(true|false|yes|no|on|off|null|~)$/i.test(word) ? 'y-bool' : '';
}

function _ceValue(text) {
  let html = '';
  for (let at = 0; at < text.length;) {
    for (const [cls, pattern] of _CE_VALUE) {
      pattern.lastIndex = at;
      const match = pattern.exec(text);
      // A # only starts a comment after a space: nginx#1 is one word.
      if (!match || (cls === 'y-comment' && at > 0 && !/\s/.test(text[at - 1]))) continue;
      html += _cePiece(cls === 'word' ? _ceWord(match[0]) : cls, match[0]);
      at += match[0].length;
      break;
    }
  }
  return html;
}

const _CE_YAML_LINE = /^(\s*)((?:- +)*)((?:"[^"]*"|'[^']*'|[^\s#"'[\]{}&*!|>-][^:#]*|-[^\s:#][^:#]*)(?=\s*:(?:\s|$)))?(\s*:)?(.*)$/;
const _CE_BLOCK_TEXT = /^\s*(?:[&!]\S+\s+)*[|>][-+\d]*\s*(?:#.*)?$/;

/** One line of YAML as markup. *block* is the indent of the key whose | or >
 *  text we are inside, or null; the answer says what the next line is in.
 *  @param {string} line @param {number|null} block */
function yamlLine(line, block) {
  const indent = line.length - line.trimStart().length;
  if (block !== null && (!line.trim() || indent > block)) return { html: _cePiece('y-str', line), next: block };
  const [, space, dashes, key, colon, value] = _CE_YAML_LINE.exec(line);
  const rest = key ? value : (colon || '') + value;
  return {
    html: space + (dashes ? `<span class="y-dash">${dashes}</span>` : '')
      + (key ? `<span class="y-key">${escHtml(key)}</span><span class="y-punc">${colon}</span>` : '') + _ceValue(rest),
    next: _CE_BLOCK_TEXT.test(rest) ? space.length + (key ? dashes.length : 0) : null,
  };
}

/** Which lines differ between *before* and *after*: the first one, and how many
 *  of each to swap. */
function changedLines(before, after) {
  const shorter = Math.min(before.length, after.length);
  let from = 0;
  while (from < shorter && before[from] === after[from]) from += 1;
  let same = 0;
  while (same < shorter - from && before[before.length - 1 - same] === after[after.length - 1 - same]) same += 1;
  return { from, removed: before.length - from - same, added: after.length - from - same };
}

/* ── The editor ──────────────────────────────────────────────────────── */

/** Wire up a textarea with the element its coloured text goes in and the one
 *  for its line numbers. Edits made here are ordinary typing to the browser:
 *  they can be undone, and they fire `input`.
 *  @param {{text: HTMLTextAreaElement, colours: HTMLElement, gutter: HTMLElement, onSave: () => void}} parts */
function createCodeEditor({ text, colours, gutter, onSave }) {
  /** @type {string[]} */
  let lines = [];
  /** What each line leaves the next one in. @type {(number|null)[]} */
  let states = [];
  let problems = [];
  let marked = [];
  let hit = -1;

  const element = (cls) => { const el = document.createElement('div'); el.className = cls; return el; };
  const paint = (index) => {
    const { html, next } = yamlLine(lines[index], index ? states[index - 1] : null);
    /** @type {HTMLElement} */ (colours.children[index]).innerHTML = html || ' ';
    const changed = states[index] !== next;
    states[index] = next;
    return changed;
  };

  /** Bring the colours and numbers in line with the text; returns how many
   *  lines that took. */
  function refresh() {
    const now = text.value.split('\n');
    const { from, removed, added } = changedLines(lines, now);
    for (let i = 0; i < removed; i += 1) colours.children[from].remove();
    const before = colours.children[from] || null;
    for (let i = 0; i < added; i += 1) colours.insertBefore(element('ce-line'), before);
    states.splice(from, removed, ...Array(added).fill(undefined));
    lines = now;
    let index = from;
    for (; index < from + added; index += 1) paint(index);
    // A | opened or closed above changes what the lines below it are.
    while (index < lines.length && paint(index)) index += 1;
    while (gutter.children.length > lines.length) gutter.lastElementChild.remove();
    while (gutter.children.length < lines.length) {
      const number = element('sted-ln');
      number.textContent = String(gutter.children.length + 1);
      gutter.appendChild(number);
    }
    if (removed || added) { _setHit(-1); _mark(); }
    follow();
    return index - from;
  }

  function follow() {
    colours.scrollTop = text.scrollTop;
    colours.scrollLeft = text.scrollLeft;
    gutter.scrollTop = text.scrollTop;
  }

  function _mark() {
    for (const el of marked) { el.classList.remove('is-error', 'is-warning'); el.removeAttribute('title'); }
    marked = [];
    for (const { line, severity, message } of problems) {
      const el = line && gutter.children[line - 1];
      if (!el || severity === 'info') continue;
      el.classList.add(`is-${severity}`);
      el.setAttribute('title', message);
      marked.push(el);
    }
  }

  function _setHit(line) {
    if (colours.children[hit]) colours.children[hit].classList.remove('is-hit');
    hit = line;
    if (colours.children[hit]) colours.children[hit].classList.add('is-hit');
  }

  /** Put *with* in place of what lies between *start* and *end*. */
  function replace(start, end, _with) {
    text.focus();
    text.setSelectionRange(start, end);
    // The browser's own command keeps Ctrl+Z working, which setting the value does not.
    const done = document.execCommand && document.execCommand(_with ? 'insertText' : 'delete', false, _with);
    if (done) return;
    text.setRangeText(_with, start, end, 'end');
    text.dispatchEvent(new Event('input', { bubbles: true }));
  }

  /** Move the picked lines two spaces in, or out. */
  function indent(out) {
    const { value, selectionStart: start, selectionEnd: end } = text;
    if (start === end && !out) { replace(start, end, '  '); return; }
    const first = value.lastIndexOf('\n', start - 1) + 1;
    // A selection ending at the start of a line does not include that line.
    const until = value.indexOf('\n', end > start && value[end - 1] === '\n' ? end - 1 : end);
    const last = until < 0 ? value.length : until;
    const old = value.slice(first, last).split('\n');
    const moved = old.map(line => (out ? line.replace(/^ {1,2}/, '') : line && `  ${line}`));
    if (moved.join('\n') === old.join('\n')) return;
    replace(first, last, moved.join('\n'));
    const shift = moved[0].length - old[0].length;
    const total = moved.join('\n').length - (last - first);
    text.setSelectionRange(Math.max(first, start + shift), Math.max(first, end + total));
  }

  /** A new line starts under the one before it, further in after a "key:". */
  function newLine() {
    const { value, selectionStart: start, selectionEnd: end } = text;
    const line = value.slice(value.lastIndexOf('\n', start - 1) + 1, start);
    const space = /^\s*/.exec(line)[0];
    const deeper = /(?::|[|>][-+]?)\s*(?:#.*)?$/.test(line) && !/^\s*#/.test(line);
    replace(start, end, `\n${space}${deeper ? '  ' : ''}`);
  }

  function goTo(line) {
    const start = lines.slice(0, line - 1).reduce((sum, one) => sum + one.length + 1, 0);
    text.focus();
    text.setSelectionRange(start, start);
    _show(line - 1);
  }

  function _show(index) {
    const row = /** @type {HTMLElement} */ (colours.children[index]);
    if (!row) return;
    text.scrollTop = Math.max(0, row.offsetTop - text.clientHeight / 2);
    follow();
  }

  /* Find: a bar over the corner of the text. */
  const bar = document.createElement('div');
  bar.className = 'ce-find';
  bar.hidden = true;
  bar.setAttribute('role', 'search');
  bar.innerHTML = `<input class="form-control" type="text" spellcheck="false" autocomplete="off" aria-label="${escAttr(t('Find in this file'))}">
    <span class="ce-find-count" role="status"></span>
    <button class="btn btn-ghost btn-xs" type="button" data-find="-1" aria-label="${escAttr(t('Previous match'))}">↑</button>
    <button class="btn btn-ghost btn-xs" type="button" data-find="1" aria-label="${escAttr(t('Next match'))}">↓</button>
    <button class="btn btn-ghost btn-xs" type="button" data-find="0" aria-label="${escAttr(t('Close'))}">×</button>`;
  text.parentElement.appendChild(bar);
  const query = /** @type {HTMLInputElement} */ (bar.querySelector('input'));
  const count = /** @type {HTMLElement} */ (bar.querySelector('.ce-find-count'));
  let found = [];
  let at = 0;

  function _look(from) {
    const wanted = query.value.toLowerCase();
    const all = text.value.toLowerCase();
    found = [];
    for (let i = wanted ? all.indexOf(wanted) : -1; i >= 0; i = all.indexOf(wanted, i + wanted.length)) found.push(i);
    at = Math.max(0, found.findIndex(i => i >= from));
    _showFound();
  }

  function _showFound() {
    count.textContent = found.length ? t('{n} of {total}', { n: at + 1, total: found.length }) : query.value ? t('No matches') : '';
    if (!found.length) { _setHit(-1); return; }
    text.setSelectionRange(found[at], found[at] + query.value.length);
    const line = text.value.slice(0, found[at]).split('\n').length - 1;
    _setHit(line);
    _show(line);
  }

  function step(by) {
    if (!found.length) return;
    at = (at + by + found.length) % found.length;
    _showFound();
  }

  function openFind() {
    bar.hidden = false;
    const picked = text.value.slice(text.selectionStart, text.selectionEnd);
    if (picked && !picked.includes('\n')) query.value = picked;
    query.focus();
    query.select();
    _look(text.selectionStart);
  }

  function closeFind(back = true) {
    bar.hidden = true;
    _setHit(-1);
    if (back) text.focus();
  }

  query.addEventListener('input', () => _look(text.selectionStart));
  bar.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape') { ev.stopPropagation(); ev.preventDefault(); closeFind(); }
    else if (ev.key === 'Enter' && ev.target === query) { ev.preventDefault(); step(ev.shiftKey ? -1 : 1); }
  });
  for (const button of bar.querySelectorAll('[data-find]')) {
    const by = Number(/** @type {HTMLElement} */ (button).dataset.find);
    /** @type {HTMLElement} */ (button).onclick = () => { if (by) step(by); else closeFind(); };
  }

  text.addEventListener('scroll', follow);
  text.addEventListener('keydown', (ev) => {
    const command = ev.ctrlKey || ev.metaKey;
    const key = ev.key.toLowerCase();
    if (command && key === 's') { ev.preventDefault(); onSave(); return; }
    if (command && key === 'f') { ev.preventDefault(); openFind(); return; }
    if (ev.key === 'Escape') {
      // Tab stays in the text, so Escape is the way out of it for the keyboard.
      ev.stopPropagation();
      if (bar.hidden) text.blur(); else closeFind();
      return;
    }
    if (text.readOnly || command || ev.altKey || ev.isComposing) return;
    if (ev.key === 'Tab') { ev.preventDefault(); indent(ev.shiftKey); }
    else if (ev.key === 'Enter' && !ev.shiftKey) { ev.preventDefault(); newLine(); }
  });

  return {
    refresh, goTo, openFind, closeFind, step,
    /** Show *list* (line, severity, message) in the gutter. */
    mark(list) { problems = list; _mark(); },
  };
}
