// What an untitled stat tile is called. Four of them sit on every new dashboard
// and all four read "Stat tile", which names none of them (issue #80). The card
// title comes from _widgetTitle in vigil-dashboards.js, so this runs the real
// function rather than a copy of its rules.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const JS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'static', 'js');

function source(name) {
  return fs.readFileSync(path.join(JS_DIR, name), 'utf8');
}

//: A function's own text, brace-balanced from its declaration.
function fnSource(src, name) {
  const start = src.indexOf(`function ${name}(`);
  assert.notEqual(start, -1, `${name} is not where this test expects`);
  let depth = 0;
  for (let i = src.indexOf('{', start); i < src.length; i += 1) {
    if (src[i] === '{') depth += 1;
    else if (src[i] === '}') {
      depth -= 1;
      if (depth === 0) return src.slice(start, i + 1);
    }
  }
  throw new Error(`${name} never closes`);
}

//: A declaration's own text, up to the end of its statement.
function declSource(src, decl) {
  const start = src.indexOf(decl);
  assert.notEqual(start, -1, `${decl} is not where this test expects`);
  return src.slice(start, src.indexOf(';\n', start) + 1);
}

const dash = source('vigil-dashboards.js');
const sandbox = { DASH: { catalog: { widgets: {} } }, t: (s) => s };
vm.createContext(sandbox);
// The table the function reads its titles out of, then the two functions.
vm.runInContext(declSource(dash, 'const _STAT_TITLE = {'), sandbox);
for (const name of ['_statTileTitle', '_widgetTitle']) {
  vm.runInContext(fnSource(dash, name), sandbox);
}

test('a stat tile is titled by the number it counts', () => {
  const titled = (settings) => vm.runInContext(
    `_widgetTitle({kind: 'stat_tile', settings: ${JSON.stringify(settings)}})`, sandbox);
  assert.equal(titled({ stat: 'hosts' }), 'Total hosts');
  assert.equal(titled({ stat: 'online' }), 'Online');
  assert.equal(titled({ stat: 'offline' }), 'Offline');
  assert.equal(titled({ stat: 'alerts_firing' }), 'Alerts firing');
  assert.equal(titled({ stat: 'pending' }), 'Pending approval');
});

test('an unset or unknown number falls back to the default choice', () => {
  // clean_settings keeps "hosts" for a choice that names nothing; a row older
  // than that rule can hold anything at all.
  assert.equal(vm.runInContext("_statTileTitle('stat_tile', {})", sandbox), 'Total hosts');
  assert.equal(vm.runInContext("_statTileTitle('stat_tile', {stat: ''})", sandbox), 'Total hosts');
  assert.equal(vm.runInContext("_statTileTitle('stat_tile', null)", sandbox), 'Total hosts');
  assert.equal(vm.runInContext("_statTileTitle('stat_tile', {stat: 'nope'})", sandbox),
    'Total hosts');
});

test('the operator-set title wins, and the metric fills only its absence', () => {
  const titled = (settings) => vm.runInContext(
    `_widgetTitle({kind: 'stat_tile', settings: ${JSON.stringify(settings)}})`, sandbox);
  assert.equal(titled({ stat: 'online', title: 'Machines up' }), 'Machines up');
  assert.equal(titled({ stat: 'online', title: '   ' }), 'Online', 'whitespace is not a title');
});

test('the settings being drawn decide, not the label saved with them', () => {
  // stat_label is the server's title for the settings as last saved. After an
  // operator switches the metric, the heading must follow the new choice at
  // once instead of keeping the saved one until a reload.
  const out = vm.runInContext(
    "_widgetTitle({kind: 'stat_tile', stat_label: 'Alerts firing', settings: {stat: 'alerts_firing'}}, {stat: 'pending'})",
    sandbox);
  assert.equal(out, 'Pending approval');
});

test('no other kind borrows a stat title', () => {
  const out = vm.runInContext(
    "_widgetTitle({kind: 'alert_list', settings: {title: ''}}, {})", sandbox);
  assert.equal(out, 'alert_list', 'the catalogue has no label for it here, so the kind shows');
  vm.runInContext("DASH.catalog.widgets.alert_list = {label: 'Alerts'}", sandbox);
  assert.equal(vm.runInContext("_widgetTitle({kind: 'alert_list', settings: {}})", sandbox),
    'Alerts');
});
