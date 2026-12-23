// The Your sites page: which row is shown now, and ticking several.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-siteswitch.js');
const sites = [{ id: 'a', name: 'Bakery' }, { id: 'b', name: 'Dental <b>' }, { id: 'g', name: 'Global', is_global: true }];
const count = (html, text) => html.split(text).length - 1;

test('one row is shown now, every other has a button', () => {
  const html = page.siteSwitchHtml({ enabled: true, sites, selected: ['a'] }, false);
  assert.equal(count(html, 'Showing now'), 1);
  assert.equal(count(html, 'data-site-show='), 3);
  assert.doesNotMatch(html, /data-site-show="a"/);
  assert.match(html, /Dental &lt;b&gt;/);
  assert.match(page.siteSwitchHtml({ enabled: true, sites, selected: [] }, false), /All my sites<\/span><span class="sq-switch-here"/);
});

test('several sites are named, and ticked to begin with', () => {
  const state = { enabled: true, sites, selected: ['a', 'g'] };
  assert.match(page.siteSwitchHtml(state, false), /Showing now: Bakery, Global \(unassigned hosts\)/);
  assert.equal(count(page.siteSwitchHtml(state, true), ' checked'), 2);
});

test('a long list has a search', () => {
  const many = Array.from({ length: 30 }, (_, i) => ({ id: String(i), name: `Site ${i}` }));
  assert.match(page.siteSwitchHtml({ enabled: true, sites: many, selected: [] }, false), /data-sq-find="#site-switch-list"/);
  assert.doesNotMatch(page.siteSwitchHtml({ enabled: true, sites, selected: [] }, false), /data-sq-find/);
});
