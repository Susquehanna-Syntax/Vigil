// Settings, Sites: the cards, and which machines are moved.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-branding.js', 'vigil-cards.js', 'vigil-target.js', 'vigil-sites.js');

test('without a license a site is only shown', () => {
  const html = page.siteCard({ id: 's1', name: '<b>West</b>', description: 'Campus', host_count: 2 });
  assert.match(html, /&lt;b&gt;West[^]*2 machines · Campus/);
  assert.doesNotMatch(html, /<button|<b>West/);
});

test('only what was ticked or unticked is sent', async () => {
  const sent = [];
  page.vigilHasRoute = () => true;
  page.loadSites = () => {};
  page.showToast = () => {};
  page.apiJson = async (url, opts) => { sent.push(`${opts.method} ${url}`); };
  await page._saveSiteHosts({ id: 's1', name: 'West' }, ['a', 'b'], ['b', 'c']);
  assert.deepEqual(sent, ['PUT /api/v1/sites/s1/hosts/c/', 'DELETE /api/v1/sites/s1/hosts/a/']);
});
