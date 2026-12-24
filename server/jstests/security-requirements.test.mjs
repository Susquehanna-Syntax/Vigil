// The security requirements pane's pure formatting: what a row says the site
// demands and which hosts it speaks for.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const w = load('vigil-utils.js', 'vigil-security-requirements.js');

test('a requirement ticking nothing says nothing is checked', () => {
  assert.equal(w._secChecks({
    require_av: false, require_encryption: false, max_local_admins: null,
  }), 'Nothing checked');
});

test('the three checks read in the order the evaluator takes them', () => {
  assert.equal(w._secChecks({
    require_av: true, max_signature_age_days: 7,
    require_encryption: true, max_local_admins: 3,
  }), 'antivirus on, signatures 7 days or newer, encrypted volumes, at most 3 local admins');
});

test('an admin cap of one is singular, and a zero cap still reads', () => {
  assert.equal(w._secChecks({
    require_av: false, require_encryption: false, max_local_admins: 1,
  }), 'at most 1 local admin');
  assert.equal(w._secChecks({
    require_av: false, require_encryption: false, max_local_admins: 0,
  }), 'at most 0 local admins');
});

test('a site row speaks for its site; a global row for every site', () => {
  assert.equal(w._secCovers({ site_id: 's1' }), 'Every host in its site');
  assert.equal(w._secCovers({ site_id: null }), 'Every host in every site');
  assert.equal(w._secCovers({}), 'Every host in every site');
});
