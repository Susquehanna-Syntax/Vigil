import assert from 'node:assert/strict';
import { test } from 'node:test';

import { load } from './harness.mjs';

const { window: page } = load('vigil-utils.js', 'vigil-nav.js', 'vigil-local-admin.js', 'vigil-files.js');
const entry = (name, type = 'file', more) => ({ name, type, size: 2048, mtime: 1, mode: 0o644, ...more });

test('folders come first and open; files are fetched', () => {
  const html = page.filesHtml('/etc', [entry('a.conf'), entry('ssh', 'dir'), entry('cur', 'link')], true);
  assert.ok(html.indexOf('ssh') < html.indexOf('a.conf'));
  assert.match(html, /data-files-open="\/etc\/ssh"/);
  assert.match(html, /data-files-open="\/etc\/cur"/, 'a link may lead to a folder');
  assert.match(html, /data-files-fetch="\/etc\/a\.conf"/);
  assert.doesNotMatch(html, /data-files-open="\/etc\/a\.conf"/);
  assert.match(html, /0644/);
});

test('the top folder does not double its slash', () => {
  assert.match(page.filesHtml('/', [entry('etc', 'dir')], true), /data-files-open="\/etc"/);
});

test('Fetch is offered only where it works', () => {
  assert.doesNotMatch(page.filesHtml('/', [entry('a')], false), /data-files-fetch/);
});

test('each part of the path leads back to its folder', () => {
  const html = page.crumbsHtml('/var/log/nginx');
  assert.deepEqual([...html.matchAll(/data-files-open="([^"]+)"/g)].map((m) => m[1]), ['/', '/var', '/var/log', '/var/log/nginx']);
});

test('only a fetched file that is still here can be downloaded', () => {
  const row = (more) => page.transfersHtml([{ id: 't', direction: 'pull', host: 'web', name: 'a', path: '/a', size: null, state: 'done', detail: '', created_at: 'x', upload_id: null, ...more }]);
  assert.match(row({ upload_id: 'u1' }), /uploads\/u1\/download/);
  assert.doesNotMatch(row({}), /download/);
  assert.match(row({}), /from web/);
  assert.match(row({ direction: 'push', state: 'failed', detail: 'no space left' }), /to web[^]*failed[^]*no space left/);
});

test('names a host sends are text', () => {
  const bad = '"><img src=x>';
  const html = page.filesHtml(`/${bad}`, [entry(bad), entry(bad, 'dir')], true) + page.crumbsHtml(`/${bad}`)
    + page.transfersHtml([{ id: 't', direction: 'pull', host: bad, name: bad, path: bad, size: 1, state: bad, detail: bad, created_at: 'x', upload_id: bad }]);
  assert.doesNotMatch(html, /<img/);
});
