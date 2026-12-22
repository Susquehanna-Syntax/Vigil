// The compose editor's colours: what each line is, and how little is re-read.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const w = load('vigil-utils.js', 'vigil-code-editor.js');
const line = (text, block = null) => w.yamlLine(text, block);
const plain = (html) => html.replace(/<[^>]+>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');

test('keys, strings, numbers, booleans, anchors and comments are told apart', () => {
  assert.match(line('  image: nginx').html, /y-key">image</);
  assert.match(line('  - "80:80" # web').html, /y-dash.*y-str.*80:80.*y-comment"># web/);
  assert.match(line('    retries: 3').html, /y-num">3</);
  assert.match(line('    init: true').html, /y-bool">true</);
  assert.match(line('x: &base').html, /y-anchor">&amp;base</);
  assert.match(line('  <<: *base').html, /y-anchor">\*base</);
});

test('a hash inside a word or a string is not a comment', () => {
  assert.doesNotMatch(line('  a: b#c').html, /y-comment/);
  assert.doesNotMatch(line('  a: "x # y"').html, /y-comment/);
});

test('variables stand out everywhere but after a doubled dollar', () => {
  assert.match(line('  a: "h-${TAG:-1}"').html, /y-var">\$\{TAG:-1\}</);
  assert.match(line('  a: $TAG').html, /y-var">\$TAG</);
  assert.doesNotMatch(line('  a: $$TAG').html, /y-var/);
});

test('block text lasts until the indent comes back', () => {
  const open = line('    command: |');
  assert.equal(open.next, 4);
  assert.match(line('      key: not a key', open.next).html, /^<span class="y-str">/);
  assert.equal(line('', open.next).next, 4);
  assert.equal(line('    image: a', open.next).next, null);
});

test('no line loses a character or passes on markup', () => {
  for (const text of ['', '   ', 'a: <img src=x onerror=alert(1)>', "- 'it''s'", '"a b": {c: [1, 2]}', '- - x', 'http://a:80/x', '"open', '# <b>', 'a:b', '? x', '%YAML 1.2', '---', '\ta: 1', 'k: ${<i>}']) {
    const { html } = line(text);
    assert.equal(plain(html), text);
    assert.doesNotMatch(html.replace(/<\/?span[^>]*>/g, ''), /[<>]/);
  }
});

test('a hostile line does not stall the page', () => {
  const started = Date.now();
  for (const text of ['- '.repeat(20000), 'a'.repeat(50000), '"'.repeat(20001), ' '.repeat(50000) + 'x', '$'.repeat(20000), '${a'.repeat(20000), '!'.repeat(20000)]) line(text);
  assert.ok(Date.now() - started < 1500);
});

test('only what changed is swapped', () => {
  const same = (x) => JSON.parse(JSON.stringify(x));
  assert.deepEqual(same(w.changedLines(['a', 'b', 'c'], ['a', 'x', 'c'])), { from: 1, removed: 1, added: 1 });
  assert.deepEqual(same(w.changedLines(['a', 'a'], ['a', 'a', 'a'])), { from: 2, removed: 0, added: 1 });
  assert.deepEqual(same(w.changedLines(['a'], ['a'])), { from: 1, removed: 0, added: 0 });
});
