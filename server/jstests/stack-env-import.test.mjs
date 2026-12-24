// Importing a .env file into the stack editor: what a file's text becomes, and
// how it joins the variables already listed.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const w = load('vigil-utils.js', 'vigil-code-editor.js', 'vigil-stacks.js');
const parse = (text) => Object.fromEntries([...w.parseEnvFile(text)]);
const merge = (rows, text) => {
  const r = w.mergeEnvFile(rows, w.parseEnvFile(text));
  return { rows: JSON.parse(JSON.stringify(r.rows)), added: r.added, replaced: r.replaced };
};

test('comments, blanks, export, Windows line ends and a byte-order mark are handled', () => {
  assert.deepEqual(parse('\uFEFF# db\r\n\r\nDB_HOST=db\r\nexport DB_PORT = 5432\r\nEMPTY=\r\n'),
    { DB_HOST: 'db', DB_PORT: '5432', EMPTY: '' });
});

test('a value keeps its quotes, equals signs and hashes', () => {
  assert.deepEqual(parse('A="two words"\nURL=postgres://u:p@h/db?x=1#frag\nKEY=abc=='),
    { A: '"two words"', URL: 'postgres://u:p@h/db?x=1#frag', KEY: 'abc==' });
});

test('a name given twice keeps its last value', () => {
  assert.deepEqual(parse('A=1\nA=2'), { A: '2' });
});

test('a line that is not KEY=value refuses the file and names the line', () => {
  assert.throws(() => w.parseEnvFile('A=1\nnot a variable'), /Line 2/);
  assert.throws(() => w.parseEnvFile('1BAD=x'), /Line 1/);
});

test('a value that runs over several lines is refused', () => {
  assert.throws(() => w.parseEnvFile('A=1\nPEM="-----BEGIN KEY-----\nabc==\n-----END KEY-----"'), /Line 2.*span lines/);
});

test('imported values replace by name, join at the end, and leave the rest alone', () => {
  const rows = [{ key: 'KEEP', value: '', stored: true }, { key: 'OLD', value: '', stored: true },
    { key: '', value: '', stored: false }];
  assert.deepEqual(merge(rows, 'OLD=new\nFRESH=1'), {
    rows: [{ key: 'KEEP', value: '', stored: true }, { key: 'OLD', value: 'new', stored: false },
      { key: 'FRESH', value: '1', stored: false }],
    added: 1, replaced: 1,
  });
});

test('an empty value in the file replaces the stored one instead of keeping it', () => {
  assert.deepEqual(merge([{ key: 'A', value: '', stored: true }], 'A=').rows,
    [{ key: 'A', value: '', stored: false }]);
});
