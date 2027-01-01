import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { displayBlock, displayLine, isDisplaySafe, stripEscapeSequences } from '../../src/tui/sanitize.js';

const ESC = '\u001b';

describe('escaping for the app', () => {
  it('removes colour, cursor, title and hyperlink sequences whole', () => {
    assert.equal(displayLine(`${ESC}[31mred${ESC}[0m`), 'red');
    assert.equal(displayLine(`a${ESC}[2J${ESC}[Hb`), 'ab');
    assert.equal(displayLine(`${ESC}]0;owned\u0007title`), 'title');
    assert.equal(displayLine(`${ESC}]8;;https://example.invalid${ESC}\\link${ESC}]8;;${ESC}\\`), 'link');
    assert.equal(displayLine(`\u009b31mC1 CSI`), 'C1 CSI');
    assert.equal(displayLine(`${ESC}Pdevice control${ESC}\\after`), 'after');
  });

  it('makes bidirectional, zero-width and control characters visible instead of acting on them', () => {
    const hostile = 'app/\u202euser\u202c.py\u200b\u0000\u0007\u2028';
    const shown = displayLine(hostile);
    assert.ok(isDisplaySafe(shown));
    assert.match(shown, /\\u\{202e\}/);
    assert.match(shown, /\\u\{200b\}/);
    assert.match(shown, /\\u\{2028\}/);
    assert.ok(!shown.includes('\u202e'));
  });

  it('keeps one line on one line and caps its length', () => {
    assert.equal(displayLine('a\nb'), 'a\\u{a}b');
    assert.equal(displayLine('a\tb'), 'a  b');
    const long = displayLine('x'.repeat(10_000), 50);
    assert.ok(long.startsWith('x'.repeat(50)));
    assert.ok(long.endsWith('[cut]'));
    assert.ok(long.length < 70);
  });

  it('shows non-strings as empty text', () => {
    assert.equal(displayLine(undefined), '');
    assert.equal(displayLine(42), '');
    assert.equal(displayBlock(null), '');
  });

  it('keeps the lines of a block and escapes the rest', () => {
    const block = displayBlock(`one\r\ntwo\rthree\t${ESC}[1mbold${ESC}[0m\u202e`);
    assert.equal(block.split('\n').length, 3);
    assert.ok(block.includes('three    bold'));
    assert.ok(isDisplaySafe(block));
  });

  it('caps blocks by characters and lines', () => {
    const lines = displayBlock(Array.from({ length: 100 }, (_, i) => `line ${i}`).join('\n'), 100_000, 10);
    assert.equal(lines.split('\n').length, 11);
    assert.match(lines, /\[cut/);
    assert.match(displayBlock('y'.repeat(1000), 100), /\[cut/);
  });

  it('handles unterminated sequences without leaking the escape character', () => {
    for (const text of [`${ESC}`, `${ESC}[`, `${ESC}]0;never ends`, `abc${ESC}[38;5`]) {
      const shown = displayLine(text);
      assert.ok(isDisplaySafe(shown), JSON.stringify(text));
    }
    assert.equal(stripEscapeSequences(`keep${ESC}`), 'keep');
  });
});
