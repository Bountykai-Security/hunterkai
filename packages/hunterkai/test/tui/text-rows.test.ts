import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { reviewLine } from '../../src/tui/sanitize.js';
import { CONTINUATION_MARK, exactRows, readingRows, textWidth } from '../../src/tui/text-rows.js';

/** The line that rows of `exactRows` came from. */
function joined(rows: readonly string[]): string {
  return rows.map((row, i) => (i === 0 ? row : row.slice(CONTINUATION_MARK.length))).join('');
}

describe('splitting text into rows', () => {
  it('keeps every character of a line, white space included, within the width', () => {
    const lines = ['', 'short', 'x'.repeat(500), `a${' '.repeat(300)}b`, `${' '.repeat(90)}end`, 'naïve – 漢字 and 🙂 '.repeat(20)];
    for (const line of lines) {
      for (const width of [8, 36, 76, 96, 116]) {
        const rows = exactRows(line, width);
        assert.equal(joined(rows), line, `width ${width}`);
        assert.ok(rows.every((row) => textWidth(row) <= width), `width ${width}: ${JSON.stringify(rows)}`);
        assert.ok(rows.slice(1).every((row) => row.startsWith(CONTINUATION_MARK)));
      }
    }
  });

  it('counts a character whose width depends on the terminal as two columns', () => {
    assert.equal(textWidth('abc'), 3);
    assert.equal(textWidth('漢字'), 4);
    assert.equal(textWidth('🙂'), 2);
    assert.equal(textWidth('Привет'), 6);
  });

  it('breaks text to read between words, and a long word inside it', () => {
    assert.deepEqual(readingRows('one two three four', 9), ['one two', 'three', 'four']);
    assert.deepEqual(readingRows('  src/a/very/long/path.js', 10, '  '), ['  src/a/ve', '  ry/long/', '  path.js']);
    assert.deepEqual(readingRows('', 20), ['']);
    for (const width of [8, 20, 76]) {
      const text = 'MD5 and SHA-1 are broken for collision resistance and far too fast for passwords.';
      const rows = readingRows(text, width);
      assert.equal(rows.join(' ').replace(/\s+/g, ''), text.replace(/\s+/g, ''), 'no letter is lost');
      assert.ok(rows.every((row) => textWidth(row) <= width));
    }
  });
});

describe('a line the user approves', () => {
  it('shows every character that draws nothing as an escape, and cuts nothing', () => {
    for (const ch of ['\u3164', '\u115f', '\uffa0', '\u2800', '\ufe0f', '\u{e0100}', '\u034f', '\u180b', '\u200b', '\u202e', '\u001b', '\u0007']) {
      const code = (ch.codePointAt(0) ?? 0).toString(16);
      assert.equal(reviewLine(`a${ch}b`), `a\\u{${code}}b`);
    }
    const long = 'x'.repeat(5000);
    assert.equal(reviewLine(long), long);
    assert.equal(reviewLine('\tif x:'), '  if x:');
  });
});
