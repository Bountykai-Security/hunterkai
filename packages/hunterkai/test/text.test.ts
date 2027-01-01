import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { escapeLine, sanitizeJsonText, sanitizeMultiline, withoutRunnerCommands } from '../src/escape.js';
import { Printer, type CliIo } from '../src/io.js';
import { REDACTED, Redactor, maskSecret, redactHeaders } from '../src/redact.js';

const ESC = String.fromCharCode(0x1b);
const RLO = String.fromCharCode(0x202e);
const ZWSP = String.fromCharCode(0x200b);
const CSI = String.fromCharCode(0x9b);
const LINE_SEP = String.fromCharCode(0x2028);
const TAG_A = String.fromCodePoint(0xe0041);

describe('escapeLine', () => {
  it('leaves plain text alone', () => {
    assert.equal(escapeLine('app/views.py:12 search()'), 'app/views.py:12 search()');
    assert.equal(escapeLine('naïve café 日本'), 'naïve café 日本');
  });

  it('makes terminal escapes, bidi controls and invisible characters visible', () => {
    const hostile = `a${ESC}[31mred${RLO}gpj.exe${ZWSP}b${CSI}2J${LINE_SEP}c${TAG_A}`;
    const out = escapeLine(hostile);
    assert.ok(!out.includes(ESC));
    assert.ok(!out.includes(RLO));
    assert.ok(!out.includes(ZWSP));
    assert.ok(!out.includes(CSI));
    assert.ok(!out.includes(LINE_SEP));
    assert.ok(!out.includes(TAG_A));
    assert.match(out, /\\u\{1b\}\[31mred\\u\{202e\}gpj\.exe\\u\{200b\}b\\u\{9b\}2J\\u\{2028\}c\\u\{e0041\}/);
  });

  it('escapes newlines and caps the length', () => {
    assert.equal(escapeLine('a\nb\rc\td'), 'a\\u{a}b\\u{d}c\\u{9}d');
    const long = escapeLine('x'.repeat(5000), 100);
    assert.ok(long.startsWith('x'.repeat(100)));
    assert.match(long, /\[4900 more characters\]$/);
  });
});

describe('sanitizeMultiline', () => {
  it('keeps newlines and tabs, normalises CRLF, escapes the rest', () => {
    assert.equal(sanitizeMultiline('a\r\nb\tc\n'), 'a\nb\tc\n');
    assert.equal(sanitizeMultiline(`x${ESC}]0;title${String.fromCharCode(7)}y`), 'x\\u{1b}]0;title\\u{7}y');
    assert.equal(sanitizeMultiline(`l${RLO}r`), 'l\\u{202e}r');
  });
});

describe('sanitizeJsonText', () => {
  it('keeps the JSON value while removing raw unsafe characters', () => {
    const value = { path: `a${CSI}b${RLO}c${LINE_SEP}d${TAG_A}e`, n: 1 };
    const text = JSON.stringify(value);
    const safe = sanitizeJsonText(text);
    assert.ok(!/[\u0080-\u009f]/.test(safe));
    assert.ok(!safe.includes(RLO));
    assert.ok(!safe.includes(LINE_SEP));
    assert.ok(!safe.includes(TAG_A));
    assert.deepEqual(JSON.parse(safe), value);
  });

  it('keeps the JSON value while taking out commands for a CI runner', () => {
    const value = { path: '##[add-mask]critical', other: '\\###vso[task.setvariable variable=a]b', plain: '## [x] #[y]', '##[group]key': '::error::x' };
    const safe = sanitizeJsonText(JSON.stringify(value, null, 2));
    assert.ok(!/##[A-Za-z]*\[/.test(safe), safe);
    assert.ok(safe.includes('"## [x] #[y]"'), 'other text stays as it is');
    assert.deepEqual(JSON.parse(safe), value);
    assert.equal(withoutRunnerCommands(safe), safe, 'printing it changes nothing more');
  });
});

describe('withoutRunnerCommands', () => {
  it('makes both forms of a command for a CI runner visible, whatever the name is', () => {
    assert.equal(withoutRunnerCommands('::error title=x::a'), '\\u{3a}:error title=x::a');
    assert.equal(withoutRunnerCommands('a\n \t\u00a0\u3000::add-mask::b\r\n::c'), 'a\n \t\u00a0\u3000\\u{3a}:add-mask::b\r\n\\u{3a}:c');
    assert.equal(withoutRunnerCommands('a ##[group]b'), 'a \\u{23}#[group]b');
    assert.equal(withoutRunnerCommands('####[x]##vso[task.setvariable variable=a]b'), '##\\u{23}#[x]\\u{23}#vso[task.setvariable variable=a]b');
  });

  it('leaves everything else alone, and its own result too', () => {
    for (const text of ['', 'a::b::c', '## Heading', '### [link](x)', '#[attribute]', '##a-b[c]', ': :a', 'x\n\n\n']) {
      assert.equal(withoutRunnerCommands(text), text);
    }
    const once = withoutRunnerCommands('::a::b\n##[c]d\n:::e');
    assert.equal(withoutRunnerCommands(once), once);
  });

  it('is fast on text made to slow it down', () => {
    const started = Date.now();
    for (const piece of ['\n', ' ', '#', '##a', '\r', ': ']) withoutRunnerCommands(piece.repeat(1_000_000));
    assert.ok(Date.now() - started < 5000);
  });

  it('covers everything a command prints', () => {
    const written: string[] = [];
    const stream = { write: (text: string) => written.push(text) };
    const print = new Printer({ stdout: stream, stderr: stream } as unknown as CliIo);
    for (const write of [print.out, print.line, print.info, print.error]) write.call(print, 'a\n::error::##[add-mask]b');
    assert.equal(written.length, 4);
    for (const text of written) assert.ok(text.includes('a\n\\u{3a}:error::\\u{23}#[add-mask]b'), text);
  });
});

describe('Redactor', () => {
  it('removes registered secrets wherever they appear', () => {
    const r = new Redactor();
    r.add('s3cr3t-value-123456');
    r.add('short');
    assert.equal(r.size, 1, 'values under 8 characters are not registered');
    assert.equal(r.redact('key=s3cr3t-value-123456 and again s3cr3t-value-123456'), `key=${REDACTED} and again ${REDACTED}`);
  });

  it('removes key-shaped strings even when unregistered', () => {
    const r = new Redactor();
    const samples = [
      'sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz012345',
      'sk-proj-AbCdEfGhIjKlMnOpQrStUvWx',
      'AKIAABCDEFGHIJKLMNOP',
      'ghp_abcdefghijklmnopqrstuvwxyz0123',
    ];
    for (const s of samples) {
      const out = r.redact(`before ${s} after`);
      assert.ok(!out.includes(s), `${s} must be redacted`);
      assert.match(out, /\[redacted\]/);
    }
    assert.equal(r.redact('Authorization: Bearer abcdefghijklmnop'), `Authorization: Bearer ${REDACTED}`);
    assert.equal(r.redact('authorization=abcdefghijk'), `authorization=${REDACTED}`);
    assert.equal(r.redact('curl -H "x-api-key: abcdef123456"'), `curl -H "x-api-key: ${REDACTED}"`);
    assert.equal(r.redact('{"api_key":"abcdefgh12345"}'), `{"api_key":"${REDACTED}"}`);
  });

  it('does not touch ordinary text or digests', () => {
    const r = new Redactor();
    const text = 'sha256 3f2a9c0d1e2b4a5f3f2a9c0d1e2b4a5f, input_tokens: 1834, 4 tokens';
    assert.equal(r.redact(text), text);
  });

  it('redacts credential headers by name', () => {
    assert.deepEqual(redactHeaders({ Authorization: 'Bearer x', 'x-api-key': 'k', 'content-type': 'application/json' }), {
      Authorization: REDACTED,
      'x-api-key': REDACTED,
      'content-type': 'application/json',
    });
  });

  it('masks secrets with prefix, length and digest only', () => {
    const value = 'sk-ant-0123456789abcdef';
    const masked = maskSecret(value);
    assert.match(masked, /^sk-a…\(23 chars, #[0-9a-f]{8}\)$/);
    assert.ok(!masked.includes('0123456789'));
    assert.match(maskSecret('12345678'), /^12…\(8 chars, #/);
    assert.match(maskSecret('1234'), /^…\(4 chars, #/);
  });
});
