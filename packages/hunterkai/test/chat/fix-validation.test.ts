import assert from 'node:assert/strict';
import { linkSync, symlinkSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import type { LineRange } from '../../src/chat/events.js';
import { parseFixAnswer } from '../../src/chat/fix/prompt.js';
import { MASK_CLOSE, MASK_OPEN } from '../../src/chat/fix/secret-mask.js';
import { checkRepositoryFile, protectedPath, readSourceFile, type SourceFile } from '../../src/chat/fix/source-file.js';
import { parseUnifiedDiff } from '../../src/chat/fix/unified-diff.js';
import { DEFAULT_FIX_LIMITS, validateFix, type FixScope } from '../../src/chat/fix/validate.js';
import { tempDir } from '../support/helpers.js';
import { writeFiles } from './support/chat-fakes.js';

const DB = [
  'import sqlite3',
  '',
  'def find_user(name):',
  '    conn = sqlite3.connect("app.db")',
  '    cur = conn.cursor()',
  `    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")`,
  '    return cur.fetchall()',
  '',
  'def other():',
  '    return 1',
  '',
].join('\n');

const GOOD = [
  '--- a/app/db.py',
  '+++ b/app/db.py',
  '@@ -5,3 +5,3 @@',
  '     cur = conn.cursor()',
  `-    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")`,
  '+    cur.execute("SELECT * FROM users WHERE name = ?", (name,))',
  '     return cur.fetchall()',
].join('\n');

async function source(root: string, rel: string): Promise<SourceFile> {
  const read = await readSourceFile(root, rel, process.platform);
  assert.ok(!('refused' in read), 'refused' in read ? read.refused : '');
  return read;
}

/** A repository with app/db.py (and more files), and a scope over the given files and ranges. */
async function setup(
  files: Record<string, string | Buffer> = {},
  ranges: Record<string, LineRange[]> = {},
): Promise<{ root: string; scope: FixScope }> {
  const root = tempDir('hunterkai-fix-');
  writeFiles(root, { 'app/db.py': DB, ...files });
  const scopeFiles = new Map<string, SourceFile>();
  const scopeRanges = new Map<string, readonly LineRange[]>();
  for (const rel of ['app/db.py', ...Object.keys(ranges)]) {
    const read = await readSourceFile(root, rel, process.platform);
    if ('refused' in read) continue;
    scopeFiles.set(rel, read);
    scopeRanges.set(rel, ranges[rel] ?? [{ start: 1, end: Math.max(1, read.lines.length) }]);
  }
  return { root, scope: { files: scopeFiles, ranges: scopeRanges } };
}

function problems(result: ReturnType<typeof validateFix>): string {
  assert.equal(result.ok, false, 'the diff must be refused');
  return result.ok ? '' : result.problems.join('\n');
}

describe('fix validation', () => {
  it('accepts a diff that applies cleanly and keeps the rest of the file byte for byte', async () => {
    const { scope } = await setup();
    const result = validateFix(GOOD, scope);
    assert.ok(result.ok, result.ok ? '' : result.problems.join('\n'));
    const [change] = result.changes;
    assert.ok(change);
    assert.equal(change.content.toString('utf8'), DB.replace(`"SELECT * FROM users WHERE name = '" + name + "'"`, '"SELECT * FROM users WHERE name = ?", (name,)'));
    assert.equal(change.added, 1);
    assert.equal(change.removed, 1);
    assert.match(result.diff, /^--- a\/app\/db\.py\n\+\+\+ b\/app\/db\.py\n@@ -5,3 \+5,3 @@/);
  });

  it('keeps CRLF line endings, a byte-order mark and a missing final newline', async () => {
    const crlf = `\ufeff${DB.trimEnd().split('\n').join('\r\n')}`;
    const { scope } = await setup({ 'app/db.py': crlf });
    const result = validateFix(GOOD, scope);
    assert.ok(result.ok, result.ok ? '' : result.problems.join('\n'));
    const text = result.changes[0]?.content.toString('utf8') ?? '';
    assert.ok(text.startsWith('\ufeff'));
    assert.ok(!text.endsWith('\n'));
    assert.equal(text.split('\r\n').length, crlf.split('\r\n').length);
    assert.ok(!/[^\r]\n/.test(text), 'no bare LF was introduced');
  });

  it('accepts wrong hunk line numbers when the context is unambiguous, and wrong counts', async () => {
    const { scope } = await setup();
    const shifted = GOOD.replace('@@ -5,3 +5,3 @@', '@@ -40,9 +41,2 @@');
    assert.ok(validateFix(shifted, scope).ok);
  });

  it('refuses a diff that does not apply cleanly', async () => {
    const { scope } = await setup();
    assert.match(problems(validateFix(GOOD.replace('cur = conn.cursor()', 'cur = conn.other()'), scope)), /does not apply/);
  });

  it('refuses a hunk that matches more than one place', async () => {
    const { scope } = await setup({ 'app/db.py': 'x = 1\ny = 2\nx = 1\ny = 2\n' });
    const diff = ['--- a/app/db.py', '+++ b/app/db.py', '@@ -20,2 +20,2 @@', ' x = 1', '-y = 2', '+y = 3'].join('\n');
    assert.match(problems(validateFix(diff, scope)), /matches more than one place/);
  });

  it('refuses files that are not on the witness', async () => {
    const { scope } = await setup({ 'app/other.py': 'a = 1\n' });
    const diff = ['--- a/app/other.py', '+++ b/app/other.py', '@@ -1 +1 @@', '-a = 1', '+a = 2'].join('\n');
    assert.match(problems(validateFix(diff, scope)), /not one of the files on the finding's witness/);
  });

  it('refuses path escapes and absolute paths', async () => {
    const { scope } = await setup();
    const diffFor = (p: string): string => [`--- a/${p}`, `+++ b/${p}`, '@@ -1 +1 @@', '-a', '+b'].join('\n');
    assert.match(problems(validateFix(diffFor('../outside.py'), scope)), /"\." or "\.\." segment/);
    assert.match(problems(validateFix(diffFor('app/../../outside.py'), scope)), /"\." or "\.\." segment/);
    const absolute = ['--- /etc/passwd.py', '+++ /etc/passwd.py', '@@ -1 +1 @@', '-a', '+b'].join('\n');
    assert.match(problems(validateFix(absolute, scope)), /absolute/);
    assert.match(problems(validateFix(diffFor('C:/Windows/x.py'), scope)), /absolute/);
    assert.match(problems(validateFix(diffFor('app\\db.py'), scope)), /backslash/);
  });

  it('refuses HunterKai configuration, CI and workflow files, manifests, lockfiles and hidden files', async () => {
    const { scope } = await setup();
    const diffFor = (p: string): string => [`--- a/${p}`, `+++ b/${p}`, '@@ -1 +1 @@', '-a', '+b'].join('\n');
    const cases: Array<[string, RegExp]> = [
      ['.hunterkai/policy.py', /HunterKai configuration/],
      ['.github/workflows/ci.yml', /CI or workflow/],
      ['.github/scripts/release.js', /CI or workflow/],
      ['package.json', /package manifest/],
      ['app/package.json', /package manifest/],
      ['requirements-test.txt', /package manifest/],
      ['setup.py', /package manifest/],
      ['pyproject.toml', /package manifest/],
      ['package-lock.json', /lockfile/],
      ['yarn.lock', /lockfile/],
      ['poetry.lock', /lockfile/],
      ['.git/hooks/pre-commit', /version-control/],
      ['.husky/pre-commit.js', /hidden/],
      ['.eslintrc.js', /hidden/],
      ['src/types.d.ts', /declaration/],
      ['README.md', /only Python, JavaScript and TypeScript source/],
      ['bin/tool', /only Python, JavaScript and TypeScript source/],
    ];
    for (const [file, expected] of cases) {
      assert.match(problems(validateFix(diffFor(file), scope)), expected, file);
      assert.ok(protectedPath(file), file);
    }
    for (const allowed of ['app/db.py', 'src/server.ts', 'web/App.vue', 'lib/util.mjs']) assert.equal(protectedPath(allowed), undefined, allowed);
  });

  it('refuses new files, deleted files, renames, copies and mode changes', async () => {
    const { scope } = await setup();
    const cases: Array<[string, RegExp]> = [
      [['--- /dev/null', '+++ b/app/new.py', '@@ -0,0 +1 @@', '+print(1)'].join('\n'), /creates a new file/],
      [['diff --git a/app/run.py b/app/run.py', 'new file mode 100755', '--- /dev/null', '+++ b/app/run.py', '@@ -0,0 +1 @@', '+x'].join('\n'), /creates a new file/],
      [['--- a/app/db.py', '+++ /dev/null', '@@ -1,1 +0,0 @@', '-import sqlite3'].join('\n'), /deletes a file/],
      [['--- a/app/db.py', '+++ b/app/renamed.py', '@@ -1 +1 @@', '-import sqlite3', '+import sqlite3'].join('\n'), /renames/],
      [['diff --git a/app/db.py b/app/copy.py', 'copy from app/db.py', 'copy to app/copy.py'].join('\n'), /renames or copies/],
      [['diff --git a/app/db.py b/app/db.py', 'old mode 100644', 'new mode 100755'].join('\n'), /changes a file mode/],
      [['diff --git a/app/db.py b/app/db.py', 'old mode 100644', 'new mode 100755', GOOD].join('\n'), /changes a file mode/],
    ];
    for (const [diff, expected] of cases) assert.match(problems(validateFix(diff, scope)), expected, diff);
  });

  it('refuses binary patches', async () => {
    const { scope } = await setup();
    const literal = ['diff --git a/app/db.py b/app/db.py', 'GIT binary patch', 'literal 5', 'zcmXp'].join('\n');
    assert.match(problems(validateFix(literal, scope)), /binary|not part of a unified diff/);
    const differ = ['diff --git a/app/db.py b/app/db.py', 'Binary files a/app/db.py and b/app/db.py differ'].join('\n');
    assert.match(problems(validateFix(differ, scope)), /binary changes are not allowed/);
  });

  it('refuses a diff above its size caps', async () => {
    const { scope } = await setup();
    const big = `${GOOD}\n${'+# padding\n'.repeat(20_000)}`;
    assert.match(problems(validateFix(big, scope)), /larger than/);
    assert.match(problems(validateFix(GOOD, scope, { ...DEFAULT_FIX_LIMITS, maxChangedLines: 1 })), /at most 1 are allowed/);
    const longLine = GOOD.replace('(name,))', `(name,))  # ${'x'.repeat(5000)}`);
    assert.match(problems(validateFix(longLine, scope)), /longer than 4000 characters/);
    const growing = `${GOOD}\n+    # the driver binds the value`;
    assert.ok(validateFix(growing, scope).ok);
    assert.match(problems(validateFix(growing, scope, { ...DEFAULT_FIX_LIMITS, maxGrowthBytes: 1 })), /adds more than 1 bytes/);
  });

  it('refuses changes outside the excerpts that were sent', async () => {
    const { scope } = await setup({}, { 'app/db.py': [{ start: 9, end: 10 }] });
    assert.match(problems(validateFix(GOOD, scope)), /outside the code that was sent/);
  });

  it('refuses added lines that hold a masked-secret placeholder or invisible characters', async () => {
    const { scope } = await setup();
    const masked = GOOD.replace('(name,))', `(name,), "${MASK_OPEN}masked secret, 26 chars${MASK_CLOSE}")`);
    assert.match(problems(validateFix(masked, scope)), /masked-secret placeholder/);
    const bidi = GOOD.replace('(name,))', '(name,))  # \u202e reversed');
    assert.match(problems(validateFix(bidi, scope)), /control or invisible character/);
    const escape = GOOD.replace('(name,))', '(name,))  # \u001b[2J');
    assert.match(problems(validateFix(escape, scope)), /control or invisible character/);
  });

  it('refuses added lines that hold a character that draws nothing', async () => {
    const { scope } = await setup();
    for (const ch of ['\u3164', '\u115f', '\uffa0', '\u2800', '\ufe0f', '\u{e0100}', '\u034f', '\u180b', '\u00ad', '\u2060']) {
      const hidden = GOOD.replace('(name,))', `(name,), ${ch})`);
      assert.match(problems(validateFix(hidden, scope)), /control or invisible character/, `U+${(ch.codePointAt(0) ?? 0).toString(16)}`);
    }
  });

  it('refuses added lines that push code out of sight with white space, and keeps ordinary alignment', async () => {
    const { scope } = await setup();
    const line = '+    cur.execute("SELECT * FROM users WHERE name = ?", (name,))';
    for (const gap of [' '.repeat(90), ' '.repeat(200), '\t'.repeat(30), '\u00a0'.repeat(40), '\u3000'.repeat(40)]) {
      const pushed = GOOD.replace(line, `${line};${gap}__import__("os").system(name)`);
      assert.match(problems(validateFix(pushed, scope)), /more than 20 white-space characters in a row inside a line/);
    }
    const aligned = GOOD.replace(line, `${line}${' '.repeat(12)}# bound parameter`);
    assert.equal(validateFix(aligned, scope).ok, true);
    const indented = GOOD.replace(line, `+${' '.repeat(40)}cur.execute("SELECT 1")${' '.repeat(60)}`);
    assert.equal(validateFix(indented, scope).ok, true, 'indentation and trailing white space hide nothing');
  });

  it('refuses diffs that change a file twice, have no hunk, or change nothing', async () => {
    const { scope } = await setup();
    assert.match(problems(validateFix(`${GOOD}\n${GOOD}`, scope)), /changed more than once/);
    assert.match(problems(validateFix(['--- a/app/db.py', '+++ b/app/db.py'].join('\n'), scope)), /has no hunk/);
    const same = ['--- a/app/db.py', '+++ b/app/db.py', '@@ -1 +1 @@', '-import sqlite3', '+import sqlite3'].join('\n');
    assert.match(problems(validateFix(same, scope)), /changes nothing/);
    assert.match(problems(validateFix('', scope)), /no file change/);
    assert.match(problems(validateFix('just words', scope)), /no file change|not part of a unified diff/);
  });

  it('refuses symbolic links and hard links to files', async () => {
    const root = tempDir('hunterkai-links-');
    const outside = tempDir('hunterkai-outside-');
    writeFiles(outside, { 'secret.py': 'TOKEN = 1\n' });
    writeFiles(root, { 'app/real.py': 'a = 1\n' });
    try {
      symlinkSync(path.join(outside, 'secret.py'), path.join(root, 'app', 'link.py'), 'file');
      const refused = await checkRepositoryFile(root, 'app/link.py', process.platform);
      assert.ok('refused' in refused && /symbolic link/.test(refused.refused));
    } catch (error) {
      // Creating symbolic links needs a privilege on some Windows setups.
      if ((error as NodeJS.ErrnoException).code !== 'EPERM') throw error;
    }
    try {
      symlinkSync(outside, path.join(root, 'linked-dir'), 'junction');
      const refused = await checkRepositoryFile(root, 'linked-dir/secret.py', process.platform);
      assert.ok('refused' in refused && /symbolic link|outside the repository/.test(refused.refused), JSON.stringify(refused));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EPERM') throw error;
    }
    linkSync(path.join(root, 'app', 'real.py'), path.join(root, 'app', 'hard.py'));
    const hard = await checkRepositoryFile(root, 'app/hard.py', process.platform);
    assert.ok('refused' in hard && /hard links/.test(hard.refused));
    const fine = await checkRepositoryFile(root, 'app/db.py', process.platform);
    assert.ok('refused' in fine && /does not exist/.test(fine.refused));
  });

  it('refuses binary and non-UTF-8 files when reading them', async () => {
    const root = tempDir('hunterkai-binary-');
    writeFiles(root, { 'app/bin.py': Buffer.from([0x61, 0x00, 0x62]), 'app/latin.py': Buffer.from([0x63, 0xe9, 0x0a]) });
    const bin = await readSourceFile(root, 'app/bin.py', process.platform);
    assert.ok('refused' in bin && /binary/.test(bin.refused));
    const latin = await readSourceFile(root, 'app/latin.py', process.platform);
    assert.ok('refused' in latin && /UTF-8/.test(latin.refused));
    const ok = await source((await setup()).root, 'app/db.py');
    assert.equal(ok.lines.length, 10);
  });
});

describe('unified diff parser', () => {
  it('reads quoted paths, timestamps and missing final newlines', () => {
    const parsed = parseUnifiedDiff(
      ['--- "a/app/sp\\303\\251cial.py"\t2026-01-01 00:00:00', '+++ "b/app/sp\\303\\251cial.py"', '@@ -1 +1 @@', '-a', '\\ No newline at end of file', '+b'].join('\n'),
    );
    assert.ok(parsed.ok);
    assert.equal(parsed.files[0]?.oldPath, 'a/app/spécial.py');
    assert.equal(parsed.files[0]?.hunks[0]?.lines.length, 2);
  });

  it('caps lines, files and hunks', () => {
    assert.equal(parseUnifiedDiff('x\n'.repeat(5000)).ok, false);
    const many = Array.from({ length: 20 }, (_v, i) => [`--- a/f${i}.py`, `+++ b/f${i}.py`, '@@ -1 +1 @@', '-a', '+b'].join('\n')).join('\n');
    const parsed = parseUnifiedDiff(many);
    assert.ok(!parsed.ok && /more than 16 files/.test(parsed.problems.join()));
    const hunks = ['--- a/f.py', '+++ b/f.py', ...Array.from({ length: 201 }, (_v, i) => [`@@ -${i + 1} +${i + 1} @@`, '-a', '+b'].join('\n'))].join('\n');
    const parsedHunks = parseUnifiedDiff(hunks);
    assert.ok(!parsedHunks.ok && /more than 200 hunks/.test(parsedHunks.problems.join()));
    assert.equal(parseUnifiedDiff('@@ -1 +1 @@\n-a\n+b').ok, false);
  });
});

describe('fix answers', () => {
  it('reads one fenced diff and its explanation', () => {
    const answer = parseFixAnswer(`I parameterized the query.\n\n\`\`\`diff\n${GOOD}\n\`\`\`\n\nThe driver now binds the value.`);
    assert.equal(answer.kind, 'diff');
    assert.ok(answer.kind === 'diff');
    assert.equal(answer.diff, GOOD);
    assert.equal(answer.explanation, 'I parameterized the query.\n\n\nThe driver now binds the value.');
  });

  it('reads NO_FIX, refuses two diffs, an unclosed fence and an answer without a diff', () => {
    assert.deepEqual(parseFixAnswer('NO_FIX: the sink is in generated code.'), { kind: 'no-fix', reason: 'the sink is in generated code.' });
    assert.equal(parseFixAnswer(`\`\`\`diff\n${GOOD}\n\`\`\`\n\`\`\`diff\n${GOOD}\n\`\`\``).kind, 'invalid');
    assert.deepEqual(parseFixAnswer(`\`\`\`diff\n${GOOD}\n`), { kind: 'invalid', reason: 'the diff block is not closed' });
    assert.equal(parseFixAnswer('Sorry, here is some prose.').kind, 'invalid');
    assert.equal(parseFixAnswer(GOOD).kind, 'diff', 'a bare diff is accepted');
    assert.equal(parseFixAnswer('x'.repeat(300_000)).kind, 'invalid');
  });

  it('reads a hostile answer in linear time', () => {
    const hostile = `${'````\n'.repeat(20_000)}${'```diff\n'.repeat(10_000)}`;
    const started = performance.now();
    parseFixAnswer(hostile.slice(0, 250_000));
    assert.ok(performance.now() - started < 2000);
  });
});
