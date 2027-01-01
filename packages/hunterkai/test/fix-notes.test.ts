/**
 * Fix notes ship with the package: the build copies `rules/fix-notes/` into `fix-notes/`, the
 * package's `files` list includes it, `npm pack` lists every note, and the chat engine finds them.
 */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { FIX_NOTE_ID_PATTERN, MAX_NOTE_BYTES, findFixNotesDir, fixNoteReader } from '../src/chat/fix-notes.js';
import { packageInfo } from '../src/package-info.js';
import { RepoEngine, ScriptedModel, eventsOf, flowFinding, openSession, writeFiles } from './chat/support/chat-fakes.js';
import { baseEnv, tempDir } from './support/helpers.js';

const root = packageInfo().root;
const repositoryRoot = path.resolve(root, '..', '..');
const sourceNotes = path.join(repositoryRoot, 'rules', 'fix-notes');
const copyScript = path.join(root, 'scripts', 'copy-fix-notes.mjs');

function noteFiles(dir: string): string[] {
  return readdirSync(dir)
    .filter((name) => name.endsWith('.md'))
    .sort();
}

/** Run the copy script as the build does. */
function copy(...args: string[]): { status: number | null; stdout: string; stderr: string } {
  const result = spawnSync(process.execPath, [copyScript, ...args], { encoding: 'utf8', env: baseEnv() });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

/** The path of npm's command-line program next to the running Node.js, if there is one. */
function npmProgram(): string | undefined {
  const fromEnv = process.env.npm_execpath;
  if (fromEnv !== undefined && /npm-cli\.c?js$/.test(fromEnv) && existsSync(fromEnv)) return fromEnv;
  const bin = path.dirname(process.execPath);
  for (const candidate of [
    path.join(bin, 'node_modules', 'npm', 'bin', 'npm-cli.js'),
    path.join(bin, '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js'),
  ]) {
    if (existsSync(candidate)) return candidate;
  }
  return undefined;
}

describe('the build copy of the fix notes', () => {
  it('makes the target hold exactly the source notes, and changes nothing the second time', () => {
    const source = tempDir('hunterkai-notes-source-');
    const target = path.join(tempDir('hunterkai-notes-target-'), 'fix-notes');
    writeFileSync(path.join(source, 'path-confine.md'), '# Confine paths\n');
    writeFileSync(path.join(source, 'sql-parameterize.md'), '# Parameterize queries\n');
    writeFileSync(path.join(source, 'README.txt'), 'not a note');

    const first = copy(source, target);
    assert.equal(first.status, 0, first.stderr);
    assert.match(first.stdout, /2 in the package \(2 written, 0 removed\)/);
    assert.deepEqual(noteFiles(target), ['path-confine.md', 'sql-parameterize.md']);
    assert.equal(readFileSync(path.join(target, 'path-confine.md'), 'utf8'), '# Confine paths\n');

    const second = copy(source, target);
    assert.match(second.stdout, /2 in the package \(0 written, 0 removed\)/);

    writeFileSync(path.join(source, 'path-confine.md'), '# Confine paths, revised\n');
    writeFileSync(path.join(target, 'retired-note.md'), 'a note that no longer exists');
    const third = copy(source, target);
    assert.match(third.stdout, /1 written, 1 removed/);
    assert.deepEqual(noteFiles(target), ['path-confine.md', 'sql-parameterize.md']);
    assert.equal(readFileSync(path.join(target, 'path-confine.md'), 'utf8'), '# Confine paths, revised\n');
  });

  it('fails when the source has no note, does not exist, or holds a note the chat engine would refuse', () => {
    const target = path.join(tempDir('hunterkai-notes-target-'), 'fix-notes');
    const empty = tempDir('hunterkai-notes-empty-');
    const none = copy(empty, target);
    assert.equal(none.status, 1);
    assert.match(none.stderr, /holds no fix notes/);

    const missing = copy(path.join(empty, 'absent'), target);
    assert.equal(missing.status, 1);
    assert.match(missing.stderr, /does not exist; build from a full checkout/);

    const badName = tempDir('hunterkai-notes-bad-name-');
    writeFileSync(path.join(badName, 'Not_A_Valid_Name.md'), '# x\n');
    const bad = copy(badName, target);
    assert.equal(bad.status, 1);
    assert.match(bad.stderr, /not a valid fix note name/);
    assert.equal(existsSync(target), false, 'nothing is written when the source is refused');
  });
});

describe('the shipped fix notes', () => {
  it('keeps every note readable by the chat engine', async () => {
    const names = noteFiles(sourceNotes);
    assert.ok(names.length >= 30, `found ${names.length} notes in the repository`);
    for (const name of names) {
      const id = name.slice(0, -'.md'.length);
      assert.match(id, FIX_NOTE_ID_PATTERN, name);
      const text = readFileSync(path.join(sourceNotes, name), 'utf8');
      assert.ok(Buffer.byteLength(text) <= MAX_NOTE_BYTES, `${name} is larger than the reader accepts`);
      assert.equal(await fixNoteReader(sourceNotes).read(id), text, name);
    }
  });

  it('lists fix-notes/ in the files of the package', () => {
    const manifest = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8')) as {
      files: string[];
      scripts: Record<string, string>;
    };
    assert.ok(manifest.files.includes('fix-notes/'));
    assert.match(manifest.scripts.build ?? '', /copy-fix-notes\.mjs/, 'the build step copies the notes');
  });

  it('puts every note in the packed file list', { timeout: 120_000 }, (t) => {
    const npm = npmProgram();
    if (npm === undefined) {
      t.skip('npm was not found next to this Node.js');
      return;
    }
    // The build makes this copy; here it is made the same way so the list can be checked without a build.
    const built = copy();
    assert.equal(built.status, 0, built.stderr);

    const result = spawnSync(process.execPath, [npm, 'pack', '--dry-run', '--json', '--ignore-scripts'], {
      cwd: root,
      encoding: 'utf8',
      env: { ...baseEnv(), npm_config_audit: 'false', npm_config_fund: 'false', npm_config_update_notifier: 'false' },
    });
    assert.equal(result.status, 0, result.stderr);
    const parsed = JSON.parse(result.stdout) as Array<{ files: Array<{ path: string }> }>;
    const packed = (parsed[0]?.files ?? []).map((file) => file.path.replaceAll('\\', '/'));
    const expected = noteFiles(sourceNotes).map((name) => `fix-notes/${name}`);
    for (const file of expected) assert.ok(packed.includes(file), `${file} is missing from the packed files`);
    assert.deepEqual(
      packed.filter((file) => file.startsWith('fix-notes/')).sort(),
      expected,
      'the package holds the notes of the repository and nothing else under fix-notes/',
    );
    for (const file of ['package.json', 'prices.json', 'README.md', 'LICENSE']) assert.ok(packed.includes(file), file);
    assert.ok(!packed.some((file) => file.startsWith('test') || file.startsWith('src/') || file.startsWith('scripts/')), packed.join(', '));
  });
});

describe('finding the notes of an installation', () => {
  it("prefers the package's own directory", async () => {
    const pkg = tempDir('hunterkai-notes-package-');
    mkdirSync(path.join(pkg, 'fix-notes'));
    assert.equal(await findFixNotesDir(pkg), path.join(pkg, 'fix-notes'));
  });

  it("falls back to the repository's notes in a source checkout that was not built", async () => {
    const repo = tempDir('hunterkai-notes-checkout-');
    mkdirSync(path.join(repo, 'packages', 'hunterkai'), { recursive: true });
    mkdirSync(path.join(repo, 'rules', 'fix-notes'), { recursive: true });
    writeFileSync(path.join(repo, 'Cargo.toml'), '[workspace]\n');
    assert.equal(await findFixNotesDir(path.join(repo, 'packages', 'hunterkai')), path.join(repo, 'rules', 'fix-notes'));
  });

  it('finds nothing for an installation that has neither', async () => {
    const globalInstall = tempDir('hunterkai-notes-installed-');
    mkdirSync(path.join(globalInstall, 'lib', 'node_modules', 'hunterkai'), { recursive: true });
    mkdirSync(path.join(globalInstall, 'lib', 'rules', 'fix-notes'), { recursive: true });
    assert.equal(await findFixNotesDir(path.join(globalInstall, 'lib', 'node_modules', 'hunterkai')), undefined);

    const lookalike = tempDir('hunterkai-notes-lookalike-');
    mkdirSync(path.join(lookalike, 'packages', 'hunterkai'), { recursive: true });
    mkdirSync(path.join(lookalike, 'rules', 'fix-notes'), { recursive: true });
    assert.equal(
      await findFixNotesDir(path.join(lookalike, 'packages', 'hunterkai')),
      undefined,
      'a directory named like a checkout without its Cargo.toml is not one',
    );
  });

  it('finds this repository checkout, so a development run has its notes', async () => {
    const dir = await findFixNotesDir(root);
    assert.ok(dir !== undefined && (dir === path.join(root, 'fix-notes') || dir === sourceNotes), String(dir));
    assert.match((await fixNoteReader(dir).read('path-confine')) ?? '', /^# Confine file paths to a base directory/);
  });
});

describe('the chat tool fix_note', () => {
  it("reads the note from this package's own notes, with no directory given", async () => {
    const steps = [
      { calls: [{ name: 'scan' }] },
      { calls: [{ name: 'fix_note', input: { id: 'HK-0001' } }] },
      { text: 'Use a bind parameter.' },
    ];
    const engine = (repo: string): RepoEngine => {
      writeFiles(repo, { 'app/views.py': 'def search(q):\n    return q\n', 'app/db.py': 'def find(q):\n    run(q)\n' });
      return new RepoEngine(repo, () => [
        flowFinding({ occurrence: 'hk1-00000000000000000000cccc', source: { path: 'app/views.py', line: 1 }, sink: { path: 'app/db.py', line: 2 } }),
      ]);
    };
    const { session, events } = await openSession({ model: new ScriptedModel(steps), engine });
    try {
      assert.equal((await session.send('How do I fix HK-0001?')).outcome, 'completed');
      const note = eventsOf(events, 'tool_result').find((r) => r.name === 'fix_note');
      assert.equal(note?.ok, true);
      assert.match(note?.output ?? '', /fix note "sql-parameterize" for HK-0001/);
      assert.doesNotMatch(note?.output ?? '', /not installed/);
      assert.match(note?.output ?? '', /^# /m, 'the note text follows the heading line');
    } finally {
      await session.close();
    }
  });
});
