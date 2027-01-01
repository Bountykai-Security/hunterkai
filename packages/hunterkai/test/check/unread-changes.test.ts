/** Which of the files that a scan did not read in full are part of the change. */

import assert from 'node:assert/strict';
import { chmodSync, rmSync, symlinkSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import type { AllNew } from '../../src/check/base.js';
import { readHeldFiles } from '../../src/check/held-files.js';
import { unreadChanges, type UnreadChanges } from '../../src/check/unread-changes.js';
import { locateGit } from '../../src/engine/git.js';
import { openHistory, type RepositoryHistory } from '../../src/engine/repository-history.js';
import type { DirRow, FileRow, SkippedChanges } from '../../src/types.js';
import { GitProject, hasGit } from '../support/git-project.js';
import { baseEnv } from '../support/helpers.js';

async function historyOf(root: string): Promise<RepositoryHistory> {
  const program = await locateGit(baseEnv(), process.platform, root);
  const history = await openHistory({ program: program ?? 'git', root, trusted: false, env: baseEnv(), platform: process.platform });
  assert.ok(history !== undefined);
  return history;
}

/** What a scan with these rows did not read of what changed in `root` since the commit `base`. */
async function unread(root: string, base: string, rows: readonly FileRow[] | undefined, folders: readonly DirRow[] = [], named?: SkippedChanges): Promise<UnreadChanges> {
  const from = base === 'not-pushed' || base === 'no-commit' ? (base satisfies AllNew) : { commit: base, name: 'base' };
  return unreadChanges(rows, folders, root, await readHeldFiles(await historyOf(root), root, from), named);
}

function skipped(file: string, rule: Extract<FileRow, { status: 'skipped' }>['rule'] = 'too-large'): FileRow {
  return { path: file, kind: { source: 'python' }, size: 10, status: 'skipped', rule } as FileRow;
}

describe('what a scan did not read of a change', { skip: hasGit() ? false : 'there is no Git here' }, () => {
  it('names a file that differs from the base, committed or not, and one that the base does not hold', async () => {
    const project = GitProject.create();
    const base = project.commit({ 'same.py': 'a = 1\n', 'committed.py': 'a = 1\n', 'edited.py': 'a = 1\n', 'lines.py': 'a = 1\nb = 2\n', 'notes.txt': 'a\n' });
    project.commit({ 'committed.py': 'a = 2\n' });
    project.write({ 'edited.py': 'a = 3\n', 'fresh.py': 'a = 1\n', 'ignored.py': 'a = 1\n', 'lines.py': 'a = 1\r\nb = 2\r\n', 'notes.txt': 'b\n' });
    const rows: FileRow[] = [
      ...['same.py', 'committed.py', 'edited.py', 'fresh.py', 'lines.py'].map((file) => skipped(file)),
      skipped('ignored.py', 'git-ignored'),
      { path: 'notes.txt', kind: 'other', size: 2, status: 'skipped', rule: 'documentation' } as unknown as FileRow,
      { path: 'read.py', kind: { source: 'python' }, size: 2, status: 'analysed' },
    ];
    const { files, more, closed } = await unread(project.folder, base, rows);
    assert.deepEqual(files.map((file) => file.path), ['committed.py', 'edited.py', 'fresh.py']);
    assert.ok(files.every((file) => file.why.startsWith('not read')), JSON.stringify(files));
    assert.equal(more, 0);
    assert.deepEqual(closed, []);
    // An ignored file is part of the change as soon as Git holds it.
    project.git('add', '--force', 'ignored.py');
    assert.deepEqual((await unread(project.folder, base, rows)).files.at(-1), { path: 'ignored.py', why: 'not read: named in .gitignore' });
  });

  it('compares a folder below the top with the same folder of the base', async () => {
    const project = GitProject.create();
    const base = project.commit({ 'service/same.py': 'a = 1\n', 'service/edited.py': 'a = 1\n', 'edited.py': 'a = 1\n' });
    project.write({ 'service/edited.py': 'a = 2\n' });
    const folder = path.join(project.folder, 'service');
    const { files } = await unread(folder, base, [skipped('same.py'), skipped('edited.py')]);
    assert.deepEqual(files.map((file) => file.path), ['edited.py']);
  });

  it('compares a link by the path it leads to', async (t) => {
    const linked = (target: string): GitProject | undefined => {
      const project = GitProject.create();
      project.write({ 'lib/target.py': 'a = 1\n' });
      try {
        symlinkSync(path.join('lib', target), path.join(project.folder, 'link.py'), 'file');
      } catch {
        return undefined;
      }
      return project;
    };
    const [project, again] = [linked('target.py'), linked('elsewhere.py')];
    // On Windows a person needs a right to make a link to a file.
    if (project === undefined || again === undefined) return t.skip('this user may not make a link to a file');
    const base = project.commit();
    assert.equal(project.git('cat-file', 'blob', 'HEAD:link.py'), 'lib/target.py');
    assert.deepEqual((await unread(project.folder, base, [skipped('link.py', 'symlink')])).files, []);
    const other = again.commit();
    project.git('fetch', '--quiet', again.folder);
    assert.equal((await unread(project.folder, other, [skipped('link.py', 'symlink')])).files.length, 1);
  });

  it('counts everything as new without a commit, but what the project ignores', async () => {
    const project = GitProject.create();
    project.write({ 'fresh.py': 'a = 1\n' });
    const { files } = await unread(project.folder, 'no-commit', [skipped('fresh.py'), skipped('ignored.py', 'git-ignored')]);
    assert.deepEqual(files.map((file) => file.path), ['fresh.py']);
  });

  it('adds what the engine names, and counts what it does not', async () => {
    const project = GitProject.create();
    const base = project.commit({ 'app.py': 'a = 1\n' });
    const named: SkippedChanges['named'] = [
      { path: 'app.py', status: 'skipped', rule: 'git-ignored' },
      { path: 'vendor', status: 'skipped', rule: 'vendored', files: 3 },
    ];
    const { files, more } = await unread(project.folder, base, [], [], { files: 9, ignored: 1, named });
    assert.deepEqual(files.map((file) => file.path), ['app.py', 'vendor']);
    assert.match(files[1]?.why ?? '', /, 3 changed files in it$/);
    assert.equal(more, 5);
  });

  it('says that nobody can tell when the scan has too many files to list them, and names what is known all the same', async () => {
    const project = GitProject.create();
    const base = project.commit({ 'app.py': 'a = 1\n', 'web.js': 'a\n' });
    project.git('update-index', '--add', '--cacheinfo', `160000,${base},libs/shared`);
    project.write({ 'web.js': 'b\n' });
    const named: SkippedChanges['named'] = [{ path: 'app.py', status: 'skipped', rule: 'minified' }];
    const { files, more, closed, unknown } = await unread(project.folder, base, undefined, [], { files: 2, ignored: 0, named });
    assert.deepEqual([unknown, more, closed], [true, 1, []]);
    // Whether the scan read the other file, nobody knows.
    assert.deepEqual(files.map((file) => file.path), ['libs/shared', 'app.py']);
    assert.equal((await unread(project.folder, base, [])).unknown, undefined);
  });

  it('finds the changed files of a folder that was left out as a whole, committed or not', async () => {
    const project = GitProject.create();
    const base = project.commit({ 'build/gen.py': 'a = 1\n', 'build/notes.txt': 'a\n', 'app/site-packages/lib/one.py': 'a = 1\n', 'app/site-packages/two.js': 'a\n', 'app/views.py': 'a = 1\n' });
    const folders: DirRow[] = [
      { path: 'build', rule: 'git-ignored', files: 2 },
      { path: 'app/site-packages', rule: 'vendored', files: 2 },
      { path: '.git', rule: 'vcs-metadata', files: 9 },
    ];
    const rows: FileRow[] = [{ path: 'app/views.py', kind: { source: 'python' }, size: 2, status: 'analysed' }];
    const places = async (named?: SkippedChanges): Promise<UnreadChanges['files']> => (await unread(project.folder, base, rows, folders, named)).files;
    project.write({ 'build/notes.txt': 'b\n' });
    assert.deepEqual(await places(), []);
    project.write({ 'build/gen.py': 'a = 2\n' });
    const build = { path: 'build', why: 'not read: named in .gitignore, 1 changed file in it' };
    assert.deepEqual(await places(), [build]);
    // One is only staged, and one is committed and not on disk any more.
    project.commit({ 'app/site-packages/lib/three.py': 'a = 1\n' });
    project.write({ 'app/site-packages/two.js': 'b\n' });
    project.git('add', '--all');
    project.write({ 'app/site-packages/two.js': 'a\n' });
    rmSync(path.join(project.folder, 'app', 'site-packages', 'lib', 'three.py'));
    const packages = { path: 'app/site-packages', why: 'not read: installed packages, 2 changed files in it' };
    // The engine counts the committed ones. The row that holds all of them comes once.
    const named: SkippedChanges = { files: 1, ignored: 0, named: [{ path: 'app/site-packages', status: 'skipped', rule: 'vendored', files: 1 }] };
    assert.deepEqual(new Set(await places(named)), new Set([build, packages]));
  });

  it('knows no clean answer for a folder that it could not look into and in which Git holds code', { skip: process.platform === 'win32' || process.getuid?.() === 0 ? 'every folder can be opened here' : false }, async () => {
    const project = GitProject.create();
    const base = project.commit({ 'locked/app.py': 'a = 1\n', 'locked/b.js': 'a\n', 'locked/notes.txt': 'a\n', 'data/notes.txt': 'a\n' });
    const locked = path.join(project.folder, 'locked');
    const folder = (name: string): FileRow => ({ path: name, kind: 'other', size: 0, status: 'skipped', rule: 'unreadable' });
    chmodSync(locked, 0o000);
    try {
      const { files, closed } = await unread(project.folder, base, [folder('locked'), folder('data')]);
      assert.deepEqual(files, []);
      assert.deepEqual(closed, [{ path: 'locked', why: 'it could not be opened, and Git holds 2 files of code there' }]);
    } finally {
      chmodSync(locked, 0o755);
    }
  });

  it('knows no clean answer when the scan stopped before it came to a changed file', async () => {
    const project = GitProject.create();
    const base = project.commit({ 'app/a.py': 'a = 1\n', 'app/b.py': 'a = 1\n', 'gone.py': 'a = 1\n' });
    const rows: FileRow[] = [
      { path: 'app/a.py', kind: { source: 'python' }, size: 2, status: 'analysed' },
      { path: '.', kind: 'other', size: 0, status: 'capped', stage: 'universe', bound: '2 entries' },
    ];
    rmSync(path.join(project.folder, 'gone.py'));
    assert.deepEqual((await unread(project.folder, base, rows)).closed, []);
    project.write({ 'app/b.py': 'a = 2\n' });
    const { closed } = await unread(project.folder, base, rows);
    assert.deepEqual(closed.map((place) => place.path), ['']);
    assert.match(closed[0]?.why ?? '', /^there are more files than HunterKai looks at, and Git holds 2 files of code there$/);
  });

  it('names a submodule that is at another commit', async () => {
    const project = GitProject.create();
    const base = project.commit({ 'app.py': 'a = 1\n' });
    const points = (commit: string): string => project.git('update-index', '--add', '--cacheinfo', `160000,${commit},libs/shared`);
    points(base);
    const why = 'not read: a repository of its own, now at another commit. Run `hunterkai check` in it as well';
    assert.deepEqual((await unread(project.folder, base, [])).files, [{ path: 'libs/shared', why }]);
    project.git('commit', '--quiet', '--message', 'Add a submodule');
    const added = project.git('rev-parse', 'HEAD');
    assert.deepEqual((await unread(project.folder, added, [])).files, []);
    points(added);
    project.git('commit', '--quiet', '--message', 'Move it on');
    assert.deepEqual((await unread(project.folder, added, [])).files, [{ path: 'libs/shared', why }]);
  });
});
