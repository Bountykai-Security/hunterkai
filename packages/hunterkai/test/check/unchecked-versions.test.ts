/** Versions that a push can send and the scan did not see. Git is the one of this computer, and no engine is needed. */

import assert from 'node:assert/strict';
import { rmSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import type { AllNew } from '../../src/check/base.js';
import { mightBeRead } from '../../src/check/code-names.js';
import { readHeldFiles } from '../../src/check/held-files.js';
import { uncheckedVersions, type UncheckedVersions } from '../../src/check/unchecked-versions.js';
import { locateGit } from '../../src/engine/git.js';
import { openHistory } from '../../src/engine/repository-history.js';
import type { FileRow } from '../../src/types.js';
import { GitProject, hasGit } from '../support/git-project.js';
import { baseEnv } from '../support/helpers.js';

/** What a scan of `root` that read the files `read` did not see, compared with the commit `base`. Without `read`, the scan says nothing of its files. */
async function versions(root: string, base: string, read?: readonly string[], leftOut: readonly string[] = []): Promise<UncheckedVersions> {
  const program = await locateGit(baseEnv(), process.platform, root);
  const history = await openHistory({ program: program ?? 'git', root, trusted: false, env: baseEnv(), platform: process.platform });
  assert.ok(history !== undefined);
  const from = base === 'not-pushed' || base === 'no-commit' ? (base satisfies AllNew) : { commit: base, name: 'base' };
  const rows = read && [
    ...read.map((file): FileRow => ({ path: file, kind: { source: 'python' }, size: 1, status: 'analysed' })),
    ...leftOut.map((file): FileRow => ({ path: file, kind: 'other', size: 1, status: 'skipped', rule: 'unsupported-language' })),
  ];
  return uncheckedVersions(rows, root, history, await readHeldFiles(history, root, from));
}

const NOTHING: UncheckedVersions = { files: [], untold: [] };

describe('versions that no check has seen', { skip: hasGit() ? false : 'there is no Git here' }, () => {
  it('are in the last commit or in the index, and neither in the base nor on disk', async () => {
    const project = GitProject.create();
    const base = project.commit({ 'app/views.py': 'a = 1\n', 'app/other.py': 'a = 1\n' });
    const read = ['app/views.py', 'app/other.py', 'app/fresh.py'];
    const now = (): Promise<UncheckedVersions> => versions(project.folder, base, read);
    // A change on disk alone was seen by the scan.
    project.write({ 'app/views.py': 'a = 2\n', 'app/fresh.py': 'a = 1\n' });
    assert.deepEqual(await now(), NOTHING);
    project.commit();
    assert.deepEqual(await now(), NOTHING);
    // Repaired on disk only.
    project.write({ 'app/views.py': 'a = 3\n' });
    assert.deepEqual(await now(), { files: ['app/views.py'], untold: [] });
    project.git('add', '--all');
    assert.deepEqual(await now(), { files: ['app/views.py'], untold: [] });
    project.commit();
    assert.deepEqual(await now(), NOTHING);
    // Staged, then changed again.
    project.write({ 'app/other.py': 'a = 4\n' });
    project.git('add', '--all');
    project.write({ 'app/other.py': 'a = 5\n' });
    assert.deepEqual(await now(), { files: ['app/other.py'], untold: [] });
    project.commit();
    // Back to the base on disk, and gone from the disk. A scan does not list a file that is gone.
    project.write({ 'app/other.py': 'a = 1\n' });
    rmSync(path.join(project.folder, 'app', 'fresh.py'));
    assert.deepEqual(await versions(project.folder, base, ['app/views.py', 'app/other.py']), { files: ['app/fresh.py', 'app/other.py'], untold: [] });
    // What the base holds already is not sent again.
    assert.deepEqual(await versions(project.folder, project.git('rev-parse', 'HEAD'), ['app/views.py', 'app/other.py']), NOTHING);
  });

  it('are found before the first push and before the first commit, and in a folder below the top', async () => {
    const project = GitProject.create();
    project.write({ 'service/app.py': 'a = 1\n', 'app.py': 'a = 1\n' });
    project.git('add', '--all');
    project.write({ 'service/app.py': 'a = 2\n' });
    assert.deepEqual(await versions(project.folder, 'no-commit', ['service/app.py', 'app.py']), { files: ['service/app.py'], untold: [] });
    project.git('commit', '--quiet', '--message', 'Change');
    assert.deepEqual(await versions(project.folder, 'not-pushed', ['service/app.py', 'app.py']), { files: ['service/app.py'], untold: [] });
    assert.deepEqual(await versions(path.join(project.folder, 'service'), 'not-pushed', ['app.py']), { files: ['app.py'], untold: [] });
  });

  it('do not count where nothing could be found in them', async () => {
    const project = GitProject.create();
    const base = project.commit({ 'README.md': 'a\n' });
    project.commit({ 'README.md': 'b\n', 'gone.md': 'a\n', 'site-packages/lib.py': 'a = 1\n', 'lines.py': 'a = 1\nb = 2\n' });
    project.write({ 'README.md': 'c\n', 'site-packages/lib.py': 'a = 2\n', 'lines.py': 'a = 1\r\nb = 2\r\n', 'later.py': 'a = 1\n' });
    rmSync(path.join(project.folder, 'gone.md'));
    // The index knows that this file will be added, and holds nothing of it yet.
    project.git('add', '--intent-to-add', 'later.py');
    // `site-packages` is left out as a whole, so the scan has no row for the file in it.
    assert.deepEqual(await versions(project.folder, base, ['lines.py', 'later.py'], ['README.md']), NOTHING);
  });

  it('count for every file on disk when the scan has too many files to list them', async () => {
    const project = GitProject.create();
    const base = project.commit({ 'app.py': 'a = 1\n', 'other.py': 'a = 1\n', 'README.md': 'a\n' });
    project.commit({ 'app.py': 'a = 2\n', 'other.py': 'a = 2\n', 'README.md': 'b\n' });
    assert.deepEqual(await versions(project.folder, base), NOTHING);
    project.write({ 'app.py': 'a = 3\n', 'README.md': 'c\n' });
    assert.deepEqual(await versions(project.folder, base), { files: ['app.py'], untold: [] });
  });

  it('cannot be told apart where Git changes a file when it stores it', async () => {
    const project = GitProject.create();
    const base = project.commit({ '.gitattributes': '*.py ident\n*.js filter=probe\n*.ts working-tree-encoding=UTF-16LE\nplain.py -ident\n' });
    const files = ['app.py', 'web.js', 'web.ts', 'plain.py'];
    project.write(Object.fromEntries(files.map((file) => [file, 'a\n'])));
    project.git('-c', 'filter.probe.clean=cat', 'add', '--all');
    project.git('commit', '--quiet', '--message', 'Change');
    project.write(Object.fromEntries(files.map((file) => [file, 'b\n'])));
    const { files: found, untold } = await versions(project.folder, base, files);
    assert.deepEqual(found, ['plain.py']);
    assert.deepEqual([...untold].sort(), ['app.py', 'web.js', 'web.ts']);
  });

  it('count for every file that a scan reads, told by its name when it is gone', () => {
    for (const file of ['app.py', 'web/[id].tsx', 'config/settings.yaml', '.env', '.env.local', 'requirements-dev.txt', 'bin/deploy', '.github/workflows/test.yml']) assert.ok(mightBeRead(file), file);
    for (const file of ['README.md', 'logo.svg', 'notes.txt', 'index.html', 'data.csv']) assert.ok(!mightBeRead(file), file);
  });
});
