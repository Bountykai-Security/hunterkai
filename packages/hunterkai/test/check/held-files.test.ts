/** Which files Git ignores and holds, asked of the Git of this computer. */

import assert from 'node:assert/strict';
import path from 'node:path';
import { describe, it } from 'node:test';

import { convertedFiles, ignoredFiles, readHeldFiles } from '../../src/check/held-files.js';
import { locateGit } from '../../src/engine/git.js';
import { openHistory, type RepositoryHistory } from '../../src/engine/repository-history.js';
import { GitProject, hasGit } from '../support/git-project.js';
import { baseEnv } from '../support/helpers.js';

async function historyOf(root: string): Promise<RepositoryHistory> {
  const program = await locateGit(baseEnv(), process.platform, root);
  const history = await openHistory({ program: program ?? 'git', root, trusted: false, env: baseEnv(), platform: process.platform });
  assert.ok(history !== undefined);
  return history;
}

describe('files that Git ignores', { skip: hasGit() ? false : 'there is no Git here' }, () => {
  async function ignored(root: string, files: readonly string[]): Promise<string[]> {
    const history = await historyOf(root);
    return [...(await ignoredFiles(history, root, files, await readHeldFiles(history, root, 'not-pushed')))].sort();
  }

  it('are those that a rule of the repository names and that it does not hold', async () => {
    const project = GitProject.create();
    project.commit({ '.gitignore': 'build/\n*.local.py\n!kept.local.py\n', 'app/.gitignore': 'draft*\n', 'app/a.py': 'a = 1\n' });
    project.write({ 'app/held.local.py': 'a = 1\n', '.git/info/exclude': 'mine.py\n' });
    project.git('add', '--force', 'app/held.local.py');
    const files = ['app/a.py', 'app/b.local.py', 'app/held.local.py', 'app/kept.local.py', 'app/draft one.py', 'draft.py', 'build/deep/c.py', 'app/mine.py'];
    assert.deepEqual(await ignored(project.folder, files), ['app/b.local.py', 'app/draft one.py', 'app/mine.py', 'build/deep/c.py']);
    // Seen from a folder below the top, by the names there.
    const inside = files.filter((file) => file.startsWith('app/')).map((file) => file.slice('app/'.length));
    assert.deepEqual(await ignored(path.join(project.folder, 'app'), inside), ['b.local.py', 'draft one.py', 'mine.py']);
    assert.deepEqual(await ignored(project.folder, ['app/a.py', 'app/kept.local.py']), []);
    assert.deepEqual(await ignored(project.folder, []), []);
  });

  it('have names that are no patterns and no options', async () => {
    const project = GitProject.create();
    project.commit({ '.gitignore': '*.local.py\n' });
    const names = ['-v.local.py', '!x.local.py', '#x.local.py', '[ab].local.py', '\u00fc.local.py', ...(process.platform === 'win32' ? [] : [':(glob)x.local.py', 'a\nb.local.py', '"q".local.py'])];
    assert.deepEqual(await ignored(project.folder, [...names, 'x.py']), [...names].sort());
  });

  it('are found beside those in a repository of its own, about which Git answers nothing', async () => {
    const project = GitProject.create();
    const commit = project.commit({ '.gitignore': '*.local.py\n' });
    project.git('update-index', '--add', '--cacheinfo', `160000,${commit},libs/shared`);
    assert.deepEqual(await ignored(project.folder, ['a.local.py', 'libs/shared/b.local.py', 'libs/shared-too/c.local.py']), ['a.local.py', 'libs/shared-too/c.local.py']);
  });

  it('are none when Git cannot say', async () => {
    const project = GitProject.create();
    project.commit({ '.gitignore': '*.local.py\n' });
    // Git refuses the whole question for a name that leads out of the repository.
    assert.deepEqual(await ignored(project.folder, ['a.local.py', '../b.local.py']), []);
    const history = await historyOf(project.folder);
    assert.equal((await convertedFiles(history, project.folder, ['../a.py'])).size, 0);
  });
});
