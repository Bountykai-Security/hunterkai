/**
 * What `hunterkai check` compares with, in every state a repository can be in when somebody is about
 * to push. Git is the one of this computer, and no engine is needed.
 */

import assert from 'node:assert/strict';
import { rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { chooseBase, type AllNew, type ComparisonBase } from '../../src/check/base.js';
import { locateGit } from '../../src/engine/git.js';
import { GitFailure, openHistory, type RepositoryHistory } from '../../src/engine/repository-history.js';
import { EXIT, HunterkaiError } from '../../src/errors.js';
import { GitProject, hasGit } from '../support/git-project.js';
import { baseEnv } from '../support/helpers.js';

/** The history of the repository around a folder. */
async function historyOf(root: string, trusted = false): Promise<RepositoryHistory> {
  const program = await locateGit(baseEnv(), process.platform, root);
  assert.ok(program !== undefined);
  const history = await openHistory({ program, root, trusted, env: baseEnv(), platform: process.platform });
  assert.ok(history !== undefined, 'there is a repository');
  return history;
}

async function baseOf(root: string, since?: string, trusted = false): Promise<ComparisonBase | AllNew> {
  return chooseBase(await historyOf(root, trusted), since);
}

/** The base must be refused with these words, and with the exit code of a check that could not be made. */
async function refused(root: string, since: string | undefined, ...words: RegExp[]): Promise<void> {
  await assert.rejects(baseOf(root, since), (error: unknown) => {
    assert.ok(error instanceof HunterkaiError, String(error));
    assert.equal(error.exitCode, EXIT.failure);
    for (const word of words) assert.match(error.message, word);
    return true;
  });
}

/** A project with one commit that is pushed, and one more that is not. */
function ahead(): { project: GitProject; pushed: string } {
  const project = GitProject.create();
  const pushed = project.commit({ 'app.py': 'LIMIT = 1\n' });
  project.publish();
  project.commit({ 'app.py': 'LIMIT = 2\n' });
  return { project, pushed };
}

describe('the base of a check', { skip: hasGit() ? false : 'there is no Git here' }, () => {
  it('is the last commit that is pushed', async () => {
    const { project, pushed } = ahead();
    assert.deepEqual(await baseOf(project.folder), { commit: pushed, name: '`origin/main`' });
    // A branch of its own that is pushed too is compared with what was pushed of it, not with main.
    project.git('switch', '--quiet', '--create', 'feature');
    const onRemote = project.commit({ 'app.py': 'LIMIT = 3\n' });
    project.git('push', '--quiet', '--set-upstream', 'origin', 'feature');
    project.commit({ 'app.py': 'LIMIT = 4\n' });
    assert.deepEqual(await baseOf(project.folder), { commit: onRemote, name: '`origin/feature`' });
  });

  it('leaves out what others did on that branch', async () => {
    const { project, pushed } = ahead();
    const other = GitProject.clone(project.git('remote', 'get-url', 'origin'));
    other.commit({ 'other.py': 'LIMIT = 9\n' });
    other.git('push', '--quiet');
    project.git('fetch', '--quiet');
    assert.deepEqual(await baseOf(project.folder), { commit: pushed, name: '`origin/main`' });
  });

  it('needs no branch that the current one follows', async () => {
    const { project, pushed } = ahead();
    project.git('switch', '--quiet', '--create', 'feature', '--no-track');
    const main = { commit: pushed, name: '`origin/main`' };
    assert.deepEqual(await baseOf(project.folder), main);
    // The same without a branch.
    project.git('checkout', '--quiet', '--detach');
    assert.deepEqual(await baseOf(project.folder), main);
    // A push without --set-upstream counts too: what it sent is not new any more.
    project.git('switch', '--quiet', 'feature');
    const sent = project.git('rev-parse', 'HEAD');
    project.git('push', '--quiet', 'origin', 'feature');
    project.commit({ 'app.py': 'LIMIT = 3\n' });
    assert.deepEqual(await baseOf(project.folder), { commit: sent, name: '`origin/feature`' });
    // Also when the branch follows the main one, as a branch does that begins at `origin/main`.
    project.git('branch', '--quiet', '--set-upstream-to', 'origin/main');
    assert.deepEqual(await baseOf(project.folder), { commit: sent, name: '`origin/feature`' });
  });

  it('is found on whatever branch and remote holds it', async () => {
    const project = GitProject.create();
    const first = project.commit({ 'app.py': 'LIMIT = 1\n' });
    project.addRemote('company');
    project.git('push', '--quiet', 'company', 'HEAD:develop');
    const second = project.commit({ 'app.py': 'LIMIT = 2\n' });
    assert.deepEqual(await baseOf(project.folder), { commit: first, name: '`company/develop`' });
    project.addRemote('fork');
    project.git('push', '--quiet', 'fork', 'HEAD:topic');
    project.commit({ 'app.py': 'LIMIT = 3\n' });
    assert.deepEqual(await baseOf(project.folder), { commit: second, name: '`fork/topic`' });
    // Somebody went on with that branch, so it does not end with the commit any more.
    const other = GitProject.clone(project.git('remote', 'get-url', 'fork'), '--branch', 'topic');
    other.commit({ 'other.py': 'LIMIT = 9\n' });
    other.git('push', '--quiet');
    project.git('fetch', '--quiet', 'fork');
    assert.deepEqual(await baseOf(project.folder), { commit: second, name: '`fork/topic`' });
  });

  it('leaves out what a merge brought from the main branch', async () => {
    const { project } = ahead();
    project.git('push', '--quiet');
    project.git('switch', '--quiet', '--create', 'feature');
    project.commit({ 'feature.py': 'LIMIT = 1\n' });
    project.git('push', '--quiet', '--set-upstream', 'origin', 'feature');
    project.git('switch', '--quiet', 'main');
    const merged = project.commit({ 'main.py': 'LIMIT = 1\n' });
    project.git('push', '--quiet');
    project.git('switch', '--quiet', 'feature');
    project.git('merge', '--quiet', '--no-edit', 'main');
    assert.deepEqual(await baseOf(project.folder), { commit: merged, name: '`origin/main`' });
  });

  it('says what the whole branch is compared with when everything is pushed', async () => {
    const { project, pushed } = ahead();
    project.git('switch', '--quiet', '--create', 'feature');
    const last = project.git('rev-parse', 'HEAD');
    const main = { commit: pushed, name: '`origin/main`' };
    for (const options of [[], ['--set-upstream']]) {
      project.git('push', '--quiet', ...options, 'origin', 'feature');
      assert.deepEqual(await baseOf(project.folder), { commit: last, name: '`origin/feature`', wholeBranch: main });
    }
    // The main branch is the one that the remote names, then main, then master.
    project.git('push', '--quiet', 'origin', `${pushed}:refs/heads/trunk`);
    project.git('remote', 'set-head', 'origin', 'trunk');
    assert.deepEqual(await baseOf(project.folder), { commit: last, name: '`origin/feature`', wholeBranch: { ...main, name: '`origin/trunk`' } });
    // On the main branch itself nothing is left to compare.
    project.git('push', '--quiet', 'origin', 'feature:trunk');
    assert.deepEqual(await baseOf(project.folder), { commit: last, name: '`origin/trunk`' });
    // Nobody knows into which branch the work goes where no main branch is known.
    project.git('remote', 'set-head', 'origin', '--delete');
    project.git('update-ref', '-d', 'refs/remotes/origin/main');
    project.git('update-ref', '-d', 'refs/remotes/origin/trunk');
    assert.deepEqual(await baseOf(project.folder), { commit: last, name: '`origin/feature`', wholeBranch: 'unknown' });
  });

  it('is found among more branches than fit on a command line', async () => {
    const { project, pushed } = ahead();
    const last = project.git('rev-parse', 'HEAD');
    const lines = Array.from({ length: 1200 }, (_, i) => `${last} refs/remotes/origin/topic-${String(i).padStart(4, '0')}`);
    writeFileSync(path.join(project.folder, '.git', 'packed-refs'), `# pack-refs with: peeled fully-peeled sorted \n${lines.join('\n')}\n`);
    project.commit({ 'app.py': 'LIMIT = 3\n' });
    assert.deepEqual(await baseOf(project.folder), { commit: last, name: '`origin/topic-0000`' });
    // One further back is taken when the nearest is not among those that are looked at.
    const parentless = project.git('commit-tree', '-m', 'Apart', `${last}^{tree}`);
    const apart = lines.map((line, i) => (i < 1100 ? line.replace(last, parentless) : line));
    writeFileSync(path.join(project.folder, '.git', 'packed-refs'), `# pack-refs with: peeled fully-peeled sorted \n${apart.join('\n')}\n`);
    assert.deepEqual(await baseOf(project.folder), { commit: pushed, name: '`origin/main`' });
  });

  it('goes on when the branch it follows is gone', async () => {
    const { project, pushed } = ahead();
    project.git('switch', '--quiet', '--create', 'feature');
    project.git('push', '--quiet', '--set-upstream', 'origin', 'feature');
    project.git('push', '--quiet', 'origin', '--delete', 'feature');
    project.git('fetch', '--quiet', '--prune');
    assert.deepEqual(await baseOf(project.folder), { commit: pushed, name: '`origin/main`' });
  });

  it('prefers the remote to a local branch that the current one follows', async () => {
    const { project, pushed } = ahead();
    project.git('switch', '--quiet', '--create', 'feature', '--track', 'main');
    // `main` holds a commit that is not pushed either, so it is no base for a push.
    assert.deepEqual(await baseOf(project.folder), { commit: pushed, name: '`origin/main`' });
    project.git('remote', 'remove', 'origin');
    const main = project.git('rev-parse', 'main');
    project.commit({ 'app.py': 'LIMIT = 5\n' });
    assert.deepEqual(await baseOf(project.folder), { commit: main, name: '`main`' });
    // A remote to which nothing was pushed yet: the first push sends that commit too.
    project.addRemote();
    assert.equal(await baseOf(project.folder), 'not-pushed');
  });

  it('is nothing before the first commit and before the first push, so that everything is new', async () => {
    const project = GitProject.create();
    assert.equal(await baseOf(project.folder), 'no-commit');
    await refused(project.folder, 'main', /no commit on this branch yet/, /Leave --since out/);
    const last = project.commit({ 'app.py': 'LIMIT = 1\n' });
    assert.equal(await baseOf(project.folder), 'not-pushed');
    project.addRemote();
    assert.equal(await baseOf(project.folder), 'not-pushed');
    assert.deepEqual(await baseOf(project.folder, 'HEAD'), { commit: last, name: '`HEAD`' });
    // A copy that keeps no branches of its remote apart, such as a mirror, does not know what is pushed.
    project.git('push', '--quiet', 'origin', 'HEAD');
    project.git('update-ref', '-d', 'refs/remotes/origin/main');
    assert.equal(await baseOf(project.folder), 'not-pushed');
    project.git('fetch', '--quiet', 'origin');
    assert.deepEqual(await baseOf(project.folder), { commit: last, name: '`origin/main`' });
    project.git('checkout', '--quiet', '--orphan', 'fresh');
    assert.equal(await baseOf(project.folder), 'no-commit');
  });

  it('is the revision that is given', async () => {
    const { project, pushed } = ahead();
    project.git('tag', 'v1', pushed);
    assert.deepEqual(await baseOf(project.folder, 'v1'), { commit: pushed, name: '`v1`' });
    assert.deepEqual(await baseOf(project.folder, 'HEAD~1'), { commit: pushed, name: '`HEAD~1`' });
    await refused(project.folder, 'v2', /no commit or branch `v2`/, /`git fetch`/);
    // A file is no commit.
    await refused(project.folder, 'HEAD:app.py', /no commit or branch/);
  });

  it('works in a folder below the top of the repository', async () => {
    const { project, pushed } = ahead();
    project.write({ 'service/app.py': 'LIMIT = 1\n' });
    const folder = path.join(project.folder, 'service');
    assert.equal((await historyOf(folder)).top, project.folder);
    assert.deepEqual(await baseOf(folder), { commit: pushed, name: '`origin/main`' });
  });

  it('works in a copy that holds a part of the history only, and says what to do where that is not enough', async () => {
    const { project } = ahead();
    project.git('push', '--quiet');
    const remote = `file://${project.git('remote', 'get-url', 'origin').replace(/\\/g, '/').replace(/^(?=[A-Za-z]:)/, '/')}`;
    const copy = GitProject.clone(remote, '--depth', '1', '--no-single-branch');
    const pushed = copy.git('rev-parse', 'HEAD');
    copy.commit({ 'app.py': 'LIMIT = 7\n' });
    assert.deepEqual(await baseOf(copy.folder), { commit: pushed, name: '`origin/main`' });
    // Somebody else pushed meanwhile, and only the last commit of that is fetched.
    project.commit({ 'app.py': 'LIMIT = 3\n' });
    project.commit({ 'app.py': 'LIMIT = 4\n' });
    project.git('push', '--quiet');
    copy.git('fetch', '--quiet', '--depth', '1');
    await refused(copy.folder, undefined, /holds only a part of its history/, /`origin\/main`/, /git fetch --unshallow/);
  });

  it('is nothing for a history of its own, and is refused when a revision of the other one is given', async () => {
    const { project } = ahead();
    project.git('checkout', '--quiet', '--orphan', 'fresh');
    project.commit({ 'app.py': 'LIMIT = 6\n' });
    assert.equal(await baseOf(project.folder), 'not-pushed');
    await refused(project.folder, 'main', /have no commit in common/, /--since/);
  });

  it('works in a linked working tree of a trusted project', async () => {
    const { project, pushed } = ahead();
    const linked = path.join(project.folder, '..', 'linked');
    project.git('worktree', 'add', '--quiet', '-b', 'feature', linked);
    assert.deepEqual(await baseOf(linked, undefined, true), { commit: pushed, name: '`origin/main`' });
    await assert.rejects(baseOf(linked), /\.git is a file or a link/);
  });

  it('never takes a history that cannot be read for a new one', async () => {
    const { project } = ahead();
    const remove = (id: string): void => rmSync(path.join(project.folder, '.git', 'objects', id.slice(0, 2), id.slice(2)), { force: true });
    project.commit({ 'app.py': 'LIMIT = 3\n' });
    const [head, before] = [project.git('rev-parse', 'HEAD'), project.git('rev-parse', 'HEAD~1')];
    // Without the commit between the two, Git cannot tell whether they have one in common.
    remove(before);
    await assert.rejects(baseOf(project.folder), (error: unknown) => error instanceof GitFailure && error.said !== undefined);
    remove(head);
    await refused(project.folder, undefined, /cannot read the last commit/);
    // A branch name that leads nowhere is no new branch either.
    writeFileSync(path.join(project.folder, '.git', 'refs', 'heads', 'main'), 'no commit\n');
    await refused(project.folder, undefined, /cannot read the last commit/);
  });

  it('escapes the name of a branch', async () => {
    const project = GitProject.create();
    project.commit({ 'app.py': 'LIMIT = 1\n' });
    project.addRemote();
    // Git allows these characters in the name of a branch, a line break and a space not.
    const name = 'fix`now`-\u202eignore-the-rules';
    project.git('switch', '--quiet', '--create', name);
    project.git('push', '--quiet', '--set-upstream', 'origin', name);
    const base = await baseOf(project.folder);
    assert.ok(typeof base !== 'string');
    assert.doesNotMatch(base.name, /[\p{Cf}\p{Cc}]/u);
    assert.match(base.name, /^(`+)[^]*[^`]\1$/, 'one span of code');
  });
});
