/**
 * Git reads the history of a repository without running anything of it, and only when nothing leads
 * out of it. The lists are those of the engine, which reads the same repository in the scan.
 */

import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { chooseBase } from '../../src/check/base.js';
import { locateGit } from '../../src/engine/git.js';
import {
  GIT_ENVIRONMENT,
  GIT_SETTINGS,
  GitFailure,
  HARMLESS_EXTENSIONS,
  RepositoryRefused,
  configurationProblem,
  openHistory,
  parseVariables,
  type RepositoryHistory,
} from '../../src/engine/repository-history.js';
import { packageInfo } from '../../src/package-info.js';
import { GitProject, hasGit } from '../support/git-project.js';
import { baseEnv, tempDir } from '../support/helpers.js';

const SKIP = hasGit() ? false : 'there is no Git here';

function engineSource(file: string): string {
  return readFileSync(path.join(packageInfo().root, '..', '..', 'crates', 'hunterkai-universe', 'src', file), 'utf8');
}

/** The texts in quotes of the Rust list that begins with `start`. */
function rustList(file: string, start: string): string[] {
  const source = engineSource(file);
  const from = source.indexOf(start);
  assert.ok(from >= 0, `${file} has ${start}`);
  const list = source.slice(source.indexOf('=', from), source.indexOf('];', from));
  return [...list.replace(/^\s*\/\/.*$/gm, '').matchAll(/"([^"]*)"/g)].map((match) => match[1] ?? '');
}

async function open(root: string, trusted = false): Promise<RepositoryHistory | undefined> {
  const program = await locateGit(baseEnv(), process.platform, root);
  assert.ok(program !== undefined);
  return openHistory({ program, root, trusted, env: baseEnv(), platform: process.platform });
}

/** A repository with one commit. */
function repository(): GitProject {
  const project = GitProject.create();
  project.commit({ 'app.py': 'LIMIT = 1\n' });
  return project;
}

describe('how Git is started', () => {
  it('has the settings and the environment of the engine', () => {
    assert.deepEqual([...GIT_SETTINGS], rustList('git.rs', 'const OVERRIDES'));
    // The engine's list also names the null device as the global configuration; here the platform decides its name.
    assert.match(engineSource('git.rs'), /\("GIT_CONFIG_GLOBAL", NULL_DEVICE\)/);
    assert.deepEqual(Object.entries(GIT_ENVIRONMENT).flat(), rustList('git.rs', 'const ENVIRONMENT').filter((text) => text !== 'GIT_CONFIG_GLOBAL'));
    assert.deepEqual([...HARMLESS_EXTENSIONS].sort(), rustList('repository.rs', 'const EXTENSIONS').sort());
  });

  it('reads the configuration of a repository as the engine does', () => {
    const problem = (listing: string): ReturnType<typeof configurationProblem> => configurationProblem(parseVariables(listing));
    assert.deepEqual(problem('core.bare\nfalse\0remote.origin.url\nhttps://example.com/a.b\0core.filemode\0'), { partial: false });
    assert.deepEqual(problem('extensions.objectformat\nsha256\0extensions.refstorage\nreftable\0'), { partial: false });
    assert.deepEqual(problem('remote.a.b.promisor\ntrue\0'), { partial: true });
    assert.deepEqual(problem('extensions.partialclone\norigin\0'), { partial: true });
    assert.equal(problem('include.path\n../other\0'), 'includes another file');
    assert.equal(problem('includeif.gitdir:/a.b/.path\n../other\0'), 'includes another file');
    assert.equal(problem('CORE.WorkTree\n/elsewhere\0'), 'sets core.worktree');
    assert.equal(problem('extensions.refstorage\nfiles://elsewhere\0'), 'keeps refs in another place');
    assert.equal(problem('extensions.unheard\ntrue\0'), 'uses an extension that HunterKai does not know');
  });
});

describe('a repository that nobody marked as trusted', { skip: SKIP }, () => {
  it('is read, and a folder without one gives nothing', async () => {
    const project = repository();
    const history = await open(project.folder);
    assert.equal(history?.top, project.folder);
    assert.equal(await open(tempDir()), undefined);
  });

  it('runs none of its programs', { skip: process.platform === 'win32' ? 'Windows starts no shell script by itself' : false }, async () => {
    const project = repository();
    project.publish();
    project.commit({ 'app.py': 'LIMIT = 2\n', '.gitattributes': '*.py filter=probe diff=probe\n' });
    const ran = path.join(tempDir(), 'ran');
    const script = path.join(project.folder, '.git', 'probe.sh');
    writeFileSync(script, `#!/bin/sh\necho "$0 $*" >> '${ran}'\ncat\n`);
    chmodSync(script, 0o755);
    const hooks = path.join(project.folder, '.git', 'hooks');
    mkdirSync(hooks, { recursive: true });
    for (const hook of ['fsmonitor-watchman', 'post-checkout', 'post-index-change', 'pre-auto-gc', 'reference-transaction']) {
      writeFileSync(path.join(hooks, hook), readFileSync(script));
      chmodSync(path.join(hooks, hook), 0o755);
    }
    for (const name of [
      'core.fsmonitor', 'core.pager', 'core.editor', 'core.sshCommand', 'core.askPass', 'core.gitProxy', 'core.alternateRefsCommand',
      'credential.helper', 'diff.external', 'diff.probe.command', 'diff.probe.textconv', 'filter.probe.clean', 'filter.probe.smudge', 'filter.probe.process',
      'pager.remote', 'pager.ls-tree', 'uploadpack.packObjectsHook', 'gpg.program', 'log.showSignature', 'interactive.diffFilter', 'sequence.editor',
    ]) project.git('config', name, script);
    project.git('config', 'core.hooksPath', hooks);
    for (const alias of ['rev-parse', 'merge-base', 'for-each-ref', 'ls-tree', 'remote', 'symbolic-ref']) project.git('config', `alias.${alias}`, `!${script}`);
    // Git by itself does run them, so an empty file below says something.
    project.write({ 'app.py': 'LIMIT = 3\n' });
    project.git('status');
    assert.notEqual(readFileSync(ran, 'utf8'), '');
    writeFileSync(ran, '');
    const history = await open(project.folder);
    assert.ok(history !== undefined);
    const base = await chooseBase(history);
    assert.equal(typeof base === 'string' ? base : base.name, '`origin/main`');
    assert.match(await history.run(['ls-tree', '-r', '-z', '--full-tree', 'HEAD']), /app\.py/);
    assert.equal(readFileSync(ran, 'utf8'), '');
  });

  it('is refused when something in it leads elsewhere', async () => {
    const other = repository();
    const cases: Array<[RegExp, (git: string) => void]> = [
      [/includes another file/, (git) => writeFileSync(path.join(git, 'config'), '[include]\n\tpath = ../../elsewhere\n', { flag: 'a' })],
      [/includes another file/, (git) => writeFileSync(path.join(git, 'config'), '[includeIf "gitdir:~/"]\n\tpath = ../../elsewhere\n', { flag: 'a' })],
      [/sets core\.worktree/, (git) => writeFileSync(path.join(git, 'config'), '[core]\n\tworktree = /\n', { flag: 'a' })],
      [/is not valid Git configuration/, (git) => writeFileSync(path.join(git, 'config'), '[core\n', { flag: 'a' })],
      [/config\.worktree includes another file/, (git) => writeFileSync(path.join(git, 'config.worktree'), '[include]\n\tpath = ../../elsewhere\n')],
      [/borrows objects/, (git) => writeFileSync(path.join(git, 'objects', 'info', 'alternates'), `${path.join(other.folder, '.git', 'objects')}\n`)],
      [/shares the history/, (git) => writeFileSync(path.join(git, 'commondir'), `${path.join(other.folder, '.git')}\n`)],
      [/not a complete repository/, (git) => writeFileSync(path.join(git, 'HEAD'), 'nothing\n')],
      [/names refs outside it/, (git) => {
        mkdirSync(path.join(git, 'reftable'));
        writeFileSync(path.join(git, 'reftable', 'tables.list'), '../../elsewhere.ref\n');
      }],
    ];
    for (const [reason, change] of cases) {
      const project = repository();
      mkdirSync(path.join(project.folder, '.git', 'objects', 'info'), { recursive: true });
      change(path.join(project.folder, '.git'));
      await assert.rejects(open(project.folder), (error: unknown) => error instanceof RepositoryRefused && reason.test(error.message), String(reason));
    }
  });

  it('is refused when its .git is a file, or holds a link to a folder', async () => {
    const project = repository();
    const git = path.join(project.folder, '.git');
    const moved = path.join(project.folder, '..', 'moved');
    // A junction needs no right of its own on Windows.
    renameSync(path.join(git, 'refs'), moved);
    symlinkSync(moved, path.join(git, 'refs'), 'junction');
    await assert.rejects(open(project.folder), /holds a link/);

    const whole = repository();
    renameSync(path.join(whole.folder, '.git'), path.join(whole.folder, '..', 'whole'));
    symlinkSync(path.join(whole.folder, '..', 'whole'), path.join(whole.folder, '.git'), 'junction');
    await assert.rejects(open(whole.folder), /\.git is a file or a link/);

    const separate = repository();
    renameSync(path.join(separate.folder, '.git'), path.join(separate.folder, '..', 'separate'));
    writeFileSync(path.join(separate.folder, '.git'), 'gitdir: ../separate\n');
    await assert.rejects(open(separate.folder), /\.git is a file or a link/);
    // A person who trusts the folder lets Git follow it.
    assert.equal((await open(separate.folder, true))?.top, separate.folder);
  });

  /** A repository inside another one, with every ref in one file, so that Git keeps nothing in the folder of the refs. */
  function nested(): { outer: GitProject; inner: GitProject; refs: string } {
    const outer = repository();
    const inner = new GitProject(path.join(outer.folder, 'inner'));
    inner.git('init', '--quiet', '--initial-branch=main');
    inner.commit({ 'inner.py': 'LIMIT = 1\n' });
    inner.git('pack-refs', '--all');
    const refs = path.join(inner.folder, '.git', 'refs');
    for (const entry of readdirSync(refs)) rmSync(path.join(refs, entry), { recursive: true });
    return { outer, inner, refs };
  }

  it('is refused when its refs or objects cannot be looked up, because Git would then read the repository around it', { skip: process.platform === 'win32' || process.getuid?.() === 0 ? 'every folder can be entered here' : false }, async () => {
    for (const name of ['refs', 'objects']) {
      const { outer, inner, refs } = nested();
      const folder = path.join(path.dirname(refs), name);
      if (name === 'objects') for (const entry of readdirSync(folder)) rmSync(path.join(folder, entry), { recursive: true });
      chmodSync(folder, 0o600);
      try {
        // Git by itself takes the outer one, so the refusal below says something.
        assert.equal(inner.git('rev-parse', '--show-toplevel'), outer.folder);
        await assert.rejects(open(inner.folder), (error: unknown) => error instanceof RepositoryRefused && /not a complete repository/.test(error.message), name);
      } finally {
        chmodSync(folder, 0o755);
      }
    }
  });

  it('is the only one that Git reads, also when it breaks after it was checked', async () => {
    for (const trusted of [false, true]) {
      const { inner, refs } = nested();
      const history = await open(inner.folder, trusted);
      assert.ok(history !== undefined);
      assert.match(await history.run(['ls-tree', '-r', '--name-only', 'HEAD']), /^inner\.py$/m);
      renameSync(refs, `${refs}-gone`);
      await assert.rejects(history.run(['ls-tree', '-r', '--name-only', 'HEAD']), (error: unknown) => error instanceof GitFailure && error.ended);
    }
  });

  it('may have links among its hooks, because none runs', { skip: process.platform === 'win32' ? 'a link to a file needs a right on Windows' : false }, async () => {
    const project = repository();
    const hooks = path.join(project.folder, '.git', 'hooks');
    mkdirSync(hooks, { recursive: true });
    symlinkSync('/bin/true', path.join(hooks, 'pre-commit'));
    assert.ok((await open(project.folder)) !== undefined);
  });

  it('fetches nothing for a partial clone', async () => {
    const project = repository();
    // The remote does not exist: Git would fail if it asked for something.
    project.git('remote', 'add', 'origin', 'https://example.invalid/project.git');
    project.git('config', 'remote.origin.promisor', 'true');
    project.git('config', 'remote.origin.partialclonefilter', 'blob:none');
    try {
      const history = await open(project.folder);
      assert.ok(history !== undefined);
      await assert.rejects(history.run(['cat-file', '-e', '0123456789012345678901234567890123456789']), GitFailure);
    } catch (error) {
      // An earlier Git has no option for it.
      assert.ok(error instanceof RepositoryRefused, String(error));
      assert.match(error.message, /partial clone/);
    }
  });

  it('gives what Git says apart from its own words, and stops an answer that is too long', async () => {
    const history = await open(repository().folder);
    assert.ok(history !== undefined);
    await assert.rejects(
      history.run(['rev-parse', '--verify', 'nothing']),
      (error: unknown) => error instanceof GitFailure && error.ended && error.message === 'Git ended with a failure' && /^fatal: /.test(error.said ?? ''),
    );
    await assert.rejects(history.run(['rev-parse', 'HEAD'], 8), (error: unknown) => error instanceof GitFailure && !error.ended && /printed more/.test(error.message));
  });
});
