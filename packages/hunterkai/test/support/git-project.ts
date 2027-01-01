/**
 * A Git repository for tests: files are written, committed and pushed with the Git of this computer,
 * which reads none of the person's own configuration.
 */

import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';

import { baseEnv, tempDir } from './helpers.js';

const NOBODY = ['-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', '-c', 'commit.gpgSign=false'];

/** The environment of Git in a test. */
function gitEnv(): Record<string, string> {
  return { ...baseEnv(), GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: process.platform === 'win32' ? 'NUL' : '/dev/null', GIT_ALLOW_PROTOCOL: 'file' };
}

/** True when this computer has a Git that a test can use. */
export function hasGit(): boolean {
  try {
    execFileSync('git', ['version'], { env: gitEnv(), stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

/** A working tree, on the branch `main` when it is new. */
export class GitProject {
  /** `folder`: an existing working tree; a new repository when absent. */
  constructor(readonly folder: string = path.join(tempDir('hunterkai-git-'), 'project')) {
    mkdirSync(folder, { recursive: true });
  }

  /** A new, empty repository. */
  static create(): GitProject {
    const project = new GitProject();
    project.git('init', '--quiet', '--initial-branch=main');
    return project;
  }

  /** Run Git in the working tree, and give what it prints. */
  git(...args: string[]): string {
    return execFileSync('git', [...NOBODY, ...args], { cwd: this.folder, env: gitEnv(), encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  }

  /** Write files, their folders included. */
  write(files: Readonly<Record<string, string>>): void {
    for (const [file, text] of Object.entries(files)) {
      const at = path.join(this.folder, file);
      mkdirSync(path.dirname(at), { recursive: true });
      writeFileSync(at, text);
    }
  }

  /** Write files and commit everything; the id of the commit. */
  commit(files: Readonly<Record<string, string>> = {}): string {
    this.write(files);
    this.git('add', '--all');
    this.git('commit', '--quiet', '--allow-empty', '--message', 'Change');
    return this.git('rev-parse', 'HEAD');
  }

  /** Make an empty remote called `name`; its folder. */
  addRemote(name = 'origin'): string {
    const remote = path.join(tempDir('hunterkai-remote-'), `${name}.git`);
    execFileSync('git', ['init', '--quiet', '--bare', '--initial-branch=main', remote], { env: gitEnv(), stdio: 'ignore' });
    this.git('remote', 'add', name, remote);
    return remote;
  }

  /** Make a remote and push the current branch to it, which then follows it. */
  publish(name = 'origin'): string {
    const remote = this.addRemote(name);
    this.git('push', '--quiet', '--set-upstream', name, 'HEAD');
    return remote;
  }

  /** Clone a repository with `options`. */
  static clone(from: string, ...options: string[]): GitProject {
    const folder = path.join(tempDir('hunterkai-clone-'), 'project');
    execFileSync('git', ['clone', '--quiet', ...options, from, folder], { env: gitEnv(), stdio: ['ignore', 'ignore', 'pipe'] });
    return new GitProject(folder);
  }
}
