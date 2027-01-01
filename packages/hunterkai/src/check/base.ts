/**
 * What `hunterkai check` compares with, so that nobody has to name it: the last commit of the current
 * branch that is pushed already. What comes after it is what a push sends.
 *
 * A commit is pushed when a branch of a remote holds it, whichever branch that is: the one the current
 * branch follows, one that it was pushed to without following it, or the main one. After a merge there
 * can be several such commits, none of them before another. Then the one on the main branch counts,
 * because the work of others is no part of a change.
 *
 * Without such a commit everything is new: a first push sends all of it. Only where there is no remote
 * at all does a local branch count that the current one follows.
 *
 * When the last commit itself is pushed, a pull request can still follow. So the base then also says
 * what the whole branch is compared with: the main branch.
 *
 * Only what the local repository knows is read, and nothing is fetched. A branch that is gone from the
 * remote counts until a `git fetch --prune`.
 *
 * @module
 */

import { GitFailure, type RepositoryHistory } from '../engine/repository-history.js';
import { HunterkaiError } from '../errors.js';
import { projectName } from '../handover/quote.js';
import { show } from '../io.js';

/** What a check compares with. */
export interface ComparisonBase {
  /** A commit of the current branch, as an object id. What comes after it is new. */
  readonly commit: string;
  /** How people name it, safe to print: a branch that holds it, or the revision that was given. */
  readonly name: string;
  /**
   * What the whole branch is compared with, when its last commit is pushed already and the main branch
   * does not hold that; `unknown` when no main branch is known.
   */
  readonly wholeBranch?: ComparisonBase | 'unknown';
}

/** Why everything is new: the branch has no commit yet, or none that is pushed. */
export type AllNew = 'no-commit' | 'not-pushed';

/** A branch of a remote and its last commit. */
interface RemoteBranch {
  readonly ref: string;
  readonly commit: string;
}

const COMMIT_ID = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;
const REMOTE_BRANCH = 'refs/remotes/';
const LOCAL_BRANCH = 'refs/heads/';
/** Where a remote says which of its branches is the main one, and the usual names of that branch. */
const MAIN_BRANCHES = ['HEAD', 'main', 'master'] as const;
/** Remotes whose main branch is looked up, at most. */
const MAX_REMOTES = 10;
/**
 * Branches of remotes that are looked at, at most: those with the latest commits. Their ids go on a
 * command line, which Windows ends at 32,767 characters. With one left out the base can lie further
 * back than it has to, never too far ahead.
 */
const MAX_BRANCHES = 500;
/** The longest list of branches that is read. */
const MAX_LISTING_BYTES = 16 * 1024 * 1024;
const NAME_ANOTHER = 'name another commit or branch with --since';

/** The first line of an answer, or `undefined` when Git ends with a failure: what it was asked for does not exist. */
async function answer(history: RepositoryHistory, args: readonly string[]): Promise<string | undefined> {
  try {
    const line = (await history.run(args)).split('\n')[0]?.trim() ?? '';
    return line === '' ? undefined : line;
  } catch (error) {
    if (error instanceof GitFailure && error.ended) return undefined;
    throw error;
  }
}

/** The commit a revision names, or `undefined` when there is none. */
async function commitOf(history: RepositoryHistory, revision: string): Promise<string | undefined> {
  const id = await answer(history, ['rev-parse', '--verify', '--quiet', `${revision}^{commit}`]);
  return id !== undefined && COMMIT_ID.test(id) ? id : undefined;
}

/** The last commits that `head` has in common with any of `commits`; none when the histories are apart. */
async function inCommon(history: RepositoryHistory, head: string, commits: readonly string[]): Promise<string[]> {
  try {
    return (await history.run(['merge-base', '--all', head, ...commits])).split('\n').filter((id) => COMMIT_ID.test(id));
  } catch (error) {
    // Git says nothing when there is none. Anything it says is a history that it cannot read.
    if (error instanceof GitFailure && error.ended && error.said === undefined) return [];
    throw error;
  }
}

/** A branch as people name it: `origin/main` for `refs/remotes/origin/main`. */
function readableBranch(ref: string): string {
  const start = [REMOTE_BRANCH, LOCAL_BRANCH].find((prefix) => ref.startsWith(prefix)) ?? '';
  return projectName(ref.slice(start.length), 200);
}

/** The branches that `for-each-ref` lists for `args`, by their names. One that only stands for another, as the `HEAD` of a remote does, is given as that other one. */
async function listBranches(history: RepositoryHistory, args: readonly string[]): Promise<Map<string, RemoteBranch>> {
  const listing = await history.run(['for-each-ref', '--format=%(objecttype) %(objectname) %(refname) %(symref)', ...args], MAX_LISTING_BYTES);
  const branches = new Map<string, RemoteBranch>();
  for (const line of listing.split('\n')) {
    const [type, commit = '', ref = '', target = ''] = line.split(' ');
    if (type === 'commit' && COMMIT_ID.test(commit)) branches.set(ref, { ref: target === '' ? ref : target, commit });
  }
  return branches;
}

/** What the repository knows of its remotes. */
interface Remotes {
  /** There is a remote, also when no branch of it is known. */
  readonly any: boolean;
  /** The main branch of each remote, that of the remote which the current branch follows first, then that of `origin`. */
  readonly main: readonly RemoteBranch[];
  /** The branch of a remote that the current branch follows. */
  readonly upstream?: RemoteBranch;
  /** Branches of any remote, those with the latest commits first. */
  readonly latest: readonly RemoteBranch[];
}

async function remotesOf(history: RepositoryHistory, upstream: string | undefined): Promise<Remotes> {
  const rank = (name: string): number => (upstream?.startsWith(`${REMOTE_BRANCH}${name}/`) === true ? 0 : name === 'origin' ? 1 : 2);
  const names = (await history.run(['remote'], 1024 * 1024)).split('\n').filter((name) => name !== '');
  const main = names
    .sort((a, b) => rank(a) - rank(b))
    .slice(0, MAX_REMOTES)
    .map((name) => MAIN_BRANCHES.map((branch) => `${REMOTE_BRANCH}${name}/${branch}`));
  const wanted = [...main.flat(), ...(upstream?.startsWith(REMOTE_BRANCH) === true ? [upstream] : [])];
  // Without a name, Git would list every ref there is.
  const known = wanted.length === 0 ? new Map<string, RemoteBranch>() : await listBranches(history, wanted);
  const latest = await listBranches(history, ['--sort=-committerdate', `--count=${MAX_BRANCHES}`, REMOTE_BRANCH]);
  const followed = upstream === undefined ? undefined : known.get(upstream);
  return {
    any: names.length > 0 || latest.size > 0,
    main: main.flatMap((branches) => branches.flatMap((ref) => known.get(ref) ?? []).slice(0, 1)),
    ...(followed === undefined ? {} : { upstream: followed }),
    latest: [...latest.values()],
  };
}

/** The name of a branch of a remote that holds `commit`, one of those it ends with if there is any. */
async function holderOf(history: RepositoryHistory, commit: string, latest: readonly RemoteBranch[]): Promise<string> {
  const ending = latest.find((branch) => branch.commit === commit);
  const [holder] = ending === undefined ? (await listBranches(history, ['--sort=-committerdate', `--contains=${commit}`, REMOTE_BRANCH])).values() : [ending];
  return readableBranch(holder?.ref ?? commit);
}

async function isShallow(history: RepositoryHistory): Promise<boolean> {
  return (await answer(history, ['rev-parse', '--is-shallow-repository'])) === 'true';
}

/** Why the two have no commit in common where a part of the history is missing, and what to do about it. */
function partOfHistory(name: string): HunterkaiError {
  return new HunterkaiError(
    `This copy of the repository holds only a part of its history, and in that part ${name} and your work have no commit in common. So HunterKai cannot say what is new. Fetch the rest with \`git fetch --unshallow\`, or ${NAME_ANOTHER}.`,
  );
}

/** The last pushed commit of the branch that ends with `head`. */
async function pushedBase(history: RepositoryHistory, head: string): Promise<ComparisonBase | AllNew> {
  const follows = await answer(history, ['rev-parse', '--symbolic-full-name', '@{upstream}']);
  const { any, main, upstream, latest } = await remotesOf(history, follows);
  if (!any && follows !== undefined) {
    const [commit] = await inCommon(history, head, [follows]);
    return commit === undefined ? 'not-pushed' : { commit, name: readableBranch(follows) };
  }
  const named = [...main, ...(upstream === undefined ? [] : [upstream])];
  const known = [...named, ...latest];
  if (known[0] === undefined) return 'not-pushed';
  const pushed = await inCommon(history, head, [...new Set(known.map((branch) => branch.commit))]);
  if (pushed[0] === undefined) {
    if (await isShallow(history)) throw partOfHistory(readableBranch(known[0].ref));
    return 'not-pushed';
  }
  // Where the current branch left each of them. The first that holds one of the pushed commits gives the base its name.
  const left: ComparisonBase[] = [];
  let base: ComparisonBase | undefined;
  for (const branch of named) {
    const name = readableBranch(branch.ref);
    const commits = await inCommon(history, head, [branch.commit]);
    const at = commits.find((commit) => pushed.includes(commit));
    if (at !== undefined) base ??= { commit: at, name };
    if (main.includes(branch) && commits[0] !== undefined) left.push({ commit: commits[0], name });
  }
  base ??= { commit: pushed[0], name: await holderOf(history, pushed[0], latest) };
  if (base.commit !== head) return base;
  const [wholeBranch = 'unknown'] = left;
  return wholeBranch !== 'unknown' && wholeBranch.commit === head ? base : { ...base, wholeBranch };
}

/** Choose what to compare with; `since` is the revision the person gave. */
export async function chooseBase(history: RepositoryHistory, since?: string): Promise<ComparisonBase | AllNew> {
  const head = await commitOf(history, 'HEAD');
  if (head === undefined) {
    const branch = await answer(history, ['symbolic-ref', '--quiet', 'HEAD']);
    if (branch === undefined || (await answer(history, ['rev-parse', '--verify', '--quiet', branch])) !== undefined) {
      throw new HunterkaiError('Git cannot read the last commit of this repository, so HunterKai cannot say what is new.');
    }
    if (since === undefined) return 'no-commit';
    throw new HunterkaiError(`There is no commit on this branch yet, so there is nothing to compare with \`${show(since)}\`. Leave --since out: then HunterKai checks everything.`);
  }
  if (since === undefined) return pushedBase(history, head);
  const given = await commitOf(history, since);
  if (given === undefined) {
    throw new HunterkaiError(
      `This repository has no commit or branch \`${show(since)}\`, so HunterKai cannot say what is new. HunterKai fetches nothing itself: if it is on the remote, run \`git fetch\` first.`,
    );
  }
  const name = projectName(since, 260);
  const [commit] = await inCommon(history, head, [given]);
  if (commit !== undefined) return { commit, name };
  if (await isShallow(history)) throw partOfHistory(name);
  throw new HunterkaiError(`${name} and your work have no commit in common, so HunterKai cannot say what is new. Please ${NAME_ANOTHER}.`);
}
