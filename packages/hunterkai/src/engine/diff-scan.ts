/**
 * What every surface that starts a diff scan against a Git base shares: the check of the base
 * revision, the Git program named in the request, and the line that says what a diff scan
 * selected (docs/rpc.md section 3.2).
 *
 * `hunterkai scan --diff`, the interactive app's `/scan --diff`, the chat model's `scan` tool and
 * the MCP `scan` tool all build their `diff` param here, so they refuse the same revisions and run
 * the same Git: the first `git` on the user's search path that lies outside the scanned tree
 * (`git.ts`), or, when there is none, the engine's own choice. Git only reads the repository's
 * history: the engine runs it with a scrubbed environment, with hooks, filters, the fsmonitor and
 * external diff tools off, and never asks it to fetch. A diff scan is read-only.
 *
 * @module
 */

import { escapeLine } from '../escape.js';
import type { Env } from '../paths.js';
import type { DiffSummary, SkippedChange } from '../types.js';
import { locateGit } from './git.js';

/** The longest base revision the engine accepts. */
export const MAX_REVISION_CHARS = 256;

/**
 * Why `base` is not a revision the engine accepts, or `undefined` when it is one: 1 to 256
 * characters, not starting with `-` (Git would read an option), no whitespace and no control
 * characters. The engine checks it again.
 */
export function revisionProblem(base: string): string | undefined {
  if (base.length === 0) return 'a diff scan needs a base revision, for example origin/main';
  if ([...base].length > MAX_REVISION_CHARS) return `the base revision is longer than ${MAX_REVISION_CHARS} characters`;
  if (base.startsWith('-')) return "the base revision cannot start with '-'";
  if (/[\s\p{Cc}]/u.test(base)) return 'the base revision cannot hold spaces or control characters';
  return undefined;
}

/** The `diff` param of a scan of `root` against the Git revision `base`. */
export interface GitDiffParams {
  base: string;
  /** The Git program on the user's search path, outside `root`, when there is one. */
  git?: string;
}

/**
 * The `diff` param of a diff scan of `root` against `base`, with the Git program found on the
 * search path of `env`. Call [`revisionProblem`] first; this does not check `base` again.
 */
export async function gitDiffParams(
  base: string,
  root: string,
  env: Env,
  platform: NodeJS.Platform,
): Promise<GitDiffParams> {
  const git = await locateGit(env, platform, root);
  return { base, ...(git === undefined ? {} : { git }) };
}

/** Skipped changes a line names before it counts the rest. */
const NAMED_SKIPPED_CHANGES = 5;

function filesWere(count: number): string {
  return `${count} changed source file${count === 1 ? ' was' : 's were'}`;
}

/** A path as it stands in a line for a person. */
function plainPath(path: string): string {
  return escapeLine(path, 200);
}

/** The first of `changes` with the reasons, then how many of the `total` files remain. `nameOf` writes a path. */
function skippedNames(changes: readonly SkippedChange[], total: number, nameOf: (path: string) => string = plainPath): string {
  const named = changes.slice(0, NAMED_SKIPPED_CHANGES);
  const parts = named.map(({ path, status, rule, files }) => {
    const reason = escapeLine(rule ?? status, 64);
    const count = files === undefined ? '' : `${files} file${files === 1 ? '' : 's'}, `;
    return `${nameOf(path)} (${count}${reason})`;
  });
  const rest = total - named.reduce((sum, change) => sum + (change.files ?? 1), 0);
  if (rest > 0) parts.push(`and ${rest} more`);
  return parts.join(', ');
}

/**
 * Why `--fail-on` fails a diff scan whatever its findings are, or `undefined` when it does not: an
 * ignore rule of the repository hides changed source files from it, and whoever writes a change
 * can write such a rule too. The engine's own gate (`hunterkai_report::gate`) says the same. `nameOf`
 * writes a path: for a coding agent it has to stand in quotes.
 */
export function hiddenChangesLine(diff: DiffSummary, nameOf?: (path: string) => string): string | undefined {
  const { ignored, named } = diff.skipped_changes ?? { ignored: 0, named: [] };
  if (ignored === 0) return undefined;
  const hidden = named.filter((change) => change.rule === 'git-ignored');
  return (
    `${filesWere(ignored)} not analysed because an ignore rule of the repository matches ` +
    `${ignored === 1 ? 'it' : 'them'}: ${skippedNames(hidden, ignored, nameOf)}`
  );
}

/**
 * One line about a diff scan's selection, every engine, user and repository string escaped. It
 * never says a change holds no new finding unless the base was read: a base that could not be read
 * says so, and every finding then counts as new. Changed source files the scan left out are named.
 */
export function diffSummaryLine(diff: DiffSummary): string {
  const show = (value: string): string => escapeLine(value, 512);
  const against =
    diff.source === 'git'
      ? `${show(diff.base ?? 'the base')}${diff.base_commit ? ` (merge base ${show(diff.base_commit.slice(0, 12))})` : ''}`
      : 'the changed-file list';
  if (diff.state === 'base-unavailable') {
    return (
      `diff against ${against}: the change set could not be read (${show(diff.reason ?? 'no reason was recorded')}); ` +
      'every finding is reported and counts as new'
    );
  }
  const files = `${diff.changed_files} changed file${diff.changed_files === 1 ? '' : 's'}`;
  const { files: count, named } = diff.skipped_changes ?? { files: 0, named: [] };
  const skipped = count === 0 ? '' : `; ${filesWere(count)} not analysed: ${skippedNames(named, count)}`;
  return `diff against ${against}: ${files}; ${diff.selected.total} finding(s) selected, ${diff.new.total} new${skipped}`;
}
