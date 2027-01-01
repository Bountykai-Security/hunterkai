/**
 * `hunterkai trust <path>`: record (or remove) trust for a repository, outside the tree.
 *
 * Trust switches on the repository's own settings and the dismissals it carries, so it is a
 * person's decision: a command an agent host runs is refused (`dismiss.ts`, rule 1). Listing
 * changes nothing and removing only withdraws trust, so both stay available.
 *
 * @module
 */

import path from 'node:path';

import { EXIT, UsageError, type ExitCode } from '../errors.js';
import { show } from '../io.js';
import { canonicalPath } from '../paths.js';
import { TrustStore } from '../trust.js';
import { resolveDirectory, type CommandContext } from './context.js';
import { refuseUnderAgentHost } from './dismiss.js';

/** Options of `trust`. */
export interface TrustOptions {
  remove?: boolean;
  list?: boolean;
}

/** Run `trust`. */
export async function trustCommand(ctx: CommandContext, pathArg: string | undefined, options: TrustOptions): Promise<ExitCode> {
  if (!options.list && !options.remove) refuseUnderAgentHost(ctx.io.env, 'Trusting a repository', 'this command');
  const dirs = ctx.dirs();
  const store = await TrustStore.load(dirs.config, ctx.io.platform);
  if (options.list) {
    if (pathArg !== undefined || options.remove) throw new UsageError('--list takes no path and no --remove');
    const entries = store.list();
    if (entries.length === 0) ctx.print.line('no repository is trusted');
    for (const entry of entries) ctx.print.line(`${show(entry.path)}  (since ${show(entry.added)})`);
    return EXIT.ok;
  }
  if (pathArg === undefined) throw new UsageError('give the path of the repository to trust (or --list)');
  if (options.remove) {
    // The folder can be gone. Its record must not stay for another one that comes to its place.
    const folder = canonicalPath(path.resolve(ctx.io.cwd, pathArg));
    if (await store.remove(folder)) ctx.print.line(`no longer trusted: ${show(folder)}`);
    else ctx.print.line(`was not trusted: ${show(await resolveDirectory(pathArg, ctx))}`);
    return EXIT.ok;
  }
  const root = await resolveDirectory(pathArg, ctx);
  const added = await store.add(root, ctx.io.now());
  ctx.print.line(
    added
      ? `trusted: ${show(root)}\nIts in-tree .hunterkai/ settings will be honoured by \`hunterkai scan\`. ` +
          '`hunterkai audit` still ignores them.'
      : `already trusted: ${show(root)}`,
  );
  return EXIT.ok;
}
