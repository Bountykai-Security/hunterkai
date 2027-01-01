/**
 * `hunterkai verify <bundle | scan id> [--path <clean checkout>]`: re-derive a verify bundle
 * cold.
 *
 * Every scan keeps a verify bundle in its run state (`hunterkai scan --bundle <file>` also writes
 * it to a file). The engine scans the checkout again with the bundle's configuration, compares
 * the tree file by file, every finding by occurrence id, and every claim a judge made, whose atoms
 * it checks again and whose tier it derives again: a stored verdict is never trusted. The command
 * exits with 0 when there is no difference and 1 when there is any, listing each one. When a stage of
 * the re-derivation failed, no difference proves nothing, and the command exits with 3.
 *
 * The argument is a bundle file when such a file exists, and otherwise a scan id of the state
 * directory.
 *
 * A bundle is data anyone can hand over, so it never decides whether the checkout's in-tree
 * dismissals, baseline and ignore markers are honoured: a trusted scan's bundle re-derives
 * trusted only when `hunterkai trust` covers the checkout ([`checkoutTrusted`]); otherwise the
 * engine lists a `config` difference.
 *
 * @module
 */

import { stat } from 'node:fs/promises';
import path from 'node:path';

import { SCAN_ID_PATTERN } from '../engine/schema.js';
import { EXIT, UsageError, type ExitCode } from '../errors.js';
import { sanitizeJsonText, sanitizeMultiline } from '../escape.js';
import { show } from '../io.js';
import { canonicalPath, isPathInside } from '../paths.js';
import { TrustStore } from '../trust.js';
import type { ProgressParams } from '../types.js';
import { loadUserConfig, outsidePolicyFor, resolveDirectory, scanFailures, startEngine, type CommandContext } from './context.js';
import { VERIFY_FORMATS } from './option-choices.js';

export { VERIFY_FORMATS } from './option-choices.js';

/** Options of `verify`. */
export interface VerifyOptions {
  path?: string;
  format?: (typeof VERIFY_FORMATS)[number];
}

async function isFile(file: string): Promise<boolean> {
  try {
    return (await stat(file)).isFile();
  } catch {
    return false;
  }
}

/**
 * Whether `hunterkai trust` covers a canonical checkout, as a scan of it decides (never when the
 * configuration directory lies inside it, since the tree could then write the trust store).
 */
export async function checkoutTrusted(ctx: CommandContext, root: string): Promise<boolean> {
  const dirs = ctx.dirs();
  if (isPathInside(canonicalPath(dirs.config), root, ctx.io.platform)) return false;
  const store = await TrustStore.load(dirs.config, ctx.io.platform);
  return store.isTrusted(root);
}

/** Run `verify`. Exit 0 with no difference, 1 with any, and 3 with none after a stage failed. */
export async function verifyCommand(ctx: CommandContext, target: string, options: VerifyOptions): Promise<ExitCode> {
  if (target.trim().length === 0) throw new UsageError('give a verify bundle file or a scan id');
  const file = path.resolve(ctx.io.cwd, target);
  const source = (await isFile(file))
    ? { bundle: file }
    : SCAN_ID_PATTERN.test(target)
      ? { scan_id: target }
      : undefined;
  if (source === undefined) throw new UsageError(`${show(target)} is neither a bundle file nor a scan id`);
  const root = await resolveDirectory(options.path ?? '.', ctx);
  const config = await loadUserConfig(ctx);
  // A scan reads the repository's route policy kept outside the tree; so does its re-derivation.
  const policyFile = await outsidePolicyFor(ctx, root);
  const trusted = await checkoutTrusted(ctx, root);
  let last = 0;
  const onProgress = (p: ProgressParams): void => {
    if (!ctx.print.interactive) return;
    const now = Date.now();
    if (now - last < 100 && p.phase !== 'done') return;
    last = now;
    const count = p.total === null ? `${p.done}` : `${p.done}/${p.total}`;
    ctx.io.stderr.write(`\rre-deriving: ${p.phase} ${count}`.padEnd(60));
    if (p.phase === 'done') ctx.io.stderr.write(`\r${' '.repeat(60)}\r`);
  };
  const { client, supervisor } = await startEngine(ctx, { config, scanRoot: root, onProgress });
  try {
    const result = await client.verify({
      root,
      ...source,
      ...(policyFile !== undefined ? { policy_file: policyFile } : {}),
      trusted,
    });
    if (options.format === 'json') {
      const { text: _text, truncated: _truncated, ...data } = result;
      ctx.print.data(`${sanitizeJsonText(JSON.stringify(data))}\n`);
    } else {
      const text = sanitizeMultiline(result.text);
      ctx.print.out(text.endsWith('\n') ? text : `${text}\n`);
    }
    const failures = scanFailures(result);
    for (const failure of failures) ctx.print.error(failure);
    if (result.differences_total > 0 || (!result.ok && failures.length === 0)) {
      ctx.print.info(`verify: ${result.differences_total} difference(s) between the bundle and the checkout ${show(root)}`);
      return EXIT.failOn;
    }
    return failures.length > 0 ? EXIT.failure : EXIT.ok;
  } finally {
    await supervisor.shutdown();
  }
}
