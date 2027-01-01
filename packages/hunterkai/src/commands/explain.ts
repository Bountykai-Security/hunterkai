/**
 * `hunterkai explain <id>`: one finding as the engine explains it: what is wrong, the evidence and
 * how to fix it. `--full` adds the rest of its fix note, if there is more, `--details` the engine's
 * own facts (spec atoms, call edges, the region analysed, ids).
 *
 * @module
 */

import { FINDING_REF_PATTERN, SCAN_ID_PATTERN } from '../engine/schema.js';
import { EXIT, UsageError, type ExitCode } from '../errors.js';
import { sanitizeMultiline } from '../escape.js';
import { show } from '../io.js';
import { joinNoteLines } from '../terminal-text.js';
import { loadUserConfig, resolveDirectory, startEngine, withoutScan, type CommandContext } from './context.js';

/** Options of `explain`. */
export interface ExplainOptions {
  scan?: string;
  path?: string;
  /** Print the rest of the fix note too. */
  full?: boolean;
  /** Print the engine's own facts too. */
  details?: boolean;
}

/** Run `explain`. */
export async function explainCommand(ctx: CommandContext, id: string, options: ExplainOptions): Promise<ExitCode> {
  if (!FINDING_REF_PATTERN.test(id)) {
    throw new UsageError(`${show(id)} is not a finding id (HK-0001) or an occurrence id (hk1-…)`);
  }
  if (options.scan !== undefined && options.path !== undefined) {
    throw new UsageError('give either --scan or --path, not both');
  }
  if (options.scan !== undefined && !SCAN_ID_PATTERN.test(options.scan)) {
    throw new UsageError(`${show(options.scan)} is not a scan id`);
  }
  const config = await loadUserConfig(ctx);
  const root = options.scan === undefined ? await resolveDirectory(options.path ?? '.', ctx) : undefined;
  const { client, supervisor } = await startEngine(ctx, { config });
  try {
    const result = await client
      .explain({
        id,
        ...(root === undefined ? { scan_id: options.scan as string } : { root }),
        ...(options.full ? { full: true } : {}),
        ...(options.details ? { details: true } : {}),
      })
      .catch((error: unknown) => {
        throw root === undefined ? error : withoutScan(error, root, `hunterkai explain ${id}`);
      });
    const text = sanitizeMultiline(result.text);
    ctx.print.out(text.endsWith('\n') ? text : `${text}\n`, joinNoteLines);
    if (!options.full && !options.details) ctx.print.sentence("--full shows the advice in full, --details the engine's own facts");
    return EXIT.ok;
  } finally {
    await supervisor.shutdown();
  }
}
