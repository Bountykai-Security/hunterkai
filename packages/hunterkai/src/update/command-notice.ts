/**
 * The update notice of a command: npm is asked beside a scan, and after the report of a scan or of
 * `explain`, on standard error, stands what the person should know about newer or withdrawn versions
 * of HunterKai.
 *
 * @module
 */

import type { CommandContext } from '../commands/context.js';
import { EXIT, type ExitCode } from '../errors.js';
import { UpdateCheck } from './check.js';
import { FIRST_NOTICE } from './news.js';

/**
 * Start the update notice of a command. npm is asked when `scanStarts` resolves. It never does for a
 * command that is refused or for `explain`: they end before npm could answer, and would only use up
 * the turn of the next scan. The function this gives ends the notice and prints it, and is called when
 * the command has written everything else. Neither ever rejects.
 */
export async function startUpdateNotice(ctx: CommandContext, scanStarts: Promise<void>): Promise<(exitCode: ExitCode) => Promise<void>> {
  const check = await UpdateCheck.open(ctx);
  if (check === undefined) return async () => undefined;
  void scanStarts.then(() => check.ask());
  return async (exitCode) => {
    // A command that was not run as asked says only what is wrong with it.
    if (exitCode !== EXIT.usage && !check.personKnows) {
      ctx.print.info(`\n${FIRST_NOTICE}`);
      check.personWasTold();
    }
    await check.close();
    const { news } = check;
    if (exitCode === EXIT.usage || news === undefined) return;
    ctx.print.info('');
    if (news.warning !== undefined) ctx.print.info(news.warning);
    if (news.available !== undefined) ctx.print.info(`${news.available} ${news.update}`);
    if (news.where !== undefined) ctx.print.info(news.where);
    ctx.print.info(news.releases);
  };
}
