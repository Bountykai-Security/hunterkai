/**
 * `hunterkai version`: versions, platform, and whether an engine is installed whose file is
 * undamaged. It does not start the engine.
 *
 * @module
 */

import { loadConfig } from '../config.js';
import { locateEngine, platformPackageName, verifyEngine } from '../engine/locate.js';
import { EXIT, errorMessage, type ExitCode } from '../errors.js';
import { show } from '../io.js';
import { SCHEMA_VERSION } from '../types.js';
import type { CommandContext } from './context.js';

/** What the checksum does not say: it comes in the engine's own package, or was taken from the same file. */
const UNDAMAGED_ONLY = 'This check finds a damaged engine. It does not prove who built it.';

/** Run `version`. */
export async function versionCommand(ctx: CommandContext): Promise<ExitCode> {
  const { io, print, pkg } = ctx;
  print.line(`hunterkai ${pkg.version} (schema ${SCHEMA_VERSION})`);
  print.line(`node ${process.version} on ${io.platform}-${io.arch}`);
  try {
    const config = await loadConfig(ctx.dirs().config);
    const location = await locateEngine({
      packageRoot: pkg.root,
      packageVersion: pkg.version,
      config,
      platform: io.platform,
      arch: io.arch,
    });
    const verified = await verifyEngine(location, { platform: io.platform });
    const from = verified.source === 'package' ? `package ${verified.packageName ?? platformPackageName(io.platform, io.arch)}` : 'engine.path in your configuration';
    print.line(`engine ${show(verified.realPath)} (file undamaged: its SHA-256 matches; from ${from})`);
    print.line(UNDAMAGED_ONLY);
  } catch (error) {
    print.line(`engine not available: ${show(errorMessage(error))}`);
  }
  return EXIT.ok;
}
