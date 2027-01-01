/**
 * Start the interactive app (`hunterkai` with no command, in a terminal) and run it until the user
 * leaves.
 *
 * @module
 */

import { render } from 'ink';

import type { CommandContext } from '../commands/context.js';
import { EXIT, errorMessage, type ExitCode } from '../errors.js';
import { escapeLine } from '../escape.js';
import { APP_FEATURES } from '../features.js';
import { redactor } from '../redact.js';
import { UpdateCheck } from '../update/check.js';
import { App } from './app.js';
import { AppController } from './app-controller.js';
import { engineServices } from './engine-services.js';
import { eraseWhenNarrower } from './narrower-window.js';
import type { AppServices } from './services.js';
import { coloursAllowed, setColours } from './theme.js';

/** Options of [`runInteractive`]. */
export interface RunInteractiveOptions {
  /** Replaces the engine-backed services (tests). */
  services?: AppServices;
  /** Accept a model price table that is 90 or more days old for this run (`hunterkai --allow-stale-prices`). */
  allowStalePrices?: boolean;
}

/** Run the app on the context's streams. Returns the exit code. */
export async function runInteractive(ctx: CommandContext, options: RunInteractiveOptions = {}): Promise<ExitCode> {
  const services = options.services ?? engineServices(ctx, {
    features: APP_FEATURES,
    allowStalePrices: options.allowStalePrices === true,
  });
  setColours(coloursAllowed(ctx.io.env, ctx.io.platform));
  const controller = new AppController(services, {
    version: ctx.pkg.version,
    features: APP_FEATURES,
    updates: () => UpdateCheck.open(ctx),
  });
  const instance = render(<App controller={controller} services={services} />, {
    stdin: ctx.io.stdin,
    stdout: ctx.io.stdout,
    stderr: ctx.io.stderr,
    exitOnCtrlC: false,
    patchConsole: true,
    // The caller checked that this is a terminal (and not CI), so Ink need not guess again.
    interactive: true,
  });
  const stopErasing = eraseWhenNarrower(ctx.io.stdout, () => !controller.terminalIsLent);
  try {
    await Promise.all([controller.start(), instance.waitUntilExit()]);
    return EXIT.ok;
  } catch (error) {
    instance.unmount();
    ctx.io.stderr.write(`hunterkai: ${escapeLine(redactor.redact(errorMessage(error)), 4000)}\n`);
    return EXIT.failure;
  } finally {
    stopErasing();
    await controller.close();
  }
}
