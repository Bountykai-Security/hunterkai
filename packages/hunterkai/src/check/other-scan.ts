/**
 * Another scan of the same folder: several agents can work in it at once, or a person beside one.
 *
 * The engine scans a folder once at a time and refuses a second scan. Most scans are short, so a check
 * asks again for a while before it gives up.
 *
 * @module
 */

import { setTimeout as pause } from 'node:timers/promises';

import { EngineRpcError } from '../engine/errors.js';
import { HunterkaiError } from '../errors.js';

/** The words of the engine when it refuses a scan because another one of the folder is running. */
export const OTHER_SCAN = 'another scan of this tree is running';

/** How long a check asks again, and how often. */
export interface Patience {
  readonly forMs: number;
  readonly everyMs: number;
}

const PATIENCE: Patience = { forMs: 30_000, everyMs: 1_000 };

/** Run `scan`, again and again while another scan of the folder is running. `onWait` is called once, before the first pause. */
export async function scanWhenFree<T>(scan: () => Promise<T>, onWait: () => void, { forMs, everyMs }: Patience = PATIENCE): Promise<T> {
  const until = Date.now() + forMs;
  for (let first = true; ; first = false) {
    try {
      return await scan();
    } catch (error) {
      if (!(error instanceof EngineRpcError) || !error.message.includes(OTHER_SCAN)) throw error;
      if (Date.now() >= until) throw new HunterkaiError('Another scan of this folder is running, so nothing was checked. Run `hunterkai check` again when it has ended.');
      if (first) onWait();
      await pause(everyMs);
    }
  }
}
