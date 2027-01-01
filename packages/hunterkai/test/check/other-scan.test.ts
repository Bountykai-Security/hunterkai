/** What a check does while another scan of the folder is running. */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { OTHER_SCAN, scanWhenFree, type Patience } from '../../src/check/other-scan.js';
import { EngineRpcError } from '../../src/engine/errors.js';
import { packageInfo } from '../../src/package-info.js';

const REFUSED = (): EngineRpcError => new EngineRpcError('scan', -32004, `${OTHER_SCAN} (the scan lock is held by another process)`, 'scan_failed');

/** Run a scan that fails with `failures`, one after another, and then ends. */
async function run(failures: Error[], patience: Patience): Promise<{ result?: string; error?: unknown; asked: number; waits: number }> {
  let asked = 0;
  let waits = 0;
  const scan = async (): Promise<string> => {
    asked += 1;
    const failure = failures.shift();
    if (failure !== undefined) throw failure;
    return 'scanned';
  };
  try {
    const result = await scanWhenFree(scan, () => (waits += 1), patience);
    return { result, asked, waits };
  } catch (error) {
    return { error, asked, waits };
  }
}

describe('a check while another scan of the folder is running', () => {
  it('asks again until the other scan has ended, and says once that it waits', async () => {
    assert.deepEqual(await run([], { forMs: 0, everyMs: 0 }), { result: 'scanned', asked: 1, waits: 0 });
    assert.deepEqual(await run([REFUSED(), REFUSED(), REFUSED()], { forMs: 60_000, everyMs: 1 }), { result: 'scanned', asked: 4, waits: 1 });
  });

  it('gives up after a while and says what to do, and never hides another failure', async () => {
    // Long enough for a second attempt on a busy machine too.
    const { error, asked, waits } = await run(Array.from({ length: 1000 }, REFUSED), { forMs: 1_000, everyMs: 5 });
    assert.equal((error as Error).message, 'Another scan of this folder is running, so nothing was checked. Run `hunterkai check` again when it has ended.');
    assert.ok(asked > 1 && asked < 1000, String(asked));
    assert.equal(waits, 1);
    const other = new EngineRpcError('scan', -32004, 'the scan root cannot be opened', 'scan_failed');
    assert.deepEqual(await run([other], { forMs: 60_000, everyMs: 1 }), { error: other, asked: 1, waits: 0 });
  });

  it('knows the words of the engine', () => {
    const source = readFileSync(path.join(packageInfo().root, '..', '..', 'crates', 'hunterkai-engine', 'src', 'scan.rs'), 'utf8');
    assert.ok(source.includes(`ScanError::Refused(format!("${OTHER_SCAN} ({e})"))`));
  });
});
