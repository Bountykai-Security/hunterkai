/**
 * SHA-256 of files, for the engine integrity check.
 *
 * @module
 */

import { createHash, timingSafeEqual } from 'node:crypto';
import { createReadStream } from 'node:fs';

import { HunterkaiError } from '../errors.js';

/** Largest file HunterKai hashes as an engine (1 GiB). */
export const MAX_ENGINE_BYTES = 1024 * 1024 * 1024;

/** SHA-256 of a file's bytes, as 64 lowercase hex characters. */
export async function sha256File(file: string, maxBytes = MAX_ENGINE_BYTES): Promise<string> {
  const hash = createHash('sha256');
  let total = 0;
  const stream = createReadStream(file);
  for await (const chunk of stream) {
    const buf = chunk as Buffer;
    total += buf.length;
    if (total > maxBytes) {
      stream.destroy();
      throw new HunterkaiError(`${file} is larger than ${maxBytes} bytes`);
    }
    hash.update(buf);
  }
  return hash.digest('hex');
}

/** Compare two hex digests without an early exit. */
export function sameDigest(a: string, b: string): boolean {
  const x = Buffer.from(a.toLowerCase(), 'utf8');
  const y = Buffer.from(b.toLowerCase(), 'utf8');
  return x.length === y.length && timingSafeEqual(x, y);
}
