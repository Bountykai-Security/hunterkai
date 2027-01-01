/**
 * Trust records: which repositories the user marked trusted (`hunterkai trust <path>`).
 *
 * A trusted repository's in-tree `.hunterkai/` files (dismissals, baseline, policy) are honoured;
 * every other repository is scanned in untrusted mode. The records live in the user's
 * configuration directory, outside every scanned tree, so a repository can never mark itself
 * trusted.
 *
 * @module
 */

import path from 'node:path';

import { z } from 'zod';

import { UsageError } from './errors.js';
import { readJsonFileBounded, writeJsonAtomic } from './file-system.js';
import { isPathInside } from './paths.js';

const MAX_TRUST_BYTES = 1024 * 1024;
const MAX_ENTRIES = 10_000;

const TrustFileSchema = z.strictObject({
  version: z.literal(1),
  repositories: z
    .array(z.strictObject({ path: z.string().min(1).max(4096), added: z.string().max(64) }))
    .max(MAX_ENTRIES),
});

/** One trusted repository. */
export interface TrustEntry {
  /** Canonical absolute path. */
  path: string;
  /** ISO 8601 time the record was added. */
  added: string;
}

/** Path of the trust file inside the configuration directory. */
export function trustFile(configDir: string): string {
  return path.join(configDir, 'trust.json');
}

function sameRepository(a: string, b: string, platform: NodeJS.Platform): boolean {
  return isPathInside(a, b, platform) && isPathInside(b, a, platform);
}

/** The trust records of one user. */
export class TrustStore {
  private constructor(
    private readonly configDir: string,
    private readonly platform: NodeJS.Platform,
    private entries: TrustEntry[],
  ) {}

  /** Load the records; a missing file means nothing is trusted. */
  static async load(configDir: string, platform: NodeJS.Platform): Promise<TrustStore> {
    const file = trustFile(configDir);
    const raw = await readJsonFileBounded(file, MAX_TRUST_BYTES);
    if (raw === undefined) return new TrustStore(configDir, platform, []);
    const parsed = TrustFileSchema.safeParse(raw);
    if (!parsed.success) {
      throw new UsageError(`${file} is not a valid trust file; fix it or remove it`);
    }
    return new TrustStore(configDir, platform, parsed.data.repositories);
  }

  /** Every trusted repository, sorted by path. */
  list(): readonly TrustEntry[] {
    return this.entries;
  }

  /** True when exactly this canonical path is trusted (subdirectories are not). */
  isTrusted(canonicalRoot: string): boolean {
    return this.entries.some((e) => sameRepository(e.path, canonicalRoot, this.platform));
  }

  /** When exactly this canonical path was trusted (milliseconds since 1970); `undefined` when it is not, or when its record does not say. */
  trustedSince(canonicalRoot: string): number | undefined {
    const time = Date.parse(this.entries.find((e) => sameRepository(e.path, canonicalRoot, this.platform))?.added ?? '');
    return Number.isNaN(time) ? undefined : time;
  }

  /**
   * Trust a canonical path. Refuses when the configuration directory lies inside it: the records
   * must live outside the tree they describe.
   */
  async add(canonicalRoot: string, now: Date): Promise<boolean> {
    if (isPathInside(this.configDir, canonicalRoot, this.platform)) {
      throw new UsageError(
        'the HunterKai configuration directory lies inside this path, and trust records must live ' +
          'outside the tree they describe; set HUNTERKAI_CONFIG_DIR to a directory outside it',
      );
    }
    if (this.isTrusted(canonicalRoot)) return false;
    if (this.entries.length >= MAX_ENTRIES) {
      throw new UsageError(`too many trusted repositories (at most ${MAX_ENTRIES})`);
    }
    this.entries = [...this.entries, { path: canonicalRoot, added: now.toISOString() }].sort((a, b) =>
      a.path < b.path ? -1 : a.path > b.path ? 1 : 0,
    );
    await this.save();
    return true;
  }

  /** Remove the record for a canonical path; false when it was not trusted. */
  async remove(canonicalRoot: string): Promise<boolean> {
    const kept = this.entries.filter((e) => !sameRepository(e.path, canonicalRoot, this.platform));
    if (kept.length === this.entries.length) return false;
    this.entries = kept;
    await this.save();
    return true;
  }

  private async save(): Promise<void> {
    await writeJsonAtomic(
      trustFile(this.configDir),
      { version: 1, repositories: this.entries },
      { mode: 0o600, dirMode: 0o700 },
    );
  }
}
