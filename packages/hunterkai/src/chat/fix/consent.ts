/**
 * Remembered consent to send fix requests, per repository.
 *
 * Consent is remembered only when the user chooses it, and only for one repository and one
 * destination (provider, endpoint and model): a different model or endpoint asks again. The
 * records live in the user's configuration directory (`fix-consent.json`), outside every scanned
 * tree, so a repository can never grant itself consent.
 *
 * @module
 */

import path from 'node:path';

import { z } from 'zod';

import { readJsonFileBounded, writeJsonAtomic } from '../../file-system.js';

const MAX_FILE_BYTES = 1024 * 1024;
const MAX_ENTRIES = 5000;

const ConsentFileSchema = z.strictObject({
  version: z.literal(1),
  entries: z
    .array(
      z.strictObject({
        root: z.string().min(1).max(4096),
        provider: z.string().min(1).max(64),
        endpoint: z.string().min(1).max(512),
        model: z.string().min(1).max(256),
        added: z.string().max(64),
      }),
    )
    .max(MAX_ENTRIES),
});

type ConsentEntry = z.infer<typeof ConsentFileSchema>['entries'][number];

/** Where a fix request goes. */
export interface ConsentDestination {
  readonly provider: string;
  /** The endpoint's origin. */
  readonly endpoint: string;
  readonly model: string;
}

/** Path of the consent file inside the configuration directory. */
export function consentFile(configDir: string): string {
  return path.join(configDir, 'fix-consent.json');
}

function sameRoot(a: string, b: string, platform: NodeJS.Platform): boolean {
  return platform === 'win32' || platform === 'darwin' ? a.toLowerCase() === b.toLowerCase() : a === b;
}

/** The remembered consents of one user. */
export class ConsentStore {
  private constructor(
    private readonly configDir: string,
    private readonly platform: NodeJS.Platform,
    private entries: ConsentEntry[],
  ) {}

  /** Load the records; a missing or unreadable file means nothing is remembered. */
  static async load(configDir: string, platform: NodeJS.Platform): Promise<ConsentStore> {
    let raw: unknown;
    try {
      raw = await readJsonFileBounded(consentFile(configDir), MAX_FILE_BYTES);
    } catch {
      return new ConsentStore(configDir, platform, []);
    }
    const parsed = ConsentFileSchema.safeParse(raw);
    return new ConsentStore(configDir, platform, parsed.success ? parsed.data.entries : []);
  }

  /** True when the user chose to remember consent for this repository and destination. */
  isRemembered(root: string, to: ConsentDestination): boolean {
    return this.entries.some(
      (e) => sameRoot(e.root, root, this.platform) && e.provider === to.provider && e.endpoint === to.endpoint && e.model === to.model,
    );
  }

  /** Remember consent for this repository and destination. */
  async remember(root: string, to: ConsentDestination, now: Date): Promise<void> {
    if (this.isRemembered(root, to)) return;
    const entry: ConsentEntry = { root, provider: to.provider, endpoint: to.endpoint, model: to.model, added: now.toISOString() };
    this.entries = [...this.entries, entry].slice(-MAX_ENTRIES);
    await this.save();
  }

  /** Forget every remembered consent of a repository. Returns how many were removed. */
  async forget(root: string): Promise<number> {
    const kept = this.entries.filter((e) => !sameRoot(e.root, root, this.platform));
    const removed = this.entries.length - kept.length;
    if (removed === 0) return 0;
    this.entries = kept;
    await this.save();
    return removed;
  }

  private async save(): Promise<void> {
    await writeJsonAtomic(consentFile(this.configDir), { version: 1, entries: this.entries }, { mode: 0o600, dirMode: 0o700 });
  }
}
