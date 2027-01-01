/**
 * Input history of one app session, walked with the up and down arrows.
 *
 * History lives in memory only: chat messages can quote code or credentials, so the app never
 * writes them to disk.
 *
 * @module
 */

/** Most entries kept. */
export const MAX_HISTORY_ENTRIES = 200;
/** Longest entry kept; longer submissions are not added. */
const MAX_ENTRY_CHARS = 20_000;

/** Submitted inputs, oldest first, with a cursor for browsing. */
export class InputHistory {
  private readonly entries: string[] = [];
  /** Index into `entries`; `entries.length` means "the draft being typed". */
  private cursor = 0;
  private draft = '';

  constructor(private readonly max = MAX_HISTORY_ENTRIES) {}

  /** How many entries are kept. */
  get size(): number {
    return this.entries.length;
  }

  /** Add a submission. Empty input and a repeat of the newest entry are not added. */
  push(entry: string): void {
    const text = entry.trim();
    if (text.length > 0 && text.length <= MAX_ENTRY_CHARS && this.entries.at(-1) !== text) {
      this.entries.push(text);
      if (this.entries.length > this.max) this.entries.splice(0, this.entries.length - this.max);
    }
    this.reset();
  }

  /** The previous (older) entry, remembering `current` as the draft; `undefined` at the oldest. */
  previous(current: string): string | undefined {
    if (this.cursor === 0) return undefined;
    if (this.cursor === this.entries.length) this.draft = current;
    this.cursor -= 1;
    return this.entries[this.cursor];
  }

  /** The next (newer) entry, or the draft after the newest; `undefined` when already on the draft. */
  next(): string | undefined {
    if (this.cursor >= this.entries.length) return undefined;
    this.cursor += 1;
    return this.cursor === this.entries.length ? this.draft : this.entries[this.cursor];
  }

  /** Leave browsing: the next `previous` starts from the newest entry. */
  reset(): void {
    this.cursor = this.entries.length;
    this.draft = '';
  }
}
