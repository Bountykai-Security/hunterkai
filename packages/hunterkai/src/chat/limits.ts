/**
 * The limits of a chat session: how much one turn may do, send and show.
 *
 * Every limit is a whole number with a fixed allowed range, so a caller cannot switch a bound off.
 *
 * @module
 */

import { UsageError } from '../errors.js';

/** Limits of one session. */
export interface ChatLimits {
  /** Model calls in one chat turn. */
  readonly maxRounds: number;
  /** Tool calls in one chat turn. */
  readonly maxToolCalls: number;
  /** Scans in one chat turn. */
  readonly maxScansPerTurn: number;
  /** AI notes the model may record in one turn. */
  readonly maxNotesPerTurn: number;
  /** Characters of conversation sent with one call. */
  readonly maxContextChars: number;
  /** Output cap of a chat call, in tokens. */
  readonly maxOutputTokens: number;
  /** Output cap of a fix call, in tokens. */
  readonly maxFixOutputTokens: number;
  /** Characters of one tool output. */
  readonly maxToolOutputChars: number;
  /** Characters of one user message. */
  readonly maxUserChars: number;
  /** Retries of a call after a rate limit, an overload, a server error or a network failure. */
  readonly maxRetries: number;
  /** Proposals kept waiting for the user's answer. */
  readonly maxPendingProposals: number;
}

/** The defaults. */
export const DEFAULT_CHAT_LIMITS: ChatLimits = {
  maxRounds: 8,
  maxToolCalls: 24,
  maxScansPerTurn: 1,
  maxNotesPerTurn: 10,
  maxContextChars: 160_000,
  maxOutputTokens: 4096,
  maxFixOutputTokens: 8192,
  maxToolOutputChars: 24_000,
  maxUserChars: 32_000,
  maxRetries: 2,
  maxPendingProposals: 8,
};

/** The range each limit may take. */
const RANGES: Readonly<Record<keyof ChatLimits, readonly [number, number]>> = {
  maxRounds: [1, 32],
  maxToolCalls: [0, 128],
  maxScansPerTurn: [0, 4],
  maxNotesPerTurn: [0, 50],
  maxContextChars: [4_000, 2_000_000],
  maxOutputTokens: [256, 128_000],
  maxFixOutputTokens: [512, 128_000],
  maxToolOutputChars: [1_000, 200_000],
  maxUserChars: [100, 1_000_000],
  maxRetries: [0, 5],
  maxPendingProposals: [1, 64],
};

/** The defaults with `overrides` applied; a value outside its range is a usage error. */
export function chatLimits(overrides: Partial<ChatLimits> = {}): ChatLimits {
  const out: Record<string, number> = { ...DEFAULT_CHAT_LIMITS };
  for (const [name, value] of Object.entries(overrides)) {
    if (value === undefined) continue;
    const range = (RANGES as Record<string, readonly [number, number] | undefined>)[name];
    if (!range) throw new UsageError(`unknown chat limit "${name.slice(0, 40)}"`);
    if (!Number.isSafeInteger(value) || value < range[0] || value > range[1]) {
      throw new UsageError(`the chat limit ${name} must be a whole number from ${range[0]} to ${range[1]}`);
    }
    out[name] = value;
  }
  return out as unknown as ChatLimits;
}
