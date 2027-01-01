/**
 * The events a chat session emits, and the hub that delivers them.
 *
 * Event `type`s are snake_case; fields are camelCase. Every string in an event is safe to print
 * on a terminal: control, format and bidirectional characters that came from the model or the
 * repository are escaped (`\u{1b}`), and secrets known to HunterKai are redacted. Money is in
 * micro-dollars, with dollar figures added where a display needs them.
 *
 * @module
 */

import type { ScanSummary } from '../types.js';
import type { CallCost, CostSnapshot } from './meter.js';

/** What a turn is for. */
export type TurnKind = 'chat' | 'fix';

/** How a chat turn ended. */
export type ChatTurnOutcome =
  /** The model answered. */
  | 'completed'
  | 'cancelled'
  /** A call did not fit in the budget; nothing more was sent. */
  | 'budget'
  | 'provider-error'
  /** The model refused to answer. */
  | 'refused'
  /** A per-turn limit (rounds, tool calls, conversation size) was reached. */
  | 'limit'
  | 'engine-error'
  /** A fault in HunterKai itself ended the turn. */
  | 'internal-error';

/** How a fix turn ended. */
export type FixTurnOutcome =
  /** A validated proposal waits for the user's explicit yes. */
  | 'proposed'
  /** The repository is not marked trusted, or the session is in audit mode. */
  | 'not-trusted'
  /** No file of the finding can be changed safely, or the finding id is not valid. */
  | 'not-prepared'
  /** The user declined to send the request. */
  | 'declined'
  /** The model answered that it cannot propose a safe fix. */
  | 'no-fix'
  /** The answer held no usable diff, or the diff failed validation. */
  | 'invalid'
  | 'budget'
  | 'provider-error'
  /** The model refused to answer. */
  | 'refused'
  | 'cancelled'
  | 'engine-error'
  /** A fault in HunterKai itself ended the turn. */
  | 'internal-error';

/** How any turn ended. */
export type TurnOutcome = ChatTurnOutcome | FixTurnOutcome;

/** Kinds of `error` events. */
export type ChatErrorCode =
  | 'budget'
  | 'provider'
  | 'refused'
  | 'engine'
  | 'limit'
  | 'cancelled'
  | 'invalid'
  | 'history'
  | 'internal';

/** Where an AI note came from. Every AI note is the model's claim, never an engine finding. */
export type AiNoteSource =
  /** The model recorded it with the `ai_note` tool. */
  | 'model'
  /** The model mentioned a finding id the engine did not report. */
  | 'unverified-reference'
  /** The model's explanation next to a proposed fix. */
  | 'fix-explanation';

/** A line range of a file, 1-based and inclusive. */
export interface LineRange {
  readonly start: number;
  readonly end: number;
}

/** One file of a fix request. */
export interface FixRequestFile {
  /** Repository-relative path, escaped. */
  readonly path: string;
  /** The excerpts sent. */
  readonly ranges: readonly LineRange[];
  /** Lines sent from this file. */
  readonly lines: number;
  /** Lines of the file. */
  readonly fileLines: number;
  /** Secrets masked in the lines sent. */
  readonly maskedSecrets: number;
}

/** Everything the user needs to decide whether a fix request may be sent. */
export interface FixConsentRequest {
  readonly requestId: string;
  readonly findingId: string;
  readonly occurrenceId: string;
  readonly scanId: string;
  readonly provider: string;
  readonly model: string;
  /** The endpoint's origin, for example `https://api.anthropic.com` or `http://localhost:11434`. */
  readonly endpoint: string;
  /** True for a local model: the request stays on this machine. */
  readonly local: boolean;
  /** The system prompt, exactly as it will be sent. */
  readonly system: string;
  /** The user message, exactly as it will be sent: evidence chain, fix note and masked code. */
  readonly user: string;
  readonly files: readonly FixRequestFile[];
  readonly totalLines: number;
  /** Secrets masked in the user message: in the evidence chain and in the lines of every file. */
  readonly maskedSecrets: number;
  /** Witness files that are not sent, and why. */
  readonly excluded: ReadonlyArray<{ readonly path: string; readonly reason: string }>;
  /** Size of the request text in bytes. */
  readonly bytes: number;
  /** Upper bound of the call's cost, in micro-dollars. */
  readonly worstCaseMicros: number;
}

/** A user's answer to a consent request. */
export interface ConsentAnswer {
  readonly allow: boolean;
  /** Remember the consent for this repository and this provider, endpoint and model. */
  readonly remember?: boolean;
}

/** How a consent request was settled. */
export type ConsentDecision = 'allowed' | 'allowed-and-remembered' | 'remembered' | 'declined' | 'cancelled';

/** One file of a proposed fix. */
export interface FixFileView {
  /** Repository-relative path, escaped. */
  readonly path: string;
  readonly added: number;
  readonly removed: number;
}

/** A validated fix, waiting for the user's explicit yes. Everything here was written or checked by HunterKai. */
export interface FixProposalView {
  readonly proposalId: string;
  readonly findingId: string;
  readonly occurrenceId: string;
  readonly scanId: string;
  /** The unified diff, re-rendered by HunterKai from the validated hunks, escaped for display. */
  readonly diff: string;
  readonly files: readonly FixFileView[];
  /** One line HunterKai wrote about the change. */
  readonly summary: string;
}

/** A finding the re-scan reported that the scan before the fix did not. */
export interface NewFindingView {
  readonly id: string;
  readonly occurrenceId: string;
  readonly title: string;
  /** The tier's label. */
  readonly tier: string;
  readonly path: string;
  readonly line: number;
}

/** What the re-scan after a fix found. */
export type RescanView =
  | {
      readonly state: 'done';
      readonly scanId: string;
      /** The scan the comparison is made against (the one the fix was based on). */
      readonly baselineScanId: string;
      /**
       * True when the re-scan still reports the finding's occurrence id, or a finding just like it
       * that the ids do not tell from it (the summary says so).
       */
      readonly stillPresent: boolean;
      /** True when one of several findings just like the fixed one is gone and the ids do not say which. */
      readonly unclear?: boolean;
      /** Findings whose occurrence id the baseline scan did not report, at most 20 listed. */
      readonly newFindings: readonly NewFindingView[];
      readonly newFindingsTotal: number;
      /** True when a finding list was cut at its cap, so the comparison may be incomplete. */
      readonly incomplete: boolean;
      /**
       * Changed files the re-scan did not analyse in full, when it no longer reports the finding:
       * it may be missing only because its code could not be read.
       */
      readonly notFullyAnalysed: readonly string[];
      /** One line HunterKai wrote about the result. */
      readonly summary: string;
    }
  | { readonly state: 'failed'; readonly message: string; readonly summary: string };

/** The outcome of applying a proposal. */
export type FixResultView =
  | {
      readonly applied: true;
      readonly proposalId: string;
      readonly findingId: string;
      readonly occurrenceId: string;
      /** Backup to restore with undo. */
      readonly backupId: string;
      /** The folder that holds the backup (escaped), outside the repository. */
      readonly backupDir: string;
      readonly files: readonly string[];
      readonly rescan: RescanView;
      readonly summary: string;
    }
  | {
      readonly applied: false;
      readonly proposalId: string;
      readonly findingId: string;
      /** Why the fix was not applied. */
      readonly reason: string;
      /**
       * Present only when the write failed halfway and some files could not be put back: the folder
       * that holds their original content (escaped). Without it nothing was changed.
       */
      readonly backupDir?: string;
      readonly summary: string;
    };

/** The outcome of an undo. */
export interface UndoResultView {
  readonly restored: boolean;
  readonly backupId: string | null;
  readonly files: readonly string[];
  readonly message: string;
}

/** Everything a session emits. */
export type ChatEvent =
  | { readonly type: 'turn_start'; readonly turnId: string; readonly kind: TurnKind }
  /** A piece of the model's answer as it streams. */
  | { readonly type: 'text_delta'; readonly turnId: string; readonly text: string }
  /** The model's complete text of one answer (also delivered as deltas). */
  | { readonly type: 'assistant_message'; readonly turnId: string; readonly text: string }
  /** The model called a tool; `input` is its arguments as one line of JSON. */
  | { readonly type: 'tool_call'; readonly turnId: string; readonly callId: string; readonly name: string; readonly input: string }
  /** A tool's result, as the model receives it (without the untrusted-data frame). */
  | {
      readonly type: 'tool_result';
      readonly turnId: string;
      readonly callId: string;
      readonly name: string;
      readonly ok: boolean;
      readonly output: string;
      readonly truncated: boolean;
    }
  /**
   * Progress of an engine scan the model started with the `scan` tool: the engine's phase and how
   * many files or work units of it are done (`total` is `null` while unknown).
   */
  | {
      readonly type: 'tool_progress';
      readonly turnId: string;
      readonly callId: string;
      readonly name: string;
      readonly phase: string;
      readonly done: number;
      readonly total: number | null;
    }
  /**
   * A scan finished, and it is now the scan the session works with: one the scan tool ran (with
   * its turn and call), or the re-scan that follows an applied fix.
   */
  | { readonly type: 'scan_finished'; readonly turnId?: string; readonly callId?: string; readonly scanId: string; readonly summary: ScanSummary }
  /** Progress of the re-scan that follows an applied fix. */
  | { readonly type: 'scan_progress'; readonly phase: string; readonly done: number; readonly total: number | null }
  /** Spend after a call. */
  | {
      readonly type: 'cost';
      readonly turnId: string;
      /** This call, in US dollars. */
      readonly deltaUsd: number;
      /** The session so far, in US dollars. */
      readonly totalUsd: number;
      /** True when this call's cost is an upper bound (no usage came back). */
      readonly upperBound: boolean;
      readonly call: CallCost;
      readonly session: CostSnapshot;
    }
  /** A claim of the model that is not an engine finding. It never becomes a finding. */
  | {
      readonly type: 'ai_note';
      readonly turnId: string;
      readonly source: AiNoteSource;
      /** Always "AI note", so a display can never mistake it for a finding. */
      readonly label: 'AI note';
      readonly title: string;
      readonly text: string;
      readonly location?: { readonly path: string; readonly line?: number };
    }
  /** The user must answer with `answerConsent` before anything is sent. */
  | { readonly type: 'fix_consent_request'; readonly request: FixConsentRequest }
  /** How a consent request was settled; with `remembered`, the request that was sent under it. */
  | {
      readonly type: 'fix_consent';
      readonly requestId: string;
      readonly decision: ConsentDecision;
      readonly request?: FixConsentRequest;
    }
  /** The user must answer with `applyFix` or `rejectFix`. */
  | { readonly type: 'fix_proposal'; readonly proposal: FixProposalView }
  /** A fix could not be prepared or proposed, or the model's diff failed validation. Nothing was changed. */
  | {
      readonly type: 'fix_refused';
      readonly turnId: string;
      readonly findingId: string;
      readonly outcome: FixTurnOutcome;
      readonly reason: string;
      readonly problems: readonly string[];
    }
  /** The files were written (before the re-scan). */
  | { readonly type: 'fix_applied'; readonly proposalId: string; readonly backupId: string; readonly files: readonly string[] }
  | { readonly type: 'fix_result'; readonly result: FixResultView }
  | { readonly type: 'undo_result'; readonly result: UndoResultView }
  /** Information that is not an error (a retry, a history that was not loaded). */
  | { readonly type: 'notice'; readonly text: string }
  | { readonly type: 'error'; readonly turnId?: string; readonly code: ChatErrorCode; readonly message: string }
  | { readonly type: 'turn_end'; readonly turnId: string; readonly kind: TurnKind; readonly outcome: TurnOutcome };

/** Events a slow reader may keep before the oldest are dropped. */
export const MAX_QUEUED_EVENTS = 10_000;

interface Queue<T> {
  items: T[];
  dropped: number;
  wake: (() => void) | undefined;
  done: boolean;
}

/** Options of an [`EventHub`]. */
export interface EventHubOptions<T> {
  /** Merge `next` into `last` when both are queued for a reader (coalescing deltas). */
  merge?: (last: T, next: T) => T | undefined;
  /** The event that tells a slow reader how many events were dropped. */
  dropped?: (count: number) => T;
  maxQueued?: number;
}

/**
 * Delivers every event to each listener and each async reader that subscribed before it was
 * emitted. A listener that throws is ignored; a reader that falls far behind loses its oldest
 * events and is told how many.
 */
export class EventHub<T> {
  private readonly listeners = new Set<(event: T) => void>();
  private readonly queues = new Set<Queue<T>>();
  private closed = false;

  constructor(private readonly options: EventHubOptions<T> = {}) {}

  /** Deliver an event. Ignored after `close`. */
  emit(event: T): void {
    if (this.closed) return;
    for (const listener of [...this.listeners]) {
      try {
        listener(event);
      } catch {
        // A faulty listener must not break the session.
      }
    }
    const max = this.options.maxQueued ?? MAX_QUEUED_EVENTS;
    for (const queue of this.queues) {
      const last = queue.items.at(-1);
      const merged = last !== undefined && this.options.merge ? this.options.merge(last, event) : undefined;
      if (merged !== undefined) queue.items[queue.items.length - 1] = merged;
      else queue.items.push(event);
      while (queue.items.length > max) {
        queue.items.shift();
        queue.dropped += 1;
      }
      queue.wake?.();
    }
  }

  /** Call `listener` for every later event; returns the function that unsubscribes. */
  subscribe(listener: (event: T) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  /** An async reader of every later event. It ends when the hub closes or the reader returns. */
  reader(): AsyncIterableIterator<T> {
    const queue: Queue<T> = { items: [], dropped: 0, wake: undefined, done: this.closed };
    if (!this.closed) this.queues.add(queue);
    const finish = (): IteratorResult<T> => {
      queue.done = true;
      this.queues.delete(queue);
      queue.items = [];
      return { done: true, value: undefined };
    };
    const iterator: AsyncIterableIterator<T> = {
      next: async (): Promise<IteratorResult<T>> => {
        for (;;) {
          if (queue.dropped > 0 && this.options.dropped) {
            const count = queue.dropped;
            queue.dropped = 0;
            return { done: false, value: this.options.dropped(count) };
          }
          const item = queue.items.shift();
          if (item !== undefined) return { done: false, value: item };
          if (queue.done) return finish();
          await new Promise<void>((resolve) => {
            queue.wake = resolve;
          });
          queue.wake = undefined;
        }
      },
      return: async (): Promise<IteratorResult<T>> => finish(),
      [Symbol.asyncIterator]() {
        return iterator;
      },
    };
    return iterator;
  }

  /** End every reader once it has read what is queued, and drop the listeners. */
  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.listeners.clear();
    for (const queue of this.queues) {
      queue.done = true;
      queue.wake?.();
    }
  }
}

/** Coalesce adjacent text deltas, and adjacent progress events of one scan, for a slow reader. */
export function mergeChatEvents(last: ChatEvent, next: ChatEvent): ChatEvent | undefined {
  if (last.type === 'text_delta' && next.type === 'text_delta' && last.turnId === next.turnId) {
    return { type: 'text_delta', turnId: last.turnId, text: last.text + next.text };
  }
  // A slow reader needs only the latest progress of a scan, not every step.
  if (last.type === 'tool_progress' && next.type === 'tool_progress' && last.turnId === next.turnId && last.callId === next.callId) return next;
  if (last.type === 'scan_progress' && next.type === 'scan_progress') return next;
  return undefined;
}

/** The notice a slow reader gets in place of the events it lost. */
export function droppedEventsNotice(count: number): ChatEvent {
  return { type: 'notice', text: `${count} events were dropped because they were not read in time` };
}
