/**
 * A chat session about one repository. See `index.ts` for the public API and how a front end
 * drives it.
 *
 * The session runs one operation at a time (a chat turn, a fix turn, applying a fix, an undo);
 * answering a consent request or rejecting a proposal is not an operation and may happen at any
 * time. Every operation emits its events through one hub, records what happened in the history
 * and saves it when it ends.
 *
 * @module
 */

import { randomBytes } from 'node:crypto';
import path from 'node:path';

import { registerKnownKeys } from '../byok/keys.js';
import { usdToMicros } from '../byok/prices.js';
import type { FetchFn } from '../byok/provider.js';
import { loadConfig } from '../config.js';
import { gitDiffParams, type GitDiffParams } from '../engine/diff-scan.js';
import { SCAN_ID_PATTERN } from '../engine/schema.js';
import { HunterkaiError, UsageError, errorMessage } from '../errors.js';
import { canonicalPath, isPathInside, type Env } from '../paths.js';
import { existingOutsidePolicy } from '../policy.js';
import { runChatTurn, type ChatTurnResult } from './conversation.js';
import { displayLine, displayText } from './display.js';
import {
  EventHub,
  droppedEventsNotice,
  mergeChatEvents,
  type ChatEvent,
  type ConsentAnswer,
  type FixConsentRequest,
  type FixResultView,
  type UndoResultView,
} from './events.js';
import { applyPendingFix, undoFix } from './fix/apply.js';
import { ConsentStore } from './fix/consent.js';
import { runFixTurn, type FixTurnEnd, type FixTurnResult, type PendingFix } from './fix/flow.js';
import { findFixNotesDir, fixNoteReader, type FixNoteReader } from './fix-notes.js';
import { HistoryStore, type HistoryRecord } from './history.js';
import { chatLimits, type ChatLimits } from './limits.js';
import { ChatMeter, type CostSnapshot } from './meter.js';
import { localChoiceFromConfig, resolveChatModel, type ChatModel, type ChatModelChoice } from './model/setup.js';
import type { ChatProviderKind } from './model/types.js';
import { chatSystemPrompt } from './prompts.js';
import { resolveRepository, type SessionRepository } from './repository.js';
import { ScanState, type ChatEngine, type ToolEnvironment } from './tools.js';

/** Highest session budget accepted, in US dollars. */
export const MAX_BUDGET_USD = 100_000;

/**
 * What a session needs from its host: the process view, this package and the user's
 * directories. The CLI's command context provides all of it.
 */
export interface ChatContext {
  readonly io: { readonly env: Env; readonly platform: NodeJS.Platform; readonly now: () => Date };
  readonly pkg: { readonly root: string };
  readonly deps?: { readonly fetch?: FetchFn };
  dirs(): { readonly config: string; readonly state: string };
}

/** Options of [`createChatSession`]. */
export interface ChatSessionOptions {
  /** The repository the conversation is about (an absolute path). */
  readonly root: string;
  readonly context: ChatContext;
  /** The engine client, or a function that starts it on first use. */
  readonly engine: ChatEngine | (() => Promise<ChatEngine>);
  /** What the session may spend, in US dollars (0 is allowed: only a local model can then run). */
  readonly budgetUsd: number;
  /** `byok` (default): the configured provider, priced; `local`: the configured local model, $0. */
  readonly mode?: 'byok' | 'local';
  /** The latest scan of the repository, if any: the tools start from it. */
  readonly scanId?: string;
  /** Audit mode: the repository is untrusted, its in-tree settings are ignored and fixes are off. */
  readonly audit?: boolean;
  /** Override the configured provider, model or base URL (or pick a local model). */
  readonly model?: ChatModelChoice;
  /** A ready model, for embedders and tests; skips key, price and endpoint resolution. */
  readonly chatModel?: ChatModel;
  /** Accept a price table that is 90 or more days old. */
  readonly allowStalePrices?: boolean;
  /**
   * Where HunterKai's fix notes are (`<id>.md`); default: `fix-notes/` of this package, or
   * `rules/fix-notes/` of the repository the package is in when the package was not built.
   */
  readonly fixNotesDir?: string;
  readonly limits?: Partial<ChatLimits>;
  /** Receives every event from creation on. */
  readonly onEvent?: (event: ChatEvent) => void;
  /**
   * Answers fix consent requests, as an alternative to calling `answerConsent`. The
   * `fix_consent_request` event is emitted either way; whichever answer comes first counts, and a
   * handler that fails counts as a decline.
   */
  readonly onConsentRequest?: (request: FixConsentRequest) => Promise<ConsentAnswer> | ConsentAnswer;
  /** Waits before a retry (tests replace it). */
  readonly sleep?: (ms: number, signal: AbortSignal) => Promise<void>;
}

/** Why a session method could not run. */
export class ChatSessionError extends HunterkaiError {
  /** `busy`: another operation runs; `closed`: the session is closed; `invalid`: a bad argument. */
  readonly code: 'busy' | 'closed' | 'invalid';

  constructor(code: 'busy' | 'closed' | 'invalid', message: string) {
    super(message);
    this.name = 'ChatSessionError';
    this.code = code;
  }
}

/** What a session is set up with. */
export interface ChatSessionInfo {
  /** The repository's canonical path, escaped. */
  readonly root: string;
  readonly trusted: boolean;
  readonly audit: boolean;
  readonly provider: ChatProviderKind;
  readonly model: string;
  readonly endpoint: string;
  readonly local: boolean;
  /** Where the prices come from ("the built-in price table", a path, or "local model"). */
  readonly priceOrigin: string;
  readonly budgetMicros: number;
  /** The scan the tools work with now, if any. */
  readonly scanId: string | undefined;
}

/** One entry of the stored conversation, for display. */
export interface TranscriptEntry {
  readonly kind: 'user' | 'assistant' | 'ai_note' | 'event';
  /** ISO 8601 time. */
  readonly at: string;
  /** Redacted and escaped. */
  readonly text: string;
  /** For an AI note: its title. */
  readonly title?: string;
}

/** The parts a session is built from. */
interface SessionParts {
  readonly repository: SessionRepository;
  readonly platform: NodeJS.Platform;
  readonly stateDir: string;
  readonly now: () => Date;
  readonly engine: ChatEngine;
  readonly model: ChatModel;
  readonly meter: ChatMeter;
  readonly limits: ChatLimits;
  readonly history: HistoryStore;
  readonly consent: ConsentStore;
  readonly fixNotes: FixNoteReader;
  readonly scans: ScanState;
  /** The route policy the user keeps outside the tree for the repository, read before each scan. */
  readonly outsidePolicy: () => Promise<string | undefined>;
  /** The `diff` param of a diff scan of the repository against a checked base revision. */
  readonly gitDiff: (base: string) => Promise<GitDiffParams>;
  readonly sleep: ((ms: number, signal: AbortSignal) => Promise<void>) | undefined;
  readonly consentHandler: ((request: FixConsentRequest) => Promise<ConsentAnswer> | ConsentAnswer) | undefined;
}

/** A consent answer from an untyped caller: allowed only when it says so exactly. */
function consentAnswer(answer: unknown): ConsentAnswer {
  const value = typeof answer === 'object' && answer !== null ? (answer as { allow?: unknown; remember?: unknown }) : {};
  const allow = value.allow === true;
  return { allow, remember: allow && value.remember === true };
}

interface ActiveOperation {
  readonly controller: AbortController;
  readonly finished: Promise<void>;
}

/** A conversation with a model about one repository, with the engine's tools and the fix flow. */
export class ChatSession {
  private readonly hub = new EventHub<ChatEvent>({ merge: mergeChatEvents, dropped: droppedEventsNotice });
  private readonly consentWaiters = new Map<string, (answer: ConsentAnswer | undefined) => void>();
  private readonly proposals = new Map<string, PendingFix>();
  private readonly idPrefix = randomBytes(4).toString('hex');
  private readonly system: string;
  private active: ActiveOperation | undefined;
  private closed = false;
  private turns = 0;
  private calls = 0;

  /** Use [`createChatSession`]. */
  constructor(private readonly parts: SessionParts) {
    this.system = chatSystemPrompt({ trusted: parts.repository.trusted });
  }

  /** What the session is set up with. */
  get info(): ChatSessionInfo {
    const { repository, model, meter, scans } = this.parts;
    return {
      root: displayLine(repository.root, 4096),
      trusted: repository.trusted,
      audit: repository.audit,
      provider: model.client.provider,
      model: displayLine(model.client.model, 200),
      endpoint: displayLine(model.client.endpoint, 512),
      local: model.local,
      priceOrigin: displayLine(model.priceOrigin, 1000),
      budgetMicros: meter.snapshot().budgetMicros,
      scanId: scans.scanId,
    };
  }

  /** Spend and token counts so far. */
  get cost(): CostSnapshot {
    return this.parts.meter.snapshot();
  }

  /** True while an operation runs. */
  get busy(): boolean {
    return this.active !== undefined;
  }

  /** Call `listener` for every later event; returns the function that unsubscribes. */
  subscribe(listener: (event: ChatEvent) => void): () => void {
    return this.hub.subscribe(listener);
  }

  /** An async reader of every later event; it ends when the session closes. */
  events(): AsyncIterableIterator<ChatEvent> {
    return this.hub.reader();
  }

  /** The stored conversation of this repository, oldest first, for display. */
  transcript(): TranscriptEntry[] {
    const out: TranscriptEntry[] = [];
    for (const record of this.parts.history.records()) {
      const entry = transcriptEntry(record);
      if (entry) out.push(entry);
    }
    return out;
  }

  /**
   * Send a user message. Resolves when the turn ends; the answer streams as events. Throws a
   * [`ChatSessionError`] when the message is empty or too long, the session is busy or closed.
   */
  async send(text: string): Promise<ChatTurnResult> {
    if (typeof text !== 'string') throw new ChatSessionError('invalid', 'send needs the text of the message');
    const message = text.trim();
    if (message === '') throw new ChatSessionError('invalid', 'the message is empty');
    if (message.length > this.parts.limits.maxUserChars) {
      throw new ChatSessionError('invalid', `the message is longer than ${this.parts.limits.maxUserChars} characters`);
    }
    return this.exclusive(async (signal) => {
      const turnId = this.nextTurnId();
      this.emit({ type: 'turn_start', turnId, kind: 'chat' });
      let result: ChatTurnResult;
      try {
        result = await runChatTurn(
          {
            turnId,
            signal,
            emit: (event) => this.emit(event),
            history: this.parts.history,
            model: this.parts.model,
            meter: this.parts.meter,
            tools: this.toolEnvironment(),
            limits: this.parts.limits,
            system: this.system,
            now: this.parts.now,
            newCallId: () => `hk_${this.idPrefix}_${++this.calls}`,
            ...(this.parts.sleep ? { sleep: this.parts.sleep } : {}),
          },
          message,
        );
      } catch (error) {
        this.emit({ type: 'error', turnId, code: 'internal', message: displayLine(`internal error: ${errorMessage(error)}`, 1000) });
        result = { turnId, outcome: 'internal-error', text: '' };
      }
      await this.saveHistory(turnId);
      this.emit({ type: 'turn_end', turnId, kind: 'chat', outcome: result.outcome });
      return result;
    });
  }

  /**
   * Ask for a fix of one finding (`HK-0001` or an occurrence id). Resolves with the validated
   * proposal, or with why there is none. On the way, a `fix_consent_request` event must be
   * answered with [`answerConsent`] unless the user remembered consent for this repository.
   */
  async fix(findingId: string): Promise<FixTurnResult> {
    if (typeof findingId !== 'string') throw new ChatSessionError('invalid', 'fix needs a finding id');
    const ref = findingId.trim();
    return this.exclusive(async (signal) => {
      const turnId = this.nextTurnId();
      this.emit({ type: 'turn_start', turnId, kind: 'fix' });
      let end: FixTurnEnd;
      try {
        end = await runFixTurn(
          {
            turnId,
            signal,
            emit: (event) => this.emit(event),
            root: this.parts.repository.root,
            platform: this.parts.platform,
            trusted: this.parts.repository.trusted,
            audit: this.parts.repository.audit,
            engine: this.parts.engine,
            scans: this.parts.scans,
            fixNotes: this.parts.fixNotes,
            model: this.parts.model,
            meter: this.parts.meter,
            consent: this.parts.consent,
            askConsent: (request) => this.askConsent(request, signal),
            limits: this.parts.limits,
            now: this.parts.now,
            newId: (prefix) => `${prefix}-${this.idPrefix}-${++this.calls}`,
            ...(this.parts.sleep ? { sleep: this.parts.sleep } : {}),
          },
          ref,
        );
      } catch (error) {
        const reason = displayLine(`internal error: ${errorMessage(error)}`, 1000);
        this.emit({ type: 'error', turnId, code: 'internal', message: reason });
        end = { result: { outcome: 'internal-error', findingId: displayLine(ref, 64), reason, problems: [] } };
      }
      if (end.pending) this.keepProposal(end.pending);
      const result = end.result;
      this.record(
        result.outcome === 'proposed'
          ? `fix proposed for ${result.findingId}: ${result.summary}`
          : `fix for ${result.findingId} ended (${result.outcome}): ${result.reason}`,
      );
      await this.saveHistory(turnId);
      this.emit({ type: 'turn_end', turnId, kind: 'fix', outcome: result.outcome });
      return result;
    });
  }

  /**
   * Answer a `fix_consent_request`. With `remember`, consent is kept for this repository and this
   * provider, endpoint and model. Returns false when no request with this id is waiting.
   */
  answerConsent(requestId: string, answer: ConsentAnswer): boolean {
    const waiter = typeof requestId === 'string' ? this.consentWaiters.get(requestId) : undefined;
    if (!waiter) return false;
    waiter(consentAnswer(answer));
    return true;
  }

  /**
   * Apply a proposal: the user's explicit yes. The files are checked again, backed up outside the
   * tree and replaced atomically, then the engine re-scans. Resolves with what happened.
   */
  async applyFix(proposalId: string): Promise<FixResultView> {
    const pending = typeof proposalId === 'string' ? this.proposals.get(proposalId) : undefined;
    if (!pending) {
      const reason = 'there is no proposal with this id waiting for an answer';
      return { applied: false, proposalId: displayLine(String(proposalId), 128), findingId: '', reason, summary: `Nothing was changed: ${reason}` };
    }
    return this.exclusive(async (signal) => {
      this.proposals.delete(proposalId);
      let result: FixResultView;
      try {
        result = await applyPendingFix(
          {
            root: this.parts.repository.root,
            platform: this.parts.platform,
            stateDir: this.parts.stateDir,
            trusted: this.parts.repository.trusted,
            engine: this.parts.engine,
            scans: this.parts.scans,
            outsidePolicy: this.parts.outsidePolicy,
            signal,
            emit: (event) => this.emit(event),
            now: this.parts.now,
          },
          pending,
        );
      } catch (error) {
        const reason = displayLine(`internal error: ${errorMessage(error)}`, 1000);
        result = { applied: false, proposalId: pending.view.proposalId, findingId: pending.view.findingId, reason, summary: `Nothing was changed: ${reason}` };
      }
      this.emit({ type: 'fix_result', result });
      this.record(result.summary);
      await this.saveHistory();
      return result;
    });
  }

  /** Reject a proposal: nothing is written. Returns false when no proposal with this id waits. */
  rejectFix(proposalId: string): boolean {
    const pending = typeof proposalId === 'string' ? this.proposals.get(proposalId) : undefined;
    if (!pending) return false;
    this.proposals.delete(proposalId);
    this.record(`fix proposal for ${pending.view.findingId} rejected; nothing was changed`);
    return true;
  }

  /**
   * Restore the files of the newest applied fix of this repository (or of `backupId`) to their
   * exact content before it. Refuses when a file changed after the fix, unless `force`.
   */
  async undo(options: { readonly backupId?: string; readonly force?: boolean } = {}): Promise<UndoResultView> {
    return this.exclusive(async () => {
      const result = await undoFix(
        {
          root: this.parts.repository.root,
          platform: this.parts.platform,
          stateDir: this.parts.stateDir,
          trusted: this.parts.repository.trusted,
          scans: this.parts.scans,
        },
        typeof options.backupId === 'string' ? options.backupId : undefined,
        options.force === true,
      );
      this.emit({ type: 'undo_result', result });
      this.record(result.message);
      await this.saveHistory();
      return result;
    });
  }

  /** Stop the operation in progress, if any, and settle a waiting consent request as cancelled. */
  cancel(): void {
    this.active?.controller.abort();
    for (const waiter of [...this.consentWaiters.values()]) waiter(undefined);
  }

  /** Delete the stored conversation of this repository. */
  async clearHistory(): Promise<void> {
    await this.exclusive(async () => {
      await this.parts.history.clear();
      this.emit({ type: 'notice', text: 'the stored conversation of this repository was deleted' });
    });
  }

  /** Forget every remembered fix consent of this repository. Returns how many were removed. */
  async forgetConsent(): Promise<number> {
    return this.parts.consent.forget(this.parts.repository.root);
  }

  /** End the session: cancel what runs, save the history and end every event reader. */
  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.cancel();
    await this.active?.finished;
    this.proposals.clear();
    await this.saveHistory();
    this.hub.close();
  }

  /** Emit a notice (used while the session is created). */
  notice(text: string): void {
    this.emit({ type: 'notice', text: displayLine(text, 1000) });
  }

  private emit(event: ChatEvent): void {
    this.hub.emit(event);
  }

  private nextTurnId(): string {
    this.turns += 1;
    return `turn-${this.turns}`;
  }

  private record(text: string): void {
    this.parts.history.append({ kind: 'event', at: this.parts.now().toISOString(), text });
  }

  private toolEnvironment(): ToolEnvironment {
    return {
      engine: this.parts.engine,
      scans: this.parts.scans,
      root: this.parts.repository.root,
      trusted: this.parts.repository.trusted,
      scanMode: 'offline',
      fixNotes: this.parts.fixNotes,
      maxOutputChars: this.parts.limits.maxToolOutputChars,
      outsidePolicy: this.parts.outsidePolicy,
      gitDiff: this.parts.gitDiff,
    };
  }

  private keepProposal(pending: PendingFix): void {
    while (this.proposals.size >= this.parts.limits.maxPendingProposals) {
      const oldest = this.proposals.keys().next().value;
      if (oldest === undefined) break;
      this.proposals.delete(oldest);
    }
    this.proposals.set(pending.view.proposalId, pending);
  }

  private askConsent(request: FixConsentRequest, signal: AbortSignal): Promise<ConsentAnswer | undefined> {
    return new Promise((resolve) => {
      if (signal.aborted) {
        resolve(undefined);
        return;
      }
      const finish = (answer: ConsentAnswer | undefined): void => {
        signal.removeEventListener('abort', onAbort);
        this.consentWaiters.delete(request.requestId);
        resolve(answer);
      };
      const onAbort = (): void => finish(undefined);
      signal.addEventListener('abort', onAbort, { once: true });
      this.consentWaiters.set(request.requestId, finish);
      this.emit({ type: 'fix_consent_request', request });
      const handler = this.parts.consentHandler;
      if (handler && this.consentWaiters.get(request.requestId) === finish) {
        Promise.resolve()
          .then(() => handler(request))
          .then(
            (answer) => this.consentWaiters.get(request.requestId) === finish && finish(consentAnswer(answer)),
            () => this.consentWaiters.get(request.requestId) === finish && finish({ allow: false }),
          );
      }
    });
  }

  private async saveHistory(turnId?: string): Promise<void> {
    try {
      await this.parts.history.save();
    } catch (error) {
      this.emit({
        type: 'error',
        ...(turnId ? { turnId } : {}),
        code: 'history',
        message: displayLine(`the conversation could not be saved: ${errorMessage(error)}`, 1000),
      });
    }
  }

  private async exclusive<T>(run: (signal: AbortSignal) => Promise<T>): Promise<T> {
    if (this.closed) throw new ChatSessionError('closed', 'the chat session is closed');
    if (this.active) throw new ChatSessionError('busy', 'the session is busy; wait for the current turn to end or cancel it');
    const controller = new AbortController();
    let release = (): void => undefined;
    const finished = new Promise<void>((resolve) => {
      release = resolve;
    });
    this.active = { controller, finished };
    try {
      return await run(controller.signal);
    } finally {
      this.active = undefined;
      release();
    }
  }
}

function transcriptEntry(record: HistoryRecord): TranscriptEntry | undefined {
  switch (record.kind) {
    case 'user':
      return { kind: 'user', at: record.at, text: displayText(record.text) };
    case 'assistant': {
      const text = record.parts
        .filter((p) => p.type === 'text')
        .map((p) => p.text)
        .join('');
      return text.trim() === '' ? undefined : { kind: 'assistant', at: record.at, text: displayText(text) };
    }
    case 'note':
      return { kind: 'ai_note', at: record.at, title: displayLine(record.title, 200), text: displayText(record.text) };
    case 'event':
      return { kind: 'event', at: record.at, text: displayText(record.text) };
    case 'tool_results':
      return undefined;
  }
}

function lazyEngine(get: () => Promise<ChatEngine>): ChatEngine {
  let started: Promise<ChatEngine> | undefined;
  const engine = (): Promise<ChatEngine> => {
    started ??= get().catch((error: unknown) => {
      started = undefined;
      throw error;
    });
    return started;
  };
  return {
    scan: async (params, options) => (await engine()).scan(params, options),
    findings: async (params) => (await engine()).findings(params),
    explain: async (params) => (await engine()).explain(params),
    coverage: async (params) => (await engine()).coverage(params),
    slice: async (params) => (await engine()).slice(params),
  };
}

function checkEngine(value: unknown): ChatEngine {
  if (typeof value === 'function') return lazyEngine(value as () => Promise<ChatEngine>);
  const engine = value as Partial<Record<keyof ChatEngine, unknown>> | null;
  const methods: Array<keyof ChatEngine> = ['scan', 'findings', 'explain', 'coverage', 'slice'];
  if (typeof engine !== 'object' || engine === null || methods.some((m) => typeof engine[m] !== 'function')) {
    throw new UsageError('a chat session needs the engine client (scan, findings, explain, coverage and slice)');
  }
  return engine as ChatEngine;
}

function budgetMicros(usd: unknown): number {
  if (typeof usd !== 'number' || !Number.isFinite(usd) || usd < 0 || usd > MAX_BUDGET_USD) {
    throw new UsageError(`the session budget must be a number of US dollars from 0 to ${MAX_BUDGET_USD}`);
  }
  return usdToMicros(usd);
}

/** The fix-note directory: the given one or this package's, and never one inside the repository. */
async function fixNotesDir(options: ChatSessionOptions, root: string, platform: NodeJS.Platform): Promise<string | undefined> {
  const dir = options.fixNotesDir ?? (await findFixNotesDir(options.context.pkg.root));
  if (dir === undefined || !path.isAbsolute(dir)) return undefined;
  return isPathInside(canonicalPath(dir), root, platform) ? undefined : dir;
}

/**
 * Open a chat session. Loads the user's configuration, resolves the repository and its trust,
 * the model (and its price) and the stored conversation. Throws a usage error the user can act on
 * when a key, a model, a price or the repository is missing; nothing is sent before every call can
 * be priced.
 */
export async function createChatSession(options: ChatSessionOptions): Promise<ChatSession> {
  if (typeof options !== 'object' || options === null) throw new UsageError('createChatSession needs its options');
  const context = options.context;
  if (typeof context !== 'object' || context === null || typeof context.dirs !== 'function') {
    throw new UsageError('a chat session needs the command context (the process view and the user directories)');
  }
  if (typeof options.root !== 'string') throw new UsageError('a chat session needs the repository path');
  if (options.scanId !== undefined && (typeof options.scanId !== 'string' || !SCAN_ID_PATTERN.test(options.scanId))) {
    throw new UsageError('the scan id of a chat session is not valid');
  }
  if (options.mode !== undefined && options.mode !== 'byok' && options.mode !== 'local') {
    throw new UsageError('the chat mode must be byok or local');
  }
  const engine = checkEngine(options.engine);
  const limitMicros = budgetMicros(options.budgetUsd);
  const limits = chatLimits(options.limits);
  const { env, platform } = context.io;
  const now = (): Date => context.io.now();
  const dirs = context.dirs();

  const config = await loadConfig(dirs.config);
  registerKnownKeys(env, platform, config);
  const repository = await resolveRepository(options.root, dirs, platform, options.audit === true);
  const choice = options.model ?? (options.mode === 'local' ? localChoiceFromConfig(config) : undefined);
  const model =
    options.chatModel ??
    (await resolveChatModel({
      config,
      env,
      platform,
      packageRoot: context.pkg.root,
      now: now(),
      ...(options.allowStalePrices === true ? { allowStalePrices: true } : {}),
      ...(choice ? { choice } : {}),
      ...(context.deps?.fetch ? { fetch: context.deps.fetch } : {}),
    }));
  const configuredCap = config.byok?.max_output_tokens;
  const effectiveLimits: ChatLimits =
    configuredCap === undefined
      ? limits
      : {
          ...limits,
          maxOutputTokens: Math.min(limits.maxOutputTokens, configuredCap),
          maxFixOutputTokens: Math.min(limits.maxFixOutputTokens, configuredCap),
        };
  const opened = await HistoryStore.open(dirs.state, repository.root, platform);
  const consent = await ConsentStore.load(dirs.config, platform);
  const notes = await fixNotesDir(options, repository.root, platform);
  // A policy kept in the user's configuration is read by every scan the session starts, as
  // `hunterkai scan` reads it; a configuration directory inside the repository is never read.
  const configInside = isPathInside(canonicalPath(dirs.config), repository.root, platform);
  const outsidePolicy = async (): Promise<string | undefined> =>
    configInside ? undefined : existingOutsidePolicy(dirs.config, repository.root, platform);

  const session = new ChatSession({
    repository,
    platform,
    stateDir: dirs.state,
    now,
    engine,
    model,
    meter: new ChatMeter(
      { provider: model.client.provider, model: model.client.model, local: model.local, price: model.price },
      limitMicros,
    ),
    limits: effectiveLimits,
    history: opened.store,
    consent,
    fixNotes: fixNoteReader(notes),
    scans: new ScanState(engine, options.scanId),
    outsidePolicy,
    gitDiff: (base) => gitDiffParams(base, repository.root, env, platform),
    sleep: options.sleep,
    consentHandler: typeof options.onConsentRequest === 'function' ? options.onConsentRequest : undefined,
  });
  if (typeof options.onEvent === 'function') session.subscribe(options.onEvent);
  if (opened.warning) session.notice(opened.warning);
  if (model.priceWarning !== undefined) session.notice(model.priceWarning);
  return session;
}
