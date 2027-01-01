/**
 * The app's side of the chat engine (`src/chat`): the events it shows, the session it drives, and
 * an adapter that checks a session object at runtime.
 *
 * The chat engine (`src/chat`) is loaded on first use by [`loadChatEngine`]. Its
 * `createChatSession(options)` returns a session with `send(text)`, `cancel()`, `fix(findingId)`
 * and an event stream. The app never trusts the shape of what it gets: [`adaptChatSession`]
 * checks every method before calling it and every event before showing it, ignores events it does
 * not know, and turns anything malformed into an error event. All text in events is untrusted and
 * is escaped where it is shown.
 *
 * Two spellings of the event vocabulary are accepted: the short one (`assistant_delta`,
 * `tool_call`, `cost` with dollar amounts, `fix_proposal`...) and the chat engine's own
 * (`text-delta`, `tool-call`, `cost` with a snapshot in micro-dollars, `ai-note`,
 * `fix-consent-request`, `fix-proposal`, `fix-refused`, `fix-result`, `turn-end`...). Field names
 * may be camelCase or snake_case.
 *
 * @module
 */

import { ScanSummarySchema } from '../engine/schema.js';
import { errorMessage } from '../errors.js';
import { redactor } from '../redact.js';
import type { ScanSummary } from '../types.js';

/** A change the chat engine proposes for one finding. */
export interface FixProposalInfo {
  findingId: string;
  /** The finding's id that stays the same from scan to scan, when the chat engine gives it. */
  occurrenceId?: string;
  /** Unified diff of the change. Untrusted. */
  diff: string;
  /** A short description by the model. Untrusted. */
  summary?: string;
  /** The chat engine's id of the proposal, when it gives one. */
  proposalId?: string;
}

/** What happened after a fix was approved. */
export interface FixOutcome {
  applied: boolean;
  /**
   * What the re-scan said about the finding; `unclear` when one of several alike findings is gone
   * and the ids do not say which.
   */
  rescan: 'fixed' | 'still-present' | 'unclear' | 'not-run';
  /** More detail from the chat engine (untrusted). */
  detail?: string;
  /** Findings the re-scan reported that the scan before the fix did not. */
  newFindings?: number;
  /** True when the comparison may be incomplete (a finding list was cut at its cap). */
  incomplete?: boolean;
  /**
   * Changed files the re-scan could not analyse in full (untrusted). A finding that is gone may
   * then be missing only because its code was not read.
   */
  notFullyAnalysed?: string[];
  /** Files the change was written to (untrusted). */
  files?: string[];
  /**
   * The folder that holds the files as they were before the change (untrusted). A change that was
   * not applied has one only when it failed halfway and some files could not be put back.
   */
  backupDir?: string;
}

/** A proposal the user can approve or reject exactly once. */
export interface FixProposal extends FixProposalInfo {
  apply(): Promise<FixOutcome>;
  reject(): Promise<void>;
}

/** Where an AI note came from. */
export type NoteSource = 'model' | 'unverified-reference' | 'fix-explanation';

/** One file of a fix request, as the consent prompt shows it. */
export interface ConsentFile {
  path: string;
  lines: number;
  maskedSecrets: number;
}

/**
 * Everything the user needs to decide whether a fix request may be sent to the model. All strings
 * are untrusted.
 */
export interface FixConsentInfo {
  requestId: string;
  findingId: string;
  /** The finding's id that stays the same from scan to scan, when the chat engine gives it. */
  occurrenceId?: string;
  provider: string;
  model: string;
  /** The endpoint's origin, for example `https://api.anthropic.com`. */
  endpoint: string;
  /** True for a local model: the request stays on this machine. */
  local: boolean;
  files: ConsentFile[];
  totalLines: number;
  maskedSecrets: number;
  /** Files of the evidence chain that are not sent, and why. */
  excluded: Array<{ path: string; reason: string }>;
  /** Size of the request in bytes. */
  bytes: number;
  /** Upper bound of the call's cost, when the chat engine gives one. */
  worstCaseUsd: number | undefined;
  /** Exactly what will be sent: the system prompt, then the user message. */
  text: string;
  /** False when the request is longer than `text` can hold, so the user could not read all of it. */
  complete: boolean;
}

/** The user's answer to a consent request. */
export interface ConsentAnswer {
  allow: boolean;
  /** Remember the consent for this repository, provider, endpoint and model. */
  remember: boolean;
}

/** Events the app shows from a chat session. */
export type ChatEvent =
  | { type: 'assistant_delta'; text: string }
  /** The answer is complete; `text` is the whole answer when the engine sends it. */
  | { type: 'assistant_done'; text?: string }
  | { type: 'tool_call'; id: string; name: string; summary: string }
  | { type: 'tool_progress'; id: string; phase: string; done: number; total: number | null }
  | { type: 'tool_result'; id: string; name: string; ok: boolean; summary: string }
  /** Progress of the re-scan after an applied fix. */
  | { type: 'scan_progress'; phase: string; done: number; total: number | null }
  /**
   * A scan finished that the model started, or that followed an applied fix: it is the scan the
   * conversation works with now.
   */
  | { type: 'scan_finished'; scanId: string; summary: ScanSummary }
  | { type: 'cost'; totalUsd?: number; deltaUsd?: number; upperBound: boolean }
  | { type: 'note'; text: string; title?: string; source?: NoteSource }
  /** Information that is not an error. */
  | { type: 'notice'; text: string }
  | { type: 'fix_proposal'; proposal: FixProposalInfo }
  /** A fix could not be prepared, or the model's change failed validation. Nothing was changed. */
  | { type: 'fix_refused'; findingId: string; reason: string }
  /** The outcome of an applied fix that no `apply()` call is waiting for. */
  | { type: 'fix_result'; findingId: string; outcome: FixOutcome }
  /** The chat engine asks whether a fix request may be sent; answer with `answerConsent`. */
  | { type: 'consent_request'; request: FixConsentInfo }
  /** A turn ended; `outcome` is `completed`, `cancelled`, `budget`, `limit`... */
  | { type: 'turn_end'; outcome: string }
  | { type: 'error'; message: string };

/** A chat session as the app drives it. */
export interface ChatSessionPort {
  /** Send a user message; resolves when the assistant's turn ends. */
  send(text: string): Promise<void>;
  /** Stop the turn in progress, if any. */
  cancel(): void;
  /** Ask for a fix of one finding, by display id or occurrence id; resolves with the proposal to review. */
  fix(findingId: string): Promise<FixProposal>;
  /** Answer a `consent_request` event. */
  answerConsent(requestId: string, answer: ConsentAnswer): Promise<void>;
  /** End the session and release what it holds. */
  close(): Promise<void>;
}

/** What the app tells the chat engine when it opens a session. */
export interface ChatSessionRequest {
  /** The repository the conversation is about (canonical path). */
  root: string;
  /** The latest scan of that repository, when there is one. */
  scanId?: string;
  /** Own key, or a local model. */
  mode: 'byok' | 'local';
  /** What this session may still spend, in US dollars. */
  budgetUsd: number;
  /** The scan was an audit: the repository is untrusted, so fixes are off. */
  audit?: boolean;
}

/** Opens chat sessions; throws when chat cannot run (no model configured, engine missing...). */
export type ChatFactory = (request: ChatSessionRequest, onEvent: (event: ChatEvent) => void) => Promise<ChatSessionPort>;

// ------------------------------------------------------------------------------------------------
// Runtime checks
// ------------------------------------------------------------------------------------------------

type Loose = Record<string, unknown>;

/** Longest text kept from one event field. */
const MAX_TEXT = 200_000;
/** Longest request text kept for the consent prompt. */
const MAX_REQUEST_TEXT = 2_000_000;
/** Longest diff kept from a proposal. */
export const MAX_PROPOSAL_DIFF_CHARS = 2_000_000;
/** Most files or list entries kept from one event. */
const MAX_LIST = 200;

function isObject(value: unknown): value is Loose {
  return typeof value === 'object' && value !== null;
}

function str(value: unknown, max = MAX_TEXT): string | undefined {
  return typeof value === 'string' ? value.slice(0, max) : undefined;
}

function firstString(source: Loose, names: readonly string[], max?: number): string | undefined {
  for (const name of names) {
    const value = str(source[name], max);
    if (value !== undefined) return value;
  }
  return undefined;
}

/** The first finite number in `[0, max]` among `names`. */
function firstNumber(source: Loose, names: readonly string[], max = 1_000_000): number | undefined {
  for (const name of names) {
    const value = source[name];
    if (typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= max) return value;
  }
  return undefined;
}

/** The first whole number in `[0, max]` among `names`, or 0. */
function countOf(source: Loose, names: readonly string[], max = Number.MAX_SAFE_INTEGER): number {
  const value = firstNumber(source, names, max);
  return value === undefined ? 0 : Math.floor(value);
}

function firstObject(source: Loose, names: readonly string[]): Loose | undefined {
  for (const name of names) {
    const value = source[name];
    if (isObject(value)) return value;
  }
  return undefined;
}

function summarise(value: unknown): string {
  if (typeof value === 'string') return value.slice(0, 2000);
  if (value === undefined) return '';
  try {
    return JSON.stringify(value)?.slice(0, 2000) ?? '';
  } catch {
    return '';
  }
}

function stringList(value: unknown, max = MAX_LIST): string[] {
  if (!Array.isArray(value)) return [];
  return value
    .slice(0, max)
    .filter((item): item is string => typeof item === 'string')
    .map((item) => item.slice(0, 1000));
}

const MICROS_PER_USD = 1_000_000;

function proposalInfo(source: Loose, fallbackId?: string): FixProposalInfo | undefined {
  const diff = firstString(source, ['diff', 'unified_diff', 'unifiedDiff', 'patch'], MAX_PROPOSAL_DIFF_CHARS);
  const findingId = firstString(source, ['findingId', 'finding_id', 'id'], 200) ?? fallbackId;
  if (diff === undefined || findingId === undefined) return undefined;
  const info: FixProposalInfo = { findingId, diff };
  const occurrenceId = firstString(source, ['occurrenceId', 'occurrence_id'], 200);
  if (occurrenceId !== undefined) info.occurrenceId = occurrenceId;
  const summary = firstString(source, ['summary', 'description', 'title'], 4000);
  if (summary !== undefined) info.summary = summary;
  const proposalId = firstString(source, ['proposalId', 'proposal_id'], 200);
  if (proposalId !== undefined) info.proposalId = proposalId;
  return info;
}

function consentInfo(source: Loose): FixConsentInfo | undefined {
  const requestId = firstString(source, ['requestId', 'request_id', 'id'], 200);
  if (requestId === undefined) return undefined;
  const files: ConsentFile[] = [];
  if (Array.isArray(source.files)) {
    for (const entry of source.files.slice(0, MAX_LIST)) {
      if (!isObject(entry)) continue;
      const path = firstString(entry, ['path'], 1000);
      if (path === undefined) continue;
      files.push({ path, lines: countOf(entry, ['lines']), maskedSecrets: countOf(entry, ['maskedSecrets', 'masked_secrets']) });
    }
  }
  const excluded: Array<{ path: string; reason: string }> = [];
  if (Array.isArray(source.excluded)) {
    for (const entry of source.excluded.slice(0, MAX_LIST)) {
      if (!isObject(entry)) continue;
      const path = firstString(entry, ['path'], 1000);
      if (path !== undefined) excluded.push({ path, reason: firstString(entry, ['reason'], 500) ?? '' });
    }
  }
  const micros = firstNumber(source, ['worstCaseMicros', 'worst_case_micros'], Number.MAX_SAFE_INTEGER);
  const usd = firstNumber(source, ['worstCaseUsd', 'worst_case_usd']);
  const system = firstString(source, ['system'], MAX_REQUEST_TEXT) ?? '';
  const user = firstString(source, ['user', 'text', 'message'], MAX_REQUEST_TEXT) ?? '';
  const text = [system, user].filter((part) => part.length > 0).join('\n\n');
  const occurrenceId = firstString(source, ['occurrenceId', 'occurrence_id'], 200);
  return {
    requestId,
    findingId: firstString(source, ['findingId', 'finding_id'], 200) ?? '',
    ...(occurrenceId !== undefined ? { occurrenceId } : {}),
    provider: firstString(source, ['provider'], 200) ?? 'the configured provider',
    model: firstString(source, ['model'], 200) ?? '',
    endpoint: firstString(source, ['endpoint', 'baseUrl', 'base_url'], 1000) ?? '',
    local: source.local === true,
    files,
    totalLines: countOf(source, ['totalLines', 'total_lines']),
    maskedSecrets: countOf(source, ['maskedSecrets', 'masked_secrets']),
    excluded,
    bytes: countOf(source, ['bytes']),
    worstCaseUsd: micros !== undefined ? micros / MICROS_PER_USD : usd,
    text: text.slice(0, MAX_REQUEST_TEXT),
    // A text at its cap may have been cut.
    complete: text.length < MAX_REQUEST_TEXT,
  };
}

/** Read the outcome of an applied fix from what the chat engine returned or emitted. */
function outcomeOf(raw: unknown): FixOutcome {
  if (!isObject(raw)) return { applied: raw !== false, rescan: 'not-run' };
  const applied = raw.applied !== false;
  const rescanRaw = isObject(raw.rescan) ? raw.rescan : raw;
  let rescan: FixOutcome['rescan'] = 'not-run';
  const present = rescanRaw.stillPresent ?? rescanRaw.still_present ?? rescanRaw.findingPresent ?? rescanRaw.finding_present;
  const gone = rescanRaw.occurrenceGone ?? rescanRaw.occurrence_gone;
  if (rescanRaw.unclear === true) rescan = 'unclear';
  else if (present === true || gone === false) rescan = 'still-present';
  else if (present === false || gone === true) rescan = 'fixed';
  else if (rescanRaw.status === 'fixed' || rescanRaw.status === 'still-present') rescan = rescanRaw.status;
  const outcome: FixOutcome = { applied, rescan };
  let detail = firstString(rescanRaw, ['detail', 'summary', 'text'], 4000) ?? firstString(raw, ['detail'], 4000);
  if (rescanRaw.state === 'failed') {
    const message = firstString(rescanRaw, ['message'], 4000);
    detail = message === undefined ? 'The re-scan failed.' : `The re-scan failed: ${message}`;
  } else {
    detail ??= firstString(rescanRaw, ['message'], 4000) ?? firstString(raw, ['message'], 4000);
  }
  if (detail !== undefined) outcome.detail = detail;
  const unread = stringList(rescanRaw.notFullyAnalysed ?? rescanRaw.not_fully_analysed, 50);
  if (unread.length > 0) outcome.notFullyAnalysed = unread;
  const newFindings = firstNumber(rescanRaw, ['newFindingsTotal', 'new_findings_total'], Number.MAX_SAFE_INTEGER);
  if (newFindings !== undefined) outcome.newFindings = Math.floor(newFindings);
  if (rescanRaw.incomplete === true) outcome.incomplete = true;
  const files = stringList(raw.files, 50);
  if (files.length > 0) outcome.files = files;
  const backupDir = firstString(raw, ['backupDir', 'backup_dir'], 4096);
  if (backupDir !== undefined) outcome.backupDir = backupDir;
  return outcome;
}

/** True when an outcome carries nothing beyond "applied" (the engine may report it separately). */
function isBareOutcome(outcome: FixOutcome): boolean {
  return outcome.rescan === 'not-run' && outcome.detail === undefined && outcome.newFindings === undefined;
}

/**
 * Check one raw event and turn it into a [`ChatEvent`]. Returns `undefined` for events the app
 * does not show.
 */
export function normalizeChatEvent(raw: unknown): ChatEvent | undefined {
  if (!isObject(raw)) return undefined;
  const type = str(raw.type, 64) ?? str(raw.kind, 64);
  switch (type) {
    case 'assistant_delta':
    case 'assistant_text':
    case 'text_delta':
    case 'text-delta':
    case 'text': {
      const text = firstString(raw, ['text', 'delta']);
      return text === undefined ? undefined : { type: 'assistant_delta', text };
    }
    case 'assistant_done':
    case 'assistant_end':
    case 'assistant-message':
    case 'assistant_message':
    case 'message_end': {
      const text = firstString(raw, ['text']);
      return text === undefined ? { type: 'assistant_done' } : { type: 'assistant_done', text };
    }
    case 'turn_end':
    case 'turn-end':
      return { type: 'turn_end', outcome: firstString(raw, ['outcome'], 40) ?? 'completed' };
    case 'tool_call':
    case 'tool-call':
    case 'tool_use': {
      const name = firstString(raw, ['name', 'tool'], 200) ?? 'tool';
      const id = firstString(raw, ['id', 'callId', 'call_id'], 200) ?? name;
      return { type: 'tool_call', id, name, summary: summarise(raw.summary ?? raw.input ?? raw.arguments) };
    }
    case 'tool_progress':
    case 'tool-progress': {
      const id = firstString(raw, ['id', 'callId', 'call_id'], 200);
      const done = firstNumber(raw, ['done'], Number.MAX_SAFE_INTEGER);
      if (id === undefined || done === undefined) return undefined;
      const total = firstNumber(raw, ['total'], Number.MAX_SAFE_INTEGER);
      return { type: 'tool_progress', id, phase: firstString(raw, ['phase'], 100) ?? '', done: Math.floor(done), total: total === undefined ? null : Math.floor(total) };
    }
    case 'scan_progress':
    case 'scan-progress': {
      const done = firstNumber(raw, ['done'], Number.MAX_SAFE_INTEGER);
      if (done === undefined) return undefined;
      const total = firstNumber(raw, ['total'], Number.MAX_SAFE_INTEGER);
      return { type: 'scan_progress', phase: firstString(raw, ['phase'], 100) ?? '', done: Math.floor(done), total: total === undefined ? null : Math.floor(total) };
    }
    case 'scan_finished':
    case 'scan-finished': {
      const scanId = firstString(raw, ['scanId', 'scan_id'], 128);
      const summary = ScanSummarySchema.safeParse(raw.summary);
      return scanId === undefined || !summary.success ? undefined : { type: 'scan_finished', scanId, summary: summary.data };
    }
    case 'tool_result':
    case 'tool-result': {
      const name = firstString(raw, ['name', 'tool'], 200) ?? 'tool';
      const id = firstString(raw, ['id', 'callId', 'call_id'], 200) ?? name;
      const ok = raw.ok !== false && raw.error === undefined && raw.is_error !== true && raw.isError !== true;
      return { type: 'tool_result', id, name, ok, summary: summarise(raw.summary ?? raw.output ?? raw.result ?? raw.error) };
    }
    case 'cost':
    case 'cost_update':
    case 'usage': {
      const snapshot = firstObject(raw, ['cost', 'snapshot']);
      if (snapshot) {
        const spent = firstNumber(snapshot, ['spentMicros', 'spent_micros'], Number.MAX_SAFE_INTEGER);
        if (spent === undefined) return undefined;
        const upper = firstNumber(snapshot, ['upperBoundMicros', 'upper_bound_micros'], Number.MAX_SAFE_INTEGER) ?? 0;
        return { type: 'cost', totalUsd: spent / MICROS_PER_USD, upperBound: upper > 0 };
      }
      const totalUsd = firstNumber(raw, ['totalUsd', 'total_usd', 'spentUsd', 'spent_usd']);
      const deltaUsd = firstNumber(raw, ['deltaUsd', 'delta_usd', 'costUsd', 'cost_usd']);
      if (totalUsd === undefined && deltaUsd === undefined) return undefined;
      const upperBound = raw.upperBound === true || raw.upper_bound === true || raw.cost_is_upper_bound === true;
      return {
        type: 'cost',
        ...(totalUsd !== undefined ? { totalUsd } : {}),
        ...(deltaUsd !== undefined ? { deltaUsd } : {}),
        upperBound,
      };
    }
    case 'note':
    case 'ai_note':
    case 'ai-note': {
      const text = firstString(raw, ['text', 'note', 'message'], 20_000);
      if (text === undefined) return undefined;
      const note: ChatEvent = { type: 'note', text };
      const title = firstString(raw, ['title'], 300);
      if (title !== undefined) note.title = title;
      const source = raw.source;
      if (source === 'model' || source === 'unverified-reference' || source === 'fix-explanation') note.source = source;
      return note;
    }
    case 'notice': {
      const text = firstString(raw, ['text', 'message'], 4000);
      return text === undefined ? undefined : { type: 'notice', text };
    }
    case 'fix-applied':
    case 'fix_applied': {
      const files = stringList(raw.files, 20);
      if (files.length === 0) return undefined;
      return { type: 'notice', text: `The change was written to ${files.join(', ')}.` };
    }
    case 'undo-result':
    case 'undo_result': {
      const result = firstObject(raw, ['result']) ?? raw;
      const text = firstString(result, ['message'], 4000);
      return text === undefined ? undefined : { type: 'notice', text };
    }
    case 'fix_proposal':
    case 'fix-proposal':
    case 'fix': {
      const proposal = proposalInfo(isObject(raw.proposal) ? raw.proposal : raw);
      return proposal ? { type: 'fix_proposal', proposal } : undefined;
    }
    case 'fix_refused':
    case 'fix-refused': {
      const findingId = firstString(raw, ['findingId', 'finding_id'], 200) ?? '';
      const problems = stringList(raw.problems, 20);
      const reason = firstString(raw, ['reason', 'message'], 4000) ?? 'the change was refused';
      return { type: 'fix_refused', findingId, reason: problems.length > 0 ? `${reason} (${problems.join('; ')})` : reason };
    }
    case 'fix_result':
    case 'fix-result': {
      const result = firstObject(raw, ['result']) ?? raw;
      const findingId = firstString(result, ['findingId', 'finding_id'], 200) ?? '';
      return { type: 'fix_result', findingId, outcome: outcomeOf(result) };
    }
    case 'consent_request':
    case 'fix_consent_request':
    case 'fix-consent-request': {
      const request = consentInfo(firstObject(raw, ['request']) ?? raw);
      return request ? { type: 'consent_request', request } : undefined;
    }
    case 'error': {
      const message = firstString(raw, ['message', 'error', 'text'], 4000) ?? 'the chat engine reported an error';
      return { type: 'error', message };
    }
    default:
      return undefined;
  }
}

function method(target: Loose, names: readonly string[]): ((...args: unknown[]) => unknown) | undefined {
  for (const name of names) {
    const value = target[name];
    if (typeof value === 'function') return (...args: unknown[]) => (value as (...a: unknown[]) => unknown).apply(target, args);
  }
  return undefined;
}

/**
 * Events a chat engine delivers through a callback it was given at creation (`onEvent` in its
 * options) rather than through the session object. Events emitted before the session is adapted
 * are kept, up to a bound, and delivered when it is.
 */
export class ChatEventRelay {
  private target: ((event: unknown) => void) | undefined;
  private pending: unknown[] = [];

  /** Pass this to the chat engine. */
  readonly emit = (event: unknown): void => {
    if (this.target) this.target(event);
    else if (this.pending.length < 1000) this.pending.push(event);
  };

  /** True once [`connect`] was called. */
  get connected(): boolean {
    return this.target !== undefined;
  }

  /** Deliver every event, the ones already emitted first, to `deliver`. */
  connect(deliver: (event: unknown) => void): void {
    this.target = deliver;
    for (const event of this.pending.splice(0)) deliver(event);
  }

  /** Stop delivering. */
  disconnect(): void {
    this.target = undefined;
    this.pending = [];
  }
}

function isAsyncIterable(value: unknown): value is AsyncIterable<unknown> {
  return isObject(value) && typeof (value as { [Symbol.asyncIterator]?: unknown })[Symbol.asyncIterator] === 'function';
}

/** The session's async event stream: an `events` property, or an `events()` or `reader()` method. */
function eventIterable(raw: Loose): AsyncIterable<unknown> | undefined {
  if (isAsyncIterable(raw.events)) return raw.events;
  const open = method(raw, ['events', 'reader']);
  if (!open) return undefined;
  const stream = open();
  return isAsyncIterable(stream) ? stream : undefined;
}

function listenToEvents(raw: Loose, deliver: (event: unknown) => void, relay: ChatEventRelay | undefined): () => void {
  // A relay given at creation carries every event from the session's start, the ones emitted
  // before the session was returned included. The session's own stream would miss those, and
  // listening to both would show each event twice.
  if (relay) {
    relay.connect(deliver);
    return () => relay.disconnect();
  }
  const subscribe = method(raw, ['subscribe', 'onEvent']);
  if (subscribe) {
    const unsubscribe = subscribe(deliver);
    return typeof unsubscribe === 'function' ? () => (unsubscribe as () => void)() : () => undefined;
  }
  const on = method(raw, ['on']);
  const off = method(raw, ['off', 'removeListener']);
  if (on) {
    on('event', deliver);
    return () => off?.('event', deliver);
  }
  const events = eventIterable(raw);
  if (events) {
    let stopped = false;
    const iterator = events[Symbol.asyncIterator]();
    void (async () => {
      try {
        for (;;) {
          const next = await iterator.next();
          if (next.done || stopped) break;
          deliver(next.value);
        }
      } catch (error) {
        if (!stopped) deliver({ type: 'error', message: errorMessage(error) });
      }
    })();
    return () => {
      stopped = true;
      void iterator.return?.()?.catch?.(() => undefined);
    };
  }
  throw new Error('the chat session has no event stream');
}

/** Longest a request may wait for a late event after the session's own call has returned. */
const LATE_EVENT_GRACE_MS = 2000;

/** Why no proposal came, by how the turn ended. */
const TURN_FAILURES: Readonly<Record<string, string>> = {
  cancelled: 'stopped before the model proposed a change',
  budget: 'the request did not fit in the remaining budget, so nothing was sent',
  'provider-error': 'the model provider returned an error',
  refused: 'the model declined to propose a change',
  limit: 'the per-turn limit was reached before a change was proposed',
  'engine-error': 'the engine reported an error',
  declined: 'you chose not to send the request, so nothing was sent',
  rejected: 'the proposed change failed validation, so nothing was changed',
};

/**
 * Wait for `pending` for at most `ms`: its value (or its error), or `undefined` once the time is
 * up. A caller waits on the answer, so the timer keeps the process alive meanwhile; it is cleared
 * as soon as `pending` settles, so it never holds the process longer than the wait.
 */
function withinGrace<T>(pending: Promise<T>, ms: number): Promise<T | undefined> {
  let timer: NodeJS.Timeout | undefined;
  const expired = new Promise<undefined>((resolve) => {
    timer = setTimeout(() => resolve(undefined), ms);
  });
  return Promise.race([pending, expired]).finally(() => clearTimeout(timer));
}

/** The ids an event names a finding by. */
interface FindingNames {
  findingId: string;
  occurrenceId?: string;
}

interface ProposalWaiter {
  resolve: (info: FixProposalInfo) => void;
  reject: (error: Error) => void;
}

/**
 * Wrap a session object from the chat engine. Events (from `relay` when the session was given one
 * at creation, or else from the session's own stream) go to `onEvent` after checking; events the
 * app does not know are dropped. Proposals,
 * refusals and fix results that a pending `fix()` or `apply()` is waiting for go to that call
 * instead.
 */
export function adaptChatSession(raw: unknown, onEvent: (event: ChatEvent) => void, relay?: ChatEventRelay): ChatSessionPort {
  if (!isObject(raw)) throw new Error('the chat engine returned no session');
  const send = method(raw, ['send']);
  const fix = method(raw, ['fix']);
  if (!send || !fix) throw new Error('the chat session does not provide send and fix');
  const cancel = method(raw, ['cancel', 'abort']);
  const close = method(raw, ['close', 'dispose', 'end']);
  const applyOnSession = method(raw, ['applyFix', 'approveFix', 'acceptFix']);
  const rejectOnSession = method(raw, ['rejectFix', 'declineFix']);
  const respondOnSession = method(raw, ['respondToFix', 'resolveFix']);
  const consentOnSession = method(raw, ['answerConsent', 'respondToConsent', 'answerFixConsent', 'resolveConsent', 'consent']);

  const proposalWaiters = new Map<string, ProposalWaiter>();
  const resultWaiters = new Map<string, (outcome: FixOutcome) => void>();
  /** The finding of each consent request still open, to fail its fix when the user says no. */
  const consentFindings = new Map<string, FindingNames>();

  /** Take the call waiting for a proposal about this finding, whichever of its ids the call was made with. */
  const takeWaiter = ({ findingId, occurrenceId }: FindingNames): ProposalWaiter | undefined => {
    const waiter =
      proposalWaiters.get(findingId) ??
      (occurrenceId === undefined ? undefined : proposalWaiters.get(occurrenceId)) ??
      (proposalWaiters.size === 1 && findingId === '' ? [...proposalWaiters.values()][0] : undefined);
    if (waiter) for (const [key, value] of proposalWaiters) if (value === waiter) proposalWaiters.delete(key);
    return waiter;
  };

  const failProposal = (finding: FindingNames, message: string): boolean => {
    const waiter = takeWaiter(finding);
    waiter?.reject(new Error(message));
    return waiter !== undefined;
  };

  const unsubscribe = listenToEvents(raw, (rawEvent) => {
    const event = normalizeChatEvent(rawEvent);
    if (!event) return;
    switch (event.type) {
      case 'fix_proposal': {
        const waiter = takeWaiter(event.proposal);
        if (waiter) {
          waiter.resolve(event.proposal);
          return;
        }
        break;
      }
      case 'fix_refused':
        if (failProposal(event, event.reason)) return;
        break;
      case 'fix_result': {
        const waiter = resultWaiters.get(event.findingId);
        if (waiter) {
          resultWaiters.delete(event.findingId);
          waiter(event.outcome);
          return;
        }
        break;
      }
      case 'consent_request':
        if (consentFindings.size < 100) consentFindings.set(event.request.requestId, event.request);
        break;
      case 'turn_end': {
        const failure = TURN_FAILURES[event.outcome];
        if (failure !== undefined) for (const findingId of [...proposalWaiters.keys()]) failProposal({ findingId }, failure);
        break;
      }
      default:
        break;
    }
    onEvent(event);
  }, relay);

  /** Wait for the fix result of `findingId` that the engine reports as an event. */
  const awaitResult = (findingId: string): { outcome: Promise<FixOutcome>; stop: () => void } => {
    let settle: ((outcome: FixOutcome) => void) | undefined;
    const outcome = new Promise<FixOutcome>((resolve) => {
      settle = resolve;
    });
    if (settle) resultWaiters.set(findingId, settle);
    return { outcome, stop: () => resultWaiters.delete(findingId) };
  };

  const toProposal = (info: FixProposalInfo, source: Loose | undefined): FixProposal => {
    let answered = false;
    const once = (): void => {
      if (answered) throw new Error('this proposal was already answered');
      answered = true;
    };
    const applyOnProposal = source ? method(source, ['apply', 'approve', 'accept']) : undefined;
    const rejectOnProposal = source ? method(source, ['reject', 'decline']) : undefined;
    const proposalId = info.proposalId ?? (source && firstString(source, ['proposalId', 'proposal_id'], 200)) ?? info.findingId;
    return {
      ...info,
      async apply() {
        once();
        const late = awaitResult(info.findingId);
        try {
          let returned: unknown;
          if (applyOnProposal) returned = await applyOnProposal();
          else if (applyOnSession) returned = await applyOnSession(proposalId);
          else if (respondOnSession) returned = await respondOnSession(proposalId, true);
          else throw new Error('this chat engine cannot apply a proposed fix');
          const outcome = outcomeOf(returned);
          if (!isBareOutcome(outcome)) return outcome;
          // The re-scan result may follow as an event.
          const reported = await withinGrace(late.outcome, LATE_EVENT_GRACE_MS);
          return reported === undefined ? outcome : { ...reported, applied: outcome.applied && reported.applied };
        } finally {
          late.stop();
        }
      },
      async reject() {
        once();
        if (rejectOnProposal) await rejectOnProposal();
        else if (rejectOnSession) await rejectOnSession(proposalId);
        else if (respondOnSession) await respondOnSession(proposalId, false);
      },
    };
  };

  return {
    async send(text: string): Promise<void> {
      await send(text);
    },
    cancel(): void {
      try {
        cancel?.();
      } catch (error) {
        onEvent({ type: 'error', message: redactor.redact(errorMessage(error)) });
      }
    },
    async fix(findingId: string): Promise<FixProposal> {
      if (proposalWaiters.has(findingId)) throw new Error('a fix of this finding is already being prepared');
      let waiter: ProposalWaiter | undefined;
      const fromEvent = new Promise<FixProposalInfo>((resolve, reject) => {
        waiter = { resolve, reject };
      });
      // A refusal may arrive while `fix()` is still running; it is reported below.
      fromEvent.catch(() => undefined);
      if (waiter) proposalWaiters.set(findingId, waiter);
      try {
        // The session's own call returns when the fix turn has ended, so the session can take
        // the answer to the proposal as soon as the user gives it.
        const result = await fix(findingId);
        if (isObject(result)) {
          const info = proposalInfo(result, findingId);
          if (info) return toProposal(info, result);
        }
        // The proposal, or the reason there is none, may have come or still come as an event.
        const late = await withinGrace(fromEvent, LATE_EVENT_GRACE_MS);
        if (late) return toProposal(late, undefined);
        const reason = isObject(result) ? firstString(result, ['reason'], 4000) : undefined;
        throw new Error(reason ?? 'the chat engine proposed no change for this finding');
      } finally {
        proposalWaiters.delete(findingId);
      }
    },
    async answerConsent(requestId: string, answer: ConsentAnswer): Promise<void> {
      const finding = consentFindings.get(requestId);
      consentFindings.delete(requestId);
      if (!consentOnSession) throw new Error('this chat engine cannot take an answer to its request');
      await consentOnSession(requestId, { allow: answer.allow, remember: answer.allow && answer.remember });
      if (!answer.allow && finding !== undefined) failProposal(finding, TURN_FAILURES.declined ?? 'nothing was sent');
    },
    async close(): Promise<void> {
      unsubscribe();
      for (const findingId of [...proposalWaiters.keys()]) failProposal({ findingId }, 'the chat session was closed');
      await close?.();
    },
  };
}

/** The chat engine's entry point. */
export type CreateChatSession = typeof import('../chat/index.js').createChatSession;

/**
 * Load the chat engine of this package. It is imported on first use, so the app opens and runs
 * scans without loading it.
 */
export async function loadChatEngine(): Promise<CreateChatSession> {
  const chat = await import('../chat/index.js');
  return chat.createChatSession;
}
