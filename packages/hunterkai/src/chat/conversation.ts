/**
 * One chat turn: the model answers the user's message, calling the engine's read-only tools as
 * it needs, until it gives a final answer or a limit is reached.
 *
 * Each round sends the system prompt, the newest part of the conversation that fits in the
 * context window and the tool definitions, under the budget (`model-call.ts`). Tool calls get
 * HunterKai's own ids and run one at a time; their results go back to the model inside a frame
 * that marks them as untrusted data. A turn ends after a final answer, a cancel, a refusal, a
 * budget or provider failure, or when it reaches its round, tool-call or size limit. Every step
 * is recorded in the history, and every event text is redacted and escaped.
 *
 * @module
 */

import type { ChatEvent, ChatTurnOutcome, ChatErrorCode } from './events.js';
import { displayJson, displayLine, displayText } from './display.js';
import type { HistoryStore } from './history.js';
import { conversationFromRecords } from './history.js';
import type { ChatLimits } from './limits.js';
import { normalizeConversation, selectWindow, messageSize, type AssistantPart, type ChatMessage, type ToolResultPart } from './messages.js';
import type { CallCost, ChatMeter } from './meter.js';
import { meteredCall, type CallRequest } from './model-call.js';
import type { ChatModel } from './model/setup.js';
import { INVALID_INPUT_MARKER, toolInputFromValue } from './model/types.js';
import { frameToolOutput } from './prompts.js';
import { findingReferences, unknownReferences } from './references.js';
import { MAX_KNOWN_FINDINGS, TOOL_DEFINITIONS, runTool, type ModelNote, type ToolEnvironment, type ToolOutcome } from './tools.js';

/** What a chat turn needs from its session. */
export interface ChatTurnContext {
  readonly turnId: string;
  readonly signal: AbortSignal;
  readonly emit: (event: ChatEvent) => void;
  readonly history: HistoryStore;
  readonly model: ChatModel;
  readonly meter: ChatMeter;
  readonly tools: ToolEnvironment;
  readonly limits: ChatLimits;
  readonly system: string;
  readonly now: () => Date;
  /** A new tool-call id, unique in the session and accepted by every provider. */
  readonly newCallId: () => string;
  readonly sleep?: (ms: number, signal: AbortSignal) => Promise<void>;
}

/** How a chat turn ended. */
export interface ChatTurnResult {
  readonly turnId: string;
  readonly outcome: ChatTurnOutcome;
  /** The model's last answer text, redacted and escaped; empty when there was none. */
  readonly text: string;
}

/** Tool names a provider accepts in a conversation. */
const TOOL_NAME = /^[A-Za-z0-9_-]{1,64}$/;

/** The cost event of one call. */
export function costEvent(turnId: string, meter: ChatMeter, cost: CallCost): ChatEvent {
  const session = meter.snapshot();
  return {
    type: 'cost',
    turnId,
    deltaUsd: cost.micros / 1_000_000,
    totalUsd: session.spentMicros / 1_000_000,
    upperBound: cost.upperBound,
    call: cost,
    session,
  };
}

/** The conversation as the model receives it: every tool result framed as untrusted data. */
export function framedForModel(messages: readonly ChatMessage[]): ChatMessage[] {
  return messages.map((message) =>
    message.role === 'user'
      ? {
          role: 'user',
          parts: message.parts.map((part) =>
            part.type === 'tool_result' ? { ...part, content: frameToolOutput(part.content) } : part,
          ),
        }
      : message,
  );
}

/**
 * Give every tool call HunterKai's own id, a name every provider accepts and arguments of bounded
 * depth and size (whatever the model client checked).
 */
function ownCalls(parts: readonly AssistantPart[], newCallId: () => string): AssistantPart[] {
  return parts.map((part) =>
    part.type === 'tool_call'
      ? {
          type: 'tool_call',
          id: newCallId(),
          name: TOOL_NAME.test(part.name) ? part.name : 'unknown_tool',
          input: toolInputFromValue(part.input) ?? { [INVALID_INPUT_MARKER]: true },
        }
      : part,
  );
}

/** Run one chat turn for `userText`. Never throws. */
export async function runChatTurn(ctx: ChatTurnContext, userText: string): Promise<ChatTurnResult> {
  const { turnId, emit } = ctx;
  const at = (): string => ctx.now().toISOString();
  let lastText = '';
  let toolCalls = 0;
  let scans = 0;
  let notes = 0;
  let notesCapped = false;

  const end = (outcome: ChatTurnOutcome): ChatTurnResult => ({ turnId, outcome, text: lastText });
  const fail = (outcome: ChatTurnOutcome, code: ChatErrorCode, message: string): ChatTurnResult => {
    emit({ type: 'error', turnId, code, message: displayText(message, 4000) });
    ctx.history.append({ kind: 'event', at: at(), text: `turn ended: ${outcome}` });
    return end(outcome);
  };

  const onNote = (note: ModelNote): void => {
    if (notes >= ctx.limits.maxNotesPerTurn) {
      if (!notesCapped) emit({ type: 'notice', text: 'the model recorded more AI notes than one turn allows; the rest are not shown' });
      notesCapped = true;
      return;
    }
    notes += 1;
    const title = displayLine(note.title, 160);
    const text = displayText(note.detail, 4000);
    const location = note.path === undefined ? undefined : { path: displayLine(note.path, 512), ...(note.line !== undefined ? { line: note.line } : {}) };
    emit({ type: 'ai_note', turnId, source: 'model', label: 'AI note', title, text, ...(location ? { location } : {}) });
    ctx.history.append({ kind: 'note', at: at(), source: 'model', title, text });
  };

  ctx.history.append({ kind: 'user', at: at(), text: userText });

  for (let round = 0; round < ctx.limits.maxRounds; round++) {
    const conversation = selectWindow(normalizeConversation(conversationFromRecords(ctx.history.records())), ctx.limits.maxContextChars);
    const size = conversation.reduce((n, m) => n + messageSize(m), 0);
    if (size > ctx.limits.maxContextChars) {
      return fail(
        'limit',
        'limit',
        `this turn needs more than the ${ctx.limits.maxContextChars.toLocaleString('en-US')} characters of conversation a call may send; ask a narrower question`,
      );
    }
    const request: CallRequest = {
      system: ctx.system,
      messages: framedForModel(conversation),
      tools: TOOL_DEFINITIONS,
      maxOutputTokens: ctx.limits.maxOutputTokens,
    };
    const call = await meteredCall({
      client: ctx.model.client,
      meter: ctx.meter,
      request,
      signal: ctx.signal,
      timeoutMs: ctx.model.timeoutMs,
      maxRetries: ctx.limits.maxRetries,
      onText: (delta) => emit({ type: 'text_delta', turnId, text: displayText(delta) }),
      onCost: (cost) => emit(costEvent(turnId, ctx.meter, cost)),
      onRetry: (line) => emit({ type: 'notice', text: displayLine(line, 600) }),
      onNotice: (line) => emit({ type: 'notice', text: displayLine(line, 600) }),
      ...(ctx.sleep ? { sleep: ctx.sleep } : {}),
    });
    if (call.kind === 'budget') return fail('budget', 'budget', call.message);
    if (call.kind === 'failed') {
      if (call.cancelled) return fail('cancelled', 'cancelled', 'the turn was cancelled');
      return fail('provider-error', 'provider', `the model call failed: ${call.error.message}`);
    }
    const response = call.response;
    if (response.stop === 'refusal') return fail('refused', 'refused', 'the model refused to answer');

    const parts = ownCalls(response.parts, ctx.newCallId);
    if (parts.length > 0) ctx.history.append({ kind: 'assistant', at: at(), parts });
    const text = parts
      .filter((p) => p.type === 'text')
      .map((p) => p.text)
      .join('');
    if (text.trim() !== '') {
      lastText = displayText(text);
      emit({ type: 'assistant_message', turnId, text: lastText });
      await checkReferences(ctx, text);
    }

    const calls = parts.filter((p) => p.type === 'tool_call');
    if (calls.length === 0) {
      if (response.stop === 'max_tokens') {
        emit({ type: 'notice', text: `the answer was cut at the output cap of ${ctx.limits.maxOutputTokens} tokens` });
      }
      return end('completed');
    }
    const results: ToolResultPart[] = [];
    for (const toolCall of calls) {
      if (ctx.signal.aborted) break;
      emit({ type: 'tool_call', turnId, callId: toolCall.id, name: displayLine(toolCall.name, 64), input: displayJson(toolCall.input) });
      let outcome: ToolOutcome;
      if (toolCalls >= ctx.limits.maxToolCalls) {
        outcome = { ok: false, text: 'the tool-call limit of this turn is reached; answer with what you have', truncated: false };
      } else {
        toolCalls += 1;
        const scanBefore = ctx.tools.scans.scanId;
        outcome = await runTool(toolCall.name, toolCall.input, ctx.tools, {
          signal: ctx.signal,
          onProgress: (progress) =>
            emit({ type: 'tool_progress', turnId, callId: toolCall.id, name: 'scan', phase: progress.phase, done: progress.done, total: progress.total }),
          takeScan: () => {
            if (scans >= ctx.limits.maxScansPerTurn) return false;
            scans += 1;
            return true;
          },
          onNote,
        });
        const scanned = ctx.tools.scans;
        if (toolCall.name === 'scan' && outcome.ok && scanned.scanId !== undefined && scanned.scanId !== scanBefore && scanned.lastSummary) {
          emit({ type: 'scan_finished', turnId, callId: toolCall.id, scanId: displayLine(scanned.scanId, 128), summary: scanned.lastSummary });
        }
      }
      emit({
        type: 'tool_result',
        turnId,
        callId: toolCall.id,
        name: displayLine(toolCall.name, 64),
        ok: outcome.ok,
        output: outcome.text,
        truncated: outcome.truncated,
      });
      results.push({ type: 'tool_result', id: toolCall.id, content: outcome.text, isError: !outcome.ok });
    }
    if (results.length > 0) ctx.history.append({ kind: 'tool_results', at: at(), results });
    if (ctx.signal.aborted) return fail('cancelled', 'cancelled', 'the turn was cancelled');
  }
  return fail('limit', 'limit', `the model kept calling tools; the turn stopped after ${ctx.limits.maxRounds} model calls`);
}

/** Surface finding ids in `text` that the engine did not report as an AI note. */
async function checkReferences(ctx: ChatTurnContext, text: string): Promise<void> {
  const refs = findingReferences(text);
  if (refs.length === 0 || ctx.signal.aborted) return;
  const scanId = ctx.tools.scans.scanId;
  let unknown: string[];
  let complete = true;
  if (scanId === undefined) {
    unknown = refs;
  } else {
    try {
      const known = await ctx.tools.scans.findings(scanId);
      unknown = unknownReferences(refs, known);
      complete = known.complete;
    } catch {
      // The engine could not list the findings; nothing can be said either way.
      return;
    }
  }
  if (unknown.length === 0) return;
  const where = scanId === undefined ? 'there is no scan in this session yet' : `scan ${scanId} does not report them`;
  const caveat = complete ? '' : ` (only the first ${MAX_KNOWN_FINDINGS.toLocaleString('en-US')} findings of the scan were compared)`;
  const title = 'Finding ids the engine did not report';
  const body = displayText(
    `The model mentioned ${unknown.join(', ')}, but ${where}${caveat}. Treat them as the model's claims, not as findings.`,
    4000,
  );
  ctx.emit({ type: 'ai_note', turnId: ctx.turnId, source: 'unverified-reference', label: 'AI note', title, text: body });
  ctx.history.append({ kind: 'note', at: ctx.now().toISOString(), source: 'unverified-reference', title, text: body });
}
