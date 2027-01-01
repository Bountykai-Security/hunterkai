/**
 * The streaming chat model contract.
 *
 * A [`ChatModelClient`] sends one request (a system prompt, a conversation and tool definitions)
 * and streams the answer: text deltas as they arrive, then the complete assistant message with
 * its tool calls, the stop reason and the billed usage. Failures are
 * [`ProviderError`](../../byok/provider.ts)s, so the budget layer can tell a call that may have
 * been billed from one that was not.
 *
 * @module
 */

import type { ProviderUsage } from '../../byok/provider.js';
import type { AssistantPart, ChatMessage } from '../messages.js';

/** Where a chat model runs: a provider's API, or a local OpenAI-compatible server on this machine. */
export type ChatProviderKind = 'anthropic' | 'openai' | 'local';

/** A tool the model may call. `inputSchema` is a JSON Schema object. */
export interface ToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Readonly<Record<string, unknown>>;
}

/** One streamed request. */
export interface ChatModelRequest {
  /** System prompt written by HunterKai. */
  readonly system: string;
  /** The conversation, normalised (see `messages.ts`); the last message is a user message. */
  readonly messages: readonly ChatMessage[];
  /** Tools the model may call; empty for none. */
  readonly tools: readonly ToolDefinition[];
  /** Hard cap on output tokens, enforced by the provider's API. */
  readonly maxOutputTokens: number;
  /** Aborts the call (user cancel or the caller's time limit). */
  readonly signal: AbortSignal;
}

/** Why the model stopped. */
export type ChatStopReason = 'end_turn' | 'tool_use' | 'max_tokens' | 'refusal' | 'other';

/** A complete answer. */
export interface ChatModelResponse {
  /** Text and tool calls in the order the model wrote them. Tool call ids are the provider's. */
  readonly parts: readonly AssistantPart[];
  readonly stop: ChatStopReason;
  /** Billed usage, or `null` when the endpoint reported none. */
  readonly usage: ProviderUsage | null;
  /** One line the user should read about how this answer was obtained (set once, on the call that adapted). */
  readonly notice?: string;
}

/** A streaming chat model. */
export interface ChatModelClient {
  readonly provider: ChatProviderKind;
  readonly model: string;
  /** Origin of the endpoint (`scheme://host[:port]`), shown when asking for consent. */
  readonly endpoint: string;
  /**
   * Send `request`. `onText` receives each text delta as it arrives. Rejects with a
   * `ProviderError` on failure, including a cancel or a timeout.
   */
  stream(request: ChatModelRequest, onText: (delta: string) => void): Promise<ChatModelResponse>;
}

/** Largest tool-call argument text accepted from a model (64 KiB). */
export const MAX_TOOL_INPUT_CHARS = 64 * 1024;
/** Largest number of tool calls accepted in one answer. */
export const MAX_TOOL_CALLS_PER_ANSWER = 32;
/** Largest answer text accepted (characters). */
export const MAX_ANSWER_CHARS = 1024 * 1024;

/** Deepest nesting of arrays and objects accepted in tool-call arguments. */
export const MAX_TOOL_INPUT_DEPTH = 32;
/** Most arrays, objects and values visited when checking tool-call arguments. */
const MAX_TOOL_INPUT_NODES = 20_000;

/** True when `value` nests at most `maxDepth` levels and holds a bounded number of values (checked without recursion). */
function boundedValue(value: unknown, maxDepth: number): boolean {
  const stack: Array<{ item: unknown; depth: number }> = [{ item: value, depth: 0 }];
  let visited = 0;
  for (let next = stack.pop(); next !== undefined; next = stack.pop()) {
    visited += 1;
    if (visited > MAX_TOOL_INPUT_NODES) return false;
    const { item, depth } = next;
    if (typeof item !== 'object' || item === null) continue;
    if (depth >= maxDepth) return false;
    for (const child of Array.isArray(item) ? item : Object.values(item)) stack.push({ item: child, depth: depth + 1 });
  }
  return true;
}

/**
 * Tool-call arguments from a parsed value: a JSON object of bounded depth, size and serialized
 * length, or `undefined`. The bounds keep every later step (serializing the conversation, storing
 * the history) safe from hostile arguments.
 */
export function toolInputFromValue(value: unknown): Record<string, unknown> | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined;
  if (!boundedValue(value, MAX_TOOL_INPUT_DEPTH)) return undefined;
  try {
    if (JSON.stringify(value).length > MAX_TOOL_INPUT_CHARS) return undefined;
  } catch {
    return undefined;
  }
  return value as Record<string, unknown>;
}

/**
 * Parse a tool call's argument text. A model may send an empty string for no arguments. Anything
 * that is not a bounded JSON object becomes `undefined`; the session answers such a call with an
 * error.
 */
export function parseToolInput(text: string): Record<string, unknown> | undefined {
  const trimmed = text.trim();
  if (trimmed === '') return {};
  if (trimmed.length > MAX_TOOL_INPUT_CHARS) return undefined;
  let value: unknown;
  try {
    value = JSON.parse(trimmed);
  } catch {
    // Not JSON, or nested too deeply for the parser.
    return undefined;
  }
  return toolInputFromValue(value);
}

/** Arguments recorded for a call whose argument text could not be parsed. */
export const INVALID_INPUT_MARKER = '__hunterkai_invalid_arguments';
