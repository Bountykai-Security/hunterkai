/**
 * Provider-neutral chat messages, and the conversation window sent to a model.
 *
 * A conversation alternates user and assistant messages. An assistant message may end with tool
 * calls; the next user message then carries one result per call. The model APIs reject a
 * conversation that breaks these rules, so [`normalizeConversation`] repairs anything a cancel or
 * a trimmed history left behind, and [`selectWindow`] cuts old messages only at the start of a
 * user turn, never between a tool call and its result.
 *
 * @module
 */

/** Plain text. */
export interface TextPart {
  readonly type: 'text';
  readonly text: string;
}

/** A tool call the model made. `id` is assigned by HunterKai, unique within the session. */
export interface ToolCallPart {
  readonly type: 'tool_call';
  readonly id: string;
  readonly name: string;
  readonly input: Readonly<Record<string, unknown>>;
}

/** The result of one tool call, sent back to the model. */
export interface ToolResultPart {
  readonly type: 'tool_result';
  readonly id: string;
  readonly content: string;
  readonly isError: boolean;
}

/** What a user message may hold. */
export type UserPart = TextPart | ToolResultPart;
/** What an assistant message may hold. */
export type AssistantPart = TextPart | ToolCallPart;

/** One message of a conversation. */
export type ChatMessage =
  | { readonly role: 'user'; readonly parts: readonly UserPart[] }
  | { readonly role: 'assistant'; readonly parts: readonly AssistantPart[] };

/** The result text used for a tool call that never got one (the turn was cancelled). */
export const MISSING_RESULT_TEXT = 'no result: the call was cancelled before it ran';

/** Rough size of a message in characters, for the conversation window. */
export function messageSize(message: ChatMessage): number {
  let size = 16;
  for (const part of message.parts) {
    if (part.type === 'text') size += part.text.length;
    else if (part.type === 'tool_result') size += part.content.length + part.id.length + 16;
    else size += part.name.length + part.id.length + JSON.stringify(part.input).length + 16;
  }
  return size;
}

/** True when a user message starts a turn: it holds text and no tool result. */
function startsUserTurn(message: ChatMessage): boolean {
  return message.role === 'user' && message.parts.some((p) => p.type === 'text') && message.parts.every((p) => p.type === 'text');
}

/**
 * Repair a conversation so every model API accepts it:
 *
 * - empty text parts and empty messages are dropped;
 * - consecutive messages of one role are merged (tool results first, then text);
 * - every tool call gets exactly one result in the next user message (a missing one is filled
 *   with an error result), and results without a matching call are dropped;
 * - the conversation starts with a user message.
 */
export function normalizeConversation(messages: readonly ChatMessage[]): ChatMessage[] {
  const cleaned: ChatMessage[] = [];
  for (const message of messages) {
    const parts = message.parts.filter((p) => p.type !== 'text' || p.text.trim().length > 0);
    if (parts.length === 0) continue;
    cleaned.push(
      message.role === 'user'
        ? { role: 'user', parts: parts as UserPart[] }
        : { role: 'assistant', parts: parts as AssistantPart[] },
    );
  }
  const merged = mergeRoles(cleaned);

  const repaired: ChatMessage[] = [];
  for (let i = 0; i < merged.length; i++) {
    const message = merged[i];
    if (!message) continue;
    if (message.role === 'assistant') {
      repaired.push(message);
      const calls = message.parts.filter((p): p is ToolCallPart => p.type === 'tool_call');
      if (calls.length === 0) continue;
      const next = merged[i + 1];
      const given = next && next.role === 'user' ? next.parts : [];
      const results = new Map<string, ToolResultPart>();
      for (const part of given) {
        if (part.type === 'tool_result' && !results.has(part.id)) results.set(part.id, part);
      }
      const answered: UserPart[] = calls.map(
        (call) => results.get(call.id) ?? { type: 'tool_result', id: call.id, content: MISSING_RESULT_TEXT, isError: true },
      );
      const text = given.filter((p) => p.type === 'text');
      repaired.push({ role: 'user', parts: [...answered, ...text] });
      if (next && next.role === 'user') i += 1;
      continue;
    }
    // A user message that does not follow tool calls: tool results in it answer nothing.
    const parts = message.parts.filter((p) => p.type === 'text');
    if (parts.length > 0) repaired.push({ role: 'user', parts });
  }

  // Dropping unanswerable results can leave two assistant messages side by side: merge again.
  const out = mergeRoles(repaired);
  // The conversation must start with a user turn; results of a dropped leading call go too.
  for (let head = out[0]; head !== undefined && head.role !== 'user'; head = out[0]) {
    out.shift();
    const first = out[0];
    if (first !== undefined && first.role === 'user') {
      const text = first.parts.filter((p) => p.type === 'text');
      if (text.length > 0) out[0] = { role: 'user', parts: text };
      else out.shift();
    }
  }
  return out;
}

/** Merge consecutive messages of one role; in a merged user message, tool results come first. */
function mergeRoles(messages: readonly ChatMessage[]): ChatMessage[] {
  const out: ChatMessage[] = [];
  for (const message of messages) {
    const last = out.at(-1);
    if (last && last.role === 'user' && message.role === 'user') {
      const parts = [...last.parts, ...message.parts];
      out[out.length - 1] = {
        role: 'user',
        parts: [...parts.filter((p) => p.type === 'tool_result'), ...parts.filter((p) => p.type === 'text')],
      };
    } else if (last && last.role === 'assistant' && message.role === 'assistant') {
      out[out.length - 1] = { role: 'assistant', parts: [...last.parts, ...message.parts] };
    } else {
      out.push(message);
    }
  }
  return out;
}

/**
 * The newest part of a normalised conversation that fits in `maxChars`, cut only where a user
 * turn starts. The last user turn is always kept, even when it alone is larger.
 */
export function selectWindow(messages: readonly ChatMessage[], maxChars: number): ChatMessage[] {
  let lastTurnStart = -1;
  for (let i = messages.length - 1; i >= 0; i--) {
    const message = messages[i];
    if (message && startsUserTurn(message)) {
      lastTurnStart = i;
      break;
    }
  }
  if (lastTurnStart < 0) return [...messages];
  let size = 0;
  for (let i = lastTurnStart; i < messages.length; i++) size += messageSize(messages[i] as ChatMessage);
  let start = lastTurnStart;
  let running = size;
  for (let i = lastTurnStart - 1; i >= 0; i--) {
    const message = messages[i] as ChatMessage;
    running += messageSize(message);
    if (running > maxChars) break;
    if (startsUserTurn(message)) start = i;
  }
  return messages.slice(start);
}
