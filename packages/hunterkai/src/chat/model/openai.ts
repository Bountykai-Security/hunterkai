/**
 * Streaming chat with tools over an OpenAI-compatible Chat Completions API.
 *
 * The same client serves a provider's API (`openai`) and a local server on this machine
 * (`local`, for example Ollama or LM Studio on a loopback address the user configured). A local
 * server gets no key unless the user configured one for it: a provider key is never sent to it.
 * Usage is requested in the stream (`stream_options.include_usage`), so tokens are counted for
 * local models too. A server that does not know that option answers HTTP 400 (or 422) before it
 * does any work: the call is then retried once without it, and the client keeps leaving it out for
 * the rest of its life. Such a server may report no usage, so the cost of its calls is booked as an
 * upper bound and labelled as one (see `ChatMeter.settle`), and the answer carries a notice that
 * says so. A server that ignores `stream: true` and answers with one JSON completion is accepted.
 *
 * @module
 */

import { OPENAI_BASE_URL } from '../../byok/openai.js';
import { ProviderError, tokenCount, type FetchFn, type ProviderUsage } from '../../byok/provider.js';
import type { AssistantPart, ChatMessage } from '../messages.js';
import type { StreamEvent } from './event-stream.js';
import { endpointOrigin, eventJson, openStream, streamFailure } from './http.js';
import {
  INVALID_INPUT_MARKER,
  MAX_ANSWER_CHARS,
  MAX_TOOL_CALLS_PER_ANSWER,
  MAX_TOOL_INPUT_CHARS,
  parseToolInput,
  toolInputFromValue,
  type ChatModelClient,
  type ChatModelRequest,
  type ChatModelResponse,
  type ChatStopReason,
} from './types.js';

/** The status codes with which a server refuses a request body it does not understand. */
const REQUEST_NOT_UNDERSTOOD: ReadonlySet<number> = new Set([400, 422]);

/** The notice that comes with the first answer received without `stream_options`. */
export const NO_STREAM_USAGE_NOTICE =
  'the server rejected stream_options.include_usage, so the call was retried without it; ' +
  'such a server may report no token usage, and the cost of its calls is then shown as an upper bound, not a measurement';

/** Options of the OpenAI-compatible chat client. */
export interface OpenAiChatOptions {
  /** The key, sent as a bearer token; omitted for a local server without one. */
  readonly apiKey?: string;
  readonly model: string;
  readonly baseUrl?: string;
  readonly fetch?: FetchFn;
  /** `local` for a server on this machine, `openai` (default) for a provider's API. */
  readonly kind?: 'openai' | 'local';
  /** Fail a stream that sends nothing for this long (default 120 s). */
  readonly idleTimeoutMs?: number;
}

/** OpenAI's own API wants `max_completion_tokens`; most compatible servers take `max_tokens`. */
function tokenField(baseUrl: string): 'max_completion_tokens' | 'max_tokens' {
  try {
    return new URL(baseUrl).hostname === 'api.openai.com' ? 'max_completion_tokens' : 'max_tokens';
  } catch {
    return 'max_tokens';
  }
}

/** The request body for one streamed call. */
export function openAiRequestBody(
  model: string,
  baseUrl: string,
  request: ChatModelRequest,
  includeUsage = true,
): Record<string, unknown> {
  return {
    model,
    messages: toOpenAiMessages(request.system, request.messages),
    ...(request.tools.length > 0
      ? {
          tools: request.tools.map((t) => ({
            type: 'function',
            function: { name: t.name, description: t.description, parameters: t.inputSchema },
          })),
        }
      : {}),
    stream: true,
    ...(includeUsage ? { stream_options: { include_usage: true } } : {}),
    [tokenField(baseUrl)]: request.maxOutputTokens,
  };
}

function toOpenAiMessages(system: string, messages: readonly ChatMessage[]): Array<Record<string, unknown>> {
  const out: Array<Record<string, unknown>> = [{ role: 'system', content: system }];
  for (const message of messages) {
    if (message.role === 'user') {
      for (const part of message.parts) {
        if (part.type === 'tool_result') {
          out.push({ role: 'tool', tool_call_id: part.id, content: part.isError ? `error: ${part.content}` : part.content });
        }
      }
      const text = message.parts
        .filter((p) => p.type === 'text')
        .map((p) => p.text)
        .join('\n\n');
      if (text !== '') out.push({ role: 'user', content: text });
      continue;
    }
    const text = message.parts
      .filter((p) => p.type === 'text')
      .map((p) => p.text)
      .join('');
    const calls = message.parts
      .filter((p) => p.type === 'tool_call')
      .map((p) => ({ id: p.id, type: 'function', function: { name: p.name, arguments: JSON.stringify(p.input) } }));
    out.push({ role: 'assistant', content: text, ...(calls.length > 0 ? { tool_calls: calls } : {}) });
  }
  return out;
}

function asObject(value: unknown): Record<string, unknown> | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
}

function stopReason(value: string | null): ChatStopReason {
  switch (value) {
    case 'stop':
      return 'end_turn';
    case 'tool_calls':
    case 'function_call':
      return 'tool_use';
    case 'length':
      return 'max_tokens';
    case 'content_filter':
      return 'refusal';
    default:
      return 'other';
  }
}

function mapUsage(raw: Record<string, unknown>): ProviderUsage {
  const prompt = tokenCount(raw.prompt_tokens);
  const cached = Math.min(prompt, tokenCount(asObject(raw.prompt_tokens_details)?.cached_tokens));
  return { inputTokens: prompt - cached, outputTokens: tokenCount(raw.completion_tokens), cacheReadTokens: cached, cacheWriteTokens: 0 };
}

interface CallDraft {
  id: string;
  name: string;
  args: string;
  overflow: boolean;
}

/** Collects one answer from stream chunks or a complete completion. */
class AnswerBuilder {
  private text = '';
  private readonly calls = new Map<number, CallDraft>();
  private finish: string | null = null;
  private refusal = false;
  usage: ProviderUsage | null = null;

  constructor(private readonly onText: (delta: string) => void) {}

  get finished(): boolean {
    return this.finish !== null;
  }

  /** Apply one choice's `delta` (stream) or `message` (complete answer). */
  applyChoice(choice: Record<string, unknown>, body: Record<string, unknown> | undefined): void {
    if (body) {
      if (typeof body.content === 'string' && body.content !== '') this.addText(body.content);
      if (typeof body.refusal === 'string' && body.refusal !== '') this.refusal = true;
      if (Array.isArray(body.tool_calls)) {
        for (const [position, raw] of body.tool_calls.entries()) {
          const call = asObject(raw);
          if (call) this.addCall(call, position);
        }
      }
    }
    if (typeof choice.finish_reason === 'string') this.finish = choice.finish_reason;
  }

  private addText(piece: string): void {
    const room = MAX_ANSWER_CHARS - this.text.length;
    if (room <= 0) return;
    const kept = piece.length > room ? piece.slice(0, room) : piece;
    this.text += kept;
    this.onText(kept);
  }

  private addCall(call: Record<string, unknown>, position: number): void {
    let index = typeof call.index === 'number' && Number.isSafeInteger(call.index) && call.index >= 0 ? call.index : undefined;
    if (index === undefined && typeof call.id === 'string') {
      for (const [key, draft] of this.calls) if (draft.id === call.id) index = key;
    }
    index ??= position;
    let draft = this.calls.get(index);
    if (!draft) {
      if (this.calls.size >= MAX_TOOL_CALLS_PER_ANSWER) return;
      draft = { id: '', name: '', args: '', overflow: false };
      this.calls.set(index, draft);
    }
    if (typeof call.id === 'string' && call.id !== '' && draft.id === '') draft.id = call.id.slice(0, 256);
    const fn = asObject(call.function);
    if (fn) {
      if (typeof fn.name === 'string' && fn.name !== '' && draft.name === '') draft.name = fn.name.slice(0, 256);
      if (typeof fn.arguments === 'string') {
        if (draft.args.length + fn.arguments.length <= MAX_TOOL_INPUT_CHARS) draft.args += fn.arguments;
        else draft.overflow = true;
      } else if (asObject(fn.arguments)) {
        // A few servers send the arguments as an object rather than JSON text.
        const input = toolInputFromValue(fn.arguments);
        if (input) draft.args = JSON.stringify(input);
        else draft.overflow = true;
      }
    }
  }

  result(): ChatModelResponse {
    const parts: AssistantPart[] = [];
    if (this.text !== '') parts.push({ type: 'text', text: this.text });
    for (const index of [...this.calls.keys()].sort((a, b) => a - b)) {
      const draft = this.calls.get(index);
      if (!draft) continue;
      const input = (draft.overflow ? undefined : parseToolInput(draft.args)) ?? { [INVALID_INPUT_MARKER]: true };
      parts.push({ type: 'tool_call', id: draft.id, name: draft.name, input });
    }
    const stop = this.refusal ? 'refusal' : stopReason(this.finish);
    return { parts, stop, usage: this.usage };
  }
}

/** Read one streamed answer. Exported for tests. */
export async function readOpenAiStream(
  events: AsyncGenerator<StreamEvent, void, undefined>,
  onText: (delta: string) => void,
  label: string,
): Promise<ChatModelResponse> {
  const answer = new AnswerBuilder(onText);
  let done = false;
  for await (const event of events) {
    if (event.data.trim() === '[DONE]') {
      done = true;
      break;
    }
    const chunk = eventJson(event.data, label);
    const error = chunk.error;
    if (error !== undefined && error !== null) {
      const message = typeof error === 'string' ? error : typeof asObject(error)?.message === 'string' ? String(asObject(error)?.message) : '';
      throw new ProviderError('server_error', `${label} reported an error during the answer${message ? `: ${message.slice(0, 300)}` : ''}`);
    }
    const usage = asObject(chunk.usage);
    if (usage) answer.usage = mapUsage(usage);
    const choices = Array.isArray(chunk.choices) ? chunk.choices.map(asObject).filter((c) => c !== undefined) : [];
    const choice = choices.find((c) => c.index === 0) ?? choices[0];
    if (choice) answer.applyChoice(choice, asObject(choice.delta));
  }
  if (!done && !answer.finished) throw new ProviderError('cut_stream', `${label} stream ended before the answer was complete`);
  return answer.result();
}

/** Read a complete (non-streamed) completion. Exported for tests. */
export function readOpenAiCompletion(text: string, onText: (delta: string) => void, label: string): ChatModelResponse {
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    throw new ProviderError('cut_stream', `the answer of ${label} is not complete JSON`);
  }
  const body = asObject(json);
  const choices = Array.isArray(body?.choices) ? body.choices.map(asObject).filter((c) => c !== undefined) : [];
  const choice = choices[0];
  if (!body || !choice) throw new ProviderError('invalid_response', `the answer of ${label} has an unexpected shape`);
  const answer = new AnswerBuilder(onText);
  const usage = asObject(body.usage);
  if (usage) answer.usage = mapUsage(usage);
  answer.applyChoice(choice, asObject(choice.message));
  return answer.result();
}

/** Streams chat answers from an OpenAI-compatible API or a local server. */
export class OpenAiChatClient implements ChatModelClient {
  readonly provider: 'openai' | 'local';
  readonly model: string;
  readonly endpoint: string;
  private readonly apiKey: string | undefined;
  private readonly baseUrl: string;
  private readonly fetchFn: FetchFn;
  private readonly idleTimeoutMs: number;
  private readonly label: string;
  /** Cleared once the server has refused `stream_options`: later calls leave it out. */
  private includeUsage = true;

  constructor(options: OpenAiChatOptions) {
    this.provider = options.kind ?? 'openai';
    this.apiKey = options.apiKey;
    this.model = options.model;
    this.baseUrl = (options.baseUrl ?? OPENAI_BASE_URL).replace(/\/+$/, '');
    this.endpoint = endpointOrigin(this.baseUrl);
    this.fetchFn = options.fetch ?? globalThis.fetch;
    this.idleTimeoutMs = options.idleTimeoutMs ?? 120_000;
    this.label = this.provider === 'local' ? 'the local model server' : 'the provider';
  }

  async stream(request: ChatModelRequest, onText: (delta: string) => void): Promise<ChatModelResponse> {
    if (!this.includeUsage) return this.attempt(request, onText, false);
    try {
      return await this.attempt(request, onText, true);
    } catch (error) {
      // The server refused the request body before it did any work and before any text was
      // delivered: try once more without the option it may not know. Another refusal is reported.
      if (!(error instanceof ProviderError) || error.status === undefined || !REQUEST_NOT_UNDERSTOOD.has(error.status)) throw error;
      if (request.signal.aborted) throw error;
      const response = await this.attempt(request, onText, false);
      this.includeUsage = false;
      return { ...response, notice: NO_STREAM_USAGE_NOTICE };
    }
  }

  /** One streamed call, with or without `stream_options`. */
  private async attempt(request: ChatModelRequest, onText: (delta: string) => void, includeUsage: boolean): Promise<ChatModelResponse> {
    const headers: Record<string, string> = { 'content-type': 'application/json', accept: 'text/event-stream' };
    if (this.apiKey !== undefined && this.apiKey !== '') headers.authorization = `Bearer ${this.apiKey}`;
    const handle = await openStream(
      {
        fetch: this.fetchFn,
        url: `${this.baseUrl}/chat/completions`,
        headers,
        body: JSON.stringify(openAiRequestBody(this.model, this.baseUrl, request, includeUsage)),
        signal: request.signal,
        idleTimeoutMs: this.idleTimeoutMs,
        label: this.label,
      },
      true,
    );
    try {
      if (handle.opened.kind === 'json') return readOpenAiCompletion(handle.opened.text, onText, this.label);
      return await readOpenAiStream(handle.opened.events, onText, this.label);
    } catch (error) {
      throw streamFailure(error, handle.signal, this.label);
    } finally {
      handle.close();
    }
  }
}
