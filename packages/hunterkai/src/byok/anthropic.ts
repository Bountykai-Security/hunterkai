/**
 * Anthropic Messages API provider, over `fetch`.
 *
 * One non-streaming request per call with a hard `max_tokens` cap. No server-side fallback to
 * another model is requested: every call must be priced against the one model the user chose, and
 * a refusal is reported as such.
 *
 * @module
 */

import { z } from 'zod';

import {
  ProviderError,
  billedUsage,
  errorExcerpt,
  failureForStatus,
  failureFromThrown,
  parseRetryAfter,
  readResponseText,
  type FetchFn,
  type Provider,
  type ProviderOutcome,
  type ProviderRequest,
} from './provider.js';

/** The API version this provider speaks. */
export const ANTHROPIC_VERSION = '2026-10-21';
/** Default API base URL. */
export const ANTHROPIC_BASE_URL = 'https://api.anthropic.com';
/** Default model when the user configured none. */
export const ANTHROPIC_DEFAULT_MODEL = 'claude-opus-5-6';

const MessageSchema = z.object({
  content: z.array(z.object({ type: z.string(), text: z.string().optional() })),
  stop_reason: z.string().nullable().optional(),
  stop_details: z.unknown().optional(),
  usage: z
    .object({
      input_tokens: z.unknown(),
      output_tokens: z.unknown(),
      cache_creation_input_tokens: z.unknown().optional(),
      cache_read_input_tokens: z.unknown().optional(),
    })
    .optional(),
});

/** The categories of a refusal that the API documents. Any other text there is not repeated. */
const REFUSAL_CATEGORIES = ['cyber', 'bio', 'frontier_llm', 'reasoning_extraction', 'general_harms'] as const;

/** The category in the `stop_details` of a refusal, when it is a documented one. */
function refusalCategory(details: unknown): string | undefined {
  const category = typeof details === 'object' && details !== null && 'category' in details ? details.category : undefined;
  return REFUSAL_CATEGORIES.find((known) => known === category);
}

/** Options of the Anthropic provider. */
export interface AnthropicOptions {
  apiKey: string;
  model: string;
  baseUrl?: string;
  fetch?: FetchFn;
}

/** Calls the Anthropic Messages API. */
export class AnthropicProvider implements Provider {
  readonly id = 'anthropic' as const;
  readonly model: string;
  private readonly apiKey: string;
  private readonly baseUrl: string;
  private readonly fetchFn: FetchFn;

  constructor(options: AnthropicOptions) {
    this.apiKey = options.apiKey;
    this.model = options.model;
    this.baseUrl = (options.baseUrl ?? ANTHROPIC_BASE_URL).replace(/\/+$/, '');
    this.fetchFn = options.fetch ?? globalThis.fetch;
  }

  async complete(request: ProviderRequest): Promise<ProviderOutcome> {
    const body = JSON.stringify({
      model: this.model,
      max_tokens: request.maxOutputTokens,
      system: request.system,
      messages: [
        ...(request.previous ?? []).map((turn) => ({ role: turn.role, content: turn.content })),
        { role: 'user', content: request.user },
      ],
    });
    let response: Response;
    try {
      response = await this.fetchFn(`${this.baseUrl}/v1/messages`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-api-key': this.apiKey,
          'anthropic-version': ANTHROPIC_VERSION,
        },
        body,
        signal: request.signal,
        redirect: 'error',
      });
    } catch (error) {
      throw failureFromThrown(error, request.signal, 'request');
    }
    if (!response.ok) {
      const kind = failureForStatus(response.status);
      const excerpt = await errorExcerpt(response);
      const details: { status: number; retryAfterMs?: number } = { status: response.status };
      const retryAfter = parseRetryAfter(response.headers.get('retry-after'));
      if (retryAfter !== undefined) details.retryAfterMs = retryAfter;
      throw new ProviderError(kind, `Anthropic API returned HTTP ${response.status}${excerpt ? `: ${excerpt}` : ''}`, details);
    }
    const text = await readResponseText(response, request.signal);
    let json: unknown;
    try {
      json = JSON.parse(text);
    } catch {
      throw new ProviderError('cut_stream', 'the Anthropic API response is not complete JSON');
    }
    const parsed = MessageSchema.safeParse(json);
    if (!parsed.success) {
      throw new ProviderError('invalid_response', 'the Anthropic API response has an unexpected shape');
    }
    const answer = parsed.data.content
      .filter((block) => block.type === 'text' && typeof block.text === 'string')
      .map((block) => block.text)
      .join('');
    const reported = parsed.data.usage;
    const usage = billedUsage(
      {
        inputTokens: reported?.input_tokens,
        outputTokens: reported?.output_tokens,
        // Null or absent when the call used no cache.
        cacheReadTokens: reported?.cache_read_input_tokens ?? 0,
        cacheWriteTokens: reported?.cache_creation_input_tokens ?? 0,
      },
      answer,
    );
    const stopReason = parsed.data.stop_reason ?? null;
    if (stopReason === 'refusal') {
      const category = refusalCategory(parsed.data.stop_details);
      return { kind: 'refused', usage, ...(category === undefined ? {} : { category }) };
    }
    return { kind: 'text', text: answer, usage, stopReason };
  }
}
