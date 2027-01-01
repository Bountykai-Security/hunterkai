/**
 * OpenAI-compatible Chat Completions provider, over `fetch`.
 *
 * Works with any server that implements `POST <base>/chat/completions`. The base URL and the
 * model come from the user's configuration only.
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
  tokenCount,
  type FetchFn,
  type Provider,
  type ProviderOutcome,
  type ProviderRequest,
} from './provider.js';

/** Default API base URL. */
export const OPENAI_BASE_URL = 'https://api.openai.com/v1';

const CompletionSchema = z.object({
  choices: z
    .array(
      z.object({
        message: z
          .object({
            content: z.string().nullable().optional(),
            refusal: z.string().nullable().optional(),
          })
          .optional(),
        finish_reason: z.string().nullable().optional(),
      }),
    )
    .min(1),
  usage: z
    .object({
      prompt_tokens: z.unknown(),
      completion_tokens: z.unknown(),
      prompt_tokens_details: z.object({ cached_tokens: z.unknown().optional() }).nullable().optional(),
    })
    .nullable()
    .optional(),
});

/** Options of the OpenAI-compatible provider. */
export interface OpenAiOptions {
  apiKey: string;
  model: string;
  baseUrl?: string;
  fetch?: FetchFn;
}

/** Calls an OpenAI-compatible Chat Completions API. */
export class OpenAiCompatibleProvider implements Provider {
  readonly id = 'openai' as const;
  readonly model: string;
  private readonly apiKey: string;
  private readonly baseUrl: string;
  private readonly fetchFn: FetchFn;
  /** OpenAI's own API wants `max_completion_tokens`; most compatible servers take `max_tokens`. */
  private readonly tokenField: 'max_completion_tokens' | 'max_tokens';

  constructor(options: OpenAiOptions) {
    this.apiKey = options.apiKey;
    this.model = options.model;
    this.baseUrl = (options.baseUrl ?? OPENAI_BASE_URL).replace(/\/+$/, '');
    this.fetchFn = options.fetch ?? globalThis.fetch;
    this.tokenField = new URL(this.baseUrl).hostname === 'api.openai.com' ? 'max_completion_tokens' : 'max_tokens';
  }

  async complete(request: ProviderRequest): Promise<ProviderOutcome> {
    const body = JSON.stringify({
      model: this.model,
      messages: [
        { role: 'system', content: request.system },
        ...(request.previous ?? []).map((turn) => ({ role: turn.role, content: turn.content })),
        { role: 'user', content: request.user },
      ],
      [this.tokenField]: request.maxOutputTokens,
    });
    let response: Response;
    try {
      response = await this.fetchFn(`${this.baseUrl}/chat/completions`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${this.apiKey}`,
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
      throw new ProviderError(kind, `the provider returned HTTP ${response.status}${excerpt ? `: ${excerpt}` : ''}`, details);
    }
    const text = await readResponseText(response, request.signal);
    let json: unknown;
    try {
      json = JSON.parse(text);
    } catch {
      throw new ProviderError('cut_stream', 'the provider response is not complete JSON');
    }
    const parsed = CompletionSchema.safeParse(json);
    if (!parsed.success) {
      throw new ProviderError('invalid_response', 'the provider response has an unexpected shape');
    }
    const choice = parsed.data.choices[0];
    const answer = choice?.message?.content ?? '';
    const refusal = choice?.message?.refusal ?? '';
    const reported = parsed.data.usage;
    const prompt = reported?.prompt_tokens;
    // The cached tokens are part of the prompt's. Without a usable count, all are booked at the full price.
    const cached = Math.min(tokenCount(prompt), tokenCount(reported?.prompt_tokens_details?.cached_tokens));
    const usage = billedUsage(
      {
        inputTokens: typeof prompt === 'number' ? prompt - cached : prompt,
        outputTokens: reported?.completion_tokens,
        cacheReadTokens: cached,
        cacheWriteTokens: 0,
      },
      answer + refusal,
    );
    if (refusal !== '' || choice?.finish_reason === 'content_filter') return { kind: 'refused', usage };
    return { kind: 'text', text: answer, usage, stopReason: choice?.finish_reason ?? null };
  }
}
