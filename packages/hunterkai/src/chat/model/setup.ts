/**
 * Choose the chat model: a provider's API priced from the dated price table, or a local model on
 * a loopback address the user configured, which costs nothing.
 *
 * The rules are the BYOK funnel's: only HunterKai-specific keys are read
 * (`HUNTERKAI_ANTHROPIC_API_KEY`, `HUNTERKAI_OPENAI_API_KEY` or the configuration file), a call
 * that cannot be priced is never sent, and an old price table is warned about or refused at the
 * same ages. There is no subscription login of any kind. A local model gets no provider key.
 *
 * @module
 */

import { checkBaseUrl, type ProviderId, type UserConfig } from '../../config.js';
import { ANTHROPIC_DEFAULT_MODEL } from '../../byok/anthropic.js';
import { KEY_ENV_VARS, resolveProviderKey } from '../../byok/keys.js';
import { checkPriceAge, configuredPrices, modelPrice, type ModelPrice } from '../../byok/prices.js';
import type { FetchFn } from '../../byok/provider.js';
import { DEFAULT_CALL_TIMEOUT_MS } from '../../byok/setup.js';
import { UsageError } from '../../errors.js';
import type { Env } from '../../paths.js';
import { redactor } from '../../redact.js';
import { AnthropicChatClient } from './anthropic.js';
import { OpenAiChatClient } from './openai.js';
import type { ChatModelClient } from './types.js';

/** Default total time limit of one local call: local models on a CPU can be slow. */
export const LOCAL_CALL_TIMEOUT_MS = 1_800_000;
/** Default idle limit of a provider stream. */
export const REMOTE_IDLE_TIMEOUT_MS = 120_000;
/** Default idle limit of a local stream: reading a long prompt can take minutes before the first token. */
export const LOCAL_IDLE_TIMEOUT_MS = 600_000;

/** What the user picked for this chat; anything left out comes from the configuration file. */
export type ChatModelChoice =
  | { readonly provider: 'anthropic' | 'openai'; readonly model?: string; readonly baseUrl?: string }
  | {
      readonly provider: 'local';
      /** The model name the local server knows. */
      readonly model: string;
      /** The server's OpenAI-compatible base URL on this machine, for example `http://localhost:11434/v1`. */
      readonly baseUrl: string;
      /** A key the local server expects, if any. Never a provider key. */
      readonly apiKey?: string;
    };

/** Inputs of [`resolveChatModel`]. */
export interface ChatModelInputs {
  readonly config: UserConfig;
  readonly env: Env;
  readonly platform: NodeJS.Platform;
  /** This package's root (the built-in price table lives there). */
  readonly packageRoot: string;
  readonly now: Date;
  /** Accept a price table that is 90 or more days old. */
  readonly allowStalePrices?: boolean;
  readonly choice?: ChatModelChoice;
  readonly fetch?: FetchFn;
}

/** A model ready for a chat session. */
export interface ChatModel {
  readonly client: ChatModelClient;
  /** Prices every call is reserved and booked at; all zero for a local model. */
  readonly price: ModelPrice;
  /** True for a local model: calls cost $0, and tokens are still counted. */
  readonly local: boolean;
  /** Where the prices came from ("the built-in price table", a path, or "local model"). */
  readonly priceOrigin: string;
  /** What to tell the user about the age of the prices, when they may be out of date. */
  readonly priceWarning?: string;
  /** Total time limit of one call. */
  readonly timeoutMs: number;
}

/** True when `hostname` (as `URL.hostname` gives it) is this machine's loopback interface. */
export function isLoopbackHost(hostname: string): boolean {
  if (hostname === 'localhost' || hostname === '[::1]' || hostname === '::1') return true;
  const parts = hostname.split('.');
  return parts.length === 4 && parts[0] === '127' && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
}

/** A price entry of zero for a local model, dated `now`. */
export function localModelPrice(model: string, now: Date): ModelPrice {
  return {
    key: `local/${model}`,
    entry: { input: 0, output: 0, cache_read: 0, cache_write: 0 },
    date: now.toISOString().slice(0, 10),
  };
}

function checkModelName(model: string): string {
  if (model.length === 0 || model.length > 200 || /[\p{Cc}\p{Cf}\s]/u.test(model)) {
    throw new UsageError('a model name must be 1 to 200 characters with no spaces or control characters');
  }
  return model;
}

function localModel(choice: Extract<ChatModelChoice, { provider: 'local' }>, inputs: ChatModelInputs): ChatModel {
  const baseUrl = checkBaseUrl(choice.baseUrl);
  if (!isLoopbackHost(new URL(baseUrl).hostname)) {
    throw new UsageError(
      'a local model must run on this machine: its base URL must be a loopback address such as ' +
        'http://localhost:11434/v1 or http://127.0.0.1:1234/v1',
    );
  }
  const model = checkModelName(choice.model);
  if (choice.apiKey) redactor.add(choice.apiKey);
  const client = new OpenAiChatClient({
    kind: 'local',
    model,
    baseUrl,
    idleTimeoutMs: LOCAL_IDLE_TIMEOUT_MS,
    ...(choice.apiKey ? { apiKey: choice.apiKey } : {}),
    ...(inputs.fetch ? { fetch: inputs.fetch } : {}),
  });
  return {
    client,
    price: localModelPrice(model, inputs.now),
    local: true,
    priceOrigin: 'local model',
    timeoutMs: LOCAL_CALL_TIMEOUT_MS,
  };
}

/**
 * Resolve the chat model. Throws a [`UsageError`] the user can act on when a key, a model name or
 * a price is missing; nothing is sent before every call can be priced.
 */
export async function resolveChatModel(inputs: ChatModelInputs): Promise<ChatModel> {
  const choice = inputs.choice;
  if (choice?.provider === 'local') return localModel(choice, inputs);

  const byok = inputs.config.byok ?? {};
  const configured: ProviderId = byok.provider ?? 'anthropic';
  const providerId: ProviderId = choice?.provider ?? configured;
  const fromConfig = providerId === configured;
  const key = resolveProviderKey(providerId, inputs.env, inputs.platform, inputs.config);
  if (!key) {
    throw new UsageError(
      `chat needs a ${providerId} API key for HunterKai: set ${KEY_ENV_VARS[providerId]}, or run ` +
        `\`hunterkai config set keys.${providerId} -\` and type the key. A generic ` +
        `${providerId === 'anthropic' ? 'ANTHROPIC_API_KEY' : 'OPENAI_API_KEY'} is never used. ` +
        'A local model on this machine needs no key.',
    );
  }
  const model =
    choice?.model ?? (fromConfig ? byok.model : undefined) ?? (providerId === 'anthropic' ? ANTHROPIC_DEFAULT_MODEL : undefined);
  if (model === undefined) {
    throw new UsageError('set the model for the openai provider: hunterkai config set byok.model <model id>');
  }
  checkModelName(model);
  const rawBase = choice?.baseUrl ?? (fromConfig ? byok.base_url : undefined);
  const baseUrl = rawBase === undefined ? undefined : checkBaseUrl(rawBase);

  const prices = await configuredPrices(inputs.config, inputs.packageRoot);
  const { table, origin: priceOrigin } = prices;
  const priceWarning = checkPriceAge(
    prices,
    inputs.now,
    inputs.allowStalePrices === true || inputs.config.prices?.allow_stale === true,
    'start the app with `hunterkai --allow-stale-prices`, which keeps the old prices for that run only',
  );
  const price = modelPrice(table, providerId, model);
  if (!price) {
    const local = baseUrl !== undefined && isLoopbackHost(new URL(baseUrl).hostname);
    throw new UsageError(
      `${priceOrigin} (dated ${table.date}) has no price for ${providerId}/${model}, and HunterKai never sends ` +
        'a call it cannot price; add the model to your own price table (hunterkai config set prices.file <path>)' +
        (local ? ', or, for a model that runs on this machine, choose the local model mode, which costs nothing' : ''),
    );
  }
  const common = { apiKey: key.value, model, idleTimeoutMs: REMOTE_IDLE_TIMEOUT_MS, ...(baseUrl ? { baseUrl } : {}), ...(inputs.fetch ? { fetch: inputs.fetch } : {}) };
  const client: ChatModelClient =
    providerId === 'anthropic' ? new AnthropicChatClient(common) : new OpenAiChatClient({ ...common, kind: 'openai' });
  return {
    client,
    price,
    local: false,
    priceOrigin,
    ...(priceWarning === undefined ? {} : { priceWarning }),
    timeoutMs: byok.timeout_ms ?? DEFAULT_CALL_TIMEOUT_MS,
  };
}

/**
 * The local model the user configured (`byok.base_url` on a loopback address and `byok.model`),
 * as a choice for [`resolveChatModel`]. No provider key goes with it.
 */
export function localChoiceFromConfig(config: UserConfig): ChatModelChoice {
  const baseUrl = config.byok?.base_url;
  const model = config.byok?.model;
  if (baseUrl === undefined) {
    throw new UsageError(
      "the local model mode needs the address of the server on this machine: hunterkai config set byok.base_url http://localhost:11434/v1",
    );
  }
  if (model === undefined) {
    throw new UsageError('the local model mode needs the name of the model: hunterkai config set byok.model <model name>');
  }
  return { provider: 'local', model, baseUrl };
}
