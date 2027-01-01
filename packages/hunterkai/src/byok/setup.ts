/**
 * Turn the user's configuration, environment and flags into a ready BYOK setup, or a clear usage
 * error before any engine starts or any call is sent.
 *
 * @module
 */

import type { ProviderId, UserConfig } from '../config.js';
import { MAX_CALL_TIMEOUT_MS, checkBaseUrl } from '../config.js';
import { UsageError } from '../errors.js';
import type { Env } from '../paths.js';
import { ANTHROPIC_DEFAULT_MODEL, AnthropicProvider } from './anthropic.js';
import { KEY_ENV_VARS, resolveProviderKey } from './keys.js';
import { OpenAiCompatibleProvider } from './openai.js';
import { checkPriceAge, configuredPrices, modelPrice, pricedModels, type ModelPrice, type PriceTable } from './prices.js';
import type { FetchFn, Provider } from './provider.js';

/** Default hard cap on output tokens per call. */
export const DEFAULT_MAX_OUTPUT_TOKENS = 16_000;
/** Default client timeout per call: the longest there is. */
export const DEFAULT_CALL_TIMEOUT_MS = MAX_CALL_TIMEOUT_MS;
/** Default calls in flight (the limiter lowers it while the provider is rate limited or overloaded). */
export const DEFAULT_CONCURRENCY = 4;

/** Each provider's name in a sentence, with its article. */
const A_PROVIDER: Readonly<Record<ProviderId, string>> = { anthropic: 'an Anthropic', openai: 'an OpenAI' };

/** Models of the price table that the message about an unknown model names at most. */
const MAX_MODELS_NAMED = 20;

/** The ways out for a model without a price: the models the table does price, and a table of one's own. */
function modelAdvice(table: PriceTable, provider: ProviderId): string {
  const priced = pricedModels(table, provider);
  const own = 'add the model to your own price table (hunterkai config set prices.file <path>)';
  if (priced.length === 0) return `it prices no ${provider} model; ${own}`;
  const more = priced.length > MAX_MODELS_NAMED ? ` and ${priced.length - MAX_MODELS_NAMED} more` : '';
  return `set one it prices (hunterkai config set byok.model <model id>): ${priced.slice(0, MAX_MODELS_NAMED).join(', ')}${more}; or ${own}`;
}

/** Everything a BYOK run needs. */
export interface ByokSetup {
  provider: Provider;
  price: ModelPrice;
  table: PriceTable;
  /** Where the price table came from (a path, or "built-in"). */
  tableOrigin: string;
  /** What to tell the user about the age of the prices, when they may be out of date. */
  priceWarning?: string;
  maxOutputTokens: number;
  timeoutMs: number;
  concurrency: number;
  /** Run the skeptic pass after each hunter (`byok.skeptic`, default false). */
  skeptic: boolean;
  keySource: 'environment' | 'config';
}

/** Inputs of [`prepareByok`]. */
export interface ByokInputs {
  config: UserConfig;
  env: Env;
  platform: NodeJS.Platform;
  packageRoot: string;
  now: Date;
  /** `--allow-stale-prices`. */
  allowStalePrices: boolean;
  fetch?: FetchFn;
}

/** Prepare a BYOK run. Throws [`UsageError`] when something the user must fix is missing. */
export async function prepareByok(inputs: ByokInputs): Promise<ByokSetup> {
  const byok = inputs.config.byok ?? {};
  const providerId: ProviderId = byok.provider ?? 'anthropic';
  const key = resolveProviderKey(providerId, inputs.env, inputs.platform, inputs.config);
  if (!key) {
    throw new UsageError(
      `--byok needs ${A_PROVIDER[providerId]} API key for HunterKai: set ${KEY_ENV_VARS[providerId]}, or run ` +
        `\`hunterkai config set keys.${providerId} -\` and type the key. A generic ` +
        `${providerId === 'anthropic' ? 'ANTHROPIC_API_KEY' : 'OPENAI_API_KEY'} is never used.`,
    );
  }
  const model = byok.model ?? (providerId === 'anthropic' ? ANTHROPIC_DEFAULT_MODEL : undefined);
  if (model === undefined) {
    throw new UsageError('set the model for the openai provider: hunterkai config set byok.model <model id>');
  }
  const baseUrl = byok.base_url === undefined ? undefined : checkBaseUrl(byok.base_url);

  const prices = await configuredPrices(inputs.config, inputs.packageRoot);
  const { table, origin: tableOrigin } = prices;
  const priceWarning = checkPriceAge(
    prices,
    inputs.now,
    inputs.allowStalePrices || inputs.config.prices?.allow_stale === true,
    'pass --allow-stale-prices to this command',
  );
  const price = modelPrice(table, providerId, model);
  if (!price) {
    throw new UsageError(
      `${tableOrigin} (dated ${table.date}) has no price for ${providerId}/${model}, and HunterKai never sends ` +
        `a call it cannot price; ${modelAdvice(table, providerId)}`,
    );
  }

  const providerOptions = { apiKey: key.value, model, ...(baseUrl ? { baseUrl } : {}), ...(inputs.fetch ? { fetch: inputs.fetch } : {}) };
  const provider: Provider =
    providerId === 'anthropic' ? new AnthropicProvider(providerOptions) : new OpenAiCompatibleProvider(providerOptions);
  return {
    provider,
    price,
    table,
    tableOrigin,
    ...(priceWarning === undefined ? {} : { priceWarning }),
    maxOutputTokens: byok.max_output_tokens ?? DEFAULT_MAX_OUTPUT_TOKENS,
    timeoutMs: byok.timeout_ms ?? DEFAULT_CALL_TIMEOUT_MS,
    concurrency: byok.concurrency ?? DEFAULT_CONCURRENCY,
    skeptic: byok.skeptic ?? false,
    keySource: key.source,
  };
}
