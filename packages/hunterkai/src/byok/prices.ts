/**
 * Dated price tables and cost arithmetic.
 *
 * Every BYOK call is priced before it is sent. A table carries the date its prices were taken:
 * from 30 days on HunterKai warns, and from 90 days on it refuses the table unless the user allows
 * it, so a budget is never enforced against silently outdated prices. Money is counted in whole
 * micro-dollars, rounded up.
 *
 * @module
 */

import path from 'node:path';

import { z } from 'zod';

import type { UserConfig } from '../config.js';
import { UsageError } from '../errors.js';
import { readJsonFileBounded } from '../file-system.js';
import type { ProviderUsage } from './provider.js';

/** Largest price file HunterKai reads. */
const MAX_PRICE_FILE_BYTES = 1024 * 1024;

/** From this age in days on, the user is told that the prices may be out of date. */
export const PRICE_WARNING_AGE_DAYS = 30;
/** From this age in days on, a table is refused unless the user allows it. */
export const PRICE_REFUSAL_AGE_DAYS = 90;

const DAY_MS = 24 * 60 * 60 * 1000;

const Price = z.number().finite().nonnegative().max(1_000_000);

const RatesSchema = {
  input: Price,
  output: Price,
  cache_read: Price.optional(),
  cache_write: Price.optional(),
};

const PriceEntrySchema = z.strictObject({
  ...RatesSchema,
  long_context: z
    .strictObject({ above_input_tokens: z.number().int().positive(), ...RatesSchema })
    .optional(),
});

const PriceTableSchema = z.strictObject({
  date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/, 'must be a date written YYYY-MM-DD'),
  currency: z.literal('USD'),
  unit: z.string().max(200).optional(),
  note: z.string().max(4000).optional(),
  models: z.record(
    z.string().regex(/^[a-z0-9-]{1,40}\/[A-Za-z0-9._:/-]{1,200}$/, 'keys are "<provider>/<model>"'),
    PriceEntrySchema,
  ),
});

/** Rates in USD per million tokens. */
export interface Rates {
  input: number;
  output: number;
  cache_read?: number | undefined;
  cache_write?: number | undefined;
}

/** One model's prices; `long_context` applies above a prompt size. */
export type PriceEntry = z.infer<typeof PriceEntrySchema>;

/** A dated price table. */
export type PriceTable = z.infer<typeof PriceTableSchema>;

/** The prices of the model a funnel run uses. */
export interface ModelPrice {
  /** `<provider>/<model>`. */
  key: string;
  entry: PriceEntry;
  /** The table's date (`YYYY-MM-DD`). */
  date: string;
}

/** A cost in micro-dollars, and whether it is an upper bound rather than a billed amount. */
export interface Cost {
  micros: number;
  upperBound: boolean;
}

/** Validate a parsed price table. `origin` names it in error messages. */
export function parsePriceTable(raw: unknown, origin: string): PriceTable {
  const parsed = PriceTableSchema.safeParse(raw);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    const where = issue && issue.path.length > 0 ? issue.path.map(String).join('.') : '(root)';
    throw new UsageError(`${origin} is not a valid price table (${where}: ${issue?.message ?? 'invalid'})`);
  }
  const date = Date.parse(`${parsed.data.date}T00:00:00Z`);
  if (Number.isNaN(date) || new Date(date).toISOString().slice(0, 10) !== parsed.data.date) {
    throw new UsageError(`${origin} has an invalid date "${parsed.data.date}"`);
  }
  return parsed.data;
}

/** Load a price table from a JSON file. */
export async function loadPriceTable(file: string): Promise<PriceTable> {
  const raw = await readJsonFileBounded(file, MAX_PRICE_FILE_BYTES);
  if (raw === undefined) throw new UsageError(`price table ${file} does not exist`);
  return parsePriceTable(raw, file);
}

/** The table shipped with this package: `prices.json` at the package root. */
export function builtinPriceTablePath(packageRoot: string): string {
  return path.join(packageRoot, 'prices.json');
}

/** Load the table shipped with this package (`prices.json` at the package root). */
export function builtinPriceTable(packageRoot: string): Promise<PriceTable> {
  return loadPriceTable(builtinPriceTablePath(packageRoot));
}

/** A price table and where it came from. */
export interface PriceSource {
  readonly table: PriceTable;
  /** How messages name the table: "the built-in price table", or the path of the user's own. */
  readonly origin: string;
  /** The file the table was read from. */
  readonly file: string;
  /** True for the table shipped with this package, false for the user's own (`prices.file`). */
  readonly builtin: boolean;
}

/** The price table the configuration names (`prices.file`), or the one shipped with this package. */
export async function configuredPrices(config: UserConfig, packageRoot: string): Promise<PriceSource> {
  const own = config.prices?.file;
  if (own !== undefined) return { table: await loadPriceTable(own), origin: own, file: own, builtin: false };
  return {
    table: await builtinPriceTable(packageRoot),
    origin: 'the built-in price table',
    file: builtinPriceTablePath(packageRoot),
    builtin: true,
  };
}

/** Age of a table in whole days at `now` (negative when dated in the future). */
export function priceTableAgeDays(table: PriceTable, now: Date): number {
  return Math.floor((now.getTime() - Date.parse(`${table.date}T00:00:00Z`)) / DAY_MS);
}

/**
 * The message for a table that is refused: why nothing is sent, and the ways forward in order of
 * preference. The explicit override is last and says what it costs in accuracy. HunterKai never
 * changes a table's date itself: the date says when the prices were taken, and only the person who
 * took them can say so.
 */
function refusalMessage(prices: PriceSource, ageDays: number, override: string): string {
  const head =
    `${prices.origin} is dated ${prices.table.date}, ${ageDays} days ago, and prices ${PRICE_REFUSAL_AGE_DAYS} or more ` +
    'days old are refused, so no call is priced or sent. To go on, do one of these.';
  const own =
    `Use a table with current prices: copy ${prices.file}, set each model's price from your provider's price list, ` +
    'set its date to the day you took the prices, and run: hunterkai config set prices.file <absolute path of your table>.';
  const acceptOld =
    `For this run only, accept the old prices: ${override}. Costs and the budget are then computed from prices that may be out of date.`;
  const steps = prices.builtin
    ? ['Update HunterKai (npm i -g hunterkai@latest): a newer release may ship a newer table.', own, acceptOld]
    : [ownTableAdvice(prices.file), acceptOld];
  return `${head} ${steps.map((step, i) => `(${i + 1}) ${step}`).join(' ')}`;
}

/**
 * The message for a table that is used although its prices may be out of date. It says when the
 * table will be refused, except to a user who accepts old prices: for them it stays in use.
 */
function warningMessage(prices: PriceSource, ageDays: number, allowStale: boolean): string {
  const update = prices.builtin
    ? 'Update HunterKai (npm i -g hunterkai@latest), or use your own table with current prices ' +
      '(hunterkai config set prices.file <absolute path of your table>).'
    : ownTableAdvice(prices.file);
  return (
    `${prices.origin} is dated ${prices.table.date}, ${ageDays} days ago: costs and the budget are computed from prices ` +
    `that may be out of date. ${update}` +
    (allowStale ? '' : ` From ${PRICE_REFUSAL_AGE_DAYS} days on it is refused.`)
  );
}

function ownTableAdvice(file: string): string {
  return `Update the prices in ${file} from your provider's price list, and set its date to the day you took them.`;
}

/**
 * Check a table's age at `now`. A table dated in the future is refused, and so is one that is 90
 * or more days old unless `allowStale`; the message then says how to update it, and `override` how
 * to accept it for one run, as a phrase ("pass --allow-stale-prices to this command"). Returns the
 * warning to show with a table that is 30 or more days old and is used.
 */
export function checkPriceAge(prices: PriceSource, now: Date, allowStale: boolean, override: string): string | undefined {
  const age = priceTableAgeDays(prices.table, now);
  if (age < -1) {
    throw new UsageError(`${prices.origin} is dated ${prices.table.date}, in the future; fix its date`);
  }
  if (age >= PRICE_REFUSAL_AGE_DAYS && !allowStale) throw new UsageError(refusalMessage(prices, age, override));
  return age >= PRICE_WARNING_AGE_DAYS ? warningMessage(prices, age, allowStale) : undefined;
}

/**
 * The models of `provider` a table prices, in the table's order: the only ones HunterKai can call
 * with it. Load the table with [`configuredPrices`] to offer the choice a run will accept.
 */
export function pricedModels(table: PriceTable, provider: string): string[] {
  const prefix = `${provider}/`;
  return Object.keys(table.models)
    .filter((key) => key.startsWith(prefix))
    .map((key) => key.slice(prefix.length));
}

/** Look up a model's prices, or `undefined` when the table has no entry: such a call is never sent. */
export function modelPrice(table: PriceTable, provider: string, model: string): ModelPrice | undefined {
  const key = `${provider}/${model}`;
  const entry = Object.hasOwn(table.models, key) ? table.models[key] : undefined;
  return entry ? { key, entry, date: table.date } : undefined;
}

function ratesFor(entry: PriceEntry, inputTokens: number): Rates {
  const long = entry.long_context;
  return long && inputTokens > long.above_input_tokens ? long : entry;
}

/** Micro-dollars for `tokens` at `perMillion` USD per million tokens, rounded up. */
function micros(tokens: number, perMillion: number): number {
  // USD per million tokens is micro-USD per token.
  return Math.ceil(tokens * perMillion);
}

/**
 * Worst-case cost of one call: every input token at the dearest input rate (cache writes cost
 * more than plain input), plus `maxOutputTokens` output tokens, times `margin`.
 */
export function worstCaseCost(
  price: ModelPrice,
  inputTokensUpperBound: number,
  maxOutputTokens: number,
  margin: number,
): number {
  const rates = ratesFor(price.entry, inputTokensUpperBound);
  const inputRate = Math.max(rates.input, rates.cache_write ?? 2 * rates.input);
  const base = micros(inputTokensUpperBound, inputRate) + micros(maxOutputTokens, rates.output);
  // Apply the margin in whole thousandths so the arithmetic stays exact. The margin is a cushion
  // above a bound that already holds, so rounding it to a thousandth is safe.
  const permille = Math.max(1000, Math.round(margin * 1000));
  return Math.ceil((base * permille) / 1000);
}

/**
 * Cost of a call from the usage the provider billed. Cache tokens without a listed rate are
 * booked at an upper bound (input rate for reads, twice it for writes) and flagged.
 */
export function usageCost(price: ModelPrice, usage: ProviderUsage): Cost {
  const promptTokens = usage.inputTokens + usage.cacheReadTokens + usage.cacheWriteTokens;
  const rates = ratesFor(price.entry, promptTokens);
  let upperBound = false;
  let total = micros(usage.inputTokens, rates.input) + micros(usage.outputTokens, rates.output);
  if (usage.cacheReadTokens > 0) {
    if (rates.cache_read === undefined) upperBound = true;
    total += micros(usage.cacheReadTokens, rates.cache_read ?? rates.input);
  }
  if (usage.cacheWriteTokens > 0) {
    if (rates.cache_write === undefined) upperBound = true;
    total += micros(usage.cacheWriteTokens, rates.cache_write ?? 2 * rates.input);
  }
  return { micros: total, upperBound };
}

/** Format micro-dollars as dollars with 4 decimals. */
export function formatUsd(microsAmount: number): string {
  return `$${(microsAmount / 1_000_000).toFixed(4)}`;
}

/** Whole micro-dollars for a dollar amount given by the user. */
export function usdToMicros(usd: number): number {
  return Math.floor(usd * 1_000_000);
}
