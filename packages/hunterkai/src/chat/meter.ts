/**
 * The budget layer of a chat session: every model call, chat or fix, reserves its worst case
 * before it is sent and settles when it ends.
 *
 * It reuses the BYOK funnel's [`Budget`] and price arithmetic, so the guarantee is the same: spend
 * stays within the cap unless a provider bills more than a call's worst case. The worst case of a call is every byte of its request counted as an input
 * token at the dearest input rate, plus the output cap, times a margin. A call ends in one of
 * three ways: settled at the billed usage, kept at its full reservation (it may have been billed
 * but no usage came back), or released (the provider rejected it before any work). A local model
 * costs $0, and its tokens are still counted.
 *
 * @module
 */

import { Budget, type Reservation } from '../byok/budget.js';
import { DEFAULT_MARGIN } from '../byok/funnel.js';
import { formatUsd, usageCost, worstCaseCost, type Cost, type ModelPrice } from '../byok/prices.js';
import { ProviderError, type ProviderUsage } from '../byok/provider.js';

/** Tokens added to a request's byte count for message framing and the provider's tool prompt. */
const FRAMING_TOKENS = 2048;
/** Tokens added per message for its framing. */
const TOKENS_PER_MESSAGE = 16;

/** Spend and token counts of a session so far. Money is in micro-dollars. */
export interface CostSnapshot {
  readonly provider: string;
  readonly model: string;
  /** True for a local model: every call costs $0. */
  readonly local: boolean;
  /** Date of the price table costs are computed with (today for a local model). */
  readonly priceTableDate: string;
  readonly budgetMicros: number;
  readonly spentMicros: number;
  /** Held by a call in flight. */
  readonly reservedMicros: number;
  /** Left for new reservations. */
  readonly availableMicros: number;
  /** Part of `spentMicros` booked as an upper bound: calls that returned no usage. */
  readonly upperBoundMicros: number;
  /** Booked above a call's reservation (0 unless a provider billed beyond its worst case). */
  readonly overrunMicros: number;
  /** Calls sent, including retries and failed calls. */
  readonly calls: number;
  readonly failedCalls: number;
  /** Calls whose endpoint reported no usage. */
  readonly callsWithoutUsage: number;
  readonly tokens: { readonly input: number; readonly output: number; readonly cacheRead: number; readonly cacheWrite: number };
}

/** The cost of one finished call, for events. */
export interface CallCost {
  readonly micros: number;
  readonly upperBound: boolean;
  readonly usage: ProviderUsage | null;
}

/** A call that was refused before it was sent. */
export interface BudgetRefusal {
  readonly worstMicros: number;
  readonly availableMicros: number;
  /** One line the user can read. */
  readonly message: string;
}

/** Upper bound of the input tokens of a request: no tokenizer emits more tokens than bytes. */
export function requestTokensUpperBound(parts: readonly string[], messages: number): number {
  let bytes = 0;
  for (const part of parts) bytes += Buffer.byteLength(part, 'utf8');
  return bytes + FRAMING_TOKENS + TOKENS_PER_MESSAGE * messages;
}

/** Meters the calls of one session against its budget. */
export class ChatMeter {
  private readonly budget: Budget;
  private calls = 0;
  private failedCalls = 0;
  private callsWithoutUsage = 0;
  private upperBound = 0;
  private readonly tokens = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 };

  constructor(
    private readonly model: { provider: string; model: string; local: boolean; price: ModelPrice },
    budgetMicros: number,
    private readonly margin: number = DEFAULT_MARGIN,
  ) {
    this.budget = new Budget(budgetMicros);
  }

  /** The worst case of a call with this many input tokens at most and this output cap. */
  worstCase(inputTokensUpperBound: number, maxOutputTokens: number): number {
    return worstCaseCost(this.model.price, inputTokensUpperBound, maxOutputTokens, this.margin);
  }

  /** Reserve a call's worst case, or explain why it does not fit. */
  reserve(worstMicros: number): Reservation | BudgetRefusal {
    const reservation = Number.isFinite(worstMicros) ? this.budget.reserve(worstMicros) : undefined;
    if (reservation) return reservation;
    return { worstMicros, availableMicros: this.budget.availableMicros, message: this.refusalMessage(worstMicros) };
  }

  /** True when a call with this worst case would fit in what is left of the budget now. */
  fits(worstMicros: number): boolean {
    return Number.isSafeInteger(worstMicros) && worstMicros >= 0 && worstMicros <= this.budget.availableMicros;
  }

  /** The one-line message for a call whose worst case does not fit. */
  refusalMessage(worstMicros: number): string {
    const available = this.budget.availableMicros;
    return (
      `the worst case of this call (${formatUsd(worstMicros)}) does not fit in what is left of the session ` +
      `budget (${formatUsd(available)} of ${formatUsd(this.budget.limitMicros)}); nothing was sent`
    );
  }

  /** Settle a call that returned an answer. */
  settle(reservation: Reservation, usage: ProviderUsage | null): CallCost {
    this.calls += 1;
    let cost: Cost;
    if (usage) {
      cost = usageCost(this.model.price, usage);
      this.budget.settle(reservation, cost.micros);
      this.count(usage);
    } else {
      cost = { micros: reservation.micros, upperBound: true };
      this.budget.keep(reservation);
      this.callsWithoutUsage += 1;
    }
    if (cost.upperBound) this.upperBound += cost.micros;
    return { micros: cost.micros, upperBound: cost.upperBound, usage };
  }

  /** Settle a call that failed: billed usage if any, the full reservation if it may have been billed. */
  settleFailure(reservation: Reservation, error: unknown): CallCost {
    this.calls += 1;
    this.failedCalls += 1;
    const providerError = error instanceof ProviderError ? error : undefined;
    if (providerError?.usage) {
      const cost = usageCost(this.model.price, providerError.usage);
      this.budget.settle(reservation, cost.micros);
      this.count(providerError.usage);
      if (cost.upperBound) this.upperBound += cost.micros;
      return { micros: cost.micros, upperBound: cost.upperBound, usage: providerError.usage };
    }
    // An unexpected failure is treated like one that may have been billed.
    if (!providerError || providerError.mayBeBilled) {
      this.budget.keep(reservation);
      this.callsWithoutUsage += 1;
      this.upperBound += reservation.micros;
      return { micros: reservation.micros, upperBound: true, usage: null };
    }
    this.budget.release(reservation);
    return { micros: 0, upperBound: false, usage: null };
  }

  /** Release a reservation of a call that was never sent. */
  release(reservation: Reservation): void {
    this.budget.release(reservation);
  }

  /** Current spend and counts. */
  snapshot(): CostSnapshot {
    return {
      provider: this.model.provider,
      model: this.model.model,
      local: this.model.local,
      priceTableDate: this.model.price.date,
      budgetMicros: this.budget.limitMicros,
      spentMicros: this.budget.spentMicros,
      reservedMicros: this.budget.reservedMicros,
      availableMicros: this.budget.availableMicros,
      upperBoundMicros: this.upperBound,
      overrunMicros: this.budget.overrunMicros,
      calls: this.calls,
      failedCalls: this.failedCalls,
      callsWithoutUsage: this.callsWithoutUsage,
      tokens: { ...this.tokens },
    };
  }

  private count(usage: ProviderUsage): void {
    this.tokens.input += usage.inputTokens;
    this.tokens.output += usage.outputTokens;
    this.tokens.cacheRead += usage.cacheReadTokens;
    this.tokens.cacheWrite += usage.cacheWriteTokens;
  }
}

/** True when `value` is a refusal rather than a reservation. */
export function isRefusal(value: Reservation | BudgetRefusal): value is BudgetRefusal {
  return 'message' in value;
}
