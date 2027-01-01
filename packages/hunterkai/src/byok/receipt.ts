/**
 * The cost receipt of a BYOK run: measurements of this run only (tokens and dollars as booked,
 * calls per judge role, follow-up turns, candidates judged and not judged, the skeptic's
 * answers, wall time).
 *
 * Calls, retries, tokens and spend are booked as calls happen. Candidates and the skeptic's
 * answers are counted once, at the end, from the run's candidate outcomes: the same source as the
 * summary and the per-candidate lines, so the three always agree.
 *
 * @module
 */

import { NOT_JUDGED_REASONS, type NotJudgedReason } from '../types.js';
import type { CandidateOutcome } from './funnel.js';
import { formatUsd, type Cost } from './prices.js';
import type { ProviderUsage } from './provider.js';

/** A judge role of the funnel. */
export type JudgeRoleName = 'hunter' | 'skeptic';

/** The calls of one judge role. */
export interface RoleCalls {
  /** Calls sent, including retries and follow-up turns. */
  calls: number;
  /** Calls that ended in an error. */
  failedCalls: number;
  /** Retries sent (a retry that was scheduled but never sent is not counted). */
  retries: number;
  /** Booked against the budget for this role's calls. */
  spentMicros: number;
  /** Part of `spentMicros` booked as an upper bound (no billed usage came back). */
  upperBoundMicros: number;
}

/** What the skeptic answered, over the candidates it was run for. */
export interface SkepticTally {
  /** Objections the engine certified: the finding is Unresolved. */
  certified: number;
  /** Objections at a node of the evidence path the engine could not certify: the finding stays listed. */
  disputed: number;
  /** Objections the engine refused (they cited no node of the finding's slice). */
  refusedObjections: number;
  /** Answers with no objection. */
  noObjection: number;
  notJudged: Record<NotJudgedReason, number>;
}

/** A finished receipt. */
export interface CostReceipt {
  provider: string;
  model: string;
  /** Date of the price table every cost was computed with. */
  priceTableDate: string;
  budgetMicros: number;
  spentMicros: number;
  /** Part of `spentMicros` booked as an upper bound (no billed usage came back). */
  upperBoundMicros: number;
  /** Booked above a call's reservation (0 unless a provider billed beyond its worst case). */
  overrunMicros: number;
  /** Calls sent, including retries, follow-up turns and the skeptic's calls. */
  calls: number;
  /** Calls that ended in an error. */
  failedCalls: number;
  /** Retries sent (a retry that was scheduled but never sent is not counted). */
  retries: number;
  /** The same counts per judge role. */
  byRole: Record<JudgeRoleName, RoleCalls>;
  /** Follow-up turns sent to the hunter for missing load-bearing atoms (at most one per candidate). */
  followUps: number;
  tokens: { input: number; output: number; cacheRead: number; cacheWrite: number };
  candidates: number;
  /** Candidates the hunter judged. */
  judged: number;
  /** Candidates the hunter did not judge, by reason. */
  notJudged: Record<NotJudgedReason, number>;
  /** The skeptic's answers, or `null` when the skeptic pass was off. */
  skeptic: SkepticTally | null;
  wallMs: number;
}

function noReasons(): Record<NotJudgedReason, number> {
  return Object.fromEntries(NOT_JUDGED_REASONS.map((r) => [r, 0])) as Record<NotJudgedReason, number>;
}

function noCalls(): RoleCalls {
  return { calls: 0, failedCalls: 0, retries: 0, spentMicros: 0, upperBoundMicros: 0 };
}

/** Accumulates a receipt as calls happen. */
export class ReceiptBuilder {
  private readonly receipt: CostReceipt;

  constructor(init: {
    provider: string;
    model: string;
    priceTableDate: string;
    budgetMicros: number;
    candidates: number;
    /** Whether the skeptic pass runs (default false). */
    skeptic?: boolean;
  }) {
    const { skeptic, ...rest } = init;
    this.receipt = {
      ...rest,
      spentMicros: 0,
      upperBoundMicros: 0,
      overrunMicros: 0,
      calls: 0,
      failedCalls: 0,
      retries: 0,
      byRole: { hunter: noCalls(), skeptic: noCalls() },
      followUps: 0,
      tokens: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
      judged: 0,
      notJudged: noReasons(),
      skeptic: skeptic === true ? { certified: 0, disputed: 0, refusedObjections: 0, noObjection: 0, notJudged: noReasons() } : null,
      wallMs: 0,
    };
  }

  /** Record one call that was sent, with the cost booked for it. */
  call(cost: Cost, usage: ProviderUsage | null, failed: boolean, role: JudgeRoleName = 'hunter'): void {
    const byRole = this.receipt.byRole[role];
    this.receipt.calls += 1;
    byRole.calls += 1;
    if (failed) {
      this.receipt.failedCalls += 1;
      byRole.failedCalls += 1;
    }
    byRole.spentMicros += cost.micros;
    if (cost.upperBound) {
      this.receipt.upperBoundMicros += cost.micros;
      byRole.upperBoundMicros += cost.micros;
    }
    if (usage) {
      this.receipt.tokens.input += usage.inputTokens;
      this.receipt.tokens.output += usage.outputTokens;
      this.receipt.tokens.cacheRead += usage.cacheReadTokens;
      this.receipt.tokens.cacheWrite += usage.cacheWriteTokens;
    }
  }

  /** Record a retry, when it is sent. */
  retry(role: JudgeRoleName = 'hunter'): void {
    this.receipt.retries += 1;
    this.receipt.byRole[role].retries += 1;
  }

  /** Record a follow-up turn sent to the hunter. */
  followUp(): void {
    this.receipt.followUps += 1;
  }

  /**
   * Close the receipt with the budget's final figures, counting the candidates and the skeptic's
   * answers from the run's outcomes.
   */
  finish(budget: { spentMicros: number; overrunMicros: number }, wallMs: number, outcomes: readonly CandidateOutcome[]): CostReceipt {
    let judged = 0;
    const notJudged = noReasons();
    const tally = this.receipt.skeptic ? { certified: 0, disputed: 0, refusedObjections: 0, noObjection: 0, notJudged: noReasons() } : null;
    for (const outcome of outcomes) {
      if (outcome.state === 'judged') judged += 1;
      else notJudged[outcome.reason] += 1;
      const skeptic = outcome.skeptic;
      if (!tally || !skeptic) continue;
      switch (skeptic.state) {
        case 'certified':
          tally.certified += 1;
          break;
        case 'disputed':
          tally.disputed += 1;
          break;
        case 'refused':
          tally.refusedObjections += 1;
          break;
        case 'no_objection':
          tally.noObjection += 1;
          break;
        case 'not_judged':
          tally.notJudged[skeptic.reason] += 1;
          break;
      }
    }
    return {
      ...this.receipt,
      spentMicros: budget.spentMicros,
      overrunMicros: budget.overrunMicros,
      byRole: { hunter: { ...this.receipt.byRole.hunter }, skeptic: { ...this.receipt.byRole.skeptic } },
      tokens: { ...this.receipt.tokens },
      candidates: outcomes.length,
      judged,
      notJudged,
      skeptic: tally,
      wallMs,
    };
  }
}

function count(n: number): string {
  return n.toLocaleString('en-US');
}

/** `reason n, ...` for the reasons with a count, or an empty string. */
function reasons(byReason: Record<NotJudgedReason, number>): string {
  return NOT_JUDGED_REASONS.filter((r) => byReason[r] > 0)
    .map((r) => `${r} ${byReason[r]}`)
    .join(', ');
}

/** Render a receipt as plain text lines. */
export function renderReceipt(receipt: CostReceipt): string {
  const notJudgedTotal = Object.values(receipt.notJudged).reduce((a, b) => a + b, 0);
  const notJudgedReasons = reasons(receipt.notJudged);
  const roles = receipt.skeptic !== null || receipt.byRole.skeptic.calls > 0;
  const spentNote =
    receipt.upperBoundMicros > 0
      ? ` (includes an upper bound of ${formatUsd(receipt.upperBoundMicros)} for calls that returned no usage)`
      : '';
  const bySpend = roles
    ? `; hunter ${formatUsd(receipt.byRole.hunter.spentMicros)}, skeptic ${formatUsd(receipt.byRole.skeptic.spentMicros)}`
    : '';
  const lines = [
    `cost receipt (${receipt.provider}/${receipt.model}, prices dated ${receipt.priceTableDate}, USD)`,
    `  budget        ${formatUsd(receipt.budgetMicros)}`,
    `  spent         ${formatUsd(receipt.spentMicros)}${spentNote}${bySpend}`,
    `  calls         ${count(receipt.calls)} sent, ${count(receipt.failedCalls)} failed, ${count(receipt.retries)} retries`,
  ];
  if (roles || receipt.followUps > 0) {
    const hunter = receipt.byRole.hunter;
    const skeptic = receipt.byRole.skeptic;
    lines.push(
      `  by role       hunter ${count(hunter.calls)} (${count(receipt.followUps)} follow-up turn${receipt.followUps === 1 ? '' : 's'}), ` +
        `skeptic ${count(skeptic.calls)}`,
    );
  }
  lines.push(
    `  tokens        input ${count(receipt.tokens.input)}, output ${count(receipt.tokens.output)}, ` +
      `cache read ${count(receipt.tokens.cacheRead)}, cache write ${count(receipt.tokens.cacheWrite)}`,
    `  candidates    ${count(receipt.candidates)}: judged ${count(receipt.judged)}, not judged ${count(notJudgedTotal)}` +
      (notJudgedReasons ? ` (${notJudgedReasons})` : ''),
  );
  const tally = receipt.skeptic;
  if (tally) {
    const skepticNotJudged = Object.values(tally.notJudged).reduce((a, b) => a + b, 0);
    const why = reasons(tally.notJudged);
    lines.push(
      `  skeptic       ${count(tally.certified)} objection${tally.certified === 1 ? '' : 's'} certified, ` +
        `${count(tally.disputed)} disputed, ${count(tally.refusedObjections)} refused, ${count(tally.noObjection)} no objection, ` +
        `not judged ${count(skepticNotJudged)}${why ? ` (${why})` : ''}`,
    );
  }
  lines.push(`  wall time     ${(receipt.wallMs / 1000).toFixed(1)} s`);
  if (receipt.overrunMicros > 0) {
    lines.push(`  warning       the provider billed ${formatUsd(receipt.overrunMicros)} above the reserved worst case`);
  }
  return `${lines.join('\n')}\n`;
}
