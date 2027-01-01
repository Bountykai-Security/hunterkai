/**
 * What a BYOK run did to the candidates it judged, counted for the text summary after the run, and
 * one line for each candidate it did not raise.
 *
 * Every candidate is counted once, from its [`CandidateOutcome`]: the receipt counts the same
 * outcomes, so its judged and not-judged counts are the summary's. A candidate the hunter did not
 * judge is counted as not judged, with the reason; one it judged is counted by the tier the
 * engine recorded for it last:
 *
 * - raised (Validated by the hunter's verified claims);
 * - judged, not raised: still a candidate, listed by default, with one reason each: the model
 *   declined, the checks on the chop kept a complete claim from a raise, or atoms the engine
 *   refused or the answer left out (their kinds are counted);
 * - objected to: Unresolved by a skeptic's objection the engine certified, not listed by default.
 *
 * The skeptic's disputes (objections the engine could not certify; the finding stays listed),
 * refused objections and answers it did not judge are counted apart. Exact counts of this run
 * only; model text never appears in a line.
 *
 * @module
 */

import { escapeLine } from '../escape.js';
import { NOT_JUDGED_REASONS, type ClaimAtomKind, type NotJudgedReason } from '../types.js';
import type { CandidateOutcome } from './funnel.js';
import { keyOrigin, type ProviderKey } from './keys.js';
import { BUSY_CANDIDATES, type ProviderStop, type StopCause } from './pacing.js';
import { formatUsd, usdToMicros } from './prices.js';
import { LOAD_BEARING_ATOMS, type LoadBearingKind } from './prompt.js';
import type { Provider } from './provider.js';

/** Candidates named one by one after the summary; the rest are counted. */
export const MAX_CANDIDATE_LINES = 50;

/** The counts of one BYOK run. */
export interface JudgeSummary {
  candidates: number;
  /** Raised to Validated. */
  raised: number;
  /** Judged and not raised: still a candidate, listed by default. */
  unconfirmed: number;
  /** Of those, the model declined. */
  declined: number;
  /** Of those, the checks on the chop alone kept a complete claim from a raise. */
  guardedChop: number;
  /** Of the others, the atom kinds the engine refused, by how many candidates had one refused. */
  refusedKinds: Array<[ClaimAtomKind, number]>;
  /** Of the others, the load-bearing atom kinds the answers left out, by candidate. */
  missingKinds: Array<[LoadBearingKind, number]>;
  /** Judged, then Unresolved by an objection the engine certified: not listed by default. */
  objected: number;
  /** Not judged by the hunter, by reason (the receipt's not-judged counts). */
  notJudged: Array<[NotJudgedReason, number]>;
  /** Of those, Unresolved by an objection the engine certified; the others stay candidates. */
  notJudgedObjected: number;
  /** Objections the engine could not certify: the finding stays listed, disputed. */
  disputed: number;
  /** Objections the engine refused: they cited no node of the finding's slice. */
  refusedObjections: number;
  /** The skeptic's not-judged answers, by reason; empty when the skeptic did not run. */
  skepticNotJudged: Array<[NotJudgedReason, number]>;
  /** Whether the skeptic ran. */
  skeptic: boolean;
}

function counted<K extends string>(order: readonly K[], counts: Map<K, number>): Array<[K, number]> {
  return order.filter((k) => (counts.get(k) ?? 0) > 0).map((k) => [k, counts.get(k) ?? 0]);
}

function bump<K>(counts: Map<K, number>, key: K): void {
  counts.set(key, (counts.get(key) ?? 0) + 1);
}

/** The atom kinds in the order the engine documents them. */
const ATOM_ORDER: readonly ClaimAtomKind[] = [
  'flows',
  'source_controlled',
  'reaches_position',
  'no_class_sanitizer',
  'unguarded',
  'path_feasible',
  'policy_violation',
  'neutralizer_at',
  'decline',
  'judgement_note',
];

/** The reasons that mean that a call failed or was stopped, not that the model or the budget decided. */
const CALL_FAILURES: ReadonlySet<NotJudgedReason> = new Set(['provider_error', 'timeout', 'cancelled']);

/**
 * Why the model gave no full answer about a candidate, when a failed call is the reason: the hunter
 * was not answered, or not when it was asked again. With an answer the engine might have raised the
 * candidate, so a gate on Validated findings cannot be decided without it. `undefined` when the
 * model answered, refused or gave an answer that cannot be used, and when the budget was spent.
 */
export function failedCall(o: CandidateOutcome): NotJudgedReason | undefined {
  const reason = o.state === 'not_judged' ? o.reason : o.followUpFailure;
  return reason !== undefined && CALL_FAILURES.has(reason) ? reason : undefined;
}

/** The [`failedCall`] reasons of `outcomes` with their counts, for example `provider_error 2, timeout 1`. */
export function failedCallCounts(outcomes: readonly CandidateOutcome[]): string {
  const counts = new Map<NotJudgedReason, number>();
  for (const o of outcomes) {
    const reason = failedCall(o);
    if (reason !== undefined) bump(counts, reason);
  }
  return list(counted(NOT_JUDGED_REASONS, counts));
}

/** True when the engine raised the candidate. */
function isRaised(o: CandidateOutcome): boolean {
  return o.tier === 'validated' || o.tier === 'agent-observed';
}

/** Count a run's outcomes. */
export function summarizeOutcomes(outcomes: readonly CandidateOutcome[], skeptic: boolean): JudgeSummary {
  let raised = 0;
  let unconfirmed = 0;
  let declined = 0;
  let guardedChop = 0;
  let objected = 0;
  let notJudgedObjected = 0;
  let disputed = 0;
  let refusedObjections = 0;
  const refused = new Map<ClaimAtomKind, number>();
  const missing = new Map<LoadBearingKind, number>();
  const notJudged = new Map<NotJudgedReason, number>();
  const skepticNotJudged = new Map<NotJudgedReason, number>();
  for (const o of outcomes) {
    if (o.skeptic?.state === 'disputed') disputed += 1;
    if (o.skeptic?.state === 'refused') refusedObjections += 1;
    if (o.skeptic?.state === 'not_judged') bump(skepticNotJudged, o.skeptic.reason);
    if (o.state === 'not_judged') {
      bump(notJudged, o.reason);
      if (o.tier === 'unresolved') notJudgedObjected += 1;
    } else if (o.tier === 'unresolved') {
      objected += 1;
    } else if (isRaised(o)) {
      raised += 1;
    } else {
      unconfirmed += 1;
      if (o.declined) {
        declined += 1;
      } else if (o.guardedChop) {
        guardedChop += 1;
      } else {
        for (const kind of o.refused) bump(refused, kind);
        for (const kind of o.missing) bump(missing, kind);
      }
    }
  }
  return {
    candidates: outcomes.length,
    raised,
    unconfirmed,
    declined,
    guardedChop,
    refusedKinds: counted(ATOM_ORDER, refused),
    missingKinds: counted(LOAD_BEARING_ATOMS, missing),
    objected,
    notJudged: counted(NOT_JUDGED_REASONS, notJudged),
    notJudgedObjected,
    disputed,
    refusedObjections,
    skepticNotJudged: counted(NOT_JUDGED_REASONS, skepticNotJudged),
    skeptic,
  };
}

function list(pairs: ReadonlyArray<readonly [string, number]>): string {
  return pairs.map(([k, n]) => `${k} ${n}`).join(', ');
}

/** The summary as lines for the terminal (engine and model text never appear in it). */
export function renderJudgeSummary(s: JudgeSummary): string[] {
  const notJudged = s.notJudged.reduce((sum, [, n]) => sum + n, 0);
  const lines = [`BYOK judge: ${s.candidates} candidate(s)`];
  lines.push(`  raised to Validated  ${s.raised}`);
  const why: string[] = [];
  if (s.declined > 0) why.push(`declined ${s.declined}`);
  if (s.guardedChop > 0) why.push(`checks on the chop ${s.guardedChop}`);
  if (s.refusedKinds.length > 0) why.push(`refused atoms: ${list(s.refusedKinds)}`);
  if (s.missingKinds.length > 0) why.push(`atoms left out: ${list(s.missingKinds)}`);
  lines.push(
    `  still candidates     ${s.unconfirmed} judged, not raised, listed as candidates` +
      (why.length > 0 ? ` (${why.join('; ')})` : ''),
  );
  if (s.skeptic || s.objected > 0) {
    lines.push(
      `  objected to          ${s.objected} Unresolved by an objection the engine certified, not listed by default ` +
        '(--show unresolved lists them)',
    );
  }
  const hidden = s.notJudgedObjected > 0 ? `; ${s.notJudgedObjected} of them Unresolved by an objection the engine certified` : '';
  lines.push(
    `  not judged           ${notJudged}${notJudged > 0 ? ` (${list(s.notJudged)})` : ''}, listed as candidates${hidden}`,
  );
  if (s.disputed > 0) {
    lines.push(
      `  skeptic              ${s.disputed} dispute(s) the engine could not certify: still listed, and the report says ` +
        'where the model objected',
    );
  }
  if (s.refusedObjections > 0) {
    lines.push(`  skeptic              ${s.refusedObjections} objection(s) refused: they cited no node of the evidence path`);
  }
  if (s.skepticNotJudged.length > 0) {
    lines.push(`  skeptic not judged   ${list(s.skepticNotJudged)}`);
  }
  return lines;
}

/** Why one candidate was not raised, in HunterKai's and the engine's words. */
function notRaisedReason(o: CandidateOutcome): string {
  const certified =
    o.tier === 'unresolved' && o.skeptic?.state === 'certified'
      ? `not listed by default: the engine certified the skeptic's ${o.skeptic.mechanism} objection`
      : undefined;
  if (o.state === 'not_judged') return `not judged (${o.reason})${certified ? `; ${certified}` : ''}`;
  if (certified) return certified;
  if (o.tier !== 'candidate') return `left ${o.tier}`;
  if (o.declined) return 'judged, not raised (the model declined)';
  if (o.guardedChop) return `judged, not raised (${o.guardedChop.reason})`;
  const why: string[] = [];
  if (o.refused.length > 0) why.push(`atoms not verified: ${o.refused.join(', ')}`);
  if (o.missing.length > 0) why.push(`atoms left out: ${o.missing.join(', ')}`);
  return `judged, not raised (${why.length > 0 ? why.join('; ') : 'the claims did not all verify'})`;
}

/**
 * One line for each candidate the run did not raise, in the order they were judged, naming why: at most
 * [`MAX_CANDIDATE_LINES`], then how many more. A dispute on such a candidate is named too.
 */
export function candidateLines(outcomes: readonly CandidateOutcome[], max = MAX_CANDIDATE_LINES): string[] {
  const notRaised = outcomes.filter((o) => !isRaised(o));
  const lines = notRaised.slice(0, max).map((o) => {
    const dispute = o.skeptic?.state === 'disputed' ? `; disputed by the skeptic (${o.skeptic.mechanism}), still listed` : '';
    return `${o.id} ${notRaisedReason(o)}${dispute}`;
  });
  if (notRaised.length > max) lines.push(`and ${notRaised.length - max} more not raised (see the report)`);
  return lines;
}

/** A wait of more than a minute in words, rounded up. */
function waitText(ms: number): string {
  const minutes = Math.ceil(ms / 60_000);
  if (minutes < 120) return `${minutes} minutes`;
  const hours = Math.ceil(minutes / 60);
  return hours < 48 ? `${hours} hours` : `${Math.ceil(hours / 24)} days`;
}

function stopReason(stop: ProviderStop): string {
  switch (stop.cause) {
    case 'key_refused':
      return 'the provider refused the key';
    case 'same_error':
      return 'the provider rejected the calls about two candidates with the same error';
    case 'long_wait':
      return `the provider asks to wait ${waitText(stop.retryAfterMs ?? 0)} before the next call`;
    case 'stays_busy':
      return `the calls about ${BUSY_CANDIDATES} candidates in a row ended rate limited or overloaded`;
  }
}

/**
 * The one line about the error that ended the calls of a run: what it was, in the provider's words
 * too, and what to do. For a refused key that is where the run's key came from and how to set
 * another. A repeated error can be about the model as well as the key, so its line names both.
 */
export function stopLine(stop: ProviderStop, provider: Pick<Provider, 'id' | 'model'>, keySource: ProviderKey['source']): string {
  const said = escapeLine(stop.message, 512).replace(/\.$/, '');
  const key = keyOrigin(provider.id, keySource);
  const advice: Record<StopCause, string> = {
    key_refused: key,
    same_error: `The model is ${escapeLine(provider.model)}; to use another, run: hunterkai config set byok.model <model id>. ${key}`,
    long_wait: 'Scan again later.',
    stays_busy: 'Scan again later.',
  };
  return `${stopReason(stop)}, so no more calls are sent: ${said}. ${advice[stop.cause]}`;
}

/** The smallest `--budget` value in whole cents with room for a call that reserves `micros`. */
function budgetFor(micros: number): string {
  let cents = Math.ceil(micros / 10_000);
  // The command line reads the value as a binary fraction, which can end a micro-dollar short.
  while (usdToMicros(cents / 100) < micros) cents += 1;
  return (cents / 100).toFixed(2);
}

/**
 * The line about a budget too small for any hunter call: the smallest one with room for a call
 * (`FunnelResult.smallestCallMicros`), and the other way to make room.
 */
export function budgetLine(budgetMicros: number, smallestCallMicros: number, maxOutputTokens: number): string {
  const smallest = budgetFor(smallestCallMicros);
  return (
    'no candidate was judged: a call is sent only when its worst case fits in what is left of --budget ' +
    `(here ${formatUsd(budgetMicros)}), and the smallest one needs $${smallest}. Give --budget ${smallest} or more, or lower ` +
    `byok.max_output_tokens (now ${maxOutputTokens}): hunterkai config set byok.max_output_tokens <number>`
  );
}

/**
 * True when there were candidates to judge and none was, with at least one call to the provider that
 * failed: the scan was not judged as asked, so a gate must not pass on it. The budget, a refusal of
 * the model, an answer that cannot be used and a cancelled run are no failure of the provider.
 */
export function noneJudged(outcomes: readonly CandidateOutcome[]): boolean {
  return (
    outcomes.every((o) => o.state === 'not_judged') &&
    outcomes.some((o) => o.state === 'not_judged' && (o.reason === 'provider_error' || o.reason === 'timeout'))
  );
}
