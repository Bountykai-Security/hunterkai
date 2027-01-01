/**
 * Which findings a hand-over holds.
 *
 * By default: what a report lists by default and a person has not closed, in production code. That
 * leaves out dismissed and baselined findings and test code. A finding whose path the person's own
 * agent judged ("agent-observed") stays in: it was a candidate, and it is not fixed yet. The most
 * severe come first, at most [`MAX_HANDOVER_FINDINGS`] of them, and the rest is counted. The open findings
 * of rules that are held for review go along behind them: a report only counts those for a person, but an
 * agent reads the code of each one.
 *
 * A person may also name findings by id. A named finding may be of a tier no report lists by
 * default, but a closed one, one in test code and an unknown one are refused, each with its reason, or
 * left out and named: nothing a person asked for is left out without a word, and nothing else goes along.
 *
 * @module
 */

import { FINDING_REF_PATTERN } from '../engine/schema.js';
import { UsageError } from '../errors.js';
import { escapeLine } from '../escape.js';
import { mostSevere } from '../tui/finding-view.js';
import { DEFAULT_SHOWN_TIERS, SEVERITIES, type Finding, type Severity, type Tier } from '../types.js';

/** Most findings in one hand-over. */
export const MAX_HANDOVER_FINDINGS = 30;

/** The tiers a hand-over takes its findings from: those a report lists by default, and what an agent judged. */
export const HANDOVER_TIERS: readonly Tier[] = [...DEFAULT_SHOWN_TIERS, 'agent-observed'];

/** What a person chose. */
export interface HandoverChoice {
  /** Exactly these findings: display ids (`HK-0001`) or occurrence ids (`hk1-...`). */
  readonly ids?: readonly string[];
  /** Only findings of this severity and the ones above it. */
  readonly severity?: Severity;
  /**
   * Leave out the named findings that are gone or closed, and list them in
   * [`HandoverSelection.leftOut`]. Without it one of them refuses the whole hand-over.
   */
  readonly skipUnavailable?: boolean;
  /**
   * The app made the list of ids, and no person named each of them: those of rules held for review go into
   * [`HandoverSelection.lessSure`], as without ids.
   */
  readonly heldApart?: boolean;
}

/** A finding a person named that is not in the hand-over. */
export interface LeftOutFinding {
  /** The id it was named by. */
  readonly id: string;
  /** Why, as the end of a sentence about the finding: `was dismissed by a person`. */
  readonly why: string;
  /** The scan does not report it, which does not prove that it is fixed. */
  readonly gone: boolean;
}

/** The chosen findings. */
export interface HandoverSelection {
  /** In the order of the hand-over: the most severe first. */
  readonly findings: readonly Finding[];
  /** Findings a hand-over could hold and this one does not. */
  readonly left: number;
  /** The findings of rules held for review, the most severe first; none when a person named the findings. */
  readonly lessSure: readonly Finding[];
  /** How many more of these there are below the severity the person chose. */
  readonly lessSureLeft: number;
  /** The named findings that are not among them, with [`HandoverChoice.skipUnavailable`]; absent when all of them are. */
  readonly leftOut?: readonly LeftOutFinding[];
}

/** True for a finding a hand-over takes without being asked for it. */
export function isHandoverFinding(finding: Pick<Finding, 'disposition' | 'scope' | 'tier'>): boolean {
  return finding.disposition === 'open' && finding.scope !== 'test' && HANDOVER_TIERS.includes(finding.tier);
}

/**
 * True for an open finding in production code whose rule is held for review, because on ordinary code it
 * still raises more false alarms than real findings. The engine says so of each finding.
 */
export function isHeldFinding(finding: Pick<Finding, 'blocking_cause' | 'disposition' | 'scope' | 'tier'>): boolean {
  return finding.blocking_cause === 'held-rule' && finding.disposition === 'open' && finding.scope !== 'test' && !HANDOVER_TIERS.includes(finding.tier);
}

/** True for a finding of this severity or above it; without one, for every finding. */
function isAtLeast(finding: Pick<Finding, 'severity'>, lowest: Severity | undefined): boolean {
  return lowest === undefined || SEVERITIES.indexOf(finding.severity) <= SEVERITIES.indexOf(lowest);
}

/** Read the value of `--ids`: finding ids separated by commas. */
export function parseFindingIds(value: string): string[] {
  const ids = value.split(',').map((id) => id.trim()).filter((id) => id !== '');
  if (ids.length === 0) throw new UsageError('--ids needs at least one finding id, for example HK-0001');
  for (const id of ids) {
    if (!FINDING_REF_PATTERN.test(id)) {
      throw new UsageError(`--ids: "${escapeLine(id, 60)}" is not a finding id; the ids look like HK-0001, separated by commas`);
    }
  }
  const unique = [...new Set(ids)];
  if (unique.length > MAX_HANDOVER_FINDINGS) {
    throw new UsageError(`--ids: a hand-over holds at most ${MAX_HANDOVER_FINDINGS} findings, and you named ${unique.length}`);
  }
  return unique;
}

/** Why a finding a person named cannot be handed over, or `undefined` when it can. */
function closedBecause(finding: Finding): string | undefined {
  if (finding.disposition === 'human_dismissed') return 'was dismissed by a person';
  if (finding.disposition === 'baselined') return 'is accepted in the baseline';
  if (finding.disposition !== 'open') return 'was ruled out by the engine';
  return finding.scope === 'test' ? 'is in test code' : undefined;
}

/**
 * Choose the findings of a hand-over from all findings of a scan, those in test code included.
 * `earlier` holds the occurrence ids of display ids a person read in an earlier scan.
 */
export function selectFindings(
  all: readonly Finding[],
  choice: HandoverChoice = {},
  earlier: ReadonlyMap<string, string> = new Map(),
): HandoverSelection {
  const listed = all.filter(isHandoverFinding);
  if (choice.ids !== undefined) {
    const leftOut: LeftOutFinding[] = [];
    const named = new Map<string, Finding>();
    for (const id of choice.ids) {
      const occurrence = earlier.get(id);
      const finding = all.find((f) => (occurrence === undefined ? f.id === id || f.occurrence_id === id : f.occurrence_id === occurrence));
      if (finding === undefined) leftOut.push({ id, why: occurrence === undefined ? 'is not a finding of this scan' : 'is not found any more', gone: true });
      else {
        const why = closedBecause(finding);
        if (why === undefined) named.set(finding.occurrence_id, finding);
        else leftOut.push({ id, why, gone: false });
      }
    }
    if (leftOut.length > 0 && choice.skipUnavailable !== true) {
      throw new UsageError(`${leftOut.map(({ id, why }) => `${escapeLine(id, 60)} ${why}`).join('; ')}. Nothing was written.`);
    }
    const apart = (finding: Finding): boolean => choice.heldApart === true && isHeldFinding(finding);
    const given = [...named.values()];
    return {
      findings: mostSevere(given.filter((f) => !apart(f)), MAX_HANDOVER_FINDINGS),
      left: listed.filter((f) => !named.has(f.occurrence_id)).length,
      lessSure: mostSevere(given.filter(apart), Infinity),
      lessSureLeft: 0,
      ...(leftOut.length === 0 ? {} : { leftOut }),
    };
  }
  const chosen = (from: readonly Finding[]): Finding[] => from.filter((f) => isAtLeast(f, choice.severity));
  const findings = mostSevere(chosen(listed), MAX_HANDOVER_FINDINGS);
  const held = all.filter(isHeldFinding);
  const lessSure = mostSevere(chosen(held), Infinity);
  return { findings, left: listed.length - findings.length, lessSure, lessSureLeft: held.length - lessSure.length };
}
