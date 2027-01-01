/**
 * Comparing two scans of a repository: the scan before a fix with the re-scan after it, or the scan
 * a hand-over was made from with a later one (`handover/comparison.ts`).
 *
 * Findings are matched by occurrence id, which stays the same across edits; display ids are
 * assigned per scan. The result says whether a finding's occurrence id is still reported
 * and which findings the earlier scan did not report. "No longer reported" is all it claims: an
 * empty report never means the code is secure. When the re-scan could not analyse a changed file in
 * full, the result says so: a finding also goes missing when a change breaks the file's syntax.
 *
 * Findings with the same statement in functions nothing else tells apart are numbered in their
 * order, so when a fix removes one of them, the others may take its id. The engine gives each of
 * them another cone signature then. When a finding like the fixed one has the id it had before and
 * another signature, and there are fewer of them, the ids do not say which one is gone, and the
 * result says so instead of naming one.
 *
 * @module
 */

import type { CoverageLedger, Tier, VulnClass } from '../../types.js';
import { displayLine } from '../display.js';
import type { NewFindingView, RescanView } from '../events.js';
import { MAX_KNOWN_FINDINGS, tierLabel } from '../tools.js';

/** New findings listed in a result, at most. */
export const MAX_NEW_FINDINGS_LISTED = 20;

/** What a comparison reads of a finding. */
export interface ComparableFinding {
  readonly id: string;
  readonly occurrence_id: string;
  readonly rule_id: string;
  readonly cone_signature: string;
  readonly title: string;
  readonly tier: Tier;
  readonly location: {
    readonly path: string;
    readonly span: { readonly start_line: number };
    readonly snippet?: string;
  };
}

/** The findings of one scan, as far as a comparison reads them. */
export interface ComparableScan {
  readonly scanId: string;
  readonly findings: readonly ComparableFinding[];
  /** Every finding of the scan is there (the list was not cut at `MAX_KNOWN_FINDINGS`). */
  readonly complete: boolean;
}

/** What a comparison needs. */
export interface RescanComparison {
  readonly baseline: ComparableScan;
  readonly after: ComparableScan;
  readonly findingId: string;
  readonly occurrenceId: string;
  /** Whether the engine still reports the occurrence, when it was asked directly. */
  readonly stillPresent?: boolean;
  /** Changed files the re-scan did not analyse in full (`notFullyAnalysed`). */
  readonly notFullyAnalysed?: readonly string[];
}

/**
 * What a scan's ledger says about missing findings: a function that names those of `files`
 * (repository-relative paths) in which a finding of class `cls` can be missing although its flow is
 * still there. The ledger does not call such a file analysed in full, or taint reaches a sink of that
 * class in it and the engine has no witness for it.
 */
export function incompleteFiles(ledger: CoverageLedger): (files: readonly string[], cls: VulnClass) => string[] {
  const inFull = new Set(ledger.files.filter((row) => row.status === 'analysed').map((row) => row.path));
  const withoutWitness = new Set((ledger.sinks_without_witness ?? []).map((row) => JSON.stringify([row.class, row.path])));
  return (files, cls) => files.filter((file) => !inFull.has(file) || withoutWitness.has(JSON.stringify([cls, file])));
}

/** The `changed` files in which a finding of class `cls` can be missing although its flow is still there ([`incompleteFiles`]). */
export function notFullyAnalysed(ledger: CoverageLedger, changed: readonly string[], cls: VulnClass): string[] {
  return incompleteFiles(ledger)(changed, cls);
}

function newFindingView(f: ComparableFinding): NewFindingView {
  return {
    id: displayLine(f.id, 32),
    occurrenceId: displayLine(f.occurrence_id, 64),
    title: displayLine(f.title, 200),
    tier: tierLabel(f.tier),
    path: displayLine(f.location.path, 512),
    line: f.location.span.start_line,
  };
}

/** What became of one finding of the earlier scan. */
export type FindingOutcome<F> =
  /** The later scan reports its occurrence id: `now` is that finding. */
  | { readonly state: 'reported'; readonly now: F }
  /** The later scan does not report it. */
  | { readonly state: 'gone' }
  /**
   * Several alike findings were there before and there are fewer now; `left` have an id one of them
   * had and another cone signature, so the ids do not say which one is gone.
   */
  | { readonly state: 'unclear'; readonly left: readonly F[] };

/** The findings of two scans, matched. */
export interface MatchedFindings<F> {
  /** What became of the finding with this occurrence id. */
  outcome(occurrenceId: string): FindingOutcome<F>;
  /** The findings of the later scan that the earlier one did not report, in the engine's order. */
  readonly fresh: readonly F[];
}

/** What alike findings share: the rule, the file and the statement, whatever its white space. */
export function likeness(f: ComparableFinding): string {
  return JSON.stringify([f.rule_id, f.location.path, (f.location.snippet ?? '').replace(/\s+/g, '')]);
}

function byLikeness<F extends ComparableFinding>(findings: readonly F[]): Map<string, F[]> {
  const groups = new Map<string, F[]>();
  for (const f of findings) {
    const key = likeness(f);
    const group = groups.get(key);
    if (group === undefined) groups.set(key, [f]);
    else group.push(f);
  }
  return groups;
}

/** Match the findings of two scans: what became of each earlier one, and which ones are new. */
export function matchFindings<F extends ComparableFinding>(before: readonly F[], after: readonly F[]): MatchedFindings<F> {
  const earlier = new Map(before.map((f) => [f.occurrence_id, f]));
  const later = new Map(after.map((f) => [f.occurrence_id, f]));
  const alikeBefore = byLikeness(before);
  const alikeAfter = byLikeness(after);

  /** The findings of the later scan that may be `fixed`; empty when the ids say what became of it. */
  const renumbered = (fixed: F, now: F | undefined): F[] => {
    const group = new Map((alikeBefore.get(likeness(fixed)) ?? []).map((f) => [f.occurrence_id, f.cone_signature]));
    if (group.size < 2 || now?.cone_signature === fixed.cone_signature) return [];
    const left = alikeAfter.get(likeness(fixed)) ?? [];
    if (left.length >= group.size) return [];
    return left.filter((f) => {
      const cone = group.get(f.occurrence_id);
      return cone !== undefined && cone !== f.cone_signature;
    });
  };

  return {
    outcome(occurrenceId) {
      const fixed = earlier.get(occurrenceId);
      const now = later.get(occurrenceId);
      const left = fixed === undefined ? [] : renumbered(fixed, now);
      if (left.length > 0) return { state: 'unclear', left };
      return now === undefined ? { state: 'gone' } : { state: 'reported', now };
    },
    fresh: after.filter((f) => !earlier.has(f.occurrence_id)),
  };
}

/** Compare the findings before and after a fix. */
export function compareScans(input: RescanComparison): Extract<RescanView, { state: 'done' }> {
  const matched = matchFindings(input.baseline.findings, input.after.findings);
  const outcome = matched.outcome(input.occurrenceId);
  const unclear = outcome.state === 'unclear' ? outcome.left : [];
  const stillPresent = unclear.length > 0 || (input.stillPresent ?? outcome.state === 'reported');
  const fresh = matched.fresh;
  const incomplete = !input.baseline.complete || !input.after.complete;
  const newFindings = fresh.slice(0, MAX_NEW_FINDINGS_LISTED).map(newFindingView);
  const finding = displayLine(input.findingId, 32);
  const occurrence = displayLine(input.occurrenceId, 64);
  const places = unclear.slice(0, 5).map((f) => `${displayLine(f.id, 32)} at ${displayLine(f.location.path, 512)}:${f.location.span.start_line}`);
  const parts = [
    unclear.length > 0
      ? `Several findings just like ${finding} (occurrence ${occurrence}) were reported before. The re-scan reports fewer, ` +
        `and their ids do not say which one is gone: check that the one you fixed is not ${places.join(' or ')}${unclear.length > 5 ? ', ...' : ''}.`
      : stillPresent
        ? `The re-scan still reports ${finding} (occurrence ${occurrence}).`
        : `The re-scan no longer reports ${finding} (occurrence ${occurrence}).`,
  ];
  if (fresh.length === 0) {
    parts.push('It reports no new finding.');
  } else {
    const ids = newFindings.slice(0, 5).map((f) => f.id).join(', ');
    parts.push(`It reports ${fresh.length} new finding${fresh.length === 1 ? '' : 's'}: ${ids}${fresh.length > 5 ? ', ...' : ''}.`);
  }
  const unread = stillPresent ? [] : (input.notFullyAnalysed ?? []).map((file) => displayLine(file, 512));
  if (unread.length > 0) {
    parts.push(`It could not analyse all of the changed code (${unread.join(', ')}), so the finding may be missing only for that reason.`);
  }
  if (incomplete) parts.push(`The comparison covers the first ${MAX_KNOWN_FINDINGS.toLocaleString('en-US')} findings of each scan.`);
  return {
    state: 'done',
    scanId: displayLine(input.after.scanId, 128),
    baselineScanId: displayLine(input.baseline.scanId, 128),
    stillPresent,
    ...(unclear.length > 0 ? { unclear: true } : {}),
    newFindings,
    newFindingsTotal: fresh.length,
    incomplete,
    notFullyAnalysed: unread,
    summary: parts.join(' '),
  };
}
