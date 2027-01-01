/**
 * What became of the findings of an earlier scan: four lists, for the findings of a hand-over or for
 * all the findings two scans report.
 *
 * - **No longer found**: the later scan does not report it, and nothing HunterKai knows of says that
 *   it is missing for another reason. That is all it means. It does not prove that a weakness is gone.
 * - **Still found**: the later scan reports it. A finding that is dismissed or accepted by now is
 *   still found: it was closed, not fixed.
 * - **New**: the later scan reports it and the earlier one did not.
 * - **Cannot tell**: it is not reported, but the later scan could have missed it (a file was not
 *   analysed in full, work was left out at a limit, another route policy was in force, or requests now
 *   enter through a framework the engine does not follow), its file does not exist any more, several
 *   alike findings lost one of them, or the later scan has a new finding of the same kind in one of its
 *   files, which may be the same weakness in code that was changed. Or it is reported, but there is a
 *   check near its path now that was not there before, or the engine is less sure of it than before:
 *   many weaknesses are fixed with a check, and the engine cannot work out whether a check is good
 *   enough.
 *
 * A finding of a rule held for review is most likely a false alarm, and an agent that got it as one of
 * those may well leave the code as it is. So it is said when the later scan still reports such a finding, or
 * a new one of its kind in code that was changed, and that does not count as something left.
 *
 * A change can also move the weakness into a file that the engine cannot read, a file with a syntax
 * error for example. So a file of code that the later scan did not analyse in full, and the earlier
 * one did or did not have, is named beside the lists, and then something is always left. Code that was
 * moved out of a file that is still there, into a folder the engine does not look into, goes unnoticed.
 *
 * The findings are matched by `chat/fix/rescan.ts`, as after a single fix.
 *
 * @module
 */

import { createHash } from 'node:crypto';
import { lstat } from 'node:fs/promises';
import path from 'node:path';

import { displayLine } from '../chat/display.js';
import { witnessFiles } from '../chat/fix/prepare.js';
import { incompleteFiles, likeness, matchFindings, type ComparableFinding, type ComparableScan } from '../chat/fix/rescan.js';
import { MAX_KNOWN_FINDINGS, readAllFindings, tierLabel } from '../chat/tools.js';
import { errorCode } from '../errors.js';
import { tierReason } from '../tui/finding-view.js';
import type { BlockingCause, ClaimType, CoverageLedger, CoverageResult, Disposition, FileKind, Finding, FindingScope, Severity, Tier, VulnClass } from '../types.js';
import { missingParts, unfollowedFrameworks, type ReachedLimit } from './document.js';
import type { HandoverEngine } from './last-scan.js';
import { HANDOVER_TIERS, isHandoverFinding, isHeldFinding } from './selection.js';

/** A finding as a comparison keeps it: no code of the project, only digests of its statement and of its checks. */
export interface ComparedFinding extends ComparableFinding {
  readonly blocking_cause?: BlockingCause;
  readonly class: VulnClass;
  readonly severity: Severity;
  readonly claim_type: ClaimType;
  readonly disposition: Disposition;
  readonly scope?: FindingScope;
  /** The files its evidence lies in (repository-relative). */
  readonly files: readonly string[];
  /** The checks the engine saw near its path, as digests. */
  readonly checks: readonly string[];
}

/** The findings of one scan, those in test code included, and what the scan left out. */
export interface ComparedScan extends ComparableScan {
  readonly findings: readonly ComparedFinding[];
  /** The version of the engine that made it; absent when it is not known. */
  readonly version?: string;
  /** The hash of the route policy that was in force; absent when none was. */
  readonly policy?: string;
  /** What failed: stages of the ledger, and what the engine says about it. */
  readonly failed: readonly string[];
  /** The limits at which it left work out. */
  readonly limited: readonly ReachedLimit[];
  /** Web frameworks whose requests it did not follow. */
  readonly unfollowed: readonly string[];
  /** Digests of the names of the files of code it did not analyse in full, at most [`MAX_UNFINISHED_FILES`] of them. */
  readonly unfinished: readonly string[];
}

/** What a comparison reads of the answer of `coverage`, asked for with its file rows. */
export type ScanCoverage = Pick<CoverageResult, 'engine_version' | 'failures' | 'ledger' | 'policy_hash'>;

/** Files of code not analysed in full that are kept of a scan. */
export const MAX_UNFINISHED_FILES = 20_000;

/** One line of a list. */
export interface ComparedRow {
  /** The finding, with the id it had when it was handed over; a new one with the id of the later scan. */
  readonly finding: ComparedFinding;
  /** The id it has in the later scan, when that reports it: ids such as HK-0001 count anew in every scan. */
  readonly idNow?: string;
  /** How sure the engine is of it in the later scan, when that reports it. */
  readonly tierNow?: Tier;
  /** What keeps the engine from being surer of it in the later scan, when that says so. */
  readonly causeNow?: BlockingCause;
  /** What there is to say about it: why HunterKai cannot tell, that it was closed, or that there is a check near it. */
  readonly note?: string;
  /** It is of a rule held for review and an agent may leave it as it is: that it may still be there is no failure. */
  readonly lessSure?: true;
}

/** The four lists. */
export interface Comparison {
  readonly earlierScanId: string;
  readonly laterScanId: string;
  readonly noLongerFound: readonly ComparedRow[];
  readonly stillFound: readonly ComparedRow[];
  readonly fresh: readonly ComparedRow[];
  readonly cannotTell: readonly ComparedRow[];
  /** Files of code the later scan did not analyse in full, and the earlier one did or did not have. */
  readonly unfinished: readonly string[];
  /** Said once for the whole comparison, for example that a list was cut. */
  readonly remarks: readonly string[];
}

/** What the lists are made from. */
export interface ComparisonInput {
  readonly earlier: ComparedScan;
  readonly later: ComparedScan;
  /** The later scan's ledger, with its file rows. */
  readonly ledger: CoverageLedger;
  /** Occurrence ids of the earlier findings asked about, in the order of the lists. */
  readonly asked: readonly string[];
  /** Occurrence ids of those that an agent may leave as they are, as far as their rules are held for review; none when absent. */
  readonly mayStay?: ReadonlySet<string>;
  /** Files of the evidence that do not exist any more. */
  readonly goneFiles?: ReadonlySet<string>;
  /** The findings that are named when the earlier scan does not have them: the ones a hand-over takes by itself when absent. */
  readonly namesNew?: (finding: ComparedFinding) => boolean;
}

function digest(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex').slice(0, 32);
}

/** Reduce a finding to what a comparison keeps. */
export function comparedFinding(finding: Finding): ComparedFinding {
  const statement = (finding.location.snippet ?? '').replace(/\s+/g, '');
  return {
    id: finding.id,
    occurrence_id: finding.occurrence_id,
    rule_id: finding.rule_id,
    cone_signature: finding.cone_signature,
    title: finding.title,
    tier: finding.tier,
    ...(finding.blocking_cause === undefined ? {} : { blocking_cause: finding.blocking_cause }),
    class: finding.class,
    severity: finding.severity,
    claim_type: finding.claim_type,
    disposition: finding.disposition,
    ...(finding.scope === undefined ? {} : { scope: finding.scope }),
    location: {
      path: finding.location.path,
      span: { start_line: finding.location.span.start_line },
      snippet: digest(statement),
    },
    files: [...witnessFiles(finding).keys()],
    // Functions without a name are numbered, and a new one before them changes the number.
    checks: (finding.guards_on_chop ?? []).map((check) => digest(check.replace(/#\d+/g, ''))),
  };
}

/** Read what a comparison needs of a scan, and its ledger. */
export async function readComparedScan(
  engine: Pick<HandoverEngine, 'findings' | 'coverage'>,
  scanId: string,
): Promise<{ scan: ComparedScan; ledger: CoverageLedger }> {
  const known = await readAllFindings(engine, scanId, MAX_KNOWN_FINDINGS, true);
  const coverage = await engine.coverage({ scan_id: scanId, files: true, max_chars: 200 });
  return { scan: comparedScan(scanId, known.findings, known.complete, coverage), ledger: coverage.ledger };
}

/** The files of code a scan did not analyse in full, at most [`MAX_UNFINISHED_FILES`] of them. */
function unfinishedFiles(ledger: CoverageLedger): string[] {
  const code = (kind: FileKind): boolean => typeof kind === 'object' || kind === 'vue' || kind === 'svelte';
  return ledger.files
    .filter((row) => row.status !== 'analysed' && code(row.kind))
    .slice(0, MAX_UNFINISHED_FILES)
    .map((row) => row.path);
}

/** What a comparison needs of a scan whose findings and coverage were read. */
export function comparedScan(
  scanId: string,
  findings: readonly Finding[],
  complete: boolean,
  { engine_version: version, failures = [], ledger, policy_hash: policy }: ScanCoverage,
): ComparedScan {
  const { failed, limited } = missingParts(ledger);
  return {
    scanId,
    findings: findings.map(comparedFinding),
    complete,
    ...(version === undefined ? {} : { version }),
    ...(policy === undefined ? {} : { policy }),
    failed: [...failed, ...failures],
    limited,
    unfollowed: unfollowedFrameworks(ledger),
    unfinished: unfinishedFiles(ledger).map(digest),
  };
}

function place(finding: ComparableFinding): string {
  const line = finding.location.span.start_line;
  return `${displayLine(finding.location.path, 300)}${line > 0 ? `:${line}` : ''}`;
}

/** The first of some names, and how many more there are. */
function named(names: readonly string[]): string {
  const shown = names.slice(0, 3).map((name) => displayLine(name, 300)).join(', ');
  return names.length > 3 ? `${shown} and ${names.length - 3} more` : shown;
}

/** What to say about a finding that was closed and not fixed. */
function closedNote(now: ComparedFinding): string | undefined {
  if (now.disposition === 'human_dismissed') return 'it is marked as dismissed now, which hides it and does not fix it';
  return now.disposition === 'baselined' ? 'the baseline accepts it now, which hides it and does not fix it' : undefined;
}

/** True when there is a check near the path of a finding that was not there before. */
function hasNewCheck(before: ComparedFinding, now: ComparedFinding): boolean {
  const known = [...before.checks];
  return now.checks.some((check) => {
    const at = known.indexOf(check);
    if (at >= 0) known.splice(at, 1);
    return at < 0;
  });
}

/** What to say about a finding that is reported as before and has a check near its path. */
function checkedNote(now: ComparedFinding): string | undefined {
  return now.checks.length === 0
    ? undefined
    : 'there is a check near its path, and HunterKai cannot work out whether it is good enough. A second check of the same kind goes unnoticed, so read the code';
}

/** Why a finding that is still reported can be fixed all the same. */
function perhapsFixed(before: ComparedFinding, now: ComparedFinding): string | undefined {
  const weaker = HANDOVER_TIERS.includes(before.tier) && !HANDOVER_TIERS.includes(now.tier);
  if (hasNewCheck(before, now)) {
    return `HunterKai still reports it${weaker ? ` (as "${tierLabel(now.tier)}")` : ''}, but there is a check near its path now that was not there before. HunterKai cannot work out whether the check is good enough: read it`;
  }
  return weaker ? `HunterKai still reports it and is less sure of it now: it calls it "${tierLabel(now.tier)}" (${tierReason(now)}). Read the change` : undefined;
}

/** `findings` by the keys that `keysOf` gives for each. */
function grouped(findings: readonly ComparedFinding[], keysOf: (finding: ComparedFinding) => readonly string[]): Map<string, ComparedFinding[]> {
  const groups = new Map<string, ComparedFinding[]>();
  for (const finding of findings) {
    for (const key of new Set(keysOf(finding))) {
      const group = groups.get(key);
      if (group === undefined) groups.set(key, [finding]);
      else group.push(finding);
    }
  }
  return groups;
}

/**
 * The new findings by what a changed one may still share with an old one of its rule: the file, the
 * statement, or a file of the evidence, when the dangerous call was moved into a helper. The likeliest
 * ones come first, each once.
 */
function successors(fresh: readonly ComparedFinding[]): (finding: ComparedFinding) => readonly ComparedFinding[] {
  const inFile = (f: ComparableFinding, file: string): string => JSON.stringify([f.rule_id, file]);
  const statement = (f: ComparableFinding): string => likeness({ ...f, location: { ...f.location, path: '' } });
  const byPlace = grouped(fresh, (f) => [inFile(f, f.location.path)]);
  const byStatement = grouped(fresh, (f) => [statement(f)]);
  const byEvidence = grouped(fresh, (f) => f.files.map((file) => inFile(f, file)));
  return (finding) => [
    ...new Set([
      ...(byPlace.get(inFile(finding, finding.location.path)) ?? []),
      ...(byStatement.get(statement(finding)) ?? []),
      ...finding.files.flatMap((file) => byEvidence.get(inFile(finding, file)) ?? []),
    ]),
  ];
}

/** Stages a local rule depends on. It follows no data, and a limit of its own marks the file. */
const LOCAL_STAGES = /^(?:parse|lower|lowering|misuse|test-scope)(?::|$)/;

/** True when the work left out at a limit can be why a finding is missing. Only a route policy asks for every route. */
function concerns(limit: ReachedLimit, finding: ComparedFinding): boolean {
  if (finding.claim_type === 'misuse') return LOCAL_STAGES.test(limit.name);
  return finding.claim_type === 'policy' || !limit.name.startsWith('route-inventory');
}

/**
 * The limits at which the later scan can have lost a finding that the earlier one had. Where a stage
 * stops depends on all the code before that place, so a stage that stopped always counts. A row of a
 * single limit (`<stage>:<limit>`) counts when it is new or grew.
 */
function newLimits(earlier: ComparedScan, later: ComparedScan): ReachedLimit[] {
  const before = new Map(earlier.limited.map((limit) => [limit.name, limit.work]));
  return later.limited.filter(({ name, work }) => !name.includes(':') || work > (before.get(name) ?? -1));
}

/** Compare two scans of a folder. */
export function compareFindings(input: ComparisonInput): Comparison {
  const { earlier, later, ledger } = input;
  const matched = matchFindings(earlier.findings, later.findings);
  const known = new Map(earlier.findings.map((f) => [f.occurrence_id, f]));
  const unread = incompleteFiles(ledger);
  const successor = successors(matched.fresh);
  const goneFiles = input.goneFiles ?? new Set<string>();
  const limits = newLimits(earlier, later);
  const unfollowed = later.unfollowed.filter((name) => !earlier.unfollowed.includes(name));

  /** True when an agent may have left a finding as it is, and HunterKai is not surer of what it reports now. */
  const mayStay = (finding: ComparedFinding, now: ComparedFinding): boolean => input.mayStay?.has(finding.occurrence_id) === true && isHeldFinding(finding) && !HANDOVER_TIERS.includes(now.tier);

  /**
   * Why a finding can be missing from the later scan although it may still be there: a sentence, or the new
   * findings that it may be now. `left`: an agent may leave it, and nothing else is in doubt.
   */
  const doubt = (finding: ComparedFinding): { note: string } | { next: readonly ComparedFinding[]; left: boolean } | undefined => {
    const only = 'so the finding can be missing only for that reason';
    if (later.failed.length > 0) return { note: 'a part of the new scan failed, so findings are missing from it' };
    if (finding.claim_type === 'policy' && later.policy !== earlier.policy) {
      return {
        note:
          later.policy === undefined
            ? 'no accepted route policy was in force in the new scan, and HunterKai reports this only with one'
            : `the route policy is not the one the earlier scan used, ${only}`,
      };
    }
    const reached = limits.filter((limit) => concerns(limit, finding));
    if (reached.length > 0) return { note: `the new scan reached a work limit (${named(reached.map((limit) => limit.name))}), ${only}` };
    const partly = unread(finding.files.filter((file) => !goneFiles.has(file)), finding.class);
    if (partly.length > 0) return { note: `HunterKai could not analyse all of ${named(partly)}, ${only}` };
    const elsewhere =
      finding.claim_type !== 'misuse' && unfollowed.length > 0
        ? `requests now also enter through ${named(unfollowed)}, which HunterKai does not follow, ${only}`
        : later.complete
          ? undefined
          : `HunterKai compares the first ${MAX_KNOWN_FINDINGS.toLocaleString('en-US')} findings of a scan, and this one has more`;
    const next = successor(finding);
    if (next.length > 0) return { next, left: elsewhere === undefined && next.every((now) => mayStay(finding, now)) };
    const missing = finding.files.filter((file) => goneFiles.has(file));
    if (missing.length > 0) {
      return { note: `${named(missing)} ${missing.length === 1 ? 'does' : 'do'} not exist any more. HunterKai does not look into ignored and installed folders, so check that the code was not moved there` };
    }
    return elsewhere === undefined ? undefined : { note: elsewhere };
  };

  const noLongerFound: ComparedRow[] = [];
  const stillFound: ComparedRow[] = [];
  const cannotTell: ComparedRow[] = [];
  /** The findings that may be a new one now, with their place in `cannotTell`. */
  const changed: { at: number; finding: ComparedFinding; next: readonly ComparedFinding[]; left: boolean }[] = [];
  for (const occurrence of input.asked) {
    const finding = known.get(occurrence);
    if (finding === undefined) continue;
    const outcome = matched.outcome(occurrence);
    if (outcome.state === 'reported') {
      const { now } = outcome;
      const closed = closedNote(now);
      const unsure = closed === undefined ? perhapsFixed(finding, now) : undefined;
      const note = closed ?? unsure ?? checkedNote(now);
      // The place and whether it is open are as they are now; the id is the one the person knows it by.
      (unsure === undefined ? stillFound : cannotTell).push({
        finding: { ...finding, location: now.location, disposition: now.disposition },
        idNow: now.id,
        tierNow: now.tier,
        ...(now.blocking_cause === undefined ? {} : { causeNow: now.blocking_cause }),
        ...(note === undefined ? {} : { note }),
        ...(mayStay(finding, now) ? { lessSure: true } : {}),
      });
    } else if (outcome.state === 'unclear') {
      cannotTell.push({
        finding,
        note: `HunterKai found several places with the same code in this file and now finds fewer. Their ids do not say which one is gone; look at ${named(outcome.left.map(place))}`,
        // Gone or still there, neither is a failure.
        ...(outcome.left.every((now) => mayStay(finding, now)) ? { lessSure: true } : {}),
      });
    } else {
      const why = doubt(finding);
      if (why === undefined) noLongerFound.push({ finding });
      else if ('note' in why) cannotTell.push({ finding, note: why.note });
      else changed.push({ at: cannotTell.push({ finding }) - 1, finding, ...why });
    }
  }
  /** The new findings that stand in a note, and those of them that stand in the note of one that an agent may leave. */
  const [taken, leftElsewhere] = [new Set<string>(), new Set<string>()];
  // Each names a new finding of its own as long as there are enough of them. Those with the smallest choice are first.
  for (const { at, finding, next, left } of [...changed].sort((a, b) => a.next.length - b.next.length)) {
    const now = next.find(({ occurrence_id }) => !taken.has(occurrence_id)) ?? next[0];
    if (now === undefined) continue;
    taken.add(now.occurrence_id);
    if (left) leftElsewhere.add(now.occurrence_id);
    const hidden = isHandoverFinding(now) ? '' : `, which HunterKai calls "${tierLabel(now.tier)}"`;
    const note = `a new finding of the same kind is at ${place(now)}${hidden}: it may be the same weakness in code that was changed`;
    cannotTell[at] = left ? { finding, note: `${note}. Leaving it is no failure`, lessSure: true } : { finding, note };
  }
  // What was left out of both scans is no reason to doubt one finding, but it belongs beside the list.
  const shared = later.limited.filter((limit) => !limits.includes(limit) && noLongerFound.some(({ finding }) => concerns(limit, finding)));
  const flows = noLongerFound.some(({ finding }) => finding.claim_type !== 'misuse');
  const fresh = matched.fresh.filter(input.namesNew ?? isHandoverFinding).map((finding) => ({ finding }));
  const freshHeld = input.namesNew === undefined ? matched.fresh.filter((finding) => isHeldFinding(finding) && !leftElsewhere.has(finding.occurrence_id)) : [];
  const unfinishedBefore = new Set(earlier.unfinished);
  const notReadBefore = [...new Set(fresh.flatMap(({ finding }) => finding.files.filter((file) => unfinishedBefore.has(digest(file)))))];
  return {
    earlierScanId: earlier.scanId,
    laterScanId: later.scanId,
    noLongerFound,
    stillFound,
    fresh,
    cannotTell,
    unfinished: unfinishedFiles(ledger).filter((file) => !unfinishedBefore.has(digest(file))),
    remarks: [
      ...(freshHeld.length === 0 ? [] : [`Less sure, and new (with the ids of the new scan): ${idList(freshHeld.map(({ id }) => displayLine(id, 40)), MAX_IDS)}. ${heldWords(freshHeld.length)}`]),
      ...(earlier.complete
        ? []
        : ['HunterKai does not know every finding of the earlier scan, so some that are called new may have been there before.']),
      ...(notReadBefore.length === 0
        ? []
        : [`The earlier scan could not analyse all of ${named(notReadBefore)}, so a finding there that is called new may have been there before.`]),
      ...(shared.length === 0 ? [] : [`Both scans left work out at a limit (${named(shared.map((limit) => limit.name))}), so findings can be missing from both.`]),
      ...(flows && later.unfollowed.length > 0
        ? [`HunterKai does not follow requests that enter through ${named(later.unfollowed)}, so a finding is also missing when its code uses that now.`]
        : []),
    ],
  };
}

/** Those of `names` (repository-relative) that do not exist in the folder any more. */
export async function missingFiles(root: string, names: Iterable<string>): Promise<Set<string>> {
  const missing = new Set<string>();
  for (const name of new Set(names)) {
    try {
      await lstat(path.join(root, name));
    } catch (error) {
      if (errorCode(error) === 'ENOENT' || errorCode(error) === 'ENOTDIR') missing.add(name);
    }
  }
  return missing;
}

/**
 * True when nothing that was asked about is left: every finding is no longer found, in code the later scan
 * could read. One that HunterKai is less sure of may still be reported.
 */
export function nothingLeft(comparison: Comparison): boolean {
  return [...comparison.stillFound, ...comparison.cannotTell].every((row) => row.lessSure === true) && comparison.unfinished.length === 0;
}

/** Findings listed in one of the lists, at most, before the rest is counted. */
const MAX_LISTED = 50;
/** Ids named of findings that are still found and do not count as left, at most. */
const MAX_IDS = 10;

/** How many ids there are, and in brackets the first ones of them. */
function idList(ids: readonly string[], most: number): string {
  const named = ids.slice(0, most);
  const more = ids.length - named.length;
  return `${ids.length}${named.length === 0 ? '' : ` (${named.join(', ')}${more > 0 ? ` and ${more} more` : ''})`}`;
}

/** Why findings of rules held for review stand apart, as a sentence about `count` of them. */
function heldWords(count: number): string {
  return `${count === 1 ? 'Its rule still raises' : 'Their rules still raise'} more false alarms than real findings of this kind on ordinary code.`;
}

/** The id a finding was handed over by, and the one it has now when that is another one. */
function idText({ finding, idNow }: ComparedRow): string {
  return `${displayLine(finding.id, 40)}${idNow === undefined || idNow === finding.id ? '' : ` (now ${displayLine(idNow, 40)})`}`;
}

/** One list: its heading with the count, then two lines for each of the first `listed` findings at most. */
function listLines(heading: string, rows: readonly ComparedRow[], listed: number): string[] {
  const lines = [`${heading}: ${rows.length}`];
  for (const row of rows.slice(0, listed)) {
    const { finding, note } = row;
    lines.push(`  ${idText(row)}  ${finding.severity}  ${displayLine(finding.title, 200)}  ${place(finding)}`);
    if (note !== undefined) lines.push(`    ${note}`);
  }
  if (rows.length > listed) lines.push(`  and ${rows.length - listed} more`);
  return lines;
}

/**
 * The findings that an agent may leave and that are still found, in one line: whoever asks knows them, and
 * leaving them is no failure. The words about their rules are said while those are still held for review.
 */
function lessSureLines(rows: readonly ComparedRow[], listed: number): string[] {
  if (rows.length === 0) return [];
  // One that was only closed is hidden, not fixed.
  const ids = rows.map((row) => `${idText(row)}${row.finding.disposition === 'open' ? '' : ' closed now'}`);
  return [`Less sure, and still found: ${idList(ids, Math.min(listed, MAX_IDS))}. That is no failure.${rows.every((row) => row.causeNow === 'held-rule') ? ` ${heldWords(rows.length)}` : ''}`];
}

/**
 * The four lists as text for a terminal or for an agent. Everything the project wrote is escaped.
 * When they would be longer than `maxChars`, each list names fewer findings; its count stays exact.
 */
export function comparisonLines(comparison: Comparison, maxChars = Number.POSITIVE_INFINITY): string[] {
  const { fresh } = comparison;
  for (let listed = MAX_LISTED; ; listed = Math.floor(listed / 2)) {
    const lines = [
      ...listLines('No longer found', comparison.noLongerFound, listed),
      ...listLines('Still found', comparison.stillFound.filter((row) => row.lessSure !== true), listed),
      ...lessSureLines(comparison.stillFound.filter((row) => row.lessSure === true), listed),
      ...listLines(fresh.length === 0 ? 'New' : 'New (with the ids of the new scan)', fresh, listed),
      ...listLines('Cannot tell', comparison.cannotTell, listed),
      ...(comparison.unfinished.length === 0
        ? []
        : [`The new scan could not analyse all of ${named(comparison.unfinished)}, so findings can be missing there. Look for code that HunterKai's parser could not read.`]),
      ...comparison.remarks,
      ...(comparison.noLongerFound.length === 0
        ? []
        : ['"No longer found" means that HunterKai does not report it any more. It does not prove that the weakness is gone: read the change.']),
    ];
    if (listed === 0 || lines.reduce((sum, line) => sum + line.length + 1, 0) <= maxChars) return lines;
  }
}
