/**
 * Findings in plain words, for somebody who uses such a tool for the first time.
 *
 * The reports name a finding's tier ("candidate, not yet judged"). The screens of the app say the
 * same with a short word and a sentence, and never claim more than the tier does: a possible weakness
 * is called possible, and what keeps HunterKai from saying more is said. The engine's own terms stay
 * in `hunterkai explain`, in the reports and behind the engine details of a finding.
 *
 * @module
 */

import { severityCounts } from '../handover/document.js';
import { HANDOVER_TIERS, MAX_HANDOVER_FINDINGS, isHandoverFinding, isHeldFinding } from '../handover/selection.js';
import { BLOCKING_CAUSES, type BlockingCause, type Finding, type Tier } from '../types.js';
import { closedCounts, isOpen, mostSevere, tierReason } from './finding-view.js';
import { displayLine } from './sanitize.js';

/** How sure HunterKai is of a finding. */
export interface Certainty {
  /** The word a list shows. */
  readonly word: string;
  /** What the word means for this finding, as a sentence without a capital and a full stop. */
  readonly meaning: string;
}

/** The words for each tier. A plausible finding says its own reason. */
const CERTAINTY: Readonly<Record<Tier, Certainty>> = {
  confirmed: { word: 'withheld', meaning: 'this version does not show such a finding' },
  validated: { word: 'model agrees', meaning: 'a model judged the path, and its claims agree with what HunterKai sees' },
  'validated-policy': { word: 'breaks policy', meaning: 'a route breaks a policy that a person accepted' },
  'misuse-present': { word: 'risky line', meaning: 'the line is there; whether it does harm depends on where and how the code runs' },
  candidate: { word: 'possible', meaning: 'outside data reaches a dangerous call; HunterKai has not judged it' },
  'agent-observed': { word: 'agent agrees', meaning: 'a coding agent judged the path, and HunterKai checked its claims' },
  plausible: { word: 'less sure', meaning: 'something keeps HunterKai from being surer' },
  assist: { word: 'hint', meaning: 'a place worth a look, not a claim that something is wrong' },
  unresolved: { word: 'undecided', meaning: 'judging it could not be finished' },
  suppressed: { word: 'ruled out', meaning: 'what HunterKai knows about the code rules it out' },
};

/** Reasons that need other words here than in a report (`tierReason` has the rest). */
const PLAIN_REASONS: Readonly<Partial<Record<BlockingCause, string>>> = {
  'undecided-condition': 'the call is dangerous only under a condition that HunterKai could not decide',
  'unknown-callee': 'the data passes through a call that HunterKai could not follow',
  'weak-edge': 'the data passes through a call that could reach many functions',
  'held-class': 'how often this kind is a false alarm has not been measured yet',
  'policy-pilot': 'it breaks a policy, and these checks are still being tried out',
  'modelled-store': 'the data goes into a database and comes back later, and HunterKai did not prove that it is the same data',
  'unaccepted-atom': 'it relies on a rule about a library that you have not accepted',
  'judge-unconfirmed': 'a model judged it and did not confirm it',
  'judge-objection': "a model pointed to a check on the path, and HunterKai's own facts agree that it stops the data",
};

/** Why HunterKai is not surer of a finding, in plain words. */
export function reasonInWords(finding: Pick<Finding, 'tier' | 'blocking_cause'>): string {
  const cause = finding.blocking_cause;
  if (cause === undefined) return CERTAINTY[finding.tier].meaning;
  const plain = Object.hasOwn(PLAIN_REASONS, cause) ? PLAIN_REASONS[cause] : undefined;
  if (plain !== undefined) return plain;
  return BLOCKING_CAUSES.includes(cause) ? tierReason(finding) : `for a reason that this version cannot explain (${displayLine(cause, 64)})`;
}

/** How sure HunterKai is of a finding, in plain words. */
export function certaintyOf(finding: Pick<Finding, 'tier' | 'blocking_cause'>): Certainty {
  const certainty = CERTAINTY[finding.tier];
  if (finding.blocking_cause === undefined) return certainty;
  if (finding.tier === 'candidate') {
    return { word: certainty.word, meaning: `outside data reaches a dangerous call; ${reasonInWords(finding)}` };
  }
  return { word: certainty.word, meaning: reasonInWords(finding) };
}

/** True for a finding the list puts first: open, and of a kind that a report lists by default. */
export function isListedFirst(finding: Finding): boolean {
  return isOpen(finding) && HANDOVER_TIERS.includes(finding.tier);
}

/** What decides whether an agent can get a finding. */
type Givable = Pick<Finding, 'disposition' | 'scope' | 'tier'>;

/** What decides in which part of a hand-over it stands. */
type Offered = Givable & Pick<Finding, 'blocking_cause'>;

/** True for a finding an agent can get when a person asks for it: an open one, not in test code. */
export function canHandOver(finding: Givable): boolean {
  return isOpen(finding) && finding.scope !== 'test';
}

/**
 * What a person gives away from a list without naming a finding: the ones to read first. When there are
 * none, the list shows findings that HunterKai is less sure of, and the person means those: the ones it could
 * not decide, or else those of rules held for review. Behind others, these only go along, in a part of their own.
 */
export function toHandOver<F extends Offered>(findings: readonly F[]): F[] {
  const open = findings.filter(canHandOver);
  const first = open.filter(isHandoverFinding);
  if (first.length > 0) return first;
  const undecided = open.filter((finding) => !isHeldFinding(finding));
  return undecided.length > 0 ? undecided : open;
}

/** What giving `given` findings of a list of `shown` to an agent is called beside its key. */
export function givingWords(given: number, shown: number): string {
  const what = given === shown && given <= MAX_HANDOVER_FINDINGS ? (given === 1 ? 'it' : 'them') : given === 1 ? 'the first one' : `the first ${Math.min(given, MAX_HANDOVER_FINDINGS)}`;
  return `give ${what} to your coding agent`;
}

/**
 * What giving away a list of `shown` findings, without naming one, is called beside its key: see
 * [`toHandOver`]. `undefined` when there is nothing to give.
 */
export function offerWords(findings: readonly Offered[], shown = findings.length): string | undefined {
  const given = toHandOver(findings);
  if (given.length === 0) return undefined;
  const onlyHeld = given.every(isHeldFinding);
  // The file takes as many of these as there is room for, so nobody knows their number before.
  if (onlyHeld && given.length > 1) return 'give findings to your coding agent';
  // In the list, those of held rules stand among the others that HunterKai is less sure of.
  if (!onlyHeld && !given.some(isHandoverFinding) && findings.some(isHeldFinding)) return `give ${Math.min(given.length, MAX_HANDOVER_FINDINGS)} of them to your coding agent`;
  return givingWords(given.length, shown);
}

/** Findings of a list that belong together. */
export interface FindingSection {
  /** What stands above them; nothing above the first ones. */
  readonly title?: string;
  readonly findings: readonly Finding[];
}

/**
 * The findings of a scan in the order to read them: the open ones of the kinds a report lists by
 * default, then the ones HunterKai is less sure of, then the closed ones. The most severe come first
 * in each part, in the engine's order within one severity. No finding is left out.
 */
export function findingSections(findings: readonly Finding[]): FindingSection[] {
  const first = findings.filter(isListedFirst);
  const weaker = findings.filter((f) => isOpen(f) && !isListedFirst(f));
  const closed = findings.filter((f) => !isOpen(f));
  const sections: FindingSection[] = [
    { findings: first },
    { title: `Less sure (${weaker.length})${first.length === 0 ? '' : ': read the others first'}`, findings: weaker },
    { title: `Closed (${closed.length}): ${closedCounts(closed)}`, findings: closed },
  ];
  return sections
    .filter((section) => section.findings.length > 0)
    .map((section) => ({ ...section, findings: mostSevere(section.findings, section.findings.length) }));
}

/** `1 finding`, `2 findings`. */
export function countOf(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** From this many findings on, the summary says how many kinds they are of. */
const MANY_FINDINGS = 20;

/** How many findings a list of at least one has and how many to read first, and after a colon how bad those are or why there are none. */
function summaryParts(findings: readonly Finding[], total: number, folder: string | undefined): { head: string; rest: string } {
  const first = findings.filter(isListedFirst);
  // Everything after it is counted in the list, so a list without all of them is named before it.
  const cut = total > findings.length;
  const all = `${countOf(Math.max(total, findings.length), 'finding')}${folder === undefined ? '' : ` in ${folder}`}${cut ? `; the list has the first ${findings.length}` : ''}`;
  if (first.length === 0) {
    const weaker = findings.filter(isOpen).length;
    const closed = findings.length - weaker;
    const are = closed === 1 ? 'is' : 'are';
    const why =
      weaker === 0
        ? `${closed === 1 ? 'it' : 'they'} ${are} closed`
        : `HunterKai is less sure of ${closed > 0 ? `${weaker}, and ${closed} ${are} closed` : weaker === 1 ? 'it' : 'them'}`;
    return { head: `${all}, none to read first`, rest: why };
  }
  const kinds = new Set(first.map((f) => f.rule_id)).size;
  const which = first.length === findings.length ? '' : `, ${first.length}${cut ? ' of them' : ''} to read first`;
  return { head: `${all}${which}${first.length >= MANY_FINDINGS ? `, of ${countOf(kinds, 'kind')}` : ''}`, rest: severityCounts(first) };
}

/**
 * What a list of at least one finding says at its top: how many there are, how many to read first, and
 * how bad those are. `total` is the number the scan has, which can be more than the list holds.
 */
export function listSummary(findings: readonly Finding[], total: number): string {
  const { head, rest } = summaryParts(findings, total, undefined);
  return `${head}: ${rest}.`;
}

/** The same as a heading, where a bar for each severity says how bad the findings are. `folder` is what was scanned, escaped. */
export function listHeading(findings: readonly Finding[], total: number, folder: string | undefined): string {
  return summaryParts(findings, total, folder).head;
}

/** How the sentence about findings whose rule is held for review begins, the engine's and the one of the app. */
export const HELD_FOR_REVIEW = 'Held for review: ';

/**
 * What the engine says at the end of a scan about findings whose rule is held for review, from the
 * findings themselves: nothing when there are none. `more`: the scan has findings that are not among them.
 */
export function heldForReview(findings: readonly Finding[], more: boolean): string[] {
  const held = findings.filter((finding) => finding.blocking_cause === 'held-rule');
  if (held.length === 0) return [];
  const rules = new Set(held.map((finding) => finding.rule_id)).size === 1 ? 'a rule that still raises' : 'rules that still raise';
  return [`${HELD_FOR_REVIEW}${more ? 'at least ' : ''}${countOf(held.length, 'finding')} of ${rules} more false alarms than real findings of this kind on ordinary code.`];
}

/** What the findings of a list are, honestly: said once, below the counts. */
export function listCaveat(findings: readonly Finding[]): string {
  const judged = findings.some((f) => f.tier === 'validated' || f.tier === 'validated-policy' || f.tier === 'agent-observed' || f.blocking_cause === 'judge-unconfirmed');
  if (judged) return 'A finding is a place to check, not a proven weakness.';
  // What a person or their agent has looked at meanwhile, HunterKai cannot know.
  return findings.length === 1 ? 'HunterKai has not judged it, and it can be a false alarm.' : 'HunterKai has not judged them, and some can be false alarms.';
}
