/**
 * How the app shows findings: tier sections, one-line summaries and the detail view with the
 * evidence chain, the tier reason and the fix note.
 *
 * The wording follows the engine's own reports. Engine-only flows are "candidate, not yet judged"
 * (and a candidate a model judged and the engine did not raise is "candidate, judged, not raised"),
 * the Confirmed tier never renders, and the precision of a finding always reads "unmeasured" in
 * this version. Every repository string (path, symbol, snippet) is escaped here.
 *
 * @module
 */

import {
  SEVERITIES,
  UNMEASURED,
  findingTierLabel,
  type BlockingCause,
  type Disposition,
  type Finding,
  type Location,
  type Severity,
  type Tier,
} from '../types.js';
import type { AppFeatures } from '../features.js';
import type { TextLine, TextTone } from './detail-rows.js';
import { displayBlock, displayLine } from './sanitize.js';

/** What each first blocking cause means (`hunterkai_core::BlockingCause::label`). */
const BLOCKING_CAUSE_LABELS: Readonly<Record<BlockingCause, string>> = {
  'heuristic-source': 'where the data comes from was guessed from a name',
  'heuristic-sink': 'the dangerous call was guessed from its name',
  'undecided-condition': 'it applies only under a condition HunterKai could not decide',
  'unaccepted-atom': 'relies on a library rule you have not accepted',
  'unknown-callee': 'passes through a call HunterKai could not resolve',
  'weak-edge': 'passes through a call that could reach many functions',
  'incomplete-region': 'part of the path was not fully analysed',
  'held-class': 'precision for this class is not measured yet',
  capped: 'a work limit was reached',
  budget: 'budget ran out before it was judged',
  'not-judged': 'no model judged it: the call failed or was cancelled, or no usable answer came back',
  'shared-state': 'passes through state kept across requests (a module-level name or object)',
  'policy-pilot': 'a policy violation; route checks are read from the code\'s shape and can be wrong',
  'modelled-store': 'passes through a database write and a later read: the store is modelled, not proved',
  'unreviewed-atom': 'relies on a drafted library rule that no person has reviewed',
  'proposed-atom': 'relies on a proposed library rule that is not accepted',
  'preview-language': 'the language is analysed as a preview only',
  'judge-unconfirmed':
    'a model judged it and it was not raised: a decline, a load-bearing claim that did not verify, or a check on the path that may be a guard',
  'judge-objection':
    'a model objected, and the engine certified from its own facts and models that a check or sanitizer on the evidence path stops the flow',
  'configured-setting': 'applies only when a setting of the application switches it on',
  'assumed-safe-use': 'the code suggests a harmless use that HunterKai could not confirm',
  'held-rule': 'this rule still raises more false alarms than real findings of this kind on ordinary code',
};

/** What a tier means when no blocking cause applies. */
const TIER_MEANINGS: Readonly<Record<Tier, string>> = {
  confirmed: 'withheld',
  validated: 'a model\'s claims are consistent with the engine\'s evidence',
  'validated-policy': 'a route violates a policy you accepted',
  'misuse-present': 'a local engine rule matched; this is not a claim of exploitability',
  candidate: 'an engine-only flow that no model has judged',
  'agent-observed': 'your agent host judged a slice and the engine re-derived it',
  plausible: 'a witness exists but something blocks a stronger tier',
  assist: 'a review pointer, not a vulnerability claim',
  unresolved: 'a judgement could not be completed',
  suppressed: 'suppressed with an engine certificate',
};

/**
 * The label of a tier, or of one finding when its first blocking cause is given: a candidate a
 * model judged without confirming it is never "not yet judged". The Confirmed tier never renders
 * in this version.
 */
export function tierLabel(tier: Tier, cause?: BlockingCause): string {
  return tier === 'confirmed' ? 'withheld' : findingTierLabel(tier, cause);
}

/**
 * Why a finding sits in its tier: its first blocking cause, or what the tier means. A cause that
 * only a newer engine knows is shown by its name.
 */
export function tierReason(finding: Pick<Finding, 'tier' | 'blocking_cause'>): string {
  const cause = finding.blocking_cause;
  if (cause === undefined) return TIER_MEANINGS[finding.tier];
  return Object.hasOwn(BLOCKING_CAUSE_LABELS, cause)
    ? BLOCKING_CAUSE_LABELS[cause]
    : `${TIER_MEANINGS[finding.tier]}: ${displayLine(cause, 64)}`;
}

/** `path:line` of a location, escaped. */
export function placeOf(location: { readonly path: string; readonly span: Pick<Location['span'], 'start_line'> }): string {
  const file = displayLine(location.path, 300);
  return location.span.start_line > 0 ? `${file}:${location.span.start_line}` : file;
}

/** True when a finding is about a secret: its snippets are never shown, only the masked value. */
export function isSecretFinding(finding: Finding): boolean {
  return finding.secret !== undefined || finding.class === 'hardcoded-secret';
}

/** What a list calls a finding that is not open. */
const CLOSED_LABELS: Readonly<Record<Exclude<Disposition, 'open'>, string>> = {
  human_dismissed: 'dismissed',
  baselined: 'baselined',
  refuted_with_engine_certificate: 'refuted',
};

/** True when nobody dismissed the finding, no baseline accepts it and the engine did not refute it. */
export function isOpen(finding: Pick<Finding, 'disposition'>): boolean {
  return finding.disposition === 'open';
}

/** The findings that are not open, counted by why: "3 dismissed, 1 baselined". Empty when all are open. */
export function closedCounts(findings: readonly Finding[]): string {
  return Object.entries(CLOSED_LABELS)
    .map(([disposition, label]) => ({ label, n: findings.filter((f) => f.disposition === disposition).length }))
    .filter(({ n }) => n > 0)
    .map(({ label, n }) => `${n} ${label}`)
    .join(', ');
}

/** What a list says about a finding, escaped. */
export interface FindingSummary {
  id: string;
  severity: Severity;
  /** The title, after a mark such as "[dismissed]" when the finding is not open. */
  title: string;
  place: string;
}

/** What a list says about a finding: id, severity, title and place, escaped. */
export function findingSummary(finding: Finding): FindingSummary {
  const mark = finding.disposition === 'open' ? '' : `[${CLOSED_LABELS[finding.disposition]}] `;
  return {
    id: displayLine(finding.id, 40),
    severity: finding.severity,
    title: `${mark}${displayLine(finding.title, 200)}`,
    place: placeOf(finding.location),
  };
}

/** The first `count` findings by severity, in the engine's order within one severity. */
export function mostSevere<F extends Pick<Finding, 'severity'>>(findings: readonly F[], count: number): F[] {
  const rank = (f: F): number => SEVERITIES.indexOf(f.severity);
  return [...findings].sort((a, b) => rank(a) - rank(b)).slice(0, count);
}

/** How many findings have a severity. */
export interface SeverityCount {
  readonly severity: Severity;
  readonly count: number;
}

/** The severities that `findings` have, the worst first, and how many there are of each. */
export function severitiesOf(findings: ReadonlyArray<Pick<Finding, 'severity'>>): SeverityCount[] {
  return SEVERITIES.map((severity) => ({ severity, count: findings.filter((finding) => finding.severity === severity).length })).filter(({ count }) => count > 0);
}

/** The value of a secret as HunterKai may show it: its first characters, its length and a hash. */
export function maskedSecret(finding: Finding): string | undefined {
  const secret = finding.secret;
  if (!secret) return undefined;
  const prefix = [...displayLine(secret.prefix, 16)].slice(0, 4).join('');
  const hash = secret.hash.replace(/[^0-9a-fA-F]/g, '').slice(0, 8);
  return `${prefix}…(${secret.length} chars, #${hash})`;
}

function snippetLines(finding: Finding, location: Location, indent: string): TextLine[] {
  if (isSecretFinding(finding) || location.snippet === undefined || location.snippet.length === 0) return [];
  return displayBlock(location.snippet, 2000, 12)
    .split('\n')
    .map((line) => ({ tone: 'code' as const, text: `${indent}│ ${line}` }));
}

/** Most witness steps listed in the detail view. */
const MAX_WITNESS_STEPS = 200;

/**
 * The detail view of one finding: what it is, where, the evidence chain (source first), the tier
 * and its reason, the fix note, and precision "unmeasured".
 */
export function findingDetail(finding: Finding, features: AppFeatures): TextLine[] {
  const lines: TextLine[] = [];
  const push = (tone: TextTone, text: string): void => {
    lines.push({ tone, text });
  };
  push('title', `${displayLine(finding.id, 40)}  ${displayLine(finding.title, 300)}`);
  push('text', displayLine(finding.message, 2000));
  push('label', `tier: ${tierLabel(finding.tier, finding.blocking_cause)} (${tierReason(finding)})`);
  const cwe = finding.cwe.length > 0 ? ` · ${finding.cwe.map((n) => `CWE-${n}`).join(', ')}` : '';
  push('label', `severity: ${finding.severity} · class: ${finding.class}${cwe}`);
  push('label', `rule: ${displayLine(finding.rule_id, 120)} · claim: ${finding.claim_type} · disposition: ${finding.disposition.replace(/_/g, ' ')}`);

  push('heading', 'Location');
  const symbol = finding.location.symbol ? `  in ${displayLine(finding.location.symbol, 200)}` : '';
  push('text', `  ${placeOf(finding.location)}${symbol}`);
  lines.push(...snippetLines(finding, finding.location, '  '));
  const secret = maskedSecret(finding);
  if (secret !== undefined) push('text', `  masked value: ${secret}`);
  else if (isSecretFinding(finding)) push('muted', '  [snippet withheld: it holds a secret]');

  if (finding.source) {
    push('heading', 'Source');
    const sourceSymbol = finding.source.symbol ? `  in ${displayLine(finding.source.symbol, 200)}` : '';
    push('text', `  ${placeOf(finding.source)}${sourceSymbol}`);
  }

  const witness = finding.witness ?? [];
  if (witness.length > 0) {
    push('heading', `Evidence chain (${witness.length} step${witness.length === 1 ? '' : 's'}, source first)`);
    witness.slice(0, MAX_WITNESS_STEPS).forEach((step, index) => {
      push('text', `  ${index + 1}. ${step.kind}  ${placeOf(step.location)}  [${step.edge} edge]`);
      push('muted', `     ${displayLine(step.note, 600)}`);
      lines.push(...snippetLines(finding, step.location, '     '));
    });
    if (witness.length > MAX_WITNESS_STEPS) push('muted', `  … ${witness.length - MAX_WITNESS_STEPS} more steps not shown`);
    if (finding.edge_tier) push('muted', `  weakest call edge: ${finding.edge_tier}`);
    if (finding.alt_witnesses > 0) push('muted', `  alternative witnesses found: ${finding.alt_witnesses}`);
    if (!finding.region_complete) push('warning', '  part of this chain lies in a region that was not fully analysed');
  } else if (finding.claim_type === 'flow') {
    push('muted', 'No evidence chain was recorded for this finding.');
  }

  const guards = finding.guards_on_chop ?? [];
  const sanitizers = finding.sanitizers_on_chop ?? [];
  if (guards.length > 0 || sanitizers.length > 0) {
    push('heading', 'Checks seen on the path');
    for (const guard of guards.slice(0, 50)) push('text', `  guard: ${displayLine(guard, 200)}`);
    for (const sanitizer of sanitizers.slice(0, 50)) push('text', `  sanitizer: ${displayLine(sanitizer, 200)}`);
  }

  if (finding.atoms.length > 0) {
    push('heading', 'Rests on');
    for (const atom of finding.atoms.slice(0, 50)) {
      push('text', `  ${atom.role}: ${displayLine(atom.id, 200)} (${atom.origin})`);
    }
  }

  push('heading', 'Fix note');
  const note = displayLine(finding.fix_note, 120);
  push('text', `  ${note}: HunterKai's guidance is rules/fix-notes/${note}.md in the HunterKai repository`);
  if (features.fix) push('muted', `  /fix ${displayLine(finding.id, 40)} asks your model for a change that follows it.`);
  push('muted', `precision: ${UNMEASURED}`);
  return lines;
}
