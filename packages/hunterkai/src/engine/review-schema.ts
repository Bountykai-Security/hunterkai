/**
 * Params, results and their validators for the engine's review-record and verify-bundle methods
 * (docs/rpc.md sections 3.15 to 3.21): `dismiss`, `remove_dismissal`, `list_dismissals`,
 * `write_baseline`, `read_baseline`, `bundle` and `verify`.
 *
 * As in `schema.ts`, objects strip unknown fields (the engine may add fields). Repository text
 * in the results (`path`, `reason`, `author`, `subject`, ...) is raw: escape it before display.
 *
 * @module
 */

import { z } from 'zod';

import { FINDING_SCOPES, TIERS, VULN_CLASSES, DISPOSITIONS } from '../types.js';
import { ScanIdSchema } from './schema.js';

const Count = z.number().int().nonnegative();

/** How a person confirmed a review record. */
export const CONFIRMATIONS = ['terminal', 'ci-yes'] as const;
/** `terminal` (answered yes on a terminal) or `ci-yes` (`--yes` on a run without a terminal). */
export type Confirmation = (typeof CONFIRMATIONS)[number];

/** Where a review record stands against a scan. */
export const RECORD_STATES = ['active', 'lapsed', 'no-finding', 'not-checked', 'invalid', 'capped'] as const;
/** A record state. */
export type RecordState = (typeof RECORD_STATES)[number];

const FindingBriefSchema = z.object({
  id: z.string(),
  title: z.string(),
  tier: z.enum(TIERS),
  class: z.enum(VULN_CLASSES),
  path: z.string(),
  line: Count,
  cone_signature: z.string(),
  disposition: z.enum(DISPOSITIONS),
  scope: z.enum(FINDING_SCOPES).optional(),
});
/** A finding as review results show it. */
export type FindingBrief = z.infer<typeof FindingBriefSchema>;

const JournalSchema = z.object({ recorded: z.boolean(), reason: z.string().optional() });

const StateCountsSchema = z.object({
  active: Count,
  lapsed: Count,
  no_finding: Count,
  not_checked: Count,
  invalid: Count,
  capped: Count,
});
/** Counts of a listing by record state. */
export type StateCounts = z.infer<typeof StateCountsSchema>;

/** `dismiss` params. */
export interface DismissParams {
  root: string;
  id: string;
  scan_id?: string;
  reason: string;
  author: string;
  confirmation: Confirmation;
}

export const DismissResultSchema = z.object({
  scan_id: ScanIdSchema,
  occurrence_id: z.string(),
  path: z.string(),
  replaced: z.boolean(),
  cone_signature: z.string(),
  author: z.string(),
  time: z.string(),
  engine_version: z.string(),
  confirmation: z.enum(CONFIRMATIONS),
  finding: FindingBriefSchema,
  scan_trusted: z.boolean(),
  journal: JournalSchema,
});
/** `dismiss` result. */
export type DismissResult = z.infer<typeof DismissResultSchema>;

/** `remove_dismissal` params. */
export interface RemoveDismissalParams {
  root: string;
  id: string;
  scan_id?: string;
  author: string;
}

export const RemoveDismissalResultSchema = z.object({
  occurrence_id: z.string(),
  path: z.string(),
  removed: z.boolean(),
  journal: JournalSchema.optional(),
});
/** `remove_dismissal` result. */
export type RemoveDismissalResult = z.infer<typeof RemoveDismissalResultSchema>;

/** `list_dismissals` and `read_baseline` params. */
export interface ListRecordsParams {
  root: string;
  scan_id?: string;
  offset?: number;
  limit?: number;
}

const DismissalEntrySchema = z.object({
  path: z.string(),
  state: z.enum(RECORD_STATES),
  occurrence_id: z.string().optional(),
  reason: z.string().optional(),
  author: z.string().optional(),
  time: z.string().optional(),
  cone_signature: z.string().optional(),
  engine_version: z.string().optional(),
  confirmation: z.string().optional(),
  /** The scope of the finding when it was dismissed; absent for production. */
  scope: z.enum(FINDING_SCOPES).optional(),
  finding: FindingBriefSchema.optional(),
});
/** One dismissal file in a listing. */
export type DismissalEntry = z.infer<typeof DismissalEntrySchema>;

export const DismissalListSchema = z.object({
  scan_id: ScanIdSchema.optional(),
  scan_trusted: z.boolean(),
  /** What failed in that scan, as `ScanSummary.failures`: a finding can be missing from it and still be in the code. */
  failures: z.array(z.string()).optional(),
  total: Count,
  offset: Count,
  counts: StateCountsSchema,
  dismissals: z.array(DismissalEntrySchema),
});
/** `list_dismissals` result. */
export type DismissalList = z.infer<typeof DismissalListSchema>;

/** `write_baseline` params. */
export interface WriteBaselineParams {
  root: string;
  scan_id?: string;
  author: string;
  confirmation: Confirmation;
}

export const BaselineResultSchema = z.object({
  scan_id: ScanIdSchema,
  path: z.string(),
  entries: Count,
  added: Count,
  kept: Count,
  dropped: Count,
  /** Findings left out because a person dismissed them. */
  dismissed: Count,
  /** Findings left out because the engine refuted them with a certificate. */
  refuted: Count,
  test_scope: Count,
  scan_trusted: z.boolean(),
  confirmation: z.enum(CONFIRMATIONS),
});
/** `write_baseline` result. */
export type BaselineResult = z.infer<typeof BaselineResultSchema>;

const BaselineEntrySchema = z.object({
  occurrence_id: z.string(),
  rule_id: z.string(),
  cone_signature: z.string(),
  added_at: z.string(),
  added_by: z.string(),
  /** The scope of the finding when it was accepted; absent for production. */
  scope: z.enum(FINDING_SCOPES).optional(),
  state: z.enum(RECORD_STATES),
  finding: FindingBriefSchema.optional(),
});
/** One baseline entry in a listing. */
export type BaselineEntry = z.infer<typeof BaselineEntrySchema>;

export const BaselineListSchema = z.object({
  path: z.string(),
  file: z.enum(['absent', 'valid', 'invalid']),
  scan_id: ScanIdSchema.optional(),
  scan_trusted: z.boolean(),
  /** What failed in that scan, as in `DismissalList`. */
  failures: z.array(z.string()).optional(),
  total: Count,
  offset: Count,
  counts: StateCountsSchema,
  entries: z.array(BaselineEntrySchema),
});
/** `read_baseline` result. */
export type BaselineList = z.infer<typeof BaselineListSchema>;

/** `bundle` params. */
export interface BundleParams {
  scan_id: string;
  /** Absolute path; the engine writes the bundle there. */
  output?: string;
}

export const BundleResultSchema = z.object({
  scan_id: ScanIdSchema,
  path: z.string().optional(),
  bytes: Count,
  digest: z.string(),
  bundle: z.unknown().optional(),
});
/** `bundle` result. */
export type BundleResult = z.infer<typeof BundleResultSchema>;

/**
 * `verify` params: exactly one of `bundle` and `scan_id`. `trusted` is the caller's own decision
 * about the checkout (default `false`): a trusted scan's bundle re-derives trusted only with it.
 * `git` is the Git program the re-derivation may run to list the universe as the scan did
 * (`EngineClient.verify` adds the one on the CLI's search path when it is left out).
 */
export type VerifyParams = {
  root: string;
  policy_file?: string;
  trusted?: boolean;
  max_chars?: number;
  git?: string;
} & (
  | { bundle: string }
  | { scan_id: string }
);

/** What a verify difference is about. */
export const DIFFERENCE_KINDS = [
  'bundle',
  'engine',
  'pipeline',
  'tree',
  'file',
  'missing-finding',
  'new-finding',
  'changed-finding',
  'claim-evidence',
  'claim-atom',
  'claim-tier',
  'config',
] as const;

const DifferenceSchema = z.object({
  kind: z.enum(DIFFERENCE_KINDS),
  subject: z.string(),
  field: z.string().optional(),
  expected: z.string().optional(),
  found: z.string().optional(),
  detail: z.string(),
});
/** One difference between a bundle and its re-derivation. */
export type Difference = z.infer<typeof DifferenceSchema>;

export const VerifyResultSchema = z.object({
  ok: z.boolean(),
  scan_id: ScanIdSchema,
  rescan_id: ScanIdSchema,
  differences_total: Count,
  differences: z.array(DifferenceSchema),
  checked: z.object({ candidates: Count, claims: Count, atoms: Count, files: Count }),
  /** What failed in the re-derivation, as `ScanSummary.failures`: `ok` is false then, even with no difference. */
  failures: z.array(z.string()).optional(),
  text: z.string(),
  truncated: z.boolean(),
});
/** `verify` result. */
export type VerifyResult = z.infer<typeof VerifyResultSchema>;
