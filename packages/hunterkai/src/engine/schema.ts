/**
 * Runtime validators for what the engine sends, mirroring `src/types.ts`.
 *
 * The engine is a verified binary, but the CLI still validates every result: a version skew or an
 * engine bug must surface as a clear error, never as a crash deep inside the CLI. Objects strip
 * unknown fields (the contract lets the engine add fields). The compile-time checks at the end
 * fail the build when a schema and its TypeScript type drift apart.
 *
 * @module
 */

import { z } from 'zod';

import {
  FINDING_SCOPES,
  ATOM_ORIGINS,
  ATOM_ROLES,
  ATTEMPT_OUTCOMES,
  BASE_RESULTS_STATES,
  CALL_VIAS,
  CHECK_BASES,
  CHECK_POSITIONS,
  CLAIM_ATOM_KINDS,
  CLAIM_TYPES,
  DECLINE_REASONS,
  DERIVATIONS,
  DIFF_SOURCES,
  DIFF_STATES,
  DISPOSITIONS,
  EDGE_TIERS,
  FILE_KIND_NAMES,
  LANG_FAMILIES,
  LANGS,
  LANGUAGE_BANDS,
  MODES,
  OBJECTION_STATES,
  OWNERSHIPS,
  PARTIAL_REASONS,
  PATH_CONDITIONS,
  POINTER_KINDS,
  POLICY_STATES,
  PROGRESS_PHASES,
  REPORT_FORMATS,
  ROUTE_CHECK_KINDS,
  ROUTE_CHECK_VIAS,
  SEVERITIES,
  SINK_POSITIONS,
  SKIP_RULES,
  SLICE_NODE_ROLES,
  STEP_KINDS,
  TIERS,
  UNIVERSE_KINDS,
  VULN_CLASSES,
  type AtomCheck,
  type BlockingCause,
  type CallersResult,
  type ClaimAtom,
  type CoverageLedger,
  type CoverageResult,
  type DiffSummary,
  type ExpandResult,
  type ExplainResult,
  type FileRow,
  type Finding,
  type FindingsResult,
  type GuardsResult,
  type InitializeResult,
  type InventoryResult,
  type ListValidatedResult,
  type Location,
  type PolicyCheckResult,
  type PolicyDraftResult,
  type PolicySummary,
  type ProgressParams,
  type ReportResult,
  type ScanResult,
  type ScanSummary,
  type SliceResult,
  type SubmitClaimsResult,
} from '../types.js';

/** A non-negative integer count, size or offset. */
const Count = z.number().int().nonnegative();

/** Pattern of a scan id (docs/rpc.md section 2). */
export const SCAN_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

/** An opaque scan id. */
export const ScanIdSchema = z.string().regex(SCAN_ID_PATTERN, 'not a valid scan id');

/**
 * A finding reference: a display id (`HK-` and 4 to 9 digits, as the engine requires) or an
 * occurrence id (`hk1-` and 24 hex characters).
 */
export const FINDING_REF_PATTERN = /^(?:HK-\d{4,9}|hk1-[0-9a-f]{24})$/;

export const TierSchema = z.enum(TIERS);
export const VulnClassSchema = z.enum(VULN_CLASSES);
export const DispositionSchema = z.enum(DISPOSITIONS);
const LangFamilySchema = z.enum(LANG_FAMILIES);
const SkipRuleSchema = z.enum(SKIP_RULES);

const SpanSchema = z.object({
  start_byte: Count,
  end_byte: Count,
  start_line: Count,
  start_col: Count,
  end_line: Count,
  end_col: Count,
});

const ByteRangeSchema = z.object({ start: Count, end: Count });

export const LocationSchema = z.object({
  path: z.string(),
  span: SpanSchema,
  symbol: z.string().optional(),
  snippet: z.string().optional(),
});

const WitnessStepSchema = z.object({
  kind: z.enum(STEP_KINDS),
  location: LocationSchema,
  note: z.string(),
  edge: z.enum(EDGE_TIERS),
});

const AtomProvenanceSchema = z.object({
  model: z.string().optional(),
  prompt_hash: z.string().optional(),
  run_id: z.string().optional(),
  docs_url: z.string().optional(),
});

const AtomUseSchema = z.object({
  id: z.string(),
  role: z.enum(ATOM_ROLES),
  origin: z.enum(ATOM_ORIGINS),
  provenance: AtomProvenanceSchema.optional(),
});

const MaskedSecretSchema = z.object({
  prefix: z.string(),
  length: Count,
  hash: z.string(),
});

const FindingDisputeSchema = z.object({
  mechanism: z.string(),
  location: z.object({ path: z.string(), line: Count }).optional(),
  reason: z.string(),
  certified: z.boolean(),
});

/**
 * A blocking cause. A newer engine may name one that `BLOCKING_CAUSES` does not list: its name is
 * kept, so the finding is read and shown (`tierReason`). Only the form of a name is checked.
 */
export const BlockingCauseSchema = z.custom<BlockingCause>(
  (v) => typeof v === 'string' && /^[a-z][a-z0-9-]{0,63}$/.test(v),
  'not the name of a blocking cause',
);

export const FindingSchema = z.object({
  id: z.string(),
  occurrence_id: z.string(),
  rule_id: z.string(),
  class: VulnClassSchema,
  cwe: z.array(Count),
  severity: z.enum(SEVERITIES),
  claim_type: z.enum(CLAIM_TYPES),
  tier: TierSchema,
  blocking_cause: BlockingCauseSchema.optional(),
  edge_tier: z.enum(EDGE_TIERS).optional(),
  title: z.string(),
  message: z.string(),
  location: LocationSchema,
  source: LocationSchema.optional(),
  witness: z.array(WitnessStepSchema).optional(),
  atoms: z.array(AtomUseSchema),
  guards_on_chop: z.array(z.string()).optional(),
  sanitizers_on_chop: z.array(z.string()).optional(),
  cone_signature: z.string(),
  region_complete: z.boolean(),
  path_condition: z.enum(PATH_CONDITIONS),
  attempt: z.enum(ATTEMPT_OUTCOMES),
  disposition: DispositionSchema,
  alt_witnesses: Count,
  fix_note: z.string(),
  precision: z.string(),
  secret: MaskedSecretSchema.optional(),
  scope: z.enum(FINDING_SCOPES).optional(),
  dispute: FindingDisputeSchema.optional(),
});

const FileKindSchema = z.union([
  z.enum(FILE_KIND_NAMES),
  z.object({ source: z.enum(LANGS) }),
]);

const fileRowBase = {
  path: z.string(),
  kind: FileKindSchema,
  size: Count,
  hash: z.string().optional(),
};

const FileRowSchema = z.discriminatedUnion('status', [
  z.object({ ...fileRowBase, status: z.literal('analysed') }),
  z.object({
    ...fileRowBase,
    status: z.literal('partial'),
    reason: z.enum(PARTIAL_REASONS),
    ranges: z.array(ByteRangeSchema),
  }),
  z.object({ ...fileRowBase, status: z.literal('crashed'), detail: z.string() }),
  z.object({ ...fileRowBase, status: z.literal('capped'), stage: z.string(), bound: z.string() }),
  z.object({ ...fileRowBase, status: z.literal('skipped'), rule: SkipRuleSchema }),
  z.object({ ...fileRowBase, status: z.literal('not-analysed'), what: z.string() }),
]);

const FileTotalsSchema = z.object({
  universe: Count,
  analysed: Count,
  partial: Count,
  crashed: Count,
  capped: Count,
  skipped: Count,
  not_analysed: Count,
  skipped_dir_files: Count,
});

/** `{ total, by_tier: [[tier, n], ...] }`. */
export const TierCountsSchema = z.object({
  total: Count,
  by_tier: z.array(z.tuple([TierSchema, Count])),
});

export const CoverageLedgerSchema = z.object({
  schema: z.string(),
  universe: z.enum(UNIVERSE_KINDS),
  files: z.array(FileRowSchema),
  skipped_dirs: z.array(
    z.object({ path: z.string(), rule: SkipRuleSchema, files: Count, uncounted: z.boolean().optional() }),
  ),
  totals: FileTotalsSchema,
  languages: z
    .array(z.object({ language: z.string(), band: z.enum(LANGUAGE_BANDS), files: Count }))
    .optional(),
  config: z.array(z.object({ path: z.string(), state: z.string() })),
  frameworks: z.array(
    z.object({ name: z.string(), family: LangFamilySchema, modelled: z.boolean() }),
  ),
  call_sites: z.object({ strict: Count, wide: Count, weak: Count, unknown: Count }),
  unmodelled_calls: z.array(
    z.object({ callee: z.string(), family: LangFamilySchema, tainted_calls: Count }),
  ),
  layers: z.array(
    z.object({ name: z.string(), state: z.string(), wall_ms: Count, work: Count }),
  ),
  classes: z.array(
    z.object({ class: VulnClassSchema, state: z.string(), statement: z.string() }),
  ),
  candidates: TierCountsSchema,
  routes: z
    .array(z.object({ path: z.string(), line: Count, rule: z.string(), state: z.string() }))
    .optional(),
  sinks_without_witness: z
    .array(
      z.object({ path: z.string(), line: Count, class: VulnClassSchema, sink: z.string(), state: z.string() }),
    )
    .optional(),
});

// --- claim atoms -------------------------------------------------------------------------------
// Claim atoms come from models and agent hosts, so these schemas are strict (unknown fields are
// errors) and bound every string.

const NodeRefSchema = z.strictObject({
  scan_id: ScanIdSchema,
  node: z.number().int().nonnegative().max(0xffff_ffff),
});

/** A witness id cited by an atom. */
const WitnessIdSchema = z.string().min(1).max(128);

/** One claim atom, as a judge may write it. */
export const ClaimAtomSchema = z.discriminatedUnion('atom', [
  z.strictObject({
    atom: z.literal('flows'),
    source: NodeRefSchema,
    sink: NodeRefSchema,
    class: VulnClassSchema,
    witness: WitnessIdSchema,
  }),
  z.strictObject({
    atom: z.literal('source_controlled'),
    source: NodeRefSchema,
    spec_atom: z.string().min(1).max(256),
  }),
  z.strictObject({
    atom: z.literal('reaches_position'),
    sink: NodeRefSchema,
    position: z.enum(SINK_POSITIONS),
  }),
  z.strictObject({
    atom: z.literal('no_class_sanitizer'),
    witness: WitnessIdSchema,
    class: VulnClassSchema,
  }),
  z.strictObject({
    atom: z.literal('unguarded'),
    witness: WitnessIdSchema,
    guard_kinds: z.array(z.string().min(1).max(64)).max(16),
  }),
  z.strictObject({
    atom: z.literal('path_feasible'),
    witness: WitnessIdSchema,
    condition: z.string().max(2000),
  }),
  z.strictObject({
    atom: z.literal('policy_violation'),
    route: NodeRefSchema,
    policy_atom: z.string().min(1).max(256),
  }),
  z.strictObject({
    atom: z.literal('neutralizer_at'),
    node: NodeRefSchema,
    mechanism: z.string().min(1).max(256),
  }),
  z.strictObject({ atom: z.literal('decline'), reason: z.enum(DECLINE_REASONS) }),
  z.strictObject({ atom: z.literal('judgement_note'), code: z.string().min(1).max(64) }),
], `not a claim atom: "atom" must be one of ${CLAIM_ATOM_KINDS.join(', ')}`);

// --- RPC results -------------------------------------------------------------------------------

const PeerInfoSchema = z.object({ name: z.string(), version: z.string() });

export const InitializeResultSchema = z.object({
  schema: z.string(),
  engine: PeerInfoSchema,
  methods: z.array(z.string()),
});

export const DiffSummarySchema = z.object({
  source: z.enum(DIFF_SOURCES),
  base: z.string().optional(),
  base_commit: z.string().optional(),
  state: z.enum(DIFF_STATES),
  reason: z.string().optional(),
  changed_files: Count,
  whole_files: Count,
  changed_lines: Count,
  skipped_changes: z
    .object({
      files: Count,
      ignored: Count,
      named: z.array(
        z.object({ path: z.string(), status: z.string(), rule: SkipRuleSchema.optional(), files: Count.optional() }),
      ),
    })
    .optional(),
  unmatched_entries: Count,
  invalid_entries: Count,
  base_results: z.object({
    state: z.enum(BASE_RESULTS_STATES),
    findings: Count,
    reason: z.string().optional(),
  }),
  selected: TierCountsSchema,
  new: TierCountsSchema,
});

export const ScanSummarySchema = z.object({
  schema: z.string(),
  engine_version: z.string(),
  mode: z.enum(MODES),
  trusted: z.boolean(),
  universe: z.enum(UNIVERSE_KINDS),
  derivation: z.enum(DERIVATIONS).optional(),
  files: FileTotalsSchema,
  findings: TierCountsSchema,
  candidates: TierCountsSchema,
  wall_ms: Count,
  test_scope: TierCountsSchema.optional(),
  review: z.object({ dismissed: Count, baselined: Count, lapsed: Count }).optional(),
  diff: DiffSummarySchema.optional(),
  sinks_without_witness: Count.optional(),
  occurrence_scheme: z.string().optional(),
  source_files: Count.optional(),
  notices: z.array(z.string()).optional(),
  failures: z.array(z.string()).optional(),
});

export const ScanResultSchema = z.object({
  scan_id: ScanIdSchema,
  summary: ScanSummarySchema,
});

export const FindingsResultSchema = z.object({
  scan_id: ScanIdSchema,
  total: Count,
  offset: Count,
  findings: z.array(FindingSchema),
  tests_hidden: Count.optional(),
});

export const ExplainResultSchema = z.object({
  scan_id: ScanIdSchema,
  finding: FindingSchema,
  text: z.string(),
});

export const CoverageResultSchema = z.object({
  scan_id: ScanIdSchema,
  engine_version: z.string().optional(),
  policy_hash: z.string().optional(),
  failures: z.array(z.string()).optional(),
  ledger: CoverageLedgerSchema,
  files_omitted: Count,
  dirs_omitted: Count,
  text: z.string(),
  truncated: z.boolean(),
});

export const SliceResultSchema = z.object({
  scan_id: ScanIdSchema,
  id: z.string(),
  occurrence_id: z.string(),
  class: VulnClassSchema,
  tier: TierSchema,
  redaction: z.string(),
  witness: z.string(),
  text: z.string(),
  truncated: z.boolean(),
  nodes: z.array(
    z.object({ node: Count, role: z.enum(SLICE_NODE_ROLES), label: z.string() }),
  ),
  unresolved_calls: z.array(z.string()),
  incomplete_regions: Count,
  source_atoms: z.array(z.string()).optional(),
  position: z.enum(SINK_POSITIONS).optional(),
  blocking_cause: BlockingCauseSchema.optional(),
});

const AtomCheckSchema = z.object({
  index: Count,
  verified: z.boolean(),
  reason: z.string().optional(),
});

const ObjectionVerdictSchema = z.object({
  state: z.enum(OBJECTION_STATES),
  node: Count.optional(),
  mechanism: z.string().optional(),
  reason: z.string(),
  location: z.object({ path: z.string(), line: Count }).optional(),
});

const GuardedChopSchema = z.object({
  guards: Count,
  reason: z.string(),
});

export const SubmitClaimsResultSchema = z.object({
  scan_id: ScanIdSchema,
  id: z.string(),
  atoms: z.array(AtomCheckSchema),
  tier: TierSchema,
  blocking_cause: BlockingCauseSchema.optional(),
  objection: ObjectionVerdictSchema.optional(),
  guarded_chop: GuardedChopSchema.optional(),
});

export const ReportResultSchema = z.object({
  scan_id: ScanIdSchema,
  format: z.enum(REPORT_FORMATS),
  path: z.string().optional(),
  content: z.string().optional(),
  truncated: z.boolean().optional(),
  bytes: Count,
  findings: Count,
});

export const ProgressParamsSchema = z.object({
  scan_id: ScanIdSchema,
  phase: z.enum(PROGRESS_PHASES),
  done: Count,
  total: Count.nullable(),
});

// --- graph queries (docs/rpc.md sections 3.11 to 3.14) ----------------------------------------

/** Largest node or function id. */
export const MAX_GRAPH_ID = 0xffff_ffff;

/** A node or function id of a scan's graph: an integer from 1 to 2^32 - 1. */
export const GraphIdSchema = z.number().int().min(1).max(MAX_GRAPH_ID);

const PlaceSchema = z.object({ path: z.string(), line: Count, col: Count });

const SliceNodeRoleSchema = z.enum(SLICE_NODE_ROLES);

const GraphNodeSchema = z.object({
  node: Count,
  finding: z.string(),
  role: SliceNodeRoleSchema,
  label: z.string(),
  step: Count.optional(),
  steps: Count.optional(),
  location: PlaceSchema.optional(),
  symbol: z.string().optional(),
  function: Count.optional(),
});

export const ExpandResultSchema = z.object({
  scan_id: ScanIdSchema,
  node: GraphNodeSchema,
  class: VulnClassSchema,
  tier: TierSchema,
  previous: GraphNodeSchema.optional(),
  next: GraphNodeSchema.optional(),
  omitted_before: Count.optional(),
  omitted_after: Count.optional(),
  same_site: z
    .array(
      z.object({
        node: Count,
        finding: z.string(),
        role: SliceNodeRoleSchema,
        step: Count,
        steps: Count,
        previous: Count.optional(),
        next: Count.optional(),
      }),
    )
    .optional(),
  same_site_total: Count.optional(),
  sites: z.array(z.object({ location: PlaceSchema, function: Count.optional() })).optional(),
  text: z.string(),
  truncated: z.boolean(),
});

export const CallersResultSchema = z.object({
  scan_id: ScanIdSchema,
  function: z.object({ function: Count, name: z.string(), location: PlaceSchema }),
  total: Count,
  offset: Count,
  callers: z.array(
    z.object({
      function: Count,
      name: z.string(),
      location: PlaceSchema,
      edge: z.enum(EDGE_TIERS),
      via: z.enum(CALL_VIAS),
      name_based: z.boolean().optional(),
      nodes: z.array(Count),
      witness_entries: z.array(z.object({ finding: z.string(), from: Count, to: Count })),
    }),
  ),
  routes: z.array(z.object({ rule: z.string(), location: PlaceSchema, route: z.string().optional() })),
  routes_total: Count,
  calls_omitted: Count,
  text: z.string(),
  truncated: z.boolean(),
});

export const GuardsResultSchema = z.object({
  scan_id: ScanIdSchema,
  node: Count,
  finding: z.string(),
  witness: z.string(),
  dominance: z.literal('unproven'),
  total: Count,
  guards: z.array(
    z.object({
      node: Count,
      description: z.string(),
      label: z.string(),
      sites: z.array(
        z.object({
          location: PlaceSchema,
          position: z.enum(CHECK_POSITIONS),
          function: Count.optional(),
          step_node: Count.optional(),
          call: PlaceSchema.optional(),
        }),
      ),
    }),
  ),
  checks_before_node: Count,
  sites_omitted: Count,
  sanitizers: z.array(z.object({ node: Count, label: z.string() })),
  region_complete: z.boolean(),
  text: z.string(),
  truncated: z.boolean(),
});

const JudgeSchema = z.object({
  kind: z.enum(['byok', 'agent']),
  role: z.enum(['hunter', 'skeptic']),
  provider: z.string().optional(),
  model: z.string().optional(),
  prompt: z.string().optional(),
});

export const ListValidatedResultSchema = z.object({
  scan_id: ScanIdSchema,
  total: Count,
  offset: Count,
  findings: z.array(
    z.object({
      id: z.string(),
      occurrence_id: z.string(),
      class: VulnClassSchema,
      title: z.string(),
      tier: TierSchema,
      location: PlaceSchema,
      judge: JudgeSchema.optional(),
      atoms: Count.optional(),
      verified: Count.optional(),
      received_at: z.string().optional(),
    }),
  ),
  text: z.string(),
  truncated: z.boolean(),
});

// --- route inventory and route policy (docs/rpc.md sections 3.22 to 3.24) ----------------------

export const PolicySummarySchema = z.object({
  state: z.enum(POLICY_STATES),
  source: z.string().optional(),
  hash: z.string().optional(),
  rules: Count,
  violations: Count,
  accepted_by: z.string().optional(),
  accepted_at: z.string().optional(),
  detail: z.string().optional(),
});

const InventoryRouteSchema = z.object({
  id: z.string(),
  method: z.string(),
  path: z.string().nullable(),
  action: z.boolean(),
  framework: z.string(),
  rule: z.string(),
  registration: PlaceSchema,
  handler: z.object({ name: z.string(), location: PlaceSchema }),
  group: z.string(),
  checks: z.array(
    z.object({
      kind: z.enum(ROUTE_CHECK_KINDS),
      via: z.enum(ROUTE_CHECK_VIAS),
      basis: z.enum(CHECK_BASES),
      name: z.string(),
      rule: z.string().nullable(),
      location: PlaceSchema.nullable(),
    }),
  ),
  reads_principal: z.boolean(),
  object_reads: z.array(
    z.object({
      model: z.string(),
      call: z.string(),
      rule: z.string(),
      request_key: z.boolean(),
      ownership: z.enum(OWNERSHIPS),
      location: PlaceSchema,
      ownership_location: PlaceSchema.nullable(),
    }),
  ),
});

export const InventoryResultSchema = z.object({
  scan_id: ScanIdSchema,
  total: Count,
  offset: Count,
  routes: z.array(InventoryRouteSchema),
  routes_omitted: Count,
  test_code_registrations: Count,
  pointers: z.array(
    z.object({
      rank: Count,
      kind: z.enum(POINTER_KINDS),
      route: z.string(),
      siblings: Count,
      siblings_with: Count,
      check: z.string().nullable(),
      model: z.string().nullable(),
      location: PlaceSchema,
      message: z.string(),
    }),
  ),
  pointers_total: Count,
  unresolved_total: Count,
  frameworks: z.array(z.string()),
  policy: PolicySummarySchema,
  text: z.string(),
  truncated: z.boolean(),
});

export const PolicyDraftResultSchema = z.object({
  scan_id: ScanIdSchema,
  content: z.string(),
  rules: Count,
  routes: Count,
  rules_omitted: Count,
  routes_unwritable: Count,
});

export const PolicyCheckResultSchema = z.object({
  policy: PolicySummarySchema,
  draft: z.boolean(),
  rules: z
    .object({ routes: Count, objects: Count, checks: Count, default: z.string().nullable() })
    .nullable(),
  text: z.string(),
  truncated: z.boolean(),
});

/** Format a validation error in one line, without echoing the offending values. */
export function describeIssues(error: z.ZodError): string {
  return error.issues
    .slice(0, 5)
    .map((issue) => {
      const where = issue.path.length > 0 ? issue.path.map(String).join('.') : '(root)';
      return `${where}: ${issue.message}`;
    })
    .join('; ');
}

// --- compile-time agreement with src/types.ts ---------------------------------------------------

/** True when each type is assignable to the other, with optional fields made required. */
type Same<A, B> = [Required<A>] extends [Required<B>]
  ? [Required<B>] extends [Required<A>]
    ? [A] extends [B]
      ? [B] extends [A]
        ? true
        : false
      : false
    : false
  : false;

/** Fails to compile unless `T` is `true`. */
function agree<T extends true>(_proof?: T): void {}

agree<Same<z.infer<typeof LocationSchema>, Location>>();
agree<Same<z.infer<typeof FindingSchema>, Finding>>();
agree<Same<z.infer<typeof FileRowSchema>, FileRow>>();
agree<Same<z.infer<typeof CoverageLedgerSchema>, CoverageLedger>>();
agree<Same<z.infer<typeof ClaimAtomSchema>, ClaimAtom>>();
agree<Same<z.infer<typeof InitializeResultSchema>, InitializeResult>>();
agree<Same<z.infer<typeof DiffSummarySchema>, DiffSummary>>();
agree<Same<z.infer<typeof ScanSummarySchema>, ScanSummary>>();
agree<Same<z.infer<typeof ScanResultSchema>, ScanResult>>();
agree<Same<z.infer<typeof FindingsResultSchema>, FindingsResult>>();
agree<Same<z.infer<typeof ExplainResultSchema>, ExplainResult>>();
agree<Same<z.infer<typeof CoverageResultSchema>, CoverageResult>>();
agree<Same<z.infer<typeof SliceResultSchema>, SliceResult>>();
agree<Same<z.infer<typeof AtomCheckSchema>, AtomCheck>>();
agree<Same<z.infer<typeof SubmitClaimsResultSchema>, SubmitClaimsResult>>();
agree<Same<z.infer<typeof ReportResultSchema>, ReportResult>>();
agree<Same<z.infer<typeof ProgressParamsSchema>, ProgressParams>>();
agree<Same<z.infer<typeof ExpandResultSchema>, ExpandResult>>();
agree<Same<z.infer<typeof CallersResultSchema>, CallersResult>>();
agree<Same<z.infer<typeof GuardsResultSchema>, GuardsResult>>();
agree<Same<z.infer<typeof ListValidatedResultSchema>, ListValidatedResult>>();
agree<Same<z.infer<typeof PolicySummarySchema>, PolicySummary>>();
agree<Same<z.infer<typeof InventoryResultSchema>, InventoryResult>>();
agree<Same<z.infer<typeof PolicyDraftResultSchema>, PolicyDraftResult>>();
agree<Same<z.infer<typeof PolicyCheckResultSchema>, PolicyCheckResult>>();
