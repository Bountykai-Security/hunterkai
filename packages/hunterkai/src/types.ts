/**
 * TypeScript mirror of the engine's serialized shapes and of the RPC contract in `docs/rpc.md`.
 *
 * The record types follow the `serde` serialization of the Rust types in
 * `crates/hunterkai-core/src` exactly (field names, casing of enum values, optional fields). A
 * field the Rust type skips when empty or `None` is optional here. If this file and
 * `hunterkai-core` disagree, `hunterkai-core` wins: fix this file, `docs/rpc.md` and
 * `src/engine/schema.ts` together.
 *
 * @module
 */

/** `hunterkai_core::SCHEMA_VERSION`: version of the record, ledger and RPC schema. */
export const SCHEMA_VERSION = '0.1';

/** `hunterkai_core::UNMEASURED`: the only precision wording this version may print without a certificate. */
export const UNMEASURED = 'unmeasured';

// ---------------------------------------------------------------------------------------------
// hunterkai_core::span
// ---------------------------------------------------------------------------------------------

/** A source range inside one file (`hunterkai_core::Span`). Lines and columns are 1-based. */
export interface Span {
  start_byte: number;
  end_byte: number;
  start_line: number;
  start_col: number;
  end_line: number;
  end_col: number;
}

/** A half-open byte range `[start, end)` (`hunterkai_core::ByteRange`). */
export interface ByteRange {
  start: number;
  end: number;
}

// ---------------------------------------------------------------------------------------------
// hunterkai_core::lang
// ---------------------------------------------------------------------------------------------

/** Languages HunterKai parses (`hunterkai_core::Lang`, lowercase). */
export const LANGS = ['python', 'javascript', 'typescript', 'tsx'] as const;
/** A language HunterKai parses and lowers. */
export type Lang = (typeof LANGS)[number];

/** Spec-pack language families (`hunterkai_core::LangFamily`, lowercase). */
export const LANG_FAMILIES = ['python', 'js'] as const;
/** A spec-pack language family: JavaScript and TypeScript share `js`. */
export type LangFamily = (typeof LANG_FAMILIES)[number];

/**
 * Language bands (`hunterkai_core::LanguageBand`, lowercase): how deeply a language is analysed.
 * `deep` is produced today (Python, JavaScript, TypeScript); `table` and `preview` are reserved,
 * and readers accept them. A finding in a `preview` language is capped at Plausible.
 */
export const LANGUAGE_BANDS = ['deep', 'table', 'preview'] as const;
/** How deeply a language is analysed. */
export type LanguageBand = (typeof LANGUAGE_BANDS)[number];

/**
 * How the results of a scan or a verify bundle were derived (`hunterkai_core::Derivation`,
 * lowercase). Every scan is `cold` today; `warm` is reserved for a later cache, and readers accept
 * it.
 */
export const DERIVATIONS = ['cold', 'warm'] as const;
/** How a scan's results were derived. */
export type Derivation = (typeof DERIVATIONS)[number];

/** The unit variants of `hunterkai_core::FileKind` (kebab-case strings). */
export const FILE_KIND_NAMES = [
  'vue',
  'svelte',
  'template',
  'workflow',
  'manifest',
  'lockfile',
  'config',
  'iac',
  'declarations',
  'other',
] as const;

/**
 * What a file is (`hunterkai_core::FileKind`). Serde writes the newtype variant `Source(Lang)` as
 * `{"source": "python"}` and every other variant as a plain string.
 */
export type FileKind = { source: Lang } | (typeof FILE_KIND_NAMES)[number];

// ---------------------------------------------------------------------------------------------
// hunterkai_core::class
// ---------------------------------------------------------------------------------------------

/** Every vulnerability class id, in bit order (`hunterkai_core::VulnClass::ALL`). */
export const VULN_CLASSES = [
  'sql-injection',
  'nosql-injection',
  'command-injection',
  'code-injection',
  'template-injection',
  'path-traversal',
  'ssrf',
  'xxe',
  'deserialization',
  'open-redirect',
  'xss-reflected',
  'xss-dom',
  'xss-stored',
  'csrf',
  'bola',
  'bfla',
  'mass-assignment',
  'broken-auth',
  'hardcoded-secret',
  'data-exposure',
  'weak-crypto',
  'tls-misuse',
  'misconfiguration',
  'prototype-pollution',
  'redos',
  'resource-exhaustion',
  'file-upload',
  'race-condition',
  'actions-injection',
  'vulnerable-dependency',
  'business-logic',
] as const;
/** A vulnerability class HunterKai looks for (never a claim that it finds every bug of it). */
export type VulnClass = (typeof VULN_CLASSES)[number];

/** `hunterkai_core::Severity` (lowercase): a static property of the class, not a measurement. */
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
/** How serious a class usually is. */
export type Severity = (typeof SEVERITIES)[number];

// ---------------------------------------------------------------------------------------------
// hunterkai_core::tier
// ---------------------------------------------------------------------------------------------

/** Every tier, strongest evidence first (`hunterkai_core::Tier`, kebab-case, in `rank()` order). */
export const TIERS = [
  'confirmed',
  'validated',
  'validated-policy',
  'misuse-present',
  'candidate',
  'agent-observed',
  'plausible',
  'assist',
  'unresolved',
  'suppressed',
] as const;
/** Evidence tier of a finding. `confirmed` exists in the type but never renders in this version. */
export type Tier = (typeof TIERS)[number];

/** Tiers shown in full by default (`Tier::shown_by_default`). */
export const DEFAULT_SHOWN_TIERS: readonly Tier[] = [
  'validated',
  'validated-policy',
  'misuse-present',
  'candidate',
];

/** The text users see for each tier (`Tier::label`). */
export const TIER_LABELS: Readonly<Record<Tier, string>> = {
  confirmed: 'Confirmed',
  validated: 'Validated',
  'validated-policy': 'Validated · policy',
  'misuse-present': 'misuse present',
  candidate: 'candidate, not yet judged',
  'agent-observed': 'agent-observed',
  plausible: 'Plausible',
  assist: 'Assist',
  unresolved: 'Unresolved',
  suppressed: 'Suppressed with certificate',
};

/** The label of a candidate a model judged and the engine did not raise (`Tier::label_with`). */
export const JUDGED_CANDIDATE_LABEL = 'candidate, judged, not raised';

/**
 * The text users see for one finding (`Tier::label_with`): its tier's label, except that a
 * candidate a model judged and the engine did not raise (blocking cause `judge-unconfirmed`) reads
 * "candidate, judged, not raised", never "not yet judged".
 */
export function findingTierLabel(tier: Tier, cause?: BlockingCause): string {
  return tier === 'candidate' && cause === 'judge-unconfirmed' ? JUDGED_CANDIDATE_LABEL : TIER_LABELS[tier];
}

/** True for tiers this version may render (`Tier::renderable`): everything but `confirmed`. */
export function isRenderableTier(tier: Tier): boolean {
  return tier !== 'confirmed';
}

/** `hunterkai_core::ClaimType` (kebab-case). */
export const CLAIM_TYPES = ['flow', 'misuse', 'policy', 'fact'] as const;
/** What kind of claim a finding makes. */
export type ClaimType = (typeof CLAIM_TYPES)[number];

/** `hunterkai_core::EdgeTier` (kebab-case), best to worst. */
export const EDGE_TIERS = ['strict', 'wide', 'weak', 'unknown'] as const;
/** Strength of the weakest call edge on a witness. */
export type EdgeTier = (typeof EDGE_TIERS)[number];

/** `hunterkai_core::BlockingCause` (kebab-case). */
export const BLOCKING_CAUSES = [
  'heuristic-source',
  'heuristic-sink',
  'undecided-condition',
  'unaccepted-atom',
  'unknown-callee',
  'weak-edge',
  'incomplete-region',
  'held-class',
  'capped',
  'budget',
  'not-judged',
  'shared-state',
  'policy-pilot',
  'modelled-store',
  'unreviewed-atom',
  'proposed-atom',
  'preview-language',
  'judge-unconfirmed',
  'judge-objection',
  'configured-setting',
  'assumed-safe-use',
  'held-rule',
] as const;
/** The first reason a finding could not reach a stronger tier. */
export type BlockingCause = (typeof BLOCKING_CAUSES)[number];

/** `hunterkai_core::PathCondition` (kebab-case). */
export const PATH_CONDITIONS = ['checked', 'unchecked', 'unknown'] as const;
/** Whether the path condition was checked by a solver. */
export type PathCondition = (typeof PATH_CONDITIONS)[number];

/** `hunterkai_core::AttemptOutcome` (snake_case). HunterKai never executes, so records say `not_attempted`. */
export const ATTEMPT_OUTCOMES = [
  'not_attempted',
  'env_failed',
  'ran_not_triggered',
  'ran_partial',
  'executed',
  'harness_error',
  'validator_undecided',
] as const;
/** Outcome of an execution attempt. */
export type AttemptOutcome = (typeof ATTEMPT_OUTCOMES)[number];

/** `hunterkai_core::Disposition` (snake_case). */
export const DISPOSITIONS = [
  'open',
  'refuted_with_engine_certificate',
  'human_dismissed',
  'baselined',
] as const;
/** Disposition of a finding. */
export type Disposition = (typeof DISPOSITIONS)[number];

/**
 * `hunterkai_core::AtomOrigin` (kebab-case). `drafted`, `proposed` and `witnessed` are reserved:
 * readers accept them and nothing writes them yet. A finding resting on such an atom is capped at
 * Plausible, with the blocking cause `unreviewed-atom` or `proposed-atom`.
 */
export const ATOM_ORIGINS = ['builtin', 'user', 'heuristic', 'drafted', 'proposed', 'witnessed'] as const;
/** Who wrote a spec atom. */
export type AtomOrigin = (typeof ATOM_ORIGINS)[number];

// ---------------------------------------------------------------------------------------------
// hunterkai_core::record
// ---------------------------------------------------------------------------------------------

/** A place in the scanned repository (`hunterkai_core::record::Location`). Repository data. */
export interface Location {
  /** Repository-relative path, forward slashes. Escape before display. */
  path: string;
  span: Span;
  /** Qualified name of the enclosing function or class, if known. */
  symbol?: string;
  /** Source text of the span, capped, with detected secrets masked. Escape before display. */
  snippet?: string;
}

/** `hunterkai_core::record::StepKind` (kebab-case). */
export const STEP_KINDS = [
  'source',
  'param',
  'argument',
  'return',
  'assign',
  'field',
  'concat',
  'call',
  'propagate',
  'sink',
] as const;
/** The role a witness step plays. */
export type StepKind = (typeof STEP_KINDS)[number];

/** One hop of the evidence chain from source to sink (`hunterkai_core::record::WitnessStep`). */
export interface WitnessStep {
  kind: StepKind;
  location: Location;
  /**
   * Engine-written note. The note of a sink may quote a check of the scanned code
   * (`it is reached only if the check is_known(url) (app/views.py:52) lets a harmful value
   * through`, `before it, the code looks at the address with is_inside(url) (app/views.py:52)`): treat it
   * like a snippet, and escape it before display.
   */
  note: string;
  /** Strength of the edge that led into this step. */
  edge: EdgeTier;
}

/** `hunterkai_core::record::AtomRole` (kebab-case). */
export const ATOM_ROLES = [
  'source',
  'sink',
  'sanitizer',
  'propagator',
  'type',
  'callback',
  'decorator',
  'param-source',
  'rule',
] as const;
/** What a spec atom did for a finding. */
export type AtomRole = (typeof ATOM_ROLES)[number];

/**
 * Where an atom that is not built in came from (`hunterkai_core::record::AtomProvenance`). Every
 * field is optional. The values are text: `docs_url` is never fetched. Escape before display.
 */
export interface AtomProvenance {
  /** The model that drafted or proposed the atom. */
  model?: string;
  /** Hash of the prompt that produced the atom. */
  prompt_hash?: string;
  /** The run that produced the atom. */
  run_id?: string;
  /** The documentation page the atom was written from. */
  docs_url?: string;
}

/** A spec atom or rule a finding rests on (`hunterkai_core::record::AtomUse`). */
export interface AtomUse {
  id: string;
  role: AtomRole;
  origin: AtomOrigin;
  /** Where the atom came from; absent for built-in atoms. */
  provenance?: AtomProvenance;
}

/** A detected secret, masked (`hunterkai_core::record::MaskedSecret`). The raw value is never stored. */
export interface MaskedSecret {
  /** At most 4 leading characters (fewer for short values). */
  prefix: string;
  /** Length in characters. */
  length: number;
  /** 16 hex characters of a digest of the value, for de-duplication. */
  hash: string;
}

/** Finding scopes (`hunterkai_core::record::FindingScope`). */
export const FINDING_SCOPES = ['production', 'test'] as const;
/** Which part of the repository a finding lies in; production findings carry no `scope`. */
export type FindingScope = (typeof FINDING_SCOPES)[number];

/** A skeptic's objection to a finding as the JSON report carries it (`dispute`). */
export interface FindingDispute {
  /** The mechanism the model named (model text). */
  mechanism: string;
  /** Where the cited node is, when the engine located it (repository data). */
  location?: { path: string; line: number };
  /** Engine text: what the engine certified, or why it could not certify the objection. */
  reason: string;
  /** True when the engine certified the objection (the finding is Unresolved). */
  certified: boolean;
}

/** One finding (`hunterkai_core::record::Finding`). Written only by the engine. */
export interface Finding {
  /** Display id such as `HK-0001`, assigned in report order; stable within one scan only. */
  id: string;
  /** Stable across edits (`hk1-` followed by 24 hex characters). */
  occurrence_id: string;
  rule_id: string;
  class: VulnClass;
  cwe: number[];
  severity: Severity;
  claim_type: ClaimType;
  tier: Tier;
  blocking_cause?: BlockingCause;
  /** Weakest call edge on the witness (flows only). */
  edge_tier?: EdgeTier;
  /** Short engine-written title. */
  title: string;
  /** Engine-written explanation. */
  message: string;
  /** Primary location (the sink, or the misuse site). */
  location: Location;
  /** Where the attacker-controlled data enters (flows only). */
  source?: Location;
  /** Evidence chain, source first (absent when empty). */
  witness?: WitnessStep[];
  atoms: AtomUse[];
  guards_on_chop?: string[];
  sanitizers_on_chop?: string[];
  cone_signature: string;
  /** True when every node on the chop lies in a fully analysed region. */
  region_complete: boolean;
  path_condition: PathCondition;
  attempt: AttemptOutcome;
  disposition: Disposition;
  /** Alternative witnesses found, counted up to 8. */
  alt_witnesses: number;
  /** Fix-note id (`rules/fix-notes/<id>.md`). */
  fix_note: string;
  /** "unmeasured" unless a signed certificate applies. */
  precision: string;
  secret?: MaskedSecret;
  /** `test` for a finding in test, fixture or example code (left out of the default views). */
  scope?: FindingScope;
  /**
   * In a JSON report, a finding a skeptic objected to: the mechanism the model named, where the
   * cited node is when the engine located it, the engine's reason, and whether the engine
   * certified the objection (a disputed one leaves the finding listed).
   */
  dispute?: FindingDispute;
}

// ---------------------------------------------------------------------------------------------
// hunterkai_core::ledger
// ---------------------------------------------------------------------------------------------

/** `hunterkai_core::ledger::UniverseKind` (kebab-case). */
export const UNIVERSE_KINDS = ['git', 'filesystem'] as const;
/** Where the file list came from. */
export type UniverseKind = (typeof UNIVERSE_KINDS)[number];

/** `hunterkai_core::ledger::SkipRule` (kebab-case). */
export const SKIP_RULES = [
  'too-large',
  'binary',
  'generated',
  'minified',
  'vendored',
  'unsupported-language',
  'user-exclude',
  'symlink',
  'out-of-tree-symlink',
  'submodule',
  'git-ignored',
  'lfs-pointer',
  'vcs-metadata',
  'unreadable',
] as const;
/** Why a file or directory was not analysed. */
export type SkipRule = (typeof SKIP_RULES)[number];

/** `hunterkai_core::ledger::PartialReason` (kebab-case). */
export const PARTIAL_REASONS = ['parse-errors', 'depth-limit', 'unsupported-constructs'] as const;
/** Why only part of a file was analysed. */
export type PartialReason = (typeof PARTIAL_REASONS)[number];

/** The state of one file (`hunterkai_core::ledger::FileStatus`, internally tagged by `status`). */
export type FileStatus =
  | { status: 'analysed' }
  | { status: 'partial'; reason: PartialReason; ranges: ByteRange[] }
  | { status: 'crashed'; detail: string }
  | { status: 'capped'; stage: string; bound: string }
  | { status: 'skipped'; rule: SkipRule }
  | { status: 'not-analysed'; what: string };

/** The fields of a file row other than its status. */
export interface FileRowBase {
  /** Repository-relative path, forward slashes. */
  path: string;
  kind: FileKind;
  size: number;
  /** LF-normalised content hash (absent for skipped files that were not read). */
  hash?: string;
}

/** One file of the universe (`hunterkai_core::ledger::FileRow`; the status is flattened in). */
export type FileRow = FileRowBase & FileStatus;

/** A directory skipped as a whole (`hunterkai_core::ledger::DirRow`). */
export interface DirRow {
  path: string;
  rule: SkipRule;
  /** Files under the directory; 0 when `uncounted`. */
  files: number;
  /**
   * Set in a `git` universe for a directory Git lists no file in (installed dependencies, build
   * output): its files were not counted and are in no total.
   */
  uncounted?: boolean;
}

/** File partition totals (`hunterkai_core::ledger::FileTotals`). */
export interface FileTotals {
  universe: number;
  analysed: number;
  partial: number;
  crashed: number;
  capped: number;
  skipped: number;
  not_analysed: number;
  skipped_dir_files: number;
}

/**
 * A language with analysed files and the band it is analysed at
 * (`hunterkai_core::ledger::LanguageRow`). `language` is the file kind's name (`python`,
 * `javascript`, `typescript`, `tsx`, `vue` or `svelte`).
 */
export interface LanguageRow {
  language: string;
  band: LanguageBand;
  /** Files of this language whose status is `analysed` or `partial`. */
  files: number;
}

/** In-tree configuration and whether it was honoured (`hunterkai_core::ledger::ConfigRow`). */
export interface ConfigRow {
  /** Repository-relative path; `<path>:<line>` for an inline ignore marker. */
  path: string;
  /**
   * `honoured`, `ignored-untrusted`, `ignored-invalid`, `ignored-capped`, `ignored-unsupported`,
   * `lapsed-cone-changed`, `lapsed-scope-changed` or `from-base-branch`; for a route policy and its acceptance record also
   * `ignored-unaccepted`, `lapsed-policy-changed` and `ignored-overridden`.
   */
  state: string;
}

/** A framework found in the tree (`hunterkai_core::ledger::FrameworkRow`). */
export interface FrameworkRow {
  name: string;
  family: LangFamily;
  modelled: boolean;
}

/** Call sites by the strength of their resolved edge (`hunterkai_core::ledger::CallSiteTotals`). */
export interface CallSiteTotals {
  strict: number;
  wide: number;
  weak: number;
  unknown: number;
}

/** A library call that received tainted data but has no model (`UnmodelledCall`). */
export interface UnmodelledCall {
  callee: string;
  family: LangFamily;
  tainted_calls: number;
}

/** An analysis layer and what happened to it (`hunterkai_core::ledger::LayerRow`). */
export interface LayerRow {
  name: string;
  /** `ran`, `capped`, `skipped` or `unavailable`. */
  state: string;
  wall_ms: number;
  work: number;
}

/** A class's state in a scan (`hunterkai_core::ledger::ClassRow`). */
export interface ClassRow {
  class: VulnClass;
  /** `enabled`, `held` or `not-applicable`. */
  state: string;
  statement: string;
}

/** One `(tier, count)` pair, serialized by serde as a two-element array. */
export type TierCount = [Tier, number];

/** Every candidate ends in exactly one state (`hunterkai_core::ledger::CandidateTotals`). */
export interface CandidateTotals {
  total: number;
  by_tier: TierCount[];
}

/** Counts by tier; the same shape as [`CandidateTotals`]. */
export type TierCounts = CandidateTotals;

/** The coverage ledger of one scan (`hunterkai_core::ledger::CoverageLedger`). */
export interface CoverageLedger {
  schema: string;
  universe: UniverseKind;
  files: FileRow[];
  skipped_dirs: DirRow[];
  totals: FileTotals;
  /** The band of every language with analysed files (absent when the scan analysed no file). */
  languages?: LanguageRow[];
  config: ConfigRow[];
  frameworks: FrameworkRow[];
  call_sites: CallSiteTotals;
  unmodelled_calls: UnmodelledCall[];
  layers: LayerRow[];
  classes: ClassRow[];
  candidates: CandidateTotals;
  /** Route registrations the route inventory could not resolve completely (absent when none). */
  routes?: RouteRow[];
  /** Sinks reached by taint whose (sink, class) group got no witness, so no finding (absent when none). */
  sinks_without_witness?: SinkRow[];
}

/** A route registration the inventory could not resolve (`hunterkai_core::ledger::RouteRow`). */
export interface RouteRow {
  path: string;
  line: number;
  /** The route or mount rule (a spec-pack row id). */
  rule: string;
  /** `unresolved-handler`, `unresolved-path`, `unresolved-mount` or `capped`. */
  state: string;
}

/** A sink reached by taint whose (sink, class) group got no witness (`hunterkai_core::ledger::SinkRow`). */
export interface SinkRow {
  path: string;
  line: number;
  class: VulnClass;
  /** The sink atom (a spec-pack row id). */
  sink: string;
  /** `capped` (a work bound or the witness budget stopped the search), `shared-state` or `not-found`. */
  state: string;
}

// ---------------------------------------------------------------------------------------------
// hunterkai_core::atoms
// ---------------------------------------------------------------------------------------------

/** `hunterkai_core::atoms::SinkPosition` (kebab-case). */
export const SINK_POSITIONS = [
  'query-text',
  'bind-parameter',
  'shell-string',
  'argv',
  'url-host',
  'url-path',
  'template-source',
  'code',
  'file-path',
  'html',
  'redirect-host',
  'property-name',
  'regex-pattern',
  'any',
] as const;
/** Where tainted data lands inside a sink argument. */
export type SinkPosition = (typeof SINK_POSITIONS)[number];

/** A reference to a node of one scan's graph (`hunterkai_core::atoms::NodeRef`). */
export interface NodeRef {
  scan_id: string;
  node: number;
}

/** `hunterkai_core::atoms::DeclineReason` (kebab-case). */
export const DECLINE_REASONS = [
  'insufficient-context',
  'not-a-vulnerability',
  'out-of-scope',
  'other',
] as const;
/** Why a judge declined. */
export type DeclineReason = (typeof DECLINE_REASONS)[number];

/** The atom tags (`hunterkai_core::atoms::ClaimAtom` variant names, snake_case). */
export const CLAIM_ATOM_KINDS = [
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
] as const;
/** The tag of a claim atom. */
export type ClaimAtomKind = (typeof CLAIM_ATOM_KINDS)[number];

/** A typed claim about one candidate (`hunterkai_core::atoms::ClaimAtom`, tagged by `atom`). */
export type ClaimAtom =
  | { atom: 'flows'; source: NodeRef; sink: NodeRef; class: VulnClass; witness: string }
  | { atom: 'source_controlled'; source: NodeRef; spec_atom: string }
  | { atom: 'reaches_position'; sink: NodeRef; position: SinkPosition }
  | { atom: 'no_class_sanitizer'; witness: string; class: VulnClass }
  | { atom: 'unguarded'; witness: string; guard_kinds: string[] }
  | { atom: 'path_feasible'; witness: string; condition: string }
  | { atom: 'policy_violation'; route: NodeRef; policy_atom: string }
  | { atom: 'neutralizer_at'; node: NodeRef; mechanism: string }
  | { atom: 'decline'; reason: DeclineReason }
  | { atom: 'judgement_note'; code: string };

// ---------------------------------------------------------------------------------------------
// hunterkai_core::config
// ---------------------------------------------------------------------------------------------

/** `hunterkai_core::config::Mode` (kebab-case): who runs the model, if anyone. */
export const MODES = ['offline', 'byok', 'agent'] as const;
/** Who judges candidates. Offline is the default: zero tokens, no network. */
export type Mode = (typeof MODES)[number];

/** Options for one scan (`hunterkai_core::config::ScanConfig`). */
export interface ScanConfig {
  mode: Mode;
  trusted: boolean;
  max_file_bytes: number;
  threads: number | null;
  excludes: string[];
  include_vendored: boolean;
  max_memory_mib: number;
  max_depth: number;
  /** Absolute path of a route policy kept outside the scanned tree (read in untrusted scans too). */
  policy_file?: string;
  /**
   * Bytes of source the scan analyses, in path order (default 314572800); a file past it gets a
   * capped row.
   */
  max_source_bytes: number;
  /**
   * Values the flow analysis holds (absent: the analysis's own default, 12000000); a module past
   * it gets a capped row.
   */
  max_program_values?: number;
}

// ---------------------------------------------------------------------------------------------
// RPC (docs/rpc.md)
// ---------------------------------------------------------------------------------------------

/** Every RPC method of `hunterkai-engine serve`. */
export const RPC_METHODS = [
  'initialize',
  'scan',
  'findings',
  'explain',
  'coverage',
  'slice',
  'submit_claims',
  'report',
  'expand',
  'callers',
  'guards',
  'list_validated',
  'dismiss',
  'remove_dismissal',
  'list_dismissals',
  'write_baseline',
  'read_baseline',
  'bundle',
  'verify',
  'inventory',
  'policy_draft',
  'policy_check',
  'shutdown',
] as const;
/** An RPC method name. */
export type RpcMethod = (typeof RPC_METHODS)[number];

/** Engine error codes and their `data.kind` names (docs/rpc.md section 1.2). */
export const RPC_ERROR_CODES = {
  parse_error: -32700,
  invalid_request: -32600,
  method_not_found: -32601,
  invalid_params: -32602,
  internal_error: -32603,
  not_initialized: -32001,
  unknown_scan: -32002,
  unknown_finding: -32003,
  scan_failed: -32004,
  output_failed: -32005,
  shutting_down: -32006,
  not_applicable: -32007,
  unknown_node: -32008,
  record_failed: -32009,
} as const;
/** A stable engine error kind. */
export type RpcErrorKind = keyof typeof RPC_ERROR_CODES;

/** A program name and version. */
export interface PeerInfo {
  name: string;
  version: string;
}

/** `initialize` params. */
export interface InitializeParams {
  schema: string;
  client: PeerInfo;
  /** Absolute path of the engine's state directory, outside every scanned tree. */
  state_dir: string;
}

/** `initialize` result. */
export interface InitializeResult {
  schema: string;
  engine: PeerInfo;
  methods: string[];
}

/**
 * The `diff` param of `scan` (docs/rpc.md section 3.2): exactly one of `base` (a Git revision,
 * with an optional absolute `git` program) and `changed_files` (an absolute path), and optionally
 * `base_results` (the absolute path of the JSON report of a scan of the base).
 */
export type DiffParams =
  | { base: string; git?: string; base_results?: string }
  | { changed_files: string; base_results?: string };

/** `scan` params: `config` fields left out take `ScanConfig::default()`. */
export interface ScanParams {
  /** Absolute, canonical path of the directory to scan. */
  root: string;
  config: Partial<ScanConfig>;
  /** A diff scan: the whole tree is analysed, the reports list what the change touches. */
  diff?: DiffParams;
  /**
   * Absolute path of the Git program the file universe's Git listing may run (a file outside
   * `root`). `EngineClient.scan` adds the one on the CLI's search path when this is left out.
   */
  git?: string;
}

/** Where a diff scan's change set came from. */
export const DIFF_SOURCES = ['git', 'changed-files'] as const;
export type DiffSource = (typeof DIFF_SOURCES)[number];

/** Whether a diff scan could read its change set. */
export const DIFF_STATES = ['applied', 'base-unavailable'] as const;
export type DiffState = (typeof DIFF_STATES)[number];

/** Whether a diff scan's base results were available. */
export const BASE_RESULTS_STATES = ['not-given', 'read', 'incomplete', 'unreadable'] as const;
export type BaseResultsState = (typeof BASE_RESULTS_STATES)[number];

/** The base results a diff scan read (`hunterkai_report::BaseResults`). */
export interface BaseResults {
  state: BaseResultsState;
  findings: number;
  /** Engine text; escape before display. */
  reason?: string;
}

/** A changed source file a diff scan left out, or a folder of them (`hunterkai_report::SkippedChange`). */
export interface SkippedChange {
  /** The file, or the folder that was left out as a whole. Repository text: escape before display. */
  path: string;
  /** Why, as the coverage ledger says it: `skipped` with a rule, or `capped`. */
  status: string;
  rule?: SkipRule;
  /** How many changed source files the folder holds. */
  files?: number;
}

/** The changed source files a diff scan left out (`hunterkai_report::SkippedChanges`). */
export interface SkippedChanges {
  files: number;
  /** Of those, the files an ignore rule of the repository matches: `--fail-on` fails on any. */
  ignored: number;
  /** The first of them, the ignored ones before the others. */
  named: SkippedChange[];
}

/** What the `scan` summary says about a diff scan (`hunterkai_engine::diff::DiffSummary`). */
export interface DiffSummary {
  source: DiffSource;
  /** The base revision as given. User text: escape before display. */
  base?: string;
  /** The merge base the tree was compared with. */
  base_commit?: string;
  state: DiffState;
  /** Why the change set could not be read (engine text; escape before display). */
  reason?: string;
  changed_files: number;
  whole_files: number;
  changed_lines: number;
  /** Absent when the scan left out no changed source file. */
  skipped_changes?: SkippedChanges;
  unmatched_entries: number;
  invalid_entries: number;
  base_results: BaseResults;
  /** The selected findings, by tier. */
  selected: CandidateTotals;
  /** The selected findings that count as new (the ones `--fail-on` counts). */
  new: CandidateTotals;
}

/** Summary of a finished scan. */
export interface ScanSummary {
  schema: string;
  engine_version: string;
  mode: Mode;
  trusted: boolean;
  universe: UniverseKind;
  /** How the results were derived: `cold` for every scan today. */
  derivation?: Derivation;
  files: FileTotals;
  findings: TierCounts;
  candidates: CandidateTotals;
  wall_ms: number;
  /** Findings in test scope, by tier (counted in `findings`, left out of the default views). */
  test_scope?: TierCounts;
  /** What the in-tree review records did in a trusted scan. */
  review?: ReviewCounts;
  /** Set for a diff scan. */
  diff?: DiffSummary;
  /** Sinks reached by taint whose (sink, class) group got no witness: the ledger's rows (absent when none). */
  sinks_without_witness?: number;
  /** The scheme of the run's occurrence ids (`v2`); a run that names none has `v1` ids. */
  occurrence_scheme?: string;
  /** Python and JavaScript/TypeScript files of the tree, analysed or not; 0 means there was no program to check. */
  source_files?: number;
  /**
   * Sentences to show beside the counts, which would mislead without them (engine text; absent when none):
   * those of `failures`, that requests of a web framework without a model are not followed, or that
   * findings are only plausible because their rules are held for review.
   */
  notices?: string[];
  /** One sentence for each stage of the scan that failed and left findings out (engine text; absent when none did). */
  failures?: string[];
}

/** `ScanSummary.review`. */
export interface ReviewCounts {
  /** Findings a dismissal or an inline ignore marker covers. */
  dismissed: number;
  /** Findings the baseline accepts. */
  baselined: number;
  /**
   * Dismissals and baseline entries whose finding's evidence or scope, or the number of findings
   * just like it, changed: open again.
   */
  lapsed: number;
}

/** `scan` result. */
export interface ScanResult {
  scan_id: string;
  summary: ScanSummary;
}

/**
 * The `scope` of `findings`: every finding, the findings a diff scan selected, or the selected
 * findings that count as new. For a full scan all three are every finding.
 */
export const SELECTION_SCOPES = ['all', 'selected', 'new'] as const;
export type SelectionScope = (typeof SELECTION_SCOPES)[number];

/** `findings` params. */
export interface FindingsParams {
  scan_id: string;
  tiers?: Tier[];
  dispositions?: Disposition[];
  offset?: number;
  limit?: number;
  /** Also return findings in test scope (default false). */
  include_tests?: boolean;
  scope?: SelectionScope;
}

/** `findings` result. */
export interface FindingsResult {
  scan_id: string;
  total: number;
  offset: number;
  findings: Finding[];
  /** Matching findings left out because they are in test scope. */
  tests_hidden?: number;
}

/** `explain` params: `id` plus exactly one of `scan_id` and `root`. */
export type ExplainParams = {
  id: string;
  /** Also the rest of the fix note: the code examples, and when the finding does not apply (default false). */
  full?: boolean;
  /** Also the engine's own facts: spec atoms, call edges, the region analysed, ids (default false). */
  details?: boolean;
} & ({ scan_id: string } | { root: string });

/** `explain` result. */
export interface ExplainResult {
  scan_id: string;
  finding: Finding;
  /** Engine-rendered plain text, already escaped. */
  text: string;
}

/** `coverage` params. */
export interface CoverageParams {
  scan_id: string;
  files?: boolean;
  max_chars?: number;
}

/** `coverage` result. */
export interface CoverageResult {
  scan_id: string;
  /** The version of the engine that made the scan; absent from an engine that does not say. */
  engine_version?: string;
  /** The hash of the accepted route policy the scan checked the routes against; absent when none was in force. */
  policy_hash?: string;
  /** What failed in the scan, as `ScanSummary.failures`. */
  failures?: string[];
  ledger: CoverageLedger;
  files_omitted: number;
  dirs_omitted: number;
  /** Engine-rendered summary, already escaped. */
  text: string;
  truncated: boolean;
}

/** `slice` params. */
export interface SliceParams {
  scan_id: string;
  id: string;
  max_chars?: number;
}

/** The role of a node a claim atom may cite. */
export const SLICE_NODE_ROLES = ['source', 'step', 'sink', 'guard', 'sanitizer'] as const;
/** The role of a slice node. */
export type SliceNodeRole = (typeof SLICE_NODE_ROLES)[number];

/** A node of a slice that claim atoms may cite. */
export interface SliceNode {
  node: number;
  role: SliceNodeRole;
  /** The engine's own words and spec atom ids; it quotes nothing of the repository. */
  label: string;
}

/** `slice` result. */
export interface SliceResult {
  scan_id: string;
  id: string;
  occurrence_id: string;
  class: VulnClass;
  tier: Tier;
  /** Version of the engine's redaction function. */
  redaction: string;
  /** The witness id that claim atoms cite. */
  witness: string;
  /** Redacted slice text. */
  text: string;
  truncated: boolean;
  nodes: SliceNode[];
  unresolved_calls: string[];
  incomplete_regions: number;
  /**
   * The finding's hand-written source atoms: the ids a `source_controlled` atom may cite. An
   * engine may leave it out.
   */
  source_atoms?: string[];
  /**
   * The position a `reaches_position` atom names to verify. An engine may leave it out.
   */
  position?: SinkPosition;
  /**
   * The finding's first blocking cause, when it has one (for example `judge-unconfirmed` after a
   * judge could not confirm the candidate). An engine may leave it out.
   */
  blocking_cause?: BlockingCause;
}

/** Why an eligible candidate was not judged. */
export const NOT_JUDGED_REASONS = [
  'budget',
  'provider_error',
  'refused',
  'invalid_output',
  'timeout',
  'cancelled',
] as const;
/** Why an eligible candidate was not judged. */
export type NotJudgedReason = (typeof NOT_JUDGED_REASONS)[number];

/** Who judged a candidate. */
export interface Judge {
  kind: 'byok' | 'agent';
  role: 'hunter' | 'skeptic';
  provider?: string;
  model?: string;
  /** Version of the prompt the judge received. */
  prompt?: string;
}

/** Token usage and cost of one model call, as booked against the budget. */
export interface CallUsage {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  cost_usd: number;
  /** True when the provider returned no usage and the reserved worst case was booked. */
  cost_is_upper_bound: boolean;
  price_table_date: string;
}

/** `submit_claims` params: exactly one of `atoms` and `not_judged`. */
export type SubmitClaimsParams = {
  scan_id: string;
  id: string;
  judge: Judge;
  usage?: CallUsage;
} & ({ atoms: ClaimAtom[] } | { not_judged: NotJudgedReason });

/** The engine's verdict on one submitted atom. */
export interface AtomCheck {
  index: number;
  verified: boolean;
  reason?: string;
}

/** What the engine made of a skeptic's objection (`docs/rpc.md`, section 3.7). */
export const OBJECTION_STATES = ['certified', 'disputed', 'refused'] as const;
/** An objection state: certified (the finding is Unresolved), disputed (it stays listed), refused. */
export type ObjectionState = (typeof OBJECTION_STATES)[number];

/** A skeptic's objection as `submit_claims` reports it. */
export interface ObjectionVerdict {
  state: ObjectionState;
  /** The node cited (certified and disputed objections). */
  node?: number;
  /** The mechanism the model named (model text; certified and disputed objections). */
  mechanism?: string;
  /** Engine text: what it certified, why it could not, or why it refused the objection. */
  reason: string;
  /** Where the cited node is, when the engine located it (repository data). */
  location?: { path: string; line: number };
}

/** A hunter's complete claim kept a candidate only by the checks on the finding's chop. */
export interface GuardedChop {
  /** How many checks the record lists on the chop. */
  guards: number;
  /** Engine text, naming the first located check (repository data in the place). */
  reason: string;
}

/** `submit_claims` result. */
export interface SubmitClaimsResult {
  scan_id: string;
  id: string;
  atoms: AtomCheck[];
  tier: Tier;
  blocking_cause?: BlockingCause;
  /** Present for a skeptic's submission that holds a `neutralizer_at`. */
  objection?: ObjectionVerdict;
  /** Present when the checks on the chop alone kept a complete hunter claim a candidate. */
  guarded_chop?: GuardedChop;
}

/** Report formats. */
export const REPORT_FORMATS = ['text', 'json', 'sarif', 'md'] as const;
/** A report format. */
export type ReportFormat = (typeof REPORT_FORMATS)[number];

/** `report` params. */
export interface ReportParams {
  scan_id: string;
  format: ReportFormat;
  /** Absolute path; the engine writes the report there. */
  output?: string;
  show?: Tier[];
  sarif_include?: Tier[];
  limit?: number;
  max_chars?: number;
  /** List findings in test scope too (default false; `json` always carries them). */
  include_tests?: boolean;
  /** List the routes in `text`, and in the `text` and `md` reports of a diff scan (default false). */
  routes?: boolean;
}

/** `report` result: `path` when the engine wrote a file, `content` otherwise. */
export interface ReportResult {
  scan_id: string;
  format: ReportFormat;
  path?: string;
  content?: string;
  truncated?: boolean;
  bytes: number;
  findings: number;
}

// ---------------------------------------------------------------------------------------------
// Graph queries (docs/rpc.md sections 3.11 to 3.14)
// ---------------------------------------------------------------------------------------------

/** A place in the scanned repository: path (raw, secrets masked), 1-based line and column (0 when unknown). */
export interface Place {
  path: string;
  line: number;
  col: number;
}

/** A node of the scan's graph, as `expand` describes it. */
export interface GraphNode {
  node: number;
  /** Display id of the finding whose slice holds the node. */
  finding: string;
  role: SliceNodeRole;
  /** The label of the node in its `slice`. */
  label: string;
  /** 1-based place on the whole witness (witness steps only). */
  step?: number;
  /** Length of the whole witness (witness steps only). */
  steps?: number;
  location?: Place;
  /** Name of the enclosing function: repository data, escape before display. */
  symbol?: string;
  /** Function id of the enclosing function, when the call graph names it. */
  function?: number;
}

/** A node of another witness at the same code site. */
export interface SameSiteNode {
  node: number;
  finding: string;
  role: SliceNodeRole;
  step: number;
  steps: number;
  previous?: number;
  next?: number;
}

/** A located site of a guard node's check. */
export interface CheckSiteRef {
  location: Place;
  function?: number;
}

/** `expand` params. */
export interface ExpandParams {
  scan_id: string;
  node: number;
  max_chars?: number;
}

/** `expand` result. */
export interface ExpandResult {
  scan_id: string;
  node: GraphNode;
  class: VulnClass;
  tier: Tier;
  previous?: GraphNode;
  next?: GraphNode;
  omitted_before?: number;
  omitted_after?: number;
  same_site?: SameSiteNode[];
  same_site_total?: number;
  sites?: CheckSiteRef[];
  /** Engine-rendered plain text, already escaped. */
  text: string;
  truncated: boolean;
}

/** `callers` params: `scan_id` plus exactly one of `node` and `function`. */
export type CallersParams = {
  scan_id: string;
  offset?: number;
  limit?: number;
  max_chars?: number;
} & ({ node: number } | { function: number });

/** How a call reaches a function of the scan. */
export const CALL_VIAS = ['direct', 'constructor', 'callback'] as const;
/** How a call reaches a function of the scan. */
export type CallVia = (typeof CALL_VIAS)[number];

/** A witness stepping from the calling function into the callee. */
export interface WitnessEntry {
  finding: string;
  from: number;
  to: number;
}

/** One call into a function. */
export interface CallerEntry {
  /** Function id of the calling function. */
  function: number;
  name: string;
  /** The call site. */
  location: Place;
  edge: EdgeTier;
  via: CallVia;
  name_based?: boolean;
  /** Witness step nodes inside the call site. */
  nodes: number[];
  witness_entries: WitnessEntry[];
}

/** A registration of a function as a handler by a route rule. */
export interface RouteEntry {
  rule: string;
  location: Place;
  /** The route when it is a string constant: repository data, escape before display. */
  route?: string;
}

/** `callers` result. */
export interface CallersResult {
  scan_id: string;
  function: { function: number; name: string; location: Place };
  total: number;
  offset: number;
  callers: CallerEntry[];
  routes: RouteEntry[];
  routes_total: number;
  calls_omitted: number;
  text: string;
  truncated: boolean;
}

/** `guards` params. */
export interface GuardsParams {
  scan_id: string;
  node: number;
  max_chars?: number;
}

/** Where a check site lies relative to the witness up to the node (source order only). */
export const CHECK_POSITIONS = ['before-step', 'before-call', 'in-step-function', 'elsewhere'] as const;
/** Where a check site lies relative to the witness. */
export type CheckPosition = (typeof CHECK_POSITIONS)[number];

/** A located check site with its position. */
export interface GuardSite {
  location: Place;
  position: CheckPosition;
  function?: number;
  step_node?: number;
  call?: Place;
}

/** One guard node of the chop. */
export interface GuardEntry {
  node: number;
  description: string;
  label: string;
  sites: GuardSite[];
}

/** `guards` result. */
export interface GuardsResult {
  scan_id: string;
  node: number;
  finding: string;
  witness: string;
  /** Always `unproven` in this version: no control flow is recorded. */
  dominance: 'unproven';
  total: number;
  guards: GuardEntry[];
  checks_before_node: number;
  sites_omitted: number;
  sanitizers: Array<{ node: number; label: string }>;
  region_complete: boolean;
  text: string;
  truncated: boolean;
}

/** `list_validated` params. */
export interface ListValidatedParams {
  scan_id: string;
  offset?: number;
  limit?: number;
  max_chars?: number;
}

/** A finding the engine raised after re-checking claim atoms. */
export interface ValidatedFinding {
  id: string;
  occurrence_id: string;
  class: VulnClass;
  title: string;
  tier: Tier;
  location: Place;
  judge?: Judge;
  atoms?: number;
  verified?: number;
  received_at?: string;
}

/** `list_validated` result. */
export interface ListValidatedResult {
  scan_id: string;
  total: number;
  offset: number;
  findings: ValidatedFinding[];
  text: string;
  truncated: boolean;
}

/** Scan phases reported in `progress` notifications. */
export const PROGRESS_PHASES = [
  'started',
  'universe',
  'parse',
  'lower',
  'bind',
  'taint',
  'misuse',
  'tier',
  'write',
  'done',
] as const;
/** A scan phase. */
export type ProgressPhase = (typeof PROGRESS_PHASES)[number];

/** `progress` notification params. */
export interface ProgressParams {
  scan_id: string;
  phase: ProgressPhase;
  done: number;
  total: number | null;
}

// ---------------------------------------------------------------------------------------------
// Route inventory and route policy (hunterkai_core::inventory; docs/rpc.md sections 3.22 to 3.24)
// ---------------------------------------------------------------------------------------------

/** What a check on a route establishes (`RouteCheckKind`, kebab-case). */
export const ROUTE_CHECK_KINDS = ['authentication', 'role', 'ownership', 'unclassified'] as const;
/** A route check kind. */
export type RouteCheckKind = (typeof ROUTE_CHECK_KINDS)[number];

/** How a check reaches a route (`RouteCheckVia`, kebab-case). */
export const ROUTE_CHECK_VIAS = [
  'decorator',
  'middleware',
  'dependency',
  'call',
  'read',
  'base',
  'listed',
  'principal-test',
] as const;
/** How a check reaches a route. */
export type RouteCheckVia = (typeof ROUTE_CHECK_VIAS)[number];

/** What made a check's kind known (`CheckBasis`, kebab-case). */
export const CHECK_BASES = ['spec', 'inferred', 'policy', 'none'] as const;
/** What made a check's kind known. */
export type CheckBasis = (typeof CHECK_BASES)[number];

/** Whether an object read by a request key is limited to the caller (`Ownership`). */
export const OWNERSHIPS = ['filtered', 'checked', 'unchecked'] as const;
/** Whether an object read is limited to the caller. */
export type Ownership = (typeof OWNERSHIPS)[number];

/** What an Assist pointer is about (`PointerKind`). */
export const POINTER_KINDS = ['unchecked-object-read', 'missing-sibling-check'] as const;
/** What an Assist pointer is about. */
export type PointerKind = (typeof POINTER_KINDS)[number];

/** Whether a route policy is in force (`PolicyState`). */
export const POLICY_STATES = [
  'none',
  'ignored-untrusted',
  'invalid',
  'draft',
  'unaccepted',
  'changed',
  'accepted',
] as const;
/** A route policy's state. */
export type PolicyState = (typeof POLICY_STATES)[number];

/** The route policy of a scan, as the engine found it (`PolicySummary`). */
export interface PolicySummary {
  state: PolicyState;
  /** Its in-tree path, or `configuration outside the tree`. Repository data. */
  source?: string;
  /** `blake3-` and the BLAKE3 hash of the policy's LF-normalised bytes. */
  hash?: string;
  rules: number;
  /** Policy findings of the scan (0 unless the policy is accepted). */
  violations: number;
  accepted_by?: string;
  accepted_at?: string;
  /** Why the policy is not in force, engine-written. */
  detail?: string;
}

/** One check found on a route's way to its handler. */
export interface InventoryCheck {
  kind: RouteCheckKind;
  via: RouteCheckVia;
  basis: CheckBasis;
  /** An API path or a function of the project. Repository data when it names project code. */
  name: string;
  rule: string | null;
  location: Place | null;
}

/** A call in a route's handler that reads a stored object by a key. */
export interface InventoryObjectRead {
  /** Repository data. */
  model: string;
  call: string;
  rule: string;
  request_key: boolean;
  ownership: Ownership;
  location: Place;
  ownership_location: Place | null;
}

/** One route of the inventory, as the `inventory` method lists it. */
export interface InventoryRoute {
  /** `rt1-` and 16 hex characters. */
  id: string;
  /** Upper case, or `ANY`. */
  method: string;
  /** Absent for an action and for a path that is not a constant. Repository data. */
  path: string | null;
  /** An endpoint without a path of its own (a Server Action). */
  action: boolean;
  /** The spec pack (`python/flask`). */
  framework: string;
  /** The route rule (a spec-pack row id). */
  rule: string;
  registration: Place;
  handler: { name: string; location: Place };
  /** Routes of one group are siblings. */
  group: string;
  checks: InventoryCheck[];
  reads_principal: boolean;
  object_reads: InventoryObjectRead[];
}

/** An Assist pointer: a review pointer, never a finding, never a percentage. */
export interface InventoryPointer {
  rank: number;
  kind: PointerKind;
  /** The route's id. */
  route: string;
  siblings: number;
  siblings_with: number;
  check: string | null;
  model: string | null;
  location: Place;
  /** Engine-written. */
  message: string;
}

/** `inventory` params. */
export interface InventoryParams {
  scan_id: string;
  offset?: number;
  /** Routes listed (default 50, at most 200). */
  limit?: number;
  /** Pointers listed (default 20, at most 200). */
  pointers?: number;
  max_chars?: number;
}

/** `inventory` result. */
export interface InventoryResult {
  scan_id: string;
  total: number;
  offset: number;
  routes: InventoryRoute[];
  routes_omitted: number;
  /** Registrations and mounts in test, fixture or example code, left out. */
  test_code_registrations: number;
  pointers: InventoryPointer[];
  pointers_total: number;
  unresolved_total: number;
  frameworks: string[];
  policy: PolicySummary;
  /** Engine-rendered, escaped. */
  text: string;
  truncated: boolean;
}

/** `policy_draft` params. */
export interface PolicyDraftParams {
  scan_id: string;
}

/** `policy_draft` result: a draft policy (YAML marked `draft: true`) for a person to review. */
export interface PolicyDraftResult {
  scan_id: string;
  content: string;
  rules: number;
  routes: number;
  rules_omitted: number;
  routes_unwritable: number;
}

/** `policy_check` params. */
export interface PolicyCheckParams {
  /** Absolute path of an existing directory. */
  root: string;
  /** Read the in-tree policy as a trusted scan would (default false). */
  trusted?: boolean;
  /** Absolute path of a policy kept outside the tree. */
  policy_file?: string;
  max_chars?: number;
}

/** `policy_check` result. */
export interface PolicyCheckResult {
  policy: PolicySummary;
  draft: boolean;
  /** Absent when the policy is missing, not read or not valid. */
  rules: { routes: number; objects: number; checks: number; default: string | null } | null;
  /** The policy and its rules, engine-rendered and escaped, for a person to review. */
  text: string;
  truncated: boolean;
}

/** The acceptance record `hunterkai policy accept` writes beside a policy (`<stem>-acceptance.json`). */
export interface PolicyAcceptance {
  version: 1;
  /** The `policy_check` hash of the policy that was accepted. */
  policy_hash: string;
  accepted_by: string;
  /** RFC 3339, UTC. */
  accepted_at: string;
}

/** A check of a route as a JSON or SARIF report carries it (absent fields are left out). */
export interface ReportRouteCheck {
  kind: RouteCheckKind;
  via: RouteCheckVia;
  basis: CheckBasis;
  /** An API path or a function of the project. Repository data. */
  name: string;
  rule?: string;
  location?: Place;
}

/** An object read of a route as a JSON or SARIF report carries it. */
export interface ReportObjectRead {
  /** Repository data. */
  model: string;
  call: string;
  rule: string;
  request_key: boolean;
  ownership: Ownership;
  location: Place;
  ownership_location?: Place;
}

/** A route as a JSON or SARIF report carries it. */
export interface ReportRoute {
  id: string;
  method: string;
  /** `null` for an action and for a path that is not a constant. Repository data. */
  path: string | null;
  action: boolean;
  framework: string;
  rule: string;
  registration: Place;
  handler: { name: string; location: Place };
  group: string;
  reads_principal: boolean;
  checks: ReportRouteCheck[];
  object_reads: ReportObjectRead[];
  /** Checks left out of this route's listing at the format's bound. */
  checks_omitted?: number;
  /** Object reads left out of this route's listing at the format's bound. */
  object_reads_omitted?: number;
}

/** An Assist pointer as a JSON or SARIF report carries it: a review pointer, never a finding. */
export interface ReportPointer {
  rank: number;
  kind: PointerKind;
  route: string;
  siblings: number;
  siblings_with: number;
  check?: string;
  model?: string;
  location: Place;
  message: string;
}

/**
 * The route inventory a JSON report carries under `route_inventory`, and a SARIF report as the
 * run property `hk.routes`, never as results (docs/rpc.md section 3.8). Whole while it fits the
 * format's bounds (`complete: true`); otherwise a bounded summary with every count and
 * `full_inventory`, which names the run's `inventory.json`.
 */
export interface ReportRouteInventory {
  version: number;
  /** Every route, pointer and registration of the inventory is listed. */
  complete: boolean;
  /** Routes in the inventory. */
  total: number;
  /** Routes listed here. */
  listed: number;
  routes: ReportRoute[];
  routes_omitted: number;
  test_code_registrations: number;
  pointers: ReportPointer[];
  pointers_total: number;
  /** Registrations that could not be resolved (`reason`: `unresolved-handler`, `unresolved-path`, `unresolved-mount` or `capped`). */
  unresolved: Array<{ rule: string; reason: string; location: Place }>;
  unresolved_total: number;
  frameworks: string[];
  policy: PolicySummary;
  /** What the inventory is worth, engine-written. */
  statement: string;
  /** Present when the listing is a bounded summary. */
  full_inventory?: { file: 'inventory.json'; scan_id: string; note: string };
}
