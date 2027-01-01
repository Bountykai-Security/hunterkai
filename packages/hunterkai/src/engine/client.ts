/**
 * Typed engine methods (docs/rpc.md section 3), with every result validated.
 *
 * @module
 */

import type { z } from 'zod';

import type {
  CallersParams,
  CallersResult,
  CoverageParams,
  CoverageResult,
  ExpandParams,
  ExpandResult,
  ExplainParams,
  ExplainResult,
  FindingsParams,
  FindingsResult,
  GuardsParams,
  GuardsResult,
  InventoryParams,
  InventoryResult,
  ListValidatedParams,
  ListValidatedResult,
  PolicyCheckParams,
  PolicyCheckResult,
  PolicyDraftParams,
  PolicyDraftResult,
  ReportParams,
  ReportResult,
  ScanParams,
  ScanResult,
  SliceParams,
  SliceResult,
  SubmitClaimsParams,
  SubmitClaimsResult,
} from '../types.js';
import { EngineIncompatibleError, EngineProtocolError } from './errors.js';
import type { RequestOptions } from './rpc.js';
import {
  CallersResultSchema,
  CoverageResultSchema,
  ExpandResultSchema,
  ExplainResultSchema,
  FindingsResultSchema,
  GuardsResultSchema,
  InventoryResultSchema,
  ListValidatedResultSchema,
  PolicyCheckResultSchema,
  PolicyDraftResultSchema,
  ReportResultSchema,
  ScanResultSchema,
  SliceResultSchema,
  SubmitClaimsResultSchema,
  describeIssues,
} from './schema.js';
import {
  BaselineListSchema,
  BaselineResultSchema,
  BundleResultSchema,
  DismissResultSchema,
  DismissalListSchema,
  RemoveDismissalResultSchema,
  VerifyResultSchema,
  type BaselineList,
  type BaselineResult,
  type BundleParams,
  type BundleResult,
  type DismissParams,
  type DismissResult,
  type DismissalList,
  type ListRecordsParams,
  type RemoveDismissalParams,
  type RemoveDismissalResult,
  type VerifyParams,
  type VerifyResult,
  type WriteBaselineParams,
} from './review-schema.js';
import type { EngineSupervisor } from './supervisor.js';

/** Time limits, in milliseconds. */
export interface EngineTimeouts {
  /** Ordinary requests. */
  requestMs: number;
  /** A scan fails when the engine sends nothing (no progress) for this long. */
  scanIdleMs: number;
}

/** Default time limits. */
export const DEFAULT_TIMEOUTS: EngineTimeouts = {
  requestMs: 120_000,
  scanIdleMs: 300_000,
};

/** The engine's RPC methods, typed. */
export class EngineClient {
  private readonly supervisor: EngineSupervisor;
  private readonly timeouts: EngineTimeouts;

  constructor(supervisor: EngineSupervisor, timeouts: EngineTimeouts = DEFAULT_TIMEOUTS) {
    this.supervisor = supervisor;
    this.timeouts = timeouts;
  }

  /**
   * Run a scan to completion. Progress goes to the supervisor's `onProgress`. Unless `params`
   * names one, the Git program found on the CLI's search path goes with it, for the universe's
   * Git listing.
   */
  async scan(params: ScanParams, options: { signal?: AbortSignal } = {}): Promise<ScanResult> {
    // No total limit: a large scan may take long. It fails only when the engine goes silent.
    const request: RequestOptions = { timeoutMs: 0, idleTimeoutMs: this.timeouts.scanIdleMs };
    if (options.signal) request.signal = options.signal;
    return this.call('scan', await this.withGit(params), ScanResultSchema, { ...request, retry: false });
  }

  /** `params` with the Git program the engine may run for a scan of `params.root`, when found. */
  private async withGit<P extends { root: string; git?: string }>(params: P): Promise<P> {
    if (params.git !== undefined) return params;
    const git = await this.supervisor.gitProgram(params.root);
    return git === undefined ? params : { ...params, git };
  }

  /** List findings of a scan. */
  findings(params: FindingsParams): Promise<FindingsResult> {
    return this.call('findings', params, FindingsResultSchema);
  }

  /** One finding's evidence chain, rendered by the engine. */
  explain(params: ExplainParams): Promise<ExplainResult> {
    return this.call('explain', params, ExplainResultSchema);
  }

  /** The coverage ledger and its rendered summary. */
  coverage(params: CoverageParams): Promise<CoverageResult> {
    return this.call('coverage', params, CoverageResultSchema);
  }

  /** The redacted evidence slice of one flow finding. */
  slice(params: SliceParams): Promise<SliceResult> {
    return this.call('slice', params, SliceResultSchema);
  }

  /** Submit a judge's claim atoms, or why it did not judge. */
  submitClaims(params: SubmitClaimsParams): Promise<SubmitClaimsResult> {
    return this.call('submit_claims', params, SubmitClaimsResultSchema);
  }

  /** A node of a finished scan with its neighbours on the recorded witnesses. */
  expand(params: ExpandParams): Promise<ExpandResult> {
    return this.call('expand', params, ExpandResultSchema);
  }

  /** The calls into a function of the scan, and its registrations as a handler. */
  callers(params: CallersParams): Promise<CallersResult> {
    return this.call('callers', params, CallersResultSchema);
  }

  /** The checks on the chop of a node's witness that could guard it (dominance unproven). */
  guards(params: GuardsParams): Promise<GuardsResult> {
    return this.call('guards', params, GuardsResultSchema);
  }

  /** The findings the engine raised after re-checking claim atoms. */
  listValidated(params: ListValidatedParams): Promise<ListValidatedResult> {
    return this.call('list_validated', params, ListValidatedResultSchema);
  }

  /** Record a person's dismissal of one finding (the engine writes the file in the tree). */
  dismiss(params: DismissParams): Promise<DismissResult> {
    return this.call('dismiss', params, DismissResultSchema);
  }

  /** Remove the dismissal of one finding. */
  removeDismissal(params: RemoveDismissalParams): Promise<RemoveDismissalResult> {
    return this.call('remove_dismissal', params, RemoveDismissalResultSchema);
  }

  /** The dismissal files of a repository, compared with its latest (or a given) scan. */
  listDismissals(params: ListRecordsParams): Promise<DismissalList> {
    return this.call('list_dismissals', params, DismissalListSchema);
  }

  /** Write the repository's baseline from a scan's open findings. */
  writeBaseline(params: WriteBaselineParams): Promise<BaselineResult> {
    return this.call('write_baseline', params, BaselineResultSchema);
  }

  /** The repository's baseline, compared with its latest (or a given) scan. */
  readBaseline(params: ListRecordsParams): Promise<BaselineList> {
    return this.call('read_baseline', params, BaselineListSchema);
  }

  /** Export a scan's verify bundle (to `output` when given). */
  bundle(params: BundleParams): Promise<BundleResult> {
    return this.call('bundle', params, BundleResultSchema);
  }

  /**
   * Re-derive a verify bundle cold from a checkout. Like a scan, it has no total time limit, and
   * the Git program found on the CLI's search path goes with it unless `params` names one.
   */
  async verify(params: VerifyParams, options: { signal?: AbortSignal } = {}): Promise<VerifyResult> {
    const request: RequestOptions = { timeoutMs: 0, idleTimeoutMs: this.timeouts.scanIdleMs };
    if (options.signal) request.signal = options.signal;
    return this.call('verify', await this.withGit(params), VerifyResultSchema, { ...request, retry: false });
  }

  /** The route inventory of a finished scan, a page at a time (read-only). */
  inventory(params: InventoryParams): Promise<InventoryResult> {
    return this.call('inventory', params, InventoryResultSchema);
  }

  /** A draft route policy built from a scan's inventory (the engine writes no file). */
  policyDraft(params: PolicyDraftParams): Promise<PolicyDraftResult> {
    return this.call('policy_draft', params, PolicyDraftResultSchema);
  }

  /** A route policy as a scan would find it, described for a person to review. */
  policyCheck(params: PolicyCheckParams): Promise<PolicyCheckResult> {
    return this.call('policy_check', params, PolicyCheckResultSchema);
  }

  /** Render (and optionally write) a report. */
  async report(params: ReportParams): Promise<ReportResult> {
    const result = await this.call('report', params, ReportResultSchema);
    if (params.output !== undefined ? result.path === undefined : result.content === undefined) {
      throw new EngineProtocolError(
        params.output !== undefined
          ? 'the engine did not say where it wrote the report'
          : 'the engine returned no report content',
      );
    }
    return result;
  }

  private async call<S extends z.ZodType>(
    method: string,
    params: unknown,
    schema: S,
    options: RequestOptions & { retry?: boolean } = {},
  ): Promise<z.infer<S>> {
    if (!this.supervisor.supports(method)) {
      throw new EngineIncompatibleError(`this engine does not provide ${method} yet; update hunterkai`);
    }
    const raw = await this.supervisor.request(method, params, {
      timeoutMs: this.timeouts.requestMs,
      retry: true,
      ...options,
    });
    const parsed = schema.safeParse(raw);
    if (!parsed.success) {
      throw new EngineProtocolError(`the engine sent an invalid ${method} result: ${describeIssues(parsed.error)}`);
    }
    return parsed.data as z.infer<S>;
  }
}
