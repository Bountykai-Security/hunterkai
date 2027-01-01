/**
 * `hunterkai scan [path]` and `hunterkai audit <path>`.
 *
 * With `--diff <base>` (or `--changed-files <file>`) the scan is a diff scan: the engine analyses
 * the whole tree, and the report lists the findings whose evidence touches what changed (or that
 * are new since `--base-results`). `--fail-on` then counts new findings only, and defaults to
 * candidates and every stronger tier. A base the engine cannot read is reported as such, every
 * finding is listed, and every finding counts as new. A changed source file that an ignore rule of
 * the repository hides from the scan fails it too.
 *
 * A full scan with `--fail-on` that finds no Python or JavaScript/TypeScript file ends with
 * status 3: a wrong path in a CI job must not pass. A diff scan never does: a change to the
 * documentation alone has nothing to check.
 *
 * Any scan in which a stage failed ends with status 3 too, after its report, because findings may
 * be missing; when a finding matched `--fail-on` all the same, it ends with 1.
 *
 * So does a `--byok` scan with `validated` in `--fail-on` when nothing matched and the model gave no
 * full answer about a candidate that could count, because a call failed or was cancelled: with an
 * answer the candidate might be Validated. With any `--fail-on` it does when not one candidate was
 * judged because calls to the provider failed (a refused key, no credit, an outage). A budget that is
 * spent, a refusal of the model and an answer that cannot be used are no failure.
 *
 * @module
 */

import { appendFile, stat } from 'node:fs/promises';
import path from 'node:path';

import { Budget } from '../byok/budget.js';
import { runFunnel, type CandidateOutcome, type FunnelResult } from '../byok/funnel.js';
import { formatUsd, usdToMicros } from '../byok/prices.js';
import { renderReceipt } from '../byok/receipt.js';
import { RejectedAnswerStore } from '../byok/rejected.js';
import { prepareByok, type ByokSetup } from '../byok/setup.js';
import {
  budgetLine,
  candidateLines,
  failedCall,
  failedCallCounts,
  noneJudged,
  renderJudgeSummary,
  stopLine,
  summarizeOutcomes,
} from '../byok/summary.js';
import type { EngineClient } from '../engine/client.js';
import { diffSummaryLine, gitDiffParams, hiddenChangesLine, revisionProblem } from '../engine/diff-scan.js';
import { locateGit } from '../engine/git.js';
import { EXIT, HunterkaiError, UsageError, errorMessage, type ExitCode } from '../errors.js';
import { escapeLine, sanitizeJsonText, sanitizeMultiline } from '../escape.js';
import { show } from '../io.js';
import {
  TIER_LABELS,
  type DiffParams,
  type ProgressParams,
  type ReportFormat,
  type ScanSummary,
  type SelectionScope,
  type Tier,
} from '../types.js';
import { prepareScanTarget, scanFailures, startEngine, type CommandContext } from './context.js';
import { checkBundleDestination, reportDestination } from './report-destination.js';

/** Options of `scan` and `audit`. */
export interface ScanOptions {
  byok?: boolean;
  /**
   * `true` (`--skeptic`) or `false` (`--no-skeptic`): whether this BYOK scan runs the skeptic pass,
   * whatever `byok.skeptic` says. Absent: as `byok.skeptic` says (off by default).
   */
  skeptic?: boolean;
  budget: number;
  format: ReportFormat;
  output?: string;
  show?: Tier[];
  failOn?: Tier[];
  sarifInclude?: Tier[];
  audit?: boolean;
  allowStalePrices?: boolean;
  /** List findings in test scope too, and let them match `--fail-on`. */
  includeTests?: boolean;
  /** List the routes in the text report too. */
  routes?: boolean;
  /** Also write the scan's verify bundle here (relative to the working directory). */
  bundle?: string;
  /** A diff scan against this Git revision. */
  diff?: string;
  /** A diff scan against this list of changed paths (relative to the scanned directory). */
  changedFiles?: string;
  /** The JSON report of a scan of the base. */
  baseResults?: string;
}

/** The `--fail-on` tiers of a diff scan that gives none: candidates and every stronger tier. */
export const DEFAULT_DIFF_FAIL_ON: readonly Tier[] = ['validated', 'validated-policy', 'misuse-present', 'candidate'];

/**
 * Check a base revision as the engine does: 1 to 256 characters, not starting with `-` (Git would
 * read an option), no whitespace and no control characters (`engine/diff-scan.ts`). Throws a
 * usage error.
 */
export function checkRevision(base: string): void {
  if (base.length === 0) throw new UsageError('--diff needs a base revision, for example origin/main');
  const problem = revisionProblem(base);
  if (problem !== undefined) throw new UsageError(`--diff: ${problem}`);
}

/**
 * The Git program a diff scan reads history with (`engine/git.ts`): `undefined` when there is
 * none; the engine then looks on its own search path, and reports the base as unavailable when
 * it finds none.
 */
export { locateGit };

/** An existing file named by an option, as an absolute path; a usage error otherwise. */
async function optionFile(ctx: CommandContext, option: string, value: string): Promise<string> {
  const absolute = path.resolve(ctx.io.cwd, value);
  let info;
  try {
    info = await stat(absolute);
  } catch {
    throw new UsageError(`${option}: ${show(value)} does not exist`);
  }
  if (!info.isFile()) throw new UsageError(`${option}: ${show(value)} is not a file`);
  return absolute;
}

/** The `diff` param of a scan, or `undefined` for a full scan. */
async function diffParams(ctx: CommandContext, options: ScanOptions, root: string): Promise<DiffParams | undefined> {
  if (options.diff !== undefined && options.changedFiles !== undefined) {
    throw new UsageError('give either --diff or --changed-files, not both');
  }
  if (options.diff === undefined && options.changedFiles === undefined) {
    if (options.baseResults !== undefined) throw new UsageError('--base-results needs --diff or --changed-files');
    return undefined;
  }
  const baseResults =
    options.baseResults === undefined ? undefined : await optionFile(ctx, '--base-results', options.baseResults);
  const extra = baseResults === undefined ? {} : { base_results: baseResults };
  if (options.diff !== undefined) {
    checkRevision(options.diff);
    return { ...(await gitDiffParams(options.diff, root, ctx.io.env, ctx.io.platform)), ...extra };
  }
  const list = await optionFile(ctx, '--changed-files', options.changedFiles ?? '');
  return { changed_files: list, ...extra };
}

/** At most this many candidates go to the funnel in one run. */
const MAX_FUNNEL_CANDIDATES = 10_000;

/** Prints at most one progress line per 100 ms, on a terminal only. */
export class ProgressLine {
  private last = 0;
  private visible = false;

  constructor(private readonly ctx: CommandContext) {}

  update(p: ProgressParams): void {
    if (!this.ctx.print.interactive) return;
    const now = Date.now();
    if (now - this.last < 100 && p.phase !== 'done') return;
    this.last = now;
    const count = p.total === null ? `${p.done}` : `${p.done}/${p.total}`;
    this.ctx.io.stderr.write(`\rscanning: ${p.phase} ${count}`.padEnd(60));
    this.visible = true;
  }

  clear(): void {
    if (!this.visible) return;
    this.ctx.io.stderr.write(`\r${' '.repeat(60)}\r`);
    this.visible = false;
  }
}

/**
 * The open candidates to judge (at most the cap, taken in engine order), and how many there are in
 * all. Those whose path holds a check come last, `guarded` of them: the engine never raises one of
 * these, so a budget that ends early is spent on the others first. A diff scan sends only the
 * candidates it selected.
 */
async function eligibleCandidates(
  client: EngineClient,
  scanId: string,
  includeTests: boolean,
  scope: SelectionScope,
): Promise<{ ids: string[]; guarded: number; total: number }> {
  const open: Array<{ id: string; guarded: boolean }> = [];
  let total = 0;
  for (let offset = 0; open.length < MAX_FUNNEL_CANDIDATES; ) {
    const page = await client.findings({
      scan_id: scanId,
      tiers: ['candidate'],
      dispositions: ['open'],
      offset,
      limit: 1000,
      ...(includeTests ? { include_tests: true } : {}),
      ...(scope === 'all' ? {} : { scope }),
    });
    total = page.total;
    for (const f of page.findings) open.push({ id: f.id, guarded: (f.guards_on_chop?.length ?? 0) > 0 });
    offset += page.findings.length;
    if (page.findings.length === 0 || offset >= page.total) break;
  }
  const sent = open.slice(0, MAX_FUNNEL_CANDIDATES);
  const guarded = sent.filter((c) => c.guarded);
  return { ids: [...sent.filter((c) => !c.guarded), ...guarded].map((c) => c.id), guarded: guarded.length, total };
}

/**
 * The candidates that keep a gate on Validated findings open after the judge ran: a call about them
 * failed ([`failedCall`]), and they count for the gate, whose findings are those of `scope`.
 */
async function undecidedCandidates(
  client: EngineClient,
  scanId: string,
  includeTests: boolean,
  scope: SelectionScope,
  outcomes: readonly CandidateOutcome[],
): Promise<CandidateOutcome[]> {
  const failed = outcomes.filter((o) => failedCall(o) !== undefined);
  if (failed.length === 0) return [];
  const { ids } = await eligibleCandidates(client, scanId, includeTests, scope);
  const counting = new Set(ids);
  return failed.filter((o) => counting.has(o.id));
}

async function runByok(
  ctx: CommandContext,
  client: EngineClient,
  scanId: string,
  setup: ByokSetup,
  budgetUsd: number,
  includeTests: boolean,
  scope: SelectionScope,
  skeptic: boolean,
  rejected: RejectedAnswerStore,
): Promise<FunnelResult> {
  const { ids: candidates, guarded, total } = await eligibleCandidates(client, scanId, includeTests, scope);
  if (total > candidates.length) {
    ctx.print.sentence(
      `BYOK: ${total} candidates; only the first ${candidates.length} in engine order are sent, ` +
        'the others stay "candidate, not yet judged"',
    );
  }
  const budget = new Budget(usdToMicros(budgetUsd));
  ctx.print.sentence(
    `BYOK: ${candidates.length} candidate(s) eligible for judging with ${setup.provider.id}/${setup.provider.model}` +
      `${skeptic ? ', with the skeptic pass' : ', without the skeptic pass'}; ` +
      `this scan cannot spend more than --budget (${formatUsd(budget.limitMicros)}, prices dated ${setup.price.date})`,
  );
  if (guarded > 0) {
    ctx.print.sentence(
      `BYOK: judged last: ${guarded} candidate(s) whose path holds a check that may be a guard; ` +
        'the engine raises none of these, whatever the model answers',
    );
  }
  if (setup.priceWarning !== undefined) ctx.print.sentence(`BYOK: ${show(setup.priceWarning)}`);
  const abort = new AbortController();
  const onSigint = (): void => {
    ctx.print.sentence('cancelling: calls in flight are stopped, the remaining candidates are recorded as cancelled');
    abort.abort();
  };
  process.once('SIGINT', onSigint);
  try {
    const result = await runFunnel({
      scanId,
      candidates,
      engine: client,
      provider: setup.provider,
      price: setup.price,
      budget,
      maxOutputTokens: setup.maxOutputTokens,
      timeoutMs: setup.timeoutMs,
      concurrency: setup.concurrency,
      skeptic,
      signal: abort.signal,
      onEvent: (line) => ctx.print.sentence(`BYOK: ${show(line)}`),
      onStopped: (stop) => ctx.print.sentence(`BYOK: ${stopLine(stop, setup.provider, setup.keySource)}`),
      onRejected: (answer) => rejected.add(answer),
    });
    if (result.smallestCallMicros !== undefined) {
      ctx.print.sentence(`BYOK: ${budgetLine(budget.limitMicros, result.smallestCallMicros, setup.maxOutputTokens)}`);
    }
    return result;
  } finally {
    process.removeListener('SIGINT', onSigint);
  }
}

/**
 * Write the answers the judge could not use to the state directory. The terminal gets their count
 * and where they are, never their text; a failure to write them changes nothing else.
 */
async function keepRejectedAnswers(ctx: CommandContext, rejected: RejectedAnswerStore): Promise<void> {
  if (rejected.count === 0) return;
  try {
    await rejected.save();
    ctx.print.sentence(
      `BYOK: ${rejected.count} answer(s) the judge could not use are kept for you, masked, in ${show(rejected.directory)} ` +
        '(never printed or sent)',
    );
  } catch {
    ctx.print.sentence('BYOK: the answers the judge could not use could not be kept in the state directory');
  }
}

/** What a scan of a folder without Python or JavaScript/TypeScript files is told. */
function nothingToCheck(root: string): string {
  return `there are no Python or JavaScript/TypeScript files in ${show(root)}. Is this the right folder?`;
}

function summaryLine(byTier: Array<[Tier, number]>): string {
  const parts = byTier.filter(([, n]) => n > 0).map(([tier, n]) => `${n} ${TIER_LABELS[tier]}`);
  return parts.length > 0 ? parts.join(', ') : 'no findings (this does not mean the code is secure)';
}

/** The findings of a summary outside test scope, by tier. */
function productionCounts(summary: ScanSummary): Array<[Tier, number]> {
  const tests = new Map<Tier, number>(summary.test_scope?.by_tier ?? []);
  return summary.findings.by_tier.map(([tier, n]) => [tier, n - (tests.get(tier) ?? 0)] as [Tier, number]);
}

/** Lines about what the review records and the test-scope rule did in a scan. */
function reviewLines(summary: ScanSummary, includeTests: boolean): string[] {
  const lines: string[] = [];
  const tests = summary.test_scope?.total ?? 0;
  if (tests > 0) {
    lines.push(
      includeTests
        ? `${tests} of them in test, fixture or example code (listed: --include-tests)`
        : `${tests} more in test, fixture or example code, not listed and not counted by --fail-on (--include-tests lists them)`,
    );
  }
  const review = summary.review;
  if (review && review.dismissed + review.baselined > 0) {
    lines.push(`${review.dismissed} dismissed and ${review.baselined} baselined finding(s) are not open`);
  }
  if (review && review.lapsed > 0) {
    lines.push(
      `${review.lapsed} dismissal(s) or baseline entr${review.lapsed === 1 ? 'y' : 'ies'} LAPSED: the evidence, the scope or the number of findings just like them changed, ` +
        'so those findings are open again (hunterkai dismiss --list, hunterkai baseline --show)',
    );
  }
  return lines;
}

/** Write a report to an open file of this process, by its path (`/dev/fd/63`). */
async function writeToDescriptor(file: string, text: string): Promise<void> {
  try {
    await appendFile(file, text);
  } catch (error) {
    throw new HunterkaiError(`the report could not be written to ${show(file)}: ${errorMessage(error)}`, undefined, { cause: error });
  }
}

/** Run `scan` (or `audit` when `options.audit`). Returns the exit code. */
export async function scanCommand(ctx: CommandContext, pathArg: string, options: ScanOptions): Promise<ExitCode> {
  const audit = options.audit === true;
  const output = options.output === undefined ? undefined : path.resolve(ctx.io.cwd, options.output);
  const bundle = options.bundle === undefined ? undefined : path.resolve(ctx.io.cwd, options.bundle);
  const destination = output === undefined ? 'standard-output' : await reportDestination(output, ctx.io.platform);
  if (bundle !== undefined) await checkBundleDestination(bundle, ctx.io.platform);
  const target = await prepareScanTarget(ctx, pathArg, audit);
  const setup = options.byok
    ? await prepareByok({
        config: target.config,
        env: ctx.io.env,
        platform: ctx.io.platform,
        packageRoot: ctx.pkg.root,
        now: ctx.io.now(),
        allowStalePrices: options.allowStalePrices === true,
        ...(ctx.deps.fetch ? { fetch: ctx.deps.fetch } : {}),
      })
    : undefined;
  const includeTests = options.includeTests === true;
  const diff = await diffParams(ctx, options, target.root);
  ctx.onScanStart?.();

  const progress = new ProgressLine(ctx);
  const session = await startEngine(ctx, {
    config: target.config,
    scanRoot: target.root,
    untrusted: audit,
    onProgress: (p) => progress.update(p),
  });
  const { client, supervisor } = session;
  try {
    if (audit) ctx.print.sentence('untrusted mode: in-tree .hunterkai/ settings are ignored and listed in the coverage ledger');
    const scan = await client.scan({
      root: target.root,
      config: {
        mode: setup ? 'byok' : 'offline',
        trusted: target.trusted,
        ...(target.policyFile !== undefined ? { policy_file: target.policyFile } : {}),
      },
      ...(diff === undefined ? {} : { diff }),
    });
    progress.clear();
    ctx.print.sentence(
      `scan ${scan.scan_id}: ${summaryLine(includeTests ? scan.summary.findings.by_tier : productionCounts(scan.summary))}`,
    );
    const failures = scanFailures(scan.summary);
    for (const failure of failures) ctx.print.error(failure);
    // A text or Markdown report on standard output has the notices itself. Beside a file, JSON or SARIF the counts stand alone.
    if (destination !== 'standard-output' || options.format === 'json' || options.format === 'sarif') {
      const said = scan.summary.failures ?? [];
      for (const notice of scan.summary.notices ?? []) if (!said.includes(notice)) ctx.print.sentence(escapeLine(notice, 1000));
    }
    for (const line of reviewLines(scan.summary, includeTests)) ctx.print.sentence(line);
    if (diff !== undefined && scan.summary.diff === undefined) {
      throw new HunterkaiError('the engine did not run a diff scan; it is older than this CLI, so update it');
    }
    if (scan.summary.diff) ctx.print.sentence(diffSummaryLine(scan.summary.diff));

    let funnel: FunnelResult | undefined;
    if (setup) {
      const scope = diff === undefined ? 'all' : 'selected';
      const skeptic = options.skeptic ?? setup.skeptic;
      const rejected = new RejectedAnswerStore({
        stateDir: ctx.dirs().state,
        root: target.root,
        platform: ctx.io.platform,
        scanId: scan.scan_id,
      });
      funnel = await runByok(ctx, client, scan.scan_id, setup, options.budget, includeTests, scope, skeptic, rejected);
      ctx.io.stderr.write(renderReceipt(funnel.receipt));
      await keepRejectedAnswers(ctx, rejected);
      // The receipt, the summary and these lines all count the same candidate outcomes.
      for (const line of renderJudgeSummary(summarizeOutcomes(funnel.outcomes, skeptic))) ctx.print.sentence(line);
      for (const line of candidateLines(funnel.outcomes)) ctx.print.sentence(`BYOK: ${show(line)}`);
      if (funnel.engineError) throw funnel.engineError;
    }

    const report = await client.report({
      scan_id: scan.scan_id,
      format: options.format,
      ...(output !== undefined && destination === 'engine' ? { output } : {}),
      ...(options.show ? { show: options.show } : {}),
      ...(options.sarifInclude ? { sarif_include: options.sarifInclude } : {}),
      ...(includeTests ? { include_tests: true } : {}),
      ...(options.routes ? { routes: true } : {}),
    });
    if (destination !== 'engine') {
      const content = report.content ?? '';
      const safe = options.format === 'json' || options.format === 'sarif' ? sanitizeJsonText(content) : sanitizeMultiline(content);
      const text = safe.endsWith('\n') ? safe : `${safe}\n`;
      if (output !== undefined && destination !== 'standard-output') await writeToDescriptor(output, text);
      else if (options.format === 'text') ctx.print.out(text);
      else ctx.print.data(text);
    }
    if (output !== undefined && destination !== 'standard-output') {
      ctx.print.sentence(`report written to ${show(report.path ?? output)} (${report.findings} finding(s) listed)`);
    }

    if (bundle !== undefined) {
      const written = await client.bundle({ scan_id: scan.scan_id, output: bundle });
      ctx.print.sentence(`verify bundle written to ${show(written.path ?? bundle)} (hunterkai verify <file> re-derives it)`);
    }

    // A diff scan fails on new findings only, by default on candidates and every stronger tier.
    const failOn = options.failOn ?? (diff === undefined ? undefined : DEFAULT_DIFF_FAIL_ON);
    if (failOn && failOn.length > 0) {
      const matching = await client.findings({
        scan_id: scan.scan_id,
        tiers: [...failOn],
        dispositions: ['open'],
        limit: 0,
        ...(includeTests ? { include_tests: true } : {}),
        ...(diff === undefined ? {} : { scope: 'new' as const }),
      });
      if (matching.total > 0) {
        const kind = diff === undefined ? 'open' : 'new open';
        ctx.print.sentence(`--fail-on: ${matching.total} ${kind} finding(s) in ${failOn.join(', ')}`);
        return EXIT.failOn;
      }
      const hidden = scan.summary.diff && hiddenChangesLine(scan.summary.diff);
      if (hidden !== undefined) {
        ctx.print.sentence(`--fail-on: ${hidden}`);
        return EXIT.failOn;
      }
      if (diff === undefined && scan.summary.source_files === 0) {
        ctx.print.error(`--fail-on: nothing to check: ${nothingToCheck(target.root)}`);
        return EXIT.failure;
      }
      if (funnel && failOn.includes('validated')) {
        const scope = diff === undefined ? 'all' : 'new';
        const undecided = await undecidedCandidates(client, scan.scan_id, includeTests, scope, funnel.outcomes);
        if (undecided.length > 0) {
          ctx.print.error(
            `--fail-on: ${undecided.length} candidate(s) got no full answer from the model (${failedCallCounts(undecided)}), ` +
              'so a validated finding may be missing',
          );
          return EXIT.failure;
        }
      }
      if (funnel && noneJudged(funnel.outcomes)) {
        ctx.print.error(
          `--fail-on: none of ${funnel.outcomes.length} candidate(s) could be judged, because calls to the provider failed, ` +
            'so this scan does not pass',
        );
        return EXIT.failure;
      }
    }
    return failures.length > 0 ? EXIT.failure : EXIT.ok;
  } finally {
    progress.clear();
    await supervisor.shutdown();
  }
}
