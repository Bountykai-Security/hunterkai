/**
 * Fakes for chat tests: a scripted model, an in-memory engine whose findings follow the files of
 * a temporary repository, and a session factory with a temporary HunterKai home.
 */

import { mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';

import type { ModelPrice } from '../../../src/byok/prices.js';
import { ProviderError, failureFromThrown, type ProviderUsage } from '../../../src/byok/provider.js';
import { EngineRpcError } from '../../../src/engine/errors.js';
import type { ChatEvent } from '../../../src/chat/events.js';
import type { ChatLimits } from '../../../src/chat/limits.js';
import type { ToolCallPart } from '../../../src/chat/messages.js';
import type { ChatModel } from '../../../src/chat/model/setup.js';
import type { ChatModelClient, ChatModelRequest, ChatModelResponse, ChatProviderKind, ChatStopReason } from '../../../src/chat/model/types.js';
import { createChatSession, type ChatContext, type ChatSession, type ChatSessionOptions } from '../../../src/chat/session.js';
import type { ChatEngine, ScanRequestOptions } from '../../../src/chat/tools.js';
import { TrustStore } from '../../../src/trust.js';
import type {
  CoverageLedger,
  CoverageParams,
  CoverageResult,
  ExplainParams,
  ExplainResult,
  FileKind,
  FileRow,
  FileStatus,
  Finding,
  FindingsParams,
  ProgressParams,
  FindingsResult,
  ScanParams,
  ScanResult,
  SinkRow,
  SliceParams,
  SliceResult,
  Tier,
  TierCount,
} from '../../../src/types.js';
import { hangUntilAborted } from '../../support/fake-provider.js';
import { BUILD_ROOT, daysAfterShippedPrices, tempDir } from '../../support/helpers.js';

/** The package root (where `prices.json` lives). */
export const PACKAGE_ROOT = path.resolve(BUILD_ROOT, '..');

/** A fixed clock for sessions, while the shipped price table is current. */
export const NOW = daysAfterShippedPrices(8);

/** Ordinary prices: $4 in, $20 out per million tokens. */
export const PRICE: ModelPrice = {
  key: 'anthropic/claude-opus-5-5',
  date: '2026-11-03',
  entry: { input: 4, output: 20, cache_read: 0.2, cache_write: 5 },
};

// ------------------------------------------------------------------------------------------------
// Scripted model
// ------------------------------------------------------------------------------------------------

/** A tool call in a script. */
export interface ScriptCall {
  name: string;
  input?: Record<string, unknown>;
}

/** One answer of a scripted model. */
export interface ScriptAnswer {
  text?: string;
  /** Text deltas to stream (default: the whole text at once). */
  deltas?: string[];
  calls?: ScriptCall[];
  stop?: ChatStopReason;
  /** Billed usage; `null` for none; default: a quarter of the request bytes in, 50 tokens out. */
  usage?: ProviderUsage | null;
}

/** One step of a script. */
export type ScriptStep =
  | ScriptAnswer
  | { fail: ProviderError }
  | { hang: true }
  | ((request: ChatModelRequest, call: number) => ScriptAnswer | { fail: ProviderError } | { hang: true });

/** The bytes of everything a request sends. */
export function requestBytes(request: ChatModelRequest): number {
  return (
    Buffer.byteLength(request.system) + Buffer.byteLength(JSON.stringify(request.messages)) + Buffer.byteLength(JSON.stringify(request.tools))
  );
}

/** A chat model that follows a script, one step per call, and records every request. */
export class ScriptedModel implements ChatModelClient {
  readonly provider: ChatProviderKind;
  readonly model: string;
  readonly endpoint: string;
  readonly requests: ChatModelRequest[] = [];

  constructor(
    private readonly steps: ScriptStep[],
    options: { provider?: ChatProviderKind; model?: string; endpoint?: string } = {},
  ) {
    this.provider = options.provider ?? 'anthropic';
    this.model = options.model ?? 'claude-opus-5-5';
    this.endpoint = options.endpoint ?? 'https://api.anthropic.com';
  }

  /** Add steps after construction. */
  push(...steps: ScriptStep[]): void {
    this.steps.push(...steps);
  }

  async stream(request: ChatModelRequest, onText: (delta: string) => void): Promise<ChatModelResponse> {
    const call = this.requests.length;
    this.requests.push(request);
    const raw = this.steps[call];
    if (raw === undefined) throw new Error(`the script has no step ${call + 1}`);
    const step = typeof raw === 'function' ? raw(request, call) : raw;
    if ('fail' in step) throw step.fail;
    if ('hang' in step) {
      return hangUntilAborted<ChatModelResponse>(request.signal, () => failureFromThrown(new Error('aborted'), request.signal, 'request'));
    }
    const text = step.text ?? '';
    for (const delta of step.deltas ?? (text === '' ? [] : [text])) onText(delta);
    const calls: ToolCallPart[] = (step.calls ?? []).map((c, i) => ({
      type: 'tool_call',
      id: `provider-call-${call}-${i}`,
      name: c.name,
      input: c.input ?? {},
    }));
    const usage: ProviderUsage | null =
      step.usage === undefined
        ? { inputTokens: Math.ceil(requestBytes(request) / 4), outputTokens: 50, cacheReadTokens: 0, cacheWriteTokens: 0 }
        : step.usage;
    return {
      parts: [...(text === '' ? [] : [{ type: 'text' as const, text }]), ...calls],
      stop: step.stop ?? (calls.length > 0 ? 'tool_use' : 'end_turn'),
      usage,
    };
  }
}

/** A chat model built around a client. */
export function chatModel(client: ChatModelClient, price: ModelPrice = PRICE, local = false): ChatModel {
  return { client, price, local, priceOrigin: local ? 'local model' : 'test prices', timeoutMs: 10_000 };
}

// ------------------------------------------------------------------------------------------------
// In-memory engine
// ------------------------------------------------------------------------------------------------

/** The files of a repository, by repository-relative path (text files only). */
export type RepoFiles = ReadonlyMap<string, string>;

/** Computes the findings of a scan from the repository's files (without display ids). */
export type FindingRule = (files: RepoFiles) => Array<Omit<Finding, 'id'>>;

const RANK: Tier[] = ['confirmed', 'validated', 'validated-policy', 'misuse-present', 'candidate', 'agent-observed', 'plausible', 'assist', 'unresolved', 'suppressed'];

function byTier(findings: readonly Finding[]): TierCount[] {
  const counts = new Map<Tier, number>();
  for (const f of findings) counts.set(f.tier, (counts.get(f.tier) ?? 0) + 1);
  return RANK.filter((t) => counts.has(t)).map((t) => [t, counts.get(t) as number]);
}

/** The kind the engine gives a path (the part of the classification the tests need). */
export function kindOf(rel: string): FileKind {
  const name = rel.split('/').at(-1)?.toLowerCase() ?? '';
  if (rel.startsWith('.github/workflows/')) return 'workflow';
  if (name === 'package-lock.json' || name === 'yarn.lock') return 'lockfile';
  if (name === 'package.json' || name === 'requirements.txt') return 'manifest';
  if (name.endsWith('.py')) return { source: 'python' };
  if (name.endsWith('.ts')) return { source: 'typescript' };
  if (name.endsWith('.js')) return { source: 'javascript' };
  if (name.endsWith('.html')) return 'template';
  if (name.endsWith('.json') || name.endsWith('.yml')) return 'config';
  return 'other';
}

/** Every regular file under `root`, read as UTF-8 (skips `.git`). */
export function readRepo(root: string): Map<string, string> {
  const out = new Map<string, string>();
  const walk = (dir: string, prefix: string): void => {
    for (const name of readdirSync(dir).sort()) {
      if (name === '.git') continue;
      const abs = path.join(dir, name);
      const rel = prefix === '' ? name : `${prefix}/${name}`;
      const info = statSync(abs, { throwIfNoEntry: false });
      if (!info) continue;
      if (info.isDirectory()) walk(abs, rel);
      else if (info.isFile()) out.set(rel, readFileSync(abs, 'utf8'));
    }
  };
  walk(root, '');
  return out;
}

/** One recorded engine call. */
export interface EngineCall {
  method: string;
  params: unknown;
}

/** An in-memory engine: each scan computes findings from the repository's files with `rule`. */
export class RepoEngine implements ChatEngine {
  readonly calls: EngineCall[] = [];
  private readonly scans = new Map<string, { findings: Finding[]; files: RepoFiles }>();
  /** Progress every scan reports while it runs, in order (default: none). */
  progress: Array<Pick<ProgressParams, 'phase' | 'done' | 'total'>> = [];
  /** What the ledger says about a file (default: analysed in full). */
  fileStatus: (text: string) => FileStatus = () => ({ status: 'analysed' });
  /** Sinks without a witness that the ledger lists. */
  sinksWithoutWitness: SinkRow[] = [];
  /** What failed in every scan from now on (default: nothing). */
  failures: string[] = [];
  /** Text the engine renders for `explain`, by display id (default: a short chain). */
  explainText: (finding: Finding) => string = (f) => `${f.id}  ${f.title}\n  tier: ${f.tier}\n  source -> sink`;

  constructor(
    private readonly root: string,
    private readonly rule: FindingRule,
  ) {}

  /** Run a scan now (as if an earlier session had) and return its id. */
  async seed(): Promise<string> {
    return (await this.scan({ root: this.root, config: {} })).scan_id;
  }

  async scan(params: ScanParams, options?: ScanRequestOptions): Promise<ScanResult> {
    this.calls.push({ method: 'scan', params });
    for (const step of this.progress) options?.onProgress?.({ scan_id: `s-repo-${this.scans.size + 1}`, ...step });
    if (options?.signal?.aborted) throw new Error('scan cancelled');
    if (params.root !== this.root) throw new EngineRpcError('scan', -32004, 'root does not exist', 'scan_failed');
    const files = readRepo(this.root);
    const findings = this.rule(files).map((f, i) => ({ ...f, id: `HK-${String(i + 1).padStart(4, '0')}` }) as Finding);
    const scanId = `s-repo-${this.scans.size + 1}`;
    this.scans.set(scanId, { findings, files });
    const flows = findings.filter((f) => f.claim_type === 'flow');
    return {
      scan_id: scanId,
      summary: {
        schema: '0.1',
        engine_version: '0.1.0-test',
        mode: params.config.mode ?? 'offline',
        trusted: params.config.trusted ?? false,
        universe: 'filesystem',
        files: this.ledger(files, findings).totals,
        findings: { total: findings.length, by_tier: byTier(findings) },
        candidates: { total: flows.length, by_tier: byTier(flows) },
        wall_ms: 3,
        ...(this.failures.length > 0 ? { failures: this.failures } : {}),
      },
    };
  }

  private state(scanId: string, method: string): { findings: Finding[]; files: RepoFiles } {
    const state = this.scans.get(scanId);
    if (!state) throw new EngineRpcError(method, -32002, `no scan with id ${scanId}`, 'unknown_scan');
    return state;
  }

  private latest(method: string): string {
    const ids = [...this.scans.keys()];
    const last = ids.at(-1);
    if (last === undefined) throw new EngineRpcError(method, -32002, 'no scan of this root', 'unknown_scan');
    return last;
  }

  private find(findings: readonly Finding[], ref: string, method: string): Finding {
    const finding = findings.find((f) => f.id === ref || f.occurrence_id === ref);
    if (!finding) throw new EngineRpcError(method, -32003, `no finding ${ref}`, 'unknown_finding');
    return finding;
  }

  async findings(params: FindingsParams): Promise<FindingsResult> {
    this.calls.push({ method: 'findings', params });
    const { findings } = this.state(params.scan_id, 'findings');
    const matching = findings.filter(
      (f) => (!params.tiers || params.tiers.includes(f.tier)) && (!params.dispositions || params.dispositions.includes(f.disposition)),
    );
    const offset = params.offset ?? 0;
    const limit = params.limit ?? 100;
    return { scan_id: params.scan_id, total: matching.length, offset, findings: matching.slice(offset, offset + limit) };
  }

  async explain(params: ExplainParams): Promise<ExplainResult> {
    this.calls.push({ method: 'explain', params });
    const scanId = 'scan_id' in params ? params.scan_id : this.latest('explain');
    const { findings } = this.state(scanId, 'explain');
    const finding = this.find(findings, params.id, 'explain');
    return { scan_id: scanId, finding, text: this.explainText(finding) };
  }

  private ledger(files: RepoFiles, findings: readonly Finding[]): CoverageLedger {
    const rows: FileRow[] = [...files.keys()].map((rel) => ({
      path: rel,
      kind: kindOf(rel),
      size: Buffer.byteLength(files.get(rel) ?? ''),
      ...this.fileStatus(files.get(rel) ?? ''),
    }));
    const count = (status: FileStatus['status']): number => rows.filter((row) => row.status === status).length;
    const flows = findings.filter((f) => f.claim_type === 'flow');
    return {
      schema: '0.1',
      universe: 'filesystem',
      files: rows,
      skipped_dirs: [],
      totals: {
        universe: rows.length,
        analysed: count('analysed'),
        partial: count('partial'),
        crashed: count('crashed'),
        capped: count('capped'),
        skipped: count('skipped'),
        not_analysed: count('not-analysed'),
        skipped_dir_files: 0,
      },
      config: [],
      frameworks: [],
      call_sites: { strict: 1, wide: 0, weak: 0, unknown: 0 },
      unmodelled_calls: [],
      layers: [{ name: 'taint', state: 'ran', wall_ms: 1, work: 1 }],
      classes: [],
      candidates: { total: flows.length, by_tier: byTier(flows) },
      ...(this.sinksWithoutWitness.length > 0 ? { sinks_without_witness: this.sinksWithoutWitness } : {}),
    };
  }

  async coverage(params: CoverageParams): Promise<CoverageResult> {
    this.calls.push({ method: 'coverage', params });
    const { files, findings } = this.state(params.scan_id, 'coverage');
    const full = this.ledger(files, findings);
    const withFiles = params.files === true;
    return {
      scan_id: params.scan_id,
      ledger: withFiles ? full : { ...full, files: [] },
      files_omitted: withFiles ? 0 : full.files.length,
      dirs_omitted: 0,
      text: `analysed ${full.totals.analysed} of ${full.totals.universe} files`,
      truncated: false,
    };
  }

  async slice(params: SliceParams): Promise<SliceResult> {
    this.calls.push({ method: 'slice', params });
    const { findings } = this.state(params.scan_id, 'slice');
    const finding = this.find(findings, params.id, 'slice');
    if (finding.claim_type !== 'flow') throw new EngineRpcError('slice', -32007, 'no witness', 'not_applicable');
    return {
      scan_id: params.scan_id,
      id: finding.id,
      occurrence_id: finding.occurrence_id,
      class: finding.class,
      tier: finding.tier,
      redaction: 'redact-v1',
      witness: `w-${finding.id}`,
      text: 'def f(<param:1>):\n    <call:sink>(<str:1> + <param:1>)',
      truncated: false,
      nodes: [
        { node: 1, role: 'source', label: 'test.source()' },
        { node: 2, role: 'sink', label: 'test.sink() argument 0' },
      ],
      unresolved_calls: [],
      incomplete_regions: 0,
    };
  }

  /** The methods called, in order. */
  methods(): string[] {
    return this.calls.map((c) => c.method);
  }
}

/** The 1-based number of the first line of `text` that contains `needle`, or 0. */
export function lineOf(text: string, needle: string): number {
  const index = text.split(/\r\n|\r|\n/).findIndex((l) => l.includes(needle));
  return index + 1;
}

function span(line: number): Finding['location']['span'] {
  return { start_byte: 0, end_byte: 1, start_line: line, start_col: 1, end_line: line, end_col: 2 };
}

const BASE = {
  cwe: [] as number[],
  region_complete: true,
  path_condition: 'unchecked' as const,
  attempt: 'not_attempted' as const,
  disposition: 'open' as const,
  alt_witnesses: 0,
  precision: 'unmeasured',
  cone_signature: 'cone1-000000000000000000000000',
};

/** A flow finding from a source line to a sink line. */
export function flowFinding(options: {
  occurrence: string;
  cls?: Finding['class'];
  title?: string;
  source: { path: string; line: number };
  sink: { path: string; line: number };
  steps?: Array<{ path: string; line: number }>;
}): Omit<Finding, 'id'> {
  const cls = options.cls ?? 'sql-injection';
  return {
    ...BASE,
    occurrence_id: options.occurrence,
    rule_id: `py.${cls}`,
    class: cls,
    cwe: [89],
    severity: 'critical',
    claim_type: 'flow',
    tier: 'candidate',
    edge_tier: 'strict',
    title: options.title ?? 'SQL injection: request data reaches a query',
    message: 'Request data reaches the query text.',
    location: { path: options.sink.path, span: span(options.sink.line), symbol: 'sink' },
    source: { path: options.source.path, span: span(options.source.line) },
    witness: [
      { kind: 'source', location: { path: options.source.path, span: span(options.source.line) }, note: 'request parameter', edge: 'strict' },
      ...(options.steps ?? []).map((s) => ({ kind: 'call' as const, location: { path: s.path, span: span(s.line) }, note: 'call', edge: 'strict' as const })),
      { kind: 'sink', location: { path: options.sink.path, span: span(options.sink.line) }, note: 'argument 0', edge: 'strict' },
    ],
    atoms: [{ id: 'test.sink', role: 'sink', origin: 'builtin' }],
    fix_note: 'sql-parameterize',
  };
}

/** A misuse finding at one line. */
export function misuseFinding(options: { occurrence: string; path: string; line: number; cls?: Finding['class']; title?: string; secret?: boolean }): Omit<Finding, 'id'> {
  const cls = options.cls ?? 'weak-crypto';
  return {
    ...BASE,
    occurrence_id: options.occurrence,
    rule_id: `py.${cls}`,
    class: cls,
    severity: 'medium',
    claim_type: 'misuse',
    tier: 'misuse-present',
    title: options.title ?? 'A misuse',
    message: 'A misuse.',
    location: { path: options.path, span: span(options.line) },
    atoms: [{ id: 'rule', role: 'rule', origin: 'builtin' }],
    fix_note: 'secret-from-environment',
    ...(options.secret ? { secret: { prefix: 'tok_', length: 26, hash: '0123456789abcdef' } } : {}),
  };
}

// ------------------------------------------------------------------------------------------------
// Repositories and sessions
// ------------------------------------------------------------------------------------------------

/** Write files into a directory (creating parents). */
export function writeFiles(root: string, files: Record<string, string | Buffer>): void {
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, ...rel.split('/'));
    mkdirSync(path.dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
}

/** A temporary HunterKai home. */
export interface ChatHome {
  root: string;
  configDir: string;
  stateDir: string;
}

/** A new temporary home with an optional configuration. */
export function chatHome(config: Record<string, unknown> = {}): ChatHome {
  const root = tempDir('hunterkai-chat-home-');
  const configDir = path.join(root, 'config');
  const stateDir = path.join(root, 'state');
  mkdirSync(configDir, { recursive: true });
  writeFileSync(path.join(configDir, 'config.json'), JSON.stringify({ version: 1, ...config }));
  return { root, configDir, stateDir };
}

/** A chat context over a home. */
export function chatContext(home: ChatHome, options: { env?: Record<string, string>; fetch?: typeof globalThis.fetch } = {}): ChatContext {
  return {
    io: { env: options.env ?? {}, platform: process.platform, now: () => NOW },
    pkg: { root: PACKAGE_ROOT },
    ...(options.fetch ? { deps: { fetch: options.fetch } } : {}),
    dirs: () => ({ config: home.configDir, state: home.stateDir }),
  };
}

/** Mark a repository trusted in a home. */
export async function trust(home: ChatHome, root: string): Promise<void> {
  const store = await TrustStore.load(home.configDir, process.platform);
  await store.add(root, NOW);
}

/** A session and everything around it. */
export interface TestSession {
  session: ChatSession;
  events: ChatEvent[];
  model: ScriptedModel;
  home: ChatHome;
  repo: string;
}

/** Options of [`openSession`]. */
export interface OpenSessionOptions {
  steps?: ScriptStep[];
  model?: ScriptedModel;
  engine?: ChatEngine | ((repo: string) => ChatEngine);
  repo?: string;
  home?: ChatHome;
  trusted?: boolean;
  audit?: boolean;
  budgetUsd?: number;
  price?: ModelPrice;
  local?: boolean;
  limits?: Partial<ChatLimits>;
  scanId?: string;
  extra?: Partial<ChatSessionOptions>;
}

/** Open a session over a scripted model, with events collected. */
export async function openSession(options: OpenSessionOptions = {}): Promise<TestSession> {
  const repo = options.repo ?? tempDir('hunterkai-chat-repo-');
  const home = options.home ?? chatHome();
  if (options.trusted) await trust(home, repo);
  const model = options.model ?? new ScriptedModel(options.steps ?? []);
  const engine =
    typeof options.engine === 'function'
      ? (options.engine as (repo: string) => ChatEngine)(repo)
      : (options.engine ?? new RepoEngine(repo, () => []));
  const events: ChatEvent[] = [];
  const session = await createChatSession({
    root: repo,
    context: chatContext(home),
    engine,
    budgetUsd: options.budgetUsd ?? 5,
    chatModel: chatModel(model, options.price ?? PRICE, options.local ?? false),
    onEvent: (event) => events.push(event),
    sleep: async () => undefined,
    ...(options.audit ? { audit: true } : {}),
    ...(options.limits ? { limits: options.limits } : {}),
    ...(options.scanId ? { scanId: options.scanId } : {}),
    ...options.extra,
  });
  return { session, events, model, home, repo };
}

/** Events of one type. */
export function eventsOf<T extends ChatEvent['type']>(events: readonly ChatEvent[], type: T): Array<Extract<ChatEvent, { type: T }>> {
  return events.filter((e): e is Extract<ChatEvent, { type: T }> => e.type === type);
}

/** Every string inside a value, joined (to search events and records for a secret). */
export function allText(value: unknown): string {
  return JSON.stringify(value) ?? '';
}
