/**
 * A mock `hunterkai-engine serve` for tests: speaks the RPC contract of docs/rpc.md over stdio,
 * one JSON message per line, with switches to crash, hang or break the protocol.
 *
 * Tests do not run this file directly: `writeMockEngine` (helpers.ts) writes a small wrapper
 * script that imports it and calls `runMockEngine` with fixed options, so that the wrapper can
 * be pinned by SHA-256 like a real engine.
 */

import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { createInterface } from 'node:readline';

import type {
  CallersResult,
  CoverageLedger,
  ExpandResult,
  FileRow,
  Finding,
  GuardsResult,
  InventoryResult,
  ListValidatedResult,
  PolicyCheckResult,
  PolicyState,
  ReportFormat,
  SliceResult,
  Tier,
  TierCount,
} from '../../src/types.js';
import { packageInfo } from '../../src/package-info.js';
import { scanIdProblem } from './engine-scan-id.js';

/** Switches of the mock. */
export interface MockOptions {
  /** Append every request, and the process environment at start, to this JSON-lines file. */
  recordFile?: string;
  /** Exit with this status right at start, before reading anything. */
  exitAtStart?: number;
  /** Schema version the mock announces. */
  schema?: string;
  /** Methods the mock announces (default: all). */
  methods?: string[];
  /** Exit with status 70 when this method arrives, for the first `times` arrivals (counted in `counterFile`). */
  crashOn?: { method: string; times: number; counterFile: string };
  /** Never answer this method. */
  hangOn?: string;
  /** Write a line that is not JSON instead of answering this method. */
  garbageOn?: string;
  /** Number of `progress` notifications between `started` and `done` (default 3). */
  progressSteps?: number;
  /** Delay between progress notifications, in ms (default 0). */
  progressDelayMs?: number;
  /** A scan goes on until this file holds this text, for at most 30 seconds: something happens beside it. */
  scanUntil?: { file: string; text: string };
  /** Findings of every scan (default: `defaultFindings()`). */
  findings?: Finding[];
  /**
   * What is different in each scan of a state directory, in order: its findings, and rows of its
   * ledger. The last entry holds for every later scan as well.
   */
  scans?: Array<{
    findings?: Finding[];
    files?: CoverageLedger['files'];
    layers?: CoverageLedger['layers'];
    limits?: CoverageLedger['sinks_without_witness'];
    config?: CoverageLedger['config'];
    frameworks?: CoverageLedger['frameworks'];
    /** The version of the engine that made the scan (default: this package's). */
    version?: string;
  }>;
  /**
   * Give a scan an id that says when it began, and let `read_baseline` say whether it was trusted,
   * as the engine does (default: ids `s-mock-<n>`, always trusted).
   */
  timedScans?: boolean;
  /** Write this text to stderr at start. */
  stderrAtStart?: string;
  /**
   * Guard nodes each slice lists after its three witness steps (default 0). With any, every flow
   * finding's chop holds checks: `unguarded` does not verify, and a complete claim is not raised.
   */
  sliceGuards?: number;
  /** The text of every slice (default: two synthetic lines). */
  sliceText?: string;
  /** The text of every explanation (default: three synthetic lines). */
  explanation?: string;
  /**
   * Certify a `guard` objection at a guard node and a `sanitizer` objection at the step node, as
   * the engine does when its facts support them (default: never, as in the engine today).
   */
  certifyObjections?: boolean;
  /** Findings in test scope, added to every scan and left out unless `include_tests`. */
  testFindings?: Finding[];
  /** Python and JavaScript/TypeScript files every scan summary counts (default: not said, as an engine may). */
  sourceFiles?: number;
  /** `notices` of every scan summary (default: none). */
  notices?: string[];
  /**
   * What failed in every scan, which its `notices` and the lists that compare with it name too, and
   * in every re-derivation of `verify` (default: nothing).
   */
  failures?: string[];
  /** Another scan of the folder is running when the first `busyScans` scans of an engine are asked for. */
  busyScans?: number;
  /** Scans have too many files: neither the rows of `coverage` nor a JSON `report` fit into one answer. */
  tooManyFiles?: boolean;
  /** `review` counts of every scan summary. */
  review?: { dismissed: number; baselined: number; lapsed: number };
  /** Differences `verify` reports (default none). */
  verifyDifferences?: Array<{ kind: string; subject: string; detail: string; expected?: string; found?: string }>;
  /**
   * What a diff scan (a `scan` with a `diff` param) selects: occurrence ids, the ones of them
   * the base results hold, and whether the change set could be read. Default: HK-0002 only,
   * applied, nothing in the base.
   */
  diff?: {
    selected: string[];
    inBase?: string[];
    state?: 'applied' | 'base-unavailable';
    reason?: string;
    /** The changed source files the scan left out. */
    skippedChanges?: { files: number; ignored: number; named: object[] };
  };
}

const RANK: Tier[] = [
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
];

function span(line: number): Finding['location']['span'] {
  return { start_byte: line * 40, end_byte: line * 40 + 20, start_line: line, start_col: 5, end_line: line, end_col: 25 };
}

/** A small fixed set of findings: one misuse, two flow candidates, one plausible. */
export function defaultFindings(): Finding[] {
  const base = {
    cone_signature: 'cone1-000000000000000000000000',
    region_complete: true,
    path_condition: 'unchecked' as const,
    attempt: 'not_attempted' as const,
    disposition: 'open' as const,
    alt_witnesses: 0,
    precision: 'unmeasured',
  };
  return [
    {
      ...base,
      id: 'HK-0001',
      occurrence_id: 'hk1-000000000000000000000001',
      rule_id: 'py.weak-hash',
      class: 'weak-crypto',
      cwe: [327, 328],
      severity: 'medium',
      claim_type: 'misuse',
      tier: 'misuse-present',
      title: 'Weak hash used for a security purpose',
      message: 'A weak hash function is used.',
      location: { path: 'app/auth.py', span: span(12), symbol: 'app.auth.digest' },
      atoms: [{ id: 'py.hashlib.md5', role: 'rule', origin: 'builtin' }],
      fix_note: 'weak-crypto',
    },
    {
      ...base,
      id: 'HK-0002',
      occurrence_id: 'hk1-000000000000000000000002',
      rule_id: 'py.sql-injection',
      class: 'sql-injection',
      cwe: [89],
      severity: 'critical',
      claim_type: 'flow',
      tier: 'candidate',
      edge_tier: 'strict',
      title: 'SQL injection: request data reaches a query',
      message: 'Request data reaches the query text of a database call.',
      location: { path: 'app/db.py', span: span(31), symbol: 'app.db.find' },
      source: { path: 'app/views.py', span: span(18), symbol: 'app.views.search' },
      witness: [
        { kind: 'source', location: { path: 'app/views.py', span: span(18) }, note: 'request parameter', edge: 'strict' },
        { kind: 'sink', location: { path: 'app/db.py', span: span(31) }, note: 'argument 0 of execute', edge: 'strict' },
      ],
      atoms: [
        { id: 'test.source', role: 'source', origin: 'builtin' },
        { id: 'test.sink', role: 'sink', origin: 'builtin' },
      ],
      fix_note: 'sql-injection',
    },
    {
      ...base,
      id: 'HK-0003',
      occurrence_id: 'hk1-000000000000000000000003',
      rule_id: 'js.command-injection',
      class: 'command-injection',
      cwe: [78],
      severity: 'critical',
      claim_type: 'flow',
      tier: 'candidate',
      edge_tier: 'strict',
      title: 'Command injection: request data reaches a shell',
      message: 'Request data reaches a shell command string.',
      location: { path: 'src/run.js', span: span(9), symbol: 'src/run:handler' },
      source: { path: 'src/run.js', span: span(4) },
      witness: [
        { kind: 'source', location: { path: 'src/run.js', span: span(4) }, note: 'request body', edge: 'strict' },
        { kind: 'sink', location: { path: 'src/run.js', span: span(9) }, note: 'argument 0 of exec', edge: 'strict' },
      ],
      atoms: [
        { id: 'test.source', role: 'source', origin: 'builtin' },
        { id: 'test.sink', role: 'sink', origin: 'builtin' },
      ],
      fix_note: 'command-injection',
    },
    {
      ...base,
      id: 'HK-0004',
      occurrence_id: 'hk1-000000000000000000000004',
      rule_id: 'js.ssrf',
      class: 'ssrf',
      cwe: [918],
      severity: 'high',
      claim_type: 'flow',
      tier: 'plausible',
      blocking_cause: 'unknown-callee',
      edge_tier: 'unknown',
      title: 'Server-side request forgery',
      message: 'Request data may reach the host of an outgoing request.',
      location: { path: 'src/fetch.js', span: span(22) },
      atoms: [{ id: 'test.sink', role: 'sink', origin: 'heuristic' }],
      region_complete: false,
      fix_note: 'ssrf',
    },
  ];
}

function byTier(findings: Finding[]): TierCount[] {
  const counts = new Map<Tier, number>();
  for (const f of findings) counts.set(f.tier, (counts.get(f.tier) ?? 0) + 1);
  return RANK.filter((t) => counts.has(t)).map((t) => [t, counts.get(t) as number]);
}

function ledger(findings: Finding[]): CoverageLedger {
  const flows = findings.filter((f) => f.claim_type === 'flow');
  return {
    schema: '0.1',
    universe: 'filesystem',
    files: [
      { path: 'app/views.py', kind: { source: 'python' }, size: 100, hash: 'a'.repeat(64), status: 'analysed' },
      { path: 'static/app.min.js', kind: { source: 'javascript' }, size: 9000, status: 'skipped', rule: 'minified' },
    ],
    skipped_dirs: [{ path: 'node_modules', rule: 'vendored', files: 3 }],
    totals: { universe: 5, analysed: 1, partial: 0, crashed: 0, capped: 0, skipped: 1, not_analysed: 0, skipped_dir_files: 3 },
    config: [],
    frameworks: [],
    call_sites: { strict: 10, wide: 1, weak: 0, unknown: 2 },
    unmodelled_calls: [],
    layers: [{ name: 'taint', state: 'ran', wall_ms: 1, work: 10 }],
    classes: [{ class: 'sql-injection', state: 'enabled', statement: 'mock statement' }],
    candidates: { total: flows.length, by_tier: byTier(flows) },
  };
}

interface Request {
  id: number;
  method: string;
  params: Record<string, unknown> | undefined;
}

/** Run the mock engine on this process's stdio. */
export function runMockEngine(options: MockOptions = {}): void {
  if (options.exitAtStart !== undefined) process.exit(options.exitAtStart);
  if (options.stderrAtStart) process.stderr.write(options.stderrAtStart);
  const record = (entry: unknown): void => {
    if (options.recordFile) appendFileSync(options.recordFile, `${JSON.stringify(entry)}\n`);
  };
  record({ type: 'start', argv: process.argv.slice(2), cwd: process.cwd(), env: { ...process.env } });

  const findings = [...(options.findings ?? defaultFindings()), ...(options.testFindings ?? [])];
  const isTest = (f: Finding): boolean => f.scope === 'test';
  const dismissed = new Set<string>();
  const diffOptions = options.diff ?? { selected: ['hk1-000000000000000000000002'] };
  /** Scan ids of diff scans. */
  const diffScans = new Set<string>();
  const inScope = (scanId: string, scope: unknown, f: Finding): boolean => {
    if (!diffScans.has(scanId) || scope === undefined || scope === 'all') return true;
    if (!diffOptions.selected.includes(f.occurrence_id)) return false;
    return scope !== 'new' || !(diffOptions.inBase ?? []).includes(f.occurrence_id);
  };
  let stateDir: string | undefined;
  let initialized = false;
  let busyScans = options.busyScans ?? 0;
  const submissions: unknown[] = [];
  /** Tiers raised by `submit_claims`, by display id. */
  const raised = new Map<string, Tier>();
  /** The hunter's outcome and whether a skeptic objected, by finding reference. */
  const judged = new Map<string, { hunter?: [Tier, string | undefined]; objection: boolean }>();
  /** The mock's graph: nodes 1 to 3 of every flow finding's slice, function 1 and 2. */
  const NODES = 3;
  const FUNCTIONS = 2;
  const unknownNode = (id: number, what: string): void =>
    error(id, -32008, 'unknown_node', `no ${what} in this scan`);
  const graphId = (value: unknown): number | undefined =>
    typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= 0xffffffff ? value : undefined;

  const send = (message: unknown): void => {
    process.stdout.write(`${JSON.stringify(message)}\n`);
  };
  const result = (id: number, value: unknown): void => send({ jsonrpc: '2.0', id, result: value });
  const error = (id: number | null, code: number, kind: string, message: string): void =>
    send({ jsonrpc: '2.0', id, error: { code, message, data: { kind } } });

  const linesOf = (file: string): string[] => (existsSync(file) ? readFileSync(file, 'utf8').split('\n').slice(0, -1) : []);
  /** One line for each scan. Lines are only added, so mocks that share the directory never read half a list. */
  const scansFile = (): string => path.join(stateDir ?? '.', 'mock-scans.txt');
  const knownScans = (): string[] => linesOf(scansFile());
  const trustFile = (): string => path.join(stateDir ?? '.', 'mock-scan-trust.json');
  const rootsFile = (): string => path.join(stateDir ?? '.', 'mock-scan-roots.txt');
  /** The root of every scan, by scan id. */
  const scanRoots = (): Record<string, string> => Object.fromEntries(linesOf(rootsFile()).map((line) => JSON.parse(line) as [string, string]));
  const findingById = (ref: unknown): Finding | undefined =>
    findings.find((f) => f.id === ref || f.occurrence_id === ref);
  /** What `scans` says about a scan. */
  const scanEntry = (scanId: string): NonNullable<MockOptions['scans']>[number] =>
    options.scans?.[Math.min(Math.max(knownScans().indexOf(scanId), 0), options.scans.length - 1)] ?? {};
  const findingsOf = (scanId: string): Finding[] => {
    const own = scanEntry(scanId).findings;
    return own === undefined ? findings : [...own, ...(options.testFindings ?? [])];
  };
  const ledgerOf = (scanId: string): CoverageLedger => {
    const { files, layers, limits, config, frameworks } = scanEntry(scanId);
    return {
      ...ledger(findingsOf(scanId)),
      ...(files === undefined ? {} : { files }),
      ...(layers === undefined ? {} : { layers }),
      ...(limits === undefined ? {} : { sinks_without_witness: limits }),
      ...(config === undefined ? {} : { config }),
      ...(frameworks === undefined ? {} : { frameworks }),
    };
  };

  const handle = async (req: Request): Promise<void> => {
    const p = req.params ?? {};
    if (options.crashOn && options.crashOn.method === req.method) {
      const counter = options.crashOn.counterFile;
      const seen = existsSync(counter) ? Number(readFileSync(counter, 'utf8')) : 0;
      writeFileSync(counter, String(seen + 1));
      if (seen < options.crashOn.times) {
        process.stderr.write(`mock engine: crashing on ${req.method}\n`);
        process.exit(70);
      }
    }
    if (options.hangOn === req.method) return;
    if (options.garbageOn === req.method) {
      process.stdout.write('this is not json\n');
      return;
    }
    if (req.method !== 'initialize' && !initialized) {
      return error(req.id, -32001, 'not_initialized', 'initialize first');
    }
    switch (req.method) {
      case 'initialize': {
        stateDir = String(p.state_dir);
        mkdirSync(stateDir, { recursive: true });
        initialized = true;
        return result(req.id, {
          schema: options.schema ?? '0.1',
          engine: { name: 'hunterkai-engine', version: '0.1.0-mock' },
          methods: options.methods ?? [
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
          ],
        });
      }
      case 'scan': {
        const root = String(p.root);
        if (!existsSync(root)) return error(req.id, -32004, 'scan_failed', 'root does not exist');
        if (busyScans > 0) {
          busyScans -= 1;
          return error(req.id, -32004, 'scan_failed', 'another scan of this tree is running (the scan lock is held by another process)');
        }
        const number = knownScans().length + 1;
        const time = new Date().toISOString().replace(/[-:]/g, '').replace(/\.\d+/, '');
        const scanId = options.timedScans === true ? `${time}-${String(number).padStart(8, '0')}` : `s-mock-${number}`;
        appendFileSync(scansFile(), `${scanId}\n`);
        appendFileSync(rootsFile(), `${JSON.stringify([scanId, root])}\n`);
        const findings = findingsOf(scanId);
        const steps = options.progressSteps ?? 3;
        const progress = (phase: string, done: number, total: number | null): void =>
          send({ jsonrpc: '2.0', method: 'progress', params: { scan_id: scanId, phase, done, total } });
        progress('started', 0, null);
        const deadline = Date.now() + 30_000;
        const goesOn = ({ file, text }: { file: string; text: string }): boolean =>
          Date.now() < deadline && !(existsSync(file) && readFileSync(file, 'utf8').includes(text));
        // On Windows nobody can replace a file while it is read, so there is time between two looks at it.
        while (options.scanUntil && goesOn(options.scanUntil)) await new Promise((r) => setTimeout(r, 100));
        for (let i = 1; i <= steps; i++) {
          if (options.progressDelayMs) await new Promise((r) => setTimeout(r, options.progressDelayMs));
          progress('parse', i, steps);
        }
        progress('done', steps, steps);
        const config = (p.config ?? {}) as { mode?: string; trusted?: boolean };
        writeFileSync(trustFile(), JSON.stringify(config.trusted === true));
        const flows = findings.filter((f) => f.claim_type === 'flow');
        let diff: Record<string, unknown> | undefined;
        if (p.diff !== undefined) {
          diffScans.add(scanId);
          const request = p.diff as { base?: string; changed_files?: string };
          const selected = findings.filter((f) => inScope(scanId, 'selected', f));
          const fresh = findings.filter((f) => inScope(scanId, 'new', f));
          const state = diffOptions.state ?? 'applied';
          diff = {
            source: request.base === undefined ? 'changed-files' : 'git',
            ...(request.base === undefined ? {} : { base: request.base }),
            ...(request.base !== undefined && state === 'applied' ? { base_commit: 'a'.repeat(40) } : {}),
            state,
            ...(diffOptions.reason === undefined ? {} : { reason: diffOptions.reason }),
            changed_files: 1,
            whole_files: 0,
            changed_lines: 3,
            ...(diffOptions.skippedChanges === undefined ? {} : { skipped_changes: diffOptions.skippedChanges }),
            unmatched_entries: 0,
            invalid_entries: 0,
            base_results: { state: 'not-given', findings: 0 },
            selected: { total: selected.length, by_tier: byTier(selected) },
            new: { total: fresh.length, by_tier: byTier(fresh) },
          };
        }
        return result(req.id, {
          scan_id: scanId,
          summary: {
            schema: '0.1',
            engine_version: '0.1.0-mock',
            mode: config.mode ?? 'offline',
            trusted: config.trusted ?? false,
            universe: 'filesystem',
            files: ledger(findings).totals,
            findings: { total: findings.length, by_tier: byTier(findings) },
            candidates: { total: flows.length, by_tier: byTier(flows) },
            wall_ms: 5,
            test_scope: { total: findings.filter(isTest).length, by_tier: byTier(findings.filter(isTest)) },
            review: options.review ?? { dismissed: 0, baselined: 0, lapsed: 0 },
            ...(diff === undefined ? {} : { diff }),
            ...(options.sourceFiles === undefined ? {} : { source_files: options.sourceFiles }),
            ...(options.notices === undefined && options.failures === undefined
              ? {}
              : { notices: [...(options.failures ?? []), ...(options.notices ?? [])] }),
            ...(options.failures === undefined ? {} : { failures: options.failures }),
          },
        });
      }
      case 'findings': {
        if (!knownScans().includes(String(p.scan_id))) return error(req.id, -32002, 'unknown_scan', 'no such scan');
        const tiers = p.tiers as Tier[] | undefined;
        const dispositions = p.dispositions as string[] | undefined;
        const filtered = findingsOf(String(p.scan_id)).filter(
          (f) =>
            (!tiers || tiers.includes(f.tier)) &&
            (!dispositions || dispositions.includes(f.disposition)) &&
            inScope(String(p.scan_id), p.scope, f),
        );
        const matching = p.include_tests === true ? filtered : filtered.filter((f) => !isTest(f));
        const offset = typeof p.offset === 'number' ? p.offset : 0;
        const limit = typeof p.limit === 'number' ? p.limit : 100;
        return result(req.id, {
          scan_id: p.scan_id,
          total: matching.length,
          offset,
          findings: matching.slice(offset, offset + limit),
          tests_hidden: filtered.length - matching.length,
        });
      }
      case 'explain': {
        const scanId = p.scan_id !== undefined ? String(p.scan_id) : knownScans().at(-1);
        if (!scanId || !knownScans().includes(scanId)) return error(req.id, -32002, 'unknown_scan', 'no such scan');
        const finding = findingsOf(scanId).find((f) => f.id === p.id || f.occurrence_id === p.id);
        if (!finding) return error(req.id, -32003, 'unknown_finding', 'no such finding');
        return result(req.id, {
          scan_id: scanId,
          finding,
          text: options.explanation ?? `${finding.id}  ${finding.title}\n  tier: ${finding.tier}\n  source -> sink`,
        });
      }
      case 'coverage': {
        if (!knownScans().includes(String(p.scan_id))) return error(req.id, -32002, 'unknown_scan', 'no such scan');
        const full = ledgerOf(String(p.scan_id));
        const withFiles = p.files === true;
        if (options.tooManyFiles && withFiles) return error(req.id, -32603, 'internal_error', 'the result is larger than one message');
        const isPython = (row: FileRow): boolean => row.status === 'analysed' && typeof row.kind === 'object' && 'source' in row.kind && row.kind.source === 'python';
        const python = full.files.filter(isPython).length;
        return result(req.id, {
          scan_id: p.scan_id,
          engine_version: scanEntry(String(p.scan_id)).version ?? packageInfo().version,
          ...(options.failures === undefined ? {} : { failures: options.failures }),
          ledger: withFiles ? full : { ...full, files: [], skipped_dirs: [], ...(python === 0 ? {} : { languages: [{ language: 'python', band: 'deep', files: python }] }) },
          files_omitted: withFiles ? 0 : full.files.length,
          dirs_omitted: withFiles ? 0 : full.skipped_dirs.length,
          text: 'analysed 1 of 5 files; 4 skipped (minified 1, vendored 3)',
          truncated: false,
        });
      }
      case 'slice': {
        const scanId = String(p.scan_id);
        if (!knownScans().includes(scanId)) return error(req.id, -32002, 'unknown_scan', 'no such scan');
        const finding = findingById(p.id);
        if (!finding) return error(req.id, -32003, 'unknown_finding', 'no such finding');
        if (finding.claim_type !== 'flow') return error(req.id, -32007, 'not_applicable', 'no witness');
        const slice: SliceResult = {
          scan_id: scanId,
          id: finding.id,
          occurrence_id: finding.occurrence_id,
          class: finding.class,
          tier: finding.tier,
          redaction: 'redact-v1',
          witness: `w-${finding.id}`,
          text: options.sliceText ?? 'def f(<param:1>):\n    q = <str:12> + <param:1>\n    <call:execute>(q)',
          truncated: false,
          nodes: [
            { node: 1, role: 'source', label: 'test.source()' },
            { node: 2, role: 'step', label: 'concat' },
            { node: 3, role: 'sink', label: 'test.sink() argument 0' },
            ...Array.from({ length: options.sliceGuards ?? 0 }, (_, i) => ({
              node: 4 + i,
              role: 'guard' as const,
              label: `guard: comparison ${i + 1}`,
            })),
          ],
          unresolved_calls: [],
          incomplete_regions: 0,
          source_atoms: ['test.source'],
          position: 'query-text',
        };
        return result(req.id, slice);
      }
      case 'submit_claims': {
        // The outcome rules of docs/rpc.md section 3.7, over the mock's slices (nodes 1 to 3 and
        // any guard nodes): every atom verifies except judgement-only atoms, neutralizers and,
        // on a chop with checks, unguarded. The first objection at a node of the slice is a
        // dispute unless `certifyObjections` certifies it. Like the engine, refuse a node
        // reference whose scan id is not a valid scan id, and record nothing of that submission.
        const invalid = scanIdProblem(p.atoms);
        if (invalid) return error(req.id, -32602, 'invalid_params', invalid);
        submissions.push(p);
        const atoms = Array.isArray(p.atoms)
          ? (p.atoms as Array<{ atom?: unknown; node?: { node?: unknown }; mechanism?: unknown }>)
          : undefined;
        const guards = options.sliceGuards ?? 0;
        const lastNode = NODES + guards;
        let objection: { state: string; node?: number; mechanism?: string; reason: string; location?: unknown } | undefined;
        const checks: Array<{ index: number; verified: boolean; reason?: string }> = [];
        for (const [index, a] of (atoms ?? []).entries()) {
          if (a.atom === 'neutralizer_at') {
            const node = a.node?.node;
            if (typeof node !== 'number' || node < 1 || node > lastNode) {
              checks.push({ index, verified: false, reason: `node ${String(node)} is not in this finding's slice` });
            } else if (objection) {
              checks.push({ index, verified: false, reason: 'only the first objection at a node of the slice counts' });
            } else {
              const mechanism = String(a.mechanism);
              const certified =
                options.certifyObjections === true &&
                ((mechanism === 'guard' && node > NODES) || (mechanism === 'sanitizer' && node === 2));
              const reason = certified
                ? `the engine's facts show the ${mechanism} at node ${node} stops the flow`
                : 'no recorded fact shows that this node stops the flow';
              objection = { state: certified ? 'certified' : 'disputed', node, mechanism, reason, location: { path: 'app/views.py', line: 10 + node } };
              checks.push(
                certified
                  ? { index, verified: true, reason }
                  : { index, verified: false, reason: `recorded as a dispute; the engine could not certify the objection: ${reason}; the finding stays listed` },
              );
            }
          } else if (a.atom === 'unguarded' && guards > 0) {
            checks.push({ index, verified: false, reason: 'the chop holds checks the engine cannot rule out as guards (first at app/views.py:14)' });
          } else if (a.atom === 'decline' || a.atom === 'judgement_note') {
            checks.push({ index, verified: false, reason: 'a decline is recorded; it supports no tier' });
          } else {
            checks.push({ index, verified: true });
          }
        }
        const judge = (p.judge ?? {}) as { kind?: string; role?: string };
        const finding = findingById(p.id);
        const key = String(p.id);
        const state = judged.get(key) ?? { objection: false };
        let heldByGuards = false;
        if (judge.role === 'skeptic') {
          if (atoms) {
            state.objection = objection?.state === 'certified';
            if (!objection && atoms.some((a) => a.atom === 'neutralizer_at')) {
              objection = { state: 'refused', reason: "no objection cites a node of this finding's slice" };
            }
          }
        } else if (!atoms) {
          state.hunter = ['candidate', p.not_judged === 'budget' ? 'budget' : 'not-judged'];
        } else if (atoms.some((a) => a.atom === 'decline')) {
          state.hunter = ['candidate', 'judge-unconfirmed'];
        } else {
          const verified = new Set(atoms.filter((_a, i) => checks[i]?.verified).map((a) => a.atom));
          const complete = ['flows', 'source_controlled', 'reaches_position', 'no_class_sanitizer'].every((k) => verified.has(k));
          const failed = atoms.some((a, i) => !checks[i]?.verified && a.atom !== 'judgement_note' && a.atom !== 'path_feasible');
          heldByGuards = complete && !failed && guards > 0;
          state.hunter =
            complete && !failed && !heldByGuards
              ? [judge.kind === 'agent' ? 'agent-observed' : 'validated', undefined]
              : ['candidate', 'judge-unconfirmed'];
        }
        judged.set(key, state);
        const [tier, cause]: [Tier, string | undefined] = state.objection
          ? ['unresolved', 'judge-objection']
          : (state.hunter ?? [finding?.tier ?? 'candidate', undefined]);
        if (finding) {
          if (tier === 'validated' || tier === 'agent-observed') raised.set(finding.id, tier);
          else raised.delete(finding.id);
        }
        return result(req.id, {
          scan_id: p.scan_id,
          id: p.id,
          atoms: checks,
          tier,
          ...(cause ? { blocking_cause: cause } : {}),
          ...(objection ? { objection } : {}),
          ...(heldByGuards
            ? { guarded_chop: { guards, reason: 'the chop holds checks the engine cannot rule out as guards (first at app/views.py:14)' } }
            : {}),
        });
      }
      case 'expand': {
        const scanId = String(p.scan_id);
        if (!knownScans().includes(scanId)) return error(req.id, -32002, 'unknown_scan', 'no such scan');
        const node = graphId(p.node);
        if (node === undefined) return error(req.id, -32602, 'invalid_params', 'node must be an integer');
        if (node > NODES) return unknownNode(req.id, `node ${node}`);
        const place = { path: 'app/views.py', line: 10 + node, col: 5 };
        const summary = (n: number): ExpandResult['node'] => ({
          node: n,
          finding: 'HK-0002',
          role: n === 1 ? 'source' : n === NODES ? 'sink' : 'step',
          label: `step ${n}`,
          step: n,
          steps: NODES,
          location: { ...place, line: 10 + n },
          symbol: 'app.views.search',
          function: 1,
        });
        const expanded: ExpandResult = {
          scan_id: scanId,
          node: summary(node),
          class: 'sql-injection',
          tier: 'candidate',
          ...(node > 1 ? { previous: summary(node - 1) } : {}),
          ...(node < NODES ? { next: summary(node + 1) } : {}),
          same_site: [],
          same_site_total: 0,
          text: `node ${node} of HK-0002 (sql-injection, candidate, not yet judged): witness step ${node} of ${NODES}\n  at app/views.py:${10 + node}:5 in app.views.search (function 1)`,
          truncated: false,
        };
        return result(req.id, expanded);
      }
      case 'callers': {
        const scanId = String(p.scan_id);
        if (!knownScans().includes(scanId)) return error(req.id, -32002, 'unknown_scan', 'no such scan');
        const node = graphId(p.node);
        const fn = graphId(p.function);
        if ((node === undefined) === (fn === undefined)) {
          return error(req.id, -32602, 'invalid_params', 'give exactly one of node and function');
        }
        if (node !== undefined && node > NODES) return unknownNode(req.id, `node ${node}`);
        if (fn !== undefined && fn > FUNCTIONS) return unknownNode(req.id, `function ${fn}`);
        const callers: CallersResult = {
          scan_id: scanId,
          function: { function: 1, name: 'app.views.search', location: { path: 'app/views.py', line: 9, col: 1 } },
          total: 1,
          offset: 0,
          callers: [
            {
              function: 2,
              name: 'app.views.index',
              location: { path: 'app/views.py', line: 30, col: 12 },
              edge: 'strict',
              via: 'direct',
              nodes: [],
              witness_entries: [],
            },
          ],
          routes: [{ rule: 'test.route', location: { path: 'app/views.py', line: 8, col: 1 }, route: '/search' }],
          routes_total: 1,
          calls_omitted: 0,
          text: 'callers of app.views.search (function 1), defined at app/views.py:9:1: 1 call in the scan\n  app/views.py:30:12 in app.views.index (function 2): direct call, edge strict\n  registered as a handler at app/views.py:8:1 by rule test.route (route /search)',
          truncated: false,
        };
        return result(req.id, callers);
      }
      case 'guards': {
        const scanId = String(p.scan_id);
        if (!knownScans().includes(scanId)) return error(req.id, -32002, 'unknown_scan', 'no such scan');
        const node = graphId(p.node);
        if (node === undefined) return error(req.id, -32602, 'invalid_params', 'node must be an integer');
        if (node > NODES) return unknownNode(req.id, `node ${node}`);
        const guards: GuardsResult = {
          scan_id: scanId,
          node,
          finding: 'HK-0002',
          witness: 'w-HK-0002',
          dominance: 'unproven',
          total: 1,
          guards: [
            {
              node: 4,
              description: 'comparison in app.views.search',
              label: 'guard: compares or negates a value of the path',
              sites: [{ location: { path: 'app/views.py', line: 11, col: 8 }, position: 'before-step', function: 1, step_node: 2 }],
            },
          ],
          checks_before_node: 1,
          sites_omitted: 0,
          sanitizers: [],
          region_complete: true,
          text: `checks on the chop of HK-0002 (witness w-HK-0002) that could guard node ${node}: 1\n  This version records no control flow: it never proves that a check dominates the node.\n  node 4: comparison in app.views.search\n    at app/views.py:11:8 in app.views.search (function 1): before witness step node 2 in its function`,
          truncated: false,
        };
        return result(req.id, guards);
      }
      case 'list_validated': {
        const scanId = String(p.scan_id);
        if (!knownScans().includes(scanId)) return error(req.id, -32002, 'unknown_scan', 'no such scan');
        const rows = findings
          .filter((f) => raised.has(f.id))
          .map((f) => ({
            id: f.id,
            occurrence_id: f.occurrence_id,
            class: f.class,
            title: f.title,
            tier: raised.get(f.id) as Tier,
            location: { path: f.location.path, line: f.location.span.start_line, col: f.location.span.start_col },
            judge: { kind: 'agent' as const, role: 'hunter' as const },
            atoms: 4,
            verified: 4,
            received_at: '2026-11-12T09:30:00Z',
          }));
        const listed: ListValidatedResult = {
          scan_id: scanId,
          total: rows.length,
          offset: 0,
          findings: rows,
          text: `findings the engine raised after re-checking claim atoms: ${rows.length}\n${rows.map((r) => `  ${r.id}  ${r.tier}  ${r.title}`).join('\n')}`,
          truncated: false,
        };
        return result(req.id, listed);
      }
      case 'report': {
        const scanId = String(p.scan_id);
        if (!knownScans().includes(scanId)) return error(req.id, -32002, 'unknown_scan', 'no such scan');
        const format = String(p.format) as ReportFormat;
        const show = (p.show as Tier[] | undefined) ?? ['validated', 'validated-policy', 'misuse-present', 'candidate'];
        const listed = findings.filter((f) => show.includes(f.tier)).slice(0, typeof p.limit === 'number' ? p.limit : undefined);
        let content: string;
        if (options.tooManyFiles && format === 'json' && p.output === undefined) return error(req.id, -32005, 'output_failed', 'the report is too large to return in one message; give an output path');
        if (format === 'json') content = JSON.stringify({ scan_id: scanId, findings, ledger: ledger(findings) });
        else if (format === 'sarif') content = JSON.stringify({ version: '2.1.0', runs: [{ results: listed.map((f) => ({ ruleId: f.rule_id })) }] });
        else if (format === 'md') content = `# HunterKai report\n\n${listed.map((f) => `- ${f.id} ${f.title}`).join('\n')}\n`;
        else content = `HunterKai mock report\n${listed.map((f) => `${f.id}  ${f.tier}  ${f.title}`).join('\n')}\n`;
        if (typeof p.output === 'string') {
          writeFileSync(p.output, content);
          return result(req.id, { scan_id: scanId, format, path: p.output, bytes: Buffer.byteLength(content), findings: listed.length });
        }
        const max = typeof p.max_chars === 'number' ? p.max_chars : undefined;
        const capped = max !== undefined && content.length > max ? content.slice(0, max) : content;
        return result(req.id, {
          scan_id: scanId,
          format,
          content: capped,
          truncated: capped.length < content.length,
          bytes: Buffer.byteLength(capped),
          findings: listed.length,
        });
      }
      case 'dismiss': {
        if (!['terminal', 'ci-yes'].includes(String(p.confirmation))) {
          return error(req.id, -32602, 'invalid_params', 'confirmation must be terminal or ci-yes');
        }
        if (knownScans().length === 0) return error(req.id, -32002, 'unknown_scan', 'no completed scan of this root');
        const finding = findingById(p.id);
        if (!finding) return error(req.id, -32003, 'unknown_finding', 'no such finding');
        const replaced = dismissed.has(finding.occurrence_id);
        dismissed.add(finding.occurrence_id);
        return result(req.id, {
          scan_id: typeof p.scan_id === 'string' ? p.scan_id : knownScans().at(-1),
          occurrence_id: finding.occurrence_id,
          path: `.hunterkai/dismissals/${finding.occurrence_id}.json`,
          replaced,
          cone_signature: finding.cone_signature,
          author: String(p.author),
          time: '2026-11-29T10:00:00Z',
          engine_version: '0.1.0-mock',
          confirmation: p.confirmation,
          finding: {
            id: finding.id,
            title: finding.title,
            tier: finding.tier,
            class: finding.class,
            path: finding.location.path,
            line: finding.location.span.start_line,
            cone_signature: finding.cone_signature,
            disposition: finding.disposition,
          },
          scan_trusted: true,
          journal: { recorded: true },
        });
      }
      case 'remove_dismissal': {
        const finding = findingById(p.id);
        const occurrence = finding?.occurrence_id ?? String(p.id);
        const removed = dismissed.delete(occurrence) || occurrence === 'hk1-000000000000000000000001';
        return result(req.id, {
          occurrence_id: occurrence,
          path: `.hunterkai/dismissals/${occurrence}.json`,
          removed,
          ...(removed ? { journal: { recorded: true } } : {}),
        });
      }
      case 'list_dismissals': {
        const [active, lapsed] = findings;
        const brief = (f: Finding) => ({
          id: f.id,
          title: f.title,
          tier: f.tier,
          class: f.class,
          path: f.location.path,
          line: f.location.span.start_line,
          cone_signature: f.cone_signature,
          disposition: f.disposition,
        });
        const entries = [active, lapsed]
          .filter((f): f is Finding => f !== undefined)
          .map((f, i) => ({
            path: `.hunterkai/dismissals/${f.occurrence_id}.json`,
            state: i === 0 ? 'active' : 'lapsed',
            occurrence_id: f.occurrence_id,
            reason: i === 0 ? 'only used for checksums' : 'checked\u001b[31m upstream',
            author: 'reviewer',
            time: '2026-11-01T09:00:00Z',
            cone_signature: f.cone_signature,
            finding: brief(f),
          }));
        return result(req.id, {
          scan_id: knownScans().at(-1),
          scan_trusted: false,
          ...(options.failures === undefined ? {} : { failures: options.failures }),
          total: entries.length,
          offset: 0,
          counts: { active: 1, lapsed: entries.length - 1, no_finding: 0, not_checked: 0, invalid: 0, capped: 0 },
          dismissals: entries,
        });
      }
      case 'write_baseline': {
        if (!['terminal', 'ci-yes'].includes(String(p.confirmation))) {
          return error(req.id, -32602, 'invalid_params', 'confirmation must be terminal or ci-yes');
        }
        const scanId = typeof p.scan_id === 'string' ? p.scan_id : knownScans().at(-1);
        if (!scanId) return error(req.id, -32002, 'unknown_scan', 'no completed scan of this root');
        return result(req.id, {
          scan_id: scanId,
          path: '.hunterkai/baseline.json',
          entries: findings.length,
          added: findings.length,
          kept: 0,
          dropped: 0,
          dismissed: 0,
          refuted: 0,
          test_scope: findings.filter(isTest).length,
          scan_trusted: false,
          confirmation: p.confirmation,
        });
      }
      case 'read_baseline': {
        const ofRoot = knownScans().filter((id) => scanRoots()[id] === p.root);
        if (typeof p.scan_id === 'string' && !ofRoot.includes(p.scan_id)) {
          if (!knownScans().includes(p.scan_id)) return error(req.id, -32002, 'unknown_scan', 'no such scan');
          return error(req.id, -32602, 'invalid_params', 'the scan is not a scan of this root');
        }
        return result(req.id, {
          path: '.hunterkai/baseline.json',
          file: 'valid',
          scan_id: p.scan_id ?? ofRoot.at(-1),
          scan_trusted: options.timedScans === true && existsSync(trustFile()) ? JSON.parse(readFileSync(trustFile(), 'utf8')) : true,
          ...(options.failures === undefined ? {} : { failures: options.failures }),
          total: findings.length,
          offset: 0,
          counts: { active: findings.length - 1, lapsed: 1, no_finding: 0, not_checked: 0, invalid: 0, capped: 0 },
          entries: findings.map((f, i) => ({
            occurrence_id: f.occurrence_id,
            rule_id: f.rule_id,
            cone_signature: f.cone_signature,
            added_at: '2026-11-01T09:00:00Z',
            added_by: 'ci',
            state: i === 0 ? 'lapsed' : 'active',
          })),
        });
      }
      case 'bundle': {
        const scanId = String(p.scan_id);
        if (!knownScans().includes(scanId)) return error(req.id, -32002, 'unknown_scan', 'no such scan');
        const bundle = { format: 'hunterkai-verify-bundle', version: 1, scan_id: scanId, digest: 'bundle1-mock' };
        const content = `${JSON.stringify(bundle)}\n`;
        if (typeof p.output === 'string') {
          writeFileSync(p.output, content);
          return result(req.id, { scan_id: scanId, path: p.output, bytes: Buffer.byteLength(content), digest: bundle.digest });
        }
        return result(req.id, { scan_id: scanId, bytes: Buffer.byteLength(content), digest: bundle.digest, bundle });
      }
      case 'verify': {
        let scanId: string;
        if (typeof p.bundle === 'string') {
          const text = readFileSync(p.bundle, 'utf8');
          let parsed: { scan_id?: unknown; format?: unknown };
          try {
            parsed = JSON.parse(text) as typeof parsed;
          } catch {
            return error(req.id, -32602, 'invalid_params', 'the bundle is not a valid verify bundle');
          }
          if (parsed.format !== 'hunterkai-verify-bundle') return error(req.id, -32602, 'invalid_params', 'not a bundle');
          scanId = String(parsed.scan_id);
        } else {
          scanId = String(p.scan_id);
          if (!knownScans().includes(scanId)) return error(req.id, -32002, 'unknown_scan', 'no such scan');
        }
        const rescan = `s-mock-${knownScans().length + 1}`;
        appendFileSync(scansFile(), `${rescan}\n`);
        send({ jsonrpc: '2.0', method: 'progress', params: { scan_id: rescan, phase: 'started', done: 0, total: null } });
        send({ jsonrpc: '2.0', method: 'progress', params: { scan_id: rescan, phase: 'done', done: 1, total: 1 } });
        const differences = options.verifyDifferences ?? [];
        const text =
          differences.length === 0
            ? `verify: scan ${scanId} was re-derived as scan ${rescan} with no difference\n`
            : `verify: scan ${scanId} re-derived as scan ${rescan} differs in ${differences.length} places:\n` +
              differences.map((d) => `  ${d.kind} ${d.subject}: ${d.detail}`).join('\n') +
              '\n';
        return result(req.id, {
          ok: differences.length === 0 && options.failures === undefined,
          scan_id: scanId,
          rescan_id: rescan,
          differences_total: differences.length,
          differences,
          checked: { candidates: findings.length, claims: 0, atoms: 0, files: 2 },
          ...(options.failures === undefined ? {} : { failures: options.failures }),
          text,
          truncated: false,
        });
      }
      case 'inventory': {
        const scanId = String(p.scan_id);
        if (!knownScans().includes(scanId)) return error(req.id, -32002, 'unknown_scan', 'no such scan');
        const place = (line: number) => ({ path: 'app/views.py', line, col: 1 });
        const inventory: InventoryResult = {
          scan_id: scanId,
          total: 2,
          offset: typeof p.offset === 'number' ? p.offset : 0,
          routes: [
            {
              id: 'rt1-00000000000000a1',
              method: 'GET',
              path: '/notes/<int:pk>',
              action: false,
              framework: 'python/flask',
              rule: 'py.flask.route-decorator',
              registration: place(8),
              handler: { name: 'app.views.note', location: place(9) },
              group: 'app/views.py:4',
              checks: [
                { kind: 'authentication', via: 'decorator', basis: 'spec', name: 'flask_login.login_required', rule: 'py.flask-login.login-required', location: place(7) },
              ],
              reads_principal: false,
              object_reads: [
                { model: 'Note', call: 'flask_sqlalchemy.query.Query.get_or_404', rule: 'py.db.flask-sqlalchemy-query-key', request_key: true, ownership: 'unchecked', location: place(10), ownership_location: null },
              ],
            },
          ],
          routes_omitted: 0,
          test_code_registrations: 0,
          pointers: [
            {
              rank: 1,
              kind: 'unchecked-object-read',
              route: 'rt1-00000000000000a1',
              siblings: 0,
              siblings_with: 0,
              check: null,
              model: 'Note',
              location: place(10),
              message: 'The handler reads this model by a key the request supplies, and no ownership filter or check was found.',
            },
          ],
          pointers_total: 1,
          unresolved_total: 0,
          frameworks: ['python/flask'],
          policy: { state: 'none', rules: 0, violations: 0 },
          text: `routes of scan ${scanId}: 2 (python/flask 2); no route policy\n  GET /notes/<int:pk>  -> app.views.note  (app/views.py:8)\nAssist pointers (review pointers ranked by how far a route deviates from its siblings; never findings): 1`,
          truncated: false,
        };
        return result(req.id, inventory);
      }
      case 'policy_draft': {
        const scanId = String(p.scan_id);
        if (!knownScans().includes(scanId)) return error(req.id, -32002, 'unknown_scan', 'no such scan');
        return result(req.id, {
          scan_id: scanId,
          content: `# Route policy for HunterKai, drafted by \`hunterkai policy init\` from the route inventory\n# of scan "${scanId}".\nversion: 1\ndraft: true\ndefault: authentication\nroutes:\n  - path: "/health"\n    require: public\nobjects: []\nchecks: []\n`,
          rules: 2,
          routes: 2,
          rules_omitted: 0,
          routes_unwritable: 0,
        });
      }
      case 'policy_check': {
        if (typeof p.root !== 'string' || !path.isAbsolute(p.root)) {
          return error(req.id, -32602, 'invalid_params', 'root must be an absolute path');
        }
        const trusted = p.trusted === true;
        const outside = typeof p.policy_file === 'string' ? p.policy_file : undefined;
        const file = outside ?? path.join(p.root, '.hunterkai', 'policy.yaml');
        const source = outside ? 'configuration outside the tree' : '.hunterkai/policy.yaml';
        const answer = (state: PolicyState, extra: Partial<PolicyCheckResult['policy']> = {}, draft = false): void => {
          const check: PolicyCheckResult = {
            policy: { state, rules: state === 'none' || state === 'ignored-untrusted' ? 0 : 2, violations: 0, ...extra },
            draft,
            rules: state === 'none' || state === 'ignored-untrusted' || state === 'invalid' ? null : { routes: 1, objects: 0, checks: 0, default: 'authentication' },
            text: `route policy ${source}: ${state}\n  route rule 1: path /health require public\n  default: every other route requires authentication`,
            truncated: false,
          };
          result(req.id, check);
        };
        if (!existsSync(file)) return answer('none');
        if (!outside && !trusted) return answer('ignored-untrusted', { source });
        const bytes = readFileSync(file);
        const text = bytes.toString('utf8');
        const hash = `blake3-${createHash('sha256').update(text.replace(/\r\n?/g, '\n')).digest('hex')}`;
        if (!text.includes('version: 1')) return answer('invalid', { source, hash, detail: 'not a valid policy' });
        if (/^draft: true$/m.test(text)) return answer('draft', { source, hash }, true);
        const accepted = file.replace(/\.ya?ml$/, '') + '-acceptance.json';
        if (!existsSync(accepted)) return answer('unaccepted', { source, hash });
        const record = JSON.parse(readFileSync(accepted, 'utf8')) as { policy_hash?: string; accepted_by?: string; accepted_at?: string };
        if (record.policy_hash !== hash) return answer('changed', { source, hash });
        return answer('accepted', {
          source,
          hash,
          ...(record.accepted_by ? { accepted_by: record.accepted_by } : {}),
          ...(record.accepted_at ? { accepted_at: record.accepted_at } : {}),
        });
      }
      case 'shutdown': {
        result(req.id, null);
        process.stdout.write('', () => process.exit(0));
        return;
      }
      default:
        return error(req.id, -32601, 'method_not_found', `unknown method ${req.method}`);
    }
  };

  const lines = createInterface({ input: process.stdin });
  let queue = Promise.resolve();
  lines.on('line', (line) => {
    if (line.trim() === '') return;
    let message: { id?: unknown; method?: unknown; params?: unknown };
    try {
      message = JSON.parse(line) as typeof message;
    } catch {
      error(null, -32700, 'parse_error', 'invalid JSON');
      return;
    }
    const req: Request = {
      id: typeof message.id === 'number' ? message.id : 0,
      method: String(message.method),
      params: message.params as Record<string, unknown> | undefined,
    };
    record({ type: 'request', method: req.method, params: req.params });
    // One request at a time, in arrival order, like the real engine may. A fault of the mock is answered
    // like the bug of an engine: a test that meets one fails at once, not when its time limit is over.
    queue = queue
      .then(() => handle(req))
      .catch((fault: unknown) => error(req.id, -32603, 'internal_error', `the mock engine failed: ${String(fault)}`));
  });
  lines.on('close', () => {
    void queue.then(() => {
      record({ type: 'eof', submissions: submissions.length });
      process.exit(0);
    });
  });
}
