/**
 * Fakes for the hand-over tests: findings and ledgers in a few words, and an engine that answers
 * from a list of scans.
 */

import type { FixNoteReader } from '../../../src/chat/fix-notes.js';
import { EngineRpcError } from '../../../src/engine/errors.js';
import type { BaselineList } from '../../../src/engine/review-schema.js';
import type { HandoverEngine } from '../../../src/handover/index.js';
import type { CoverageLedger, CoverageResult, ExplainResult, FileRow, Finding, FindingsResult, Location, ScanResult, WitnessStep } from '../../../src/types.js';

/** One step of a path: its kind, place, code, note and edge. */
export type StepText = readonly [kind: WitnessStep['kind'], path: string, line: number, snippet: string, note?: string, edge?: WitnessStep['edge']];

/** A place in the project. */
export function place(path: string, line: number, snippet?: string, symbol?: string): Location {
  return {
    path,
    span: { start_byte: line * 40, end_byte: line * 40 + 20, start_line: line, start_col: 1, end_line: line, end_col: 20 },
    ...(snippet === undefined ? {} : { snippet }),
    ...(symbol === undefined ? {} : { symbol }),
  };
}

/** The occurrence id of finding number `n`. */
export function occurrence(n: number): string {
  return `hk1-${n.toString(16).padStart(24, '0')}`;
}

/** Finding number `n`: a flow with the given steps, or a local rule at a place when there are none. */
export function finding(n: number, steps: readonly StepText[], more: Partial<Finding> = {}): Finding {
  const witness = steps.map(([kind, file, line, snippet, note = '', edge = 'strict']): WitnessStep => ({ kind, location: place(file, line, snippet), note, edge }));
  const [first] = witness;
  const last = witness.at(-1);
  return {
    id: `HK-${String(n).padStart(4, '0')}`,
    occurrence_id: occurrence(n),
    rule_id: 'py.sql-injection',
    class: 'sql-injection',
    cwe: [89],
    severity: 'critical',
    claim_type: first === undefined ? 'misuse' : 'flow',
    tier: first === undefined ? 'misuse-present' : 'candidate',
    title: 'SQL injection: request data reaches a query',
    message: 'Request data reaches the text of a query.',
    location: last?.location ?? place('app/main.py', n),
    ...(first === undefined ? {} : { source: first.location, witness, edge_tier: 'strict' as const }),
    atoms: [],
    region_complete: true,
    path_condition: 'unchecked',
    attempt: 'not_attempted',
    disposition: 'open',
    alt_witnesses: 0,
    precision: 'unmeasured',
    cone_signature: `cone1-${n}`,
    fix_note: 'sql-parameterize',
    ...more,
  };
}

/** A file the scan analysed in full. */
export function analysed(path: string, size = 100): FileRow {
  return { path, kind: { source: 'python' }, size, status: 'analysed' };
}

/** The ledger of a scan that analysed `files`. */
export function ledger(files: readonly FileRow[] = [], more: Partial<CoverageLedger> = {}): CoverageLedger {
  const count = (status: FileRow['status']): number => files.filter((row) => row.status === status).length;
  return {
    schema: '0.1',
    universe: 'filesystem',
    files: [...files],
    skipped_dirs: [],
    totals: {
      universe: files.length,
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
    call_sites: { strict: 0, wide: 0, weak: 0, unknown: 0 },
    unmodelled_calls: [],
    layers: ['parse', 'bind', 'taint', 'witness', 'stored', 'misuse'].map((name) => ({ name, state: 'ran', wall_ms: 1, work: 1 })),
    classes: [],
    candidates: { total: 0, by_tier: [] },
    ...more,
  };
}

/** One scan the fake engine knows, or will make. */
export interface FakeScan {
  readonly scanId: string;
  readonly findings: readonly Finding[];
  readonly ledger: CoverageLedger;
  readonly trusted?: boolean;
  /** The folder it read; any folder when absent. */
  readonly root?: string;
  /** The version of the engine that made it: `0.1.0` when absent, not said when `null`. */
  readonly version?: string | null;
  /** The hash of the route policy that was in force. */
  readonly policy?: string;
  /** The engine cannot read what it stored of this scan: `list` for none of its files, `ledger` for its coverage only. */
  readonly damaged?: 'list' | 'ledger';
}

/** What the engine says about how a scan was made, in the answer of `coverage`. */
export function madeWith({ version = '0.1.0', policy }: Pick<FakeScan, 'version' | 'policy'> = {}): Pick<CoverageResult, 'engine_version' | 'policy_hash'> {
  return { ...(version === null ? {} : { engine_version: version }), ...(policy === undefined ? {} : { policy_hash: policy }) };
}

/** An engine that knows the scans in `past` and makes those in `next`, one after the other. */
export class FakeEngine implements HandoverEngine {
  /** The parameters of every scan that was asked for. */
  readonly scanned: Array<Parameters<HandoverEngine['scan']>[0]> = [];

  constructor(
    private readonly past: FakeScan[],
    private readonly next: FakeScan[] = [],
  ) {}

  private scanOf(scanId: string | undefined): FakeScan {
    const scan = this.past.find((s) => s.scanId === scanId);
    if (scan === undefined) throw new EngineRpcError('test', -32002, 'no such scan', 'unknown_scan');
    return scan.damaged === 'list' ? this.damaged() : scan;
  }

  private damaged(): never {
    throw new EngineRpcError('test', -32603, 'the run state cannot be used: findings.jsonl: line 3 is not valid', 'internal_error');
  }

  async scan(params: Parameters<HandoverEngine['scan']>[0]): Promise<ScanResult> {
    this.scanned.push(params);
    const scan = this.next.shift();
    if (scan === undefined) throw new Error('no further scan was expected');
    this.past.push({ ...scan, trusted: params.config?.trusted === true });
    return { scan_id: scan.scanId, summary: {} } as unknown as ScanResult;
  }

  async findings(params: Parameters<HandoverEngine['findings']>[0]): Promise<FindingsResult> {
    const { findings } = this.scanOf(params.scan_id);
    const listed = findings.filter((f) => params.include_tests === true || f.scope !== 'test');
    const offset = params.offset ?? 0;
    return { scan_id: params.scan_id, total: listed.length, offset, findings: listed.slice(offset, offset + (params.limit ?? 100)), tests_hidden: findings.length - listed.length };
  }

  async explain(params: Parameters<HandoverEngine['explain']>[0]): Promise<ExplainResult> {
    const scan = this.scanOf('scan_id' in params ? params.scan_id : this.past.at(-1)?.scanId);
    const found = scan.findings.find((f) => f.id === params.id || f.occurrence_id === params.id);
    if (found === undefined) throw new EngineRpcError('explain', -32003, 'no such finding', 'unknown_finding');
    return { scan_id: scan.scanId, finding: found, text: '' };
  }

  async coverage(params: Parameters<HandoverEngine['coverage']>[0]): Promise<CoverageResult> {
    const scan = this.scanOf(params.scan_id);
    if (scan.damaged !== undefined) this.damaged();
    return { scan_id: params.scan_id, ...madeWith(scan), ledger: scan.ledger, files_omitted: 0, dirs_omitted: 0, text: '', truncated: false };
  }

  async readBaseline(params: Parameters<HandoverEngine['readBaseline']>[0]): Promise<BaselineList> {
    const ofRoot = this.past.filter((s) => s.root === undefined || s.root === params.root);
    const last = params.scan_id === undefined ? ofRoot.at(-1) : this.scanOf(params.scan_id);
    if (last?.damaged === 'list') this.damaged();
    if (last !== undefined && !ofRoot.includes(last)) throw new EngineRpcError('read_baseline', -32602, 'the scan is not a scan of this root', 'invalid_params');
    return {
      path: '.hunterkai/baseline.json',
      file: 'absent',
      ...(last === undefined ? {} : { scan_id: last.scanId }),
      scan_trusted: last?.trusted ?? false,
      total: 0,
      offset: 0,
      counts: { active: 0, lapsed: 0, no_finding: 0, not_checked: 0, invalid: 0, capped: 0 },
      entries: [],
    };
  }
}

/** A reader of the given notes. */
export function notes(texts: Readonly<Record<string, string>>): FixNoteReader {
  return { read: async (id) => texts[id] };
}

/** A small fix note with examples for both languages. */
export const SQL_NOTE = `# Use bind parameters

Applies to: SQL injection.

## What is wrong

Outside data becomes part of a statement.

## How to fix

- Pass the value as a parameter.

## Python

\`\`\`python
# ## not a heading
cursor.execute("SELECT 1 WHERE name = ?", (name,))
\`\`\`

## JavaScript

\`\`\`js
db.query("SELECT 1 WHERE name = $1", [name]);
\`\`\`

## When the finding does not apply

The value is a constant.
`;
