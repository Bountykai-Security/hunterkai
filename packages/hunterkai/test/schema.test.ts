import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import {
  CallersResultSchema,
  ClaimAtomSchema,
  CoverageLedgerSchema,
  CoverageResultSchema,
  ExpandResultSchema,
  FINDING_REF_PATTERN,
  FindingSchema,
  GuardsResultSchema,
  InitializeResultSchema,
  InventoryResultSchema,
  ListValidatedResultSchema,
  PolicyCheckResultSchema,
  PolicyDraftResultSchema,
  ProgressParamsSchema,
  ReportResultSchema,
  ScanIdSchema,
  ScanResultSchema,
  ScanSummarySchema,
  SliceResultSchema,
  SubmitClaimsResultSchema,
} from '../src/engine/schema.js';
import { BaselineResultSchema } from '../src/engine/review-schema.js';
import { ATOM_ORIGINS, BLOCKING_CAUSES, DERIVATIONS, LANGUAGE_BANDS, RPC_METHODS } from '../src/types.js';
import { packageInfo } from '../src/package-info.js';
import { defaultFindings } from './support/mock-engine.js';

/** Every ```json block of docs/rpc.md, parsed. */
function docExamples(): unknown[] {
  const doc = readFileSync(path.join(packageInfo().root, '..', '..', 'docs', 'rpc.md'), 'utf8');
  const blocks = [...doc.matchAll(/```json\n([\s\S]*?)```/g)].map((m) => m[1] ?? '');
  return blocks.map((block, i) => {
    try {
      return JSON.parse(block) as unknown;
    } catch (error) {
      throw new Error(`docs/rpc.md JSON block ${i} does not parse: ${String(error)}\n${block}`);
    }
  });
}

function has(value: unknown, ...keys: string[]): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && keys.every((k) => k in value);
}

describe('docs/rpc.md examples match the runtime schemas', () => {
  const examples = docExamples();

  it('has examples for every result shape', () => {
    assert.ok(examples.length >= 15, `expected many JSON examples, found ${examples.length}`);
  });

  it('validates each recognisable example', () => {
    const seen = new Set<string>();
    for (const example of examples) {
      let kind: string | undefined;
      if (has(example, 'occurrence_id', 'rule_id', 'cone_signature')) {
        kind = 'finding';
        FindingSchema.parse(example);
      } else if (has(example, 'engine', 'methods')) {
        kind = 'initialize';
        InitializeResultSchema.parse(example);
        assert.deepEqual(example.methods, [...RPC_METHODS], 'the documented methods are the methods the CLI knows');
      } else if (has(example, 'node', 'same_site', 'text')) {
        kind = 'expand';
        ExpandResultSchema.parse(example);
      } else if (has(example, 'function', 'callers', 'text')) {
        kind = 'callers';
        CallersResultSchema.parse(example);
      } else if (has(example, 'dominance', 'guards', 'text')) {
        kind = 'guards';
        GuardsResultSchema.parse(example);
      } else if (has(example, 'routes', 'pointers', 'policy', 'text')) {
        kind = 'inventory';
        InventoryResultSchema.parse(example);
      } else if (has(example, 'content', 'rules_omitted')) {
        kind = 'policy_draft';
        PolicyDraftResultSchema.parse(example);
      } else if (has(example, 'policy', 'draft', 'rules', 'text')) {
        kind = 'policy_check';
        PolicyCheckResultSchema.parse(example);
      } else if (has(example, 'findings', 'total', 'text') && !has(example, 'format')) {
        kind = 'list_validated';
        ListValidatedResultSchema.parse(example);
      } else if (has(example, 'scan_id', 'summary')) {
        kind = 'scan';
        ScanResultSchema.parse(example);
      } else if (has(example, 'ledger', 'files_omitted')) {
        kind = 'coverage';
        CoverageResultSchema.parse(example);
      } else if (has(example, 'redaction', 'nodes')) {
        kind = 'slice';
        SliceResultSchema.parse(example);
      } else if (has(example, 'tier', 'atoms', 'scan_id')) {
        kind = 'submit_claims result';
        SubmitClaimsResultSchema.parse(example);
      } else if (has(example, 'format', 'bytes', 'findings')) {
        kind = 'report';
        ReportResultSchema.parse(example);
      } else if (has(example, 'method') && example.method === 'progress') {
        kind = 'progress';
        ProgressParamsSchema.parse(example.params);
      } else if (has(example, 'judge')) {
        kind = 'submit_claims params';
        const atoms = (example as { atoms?: unknown[] }).atoms ?? [];
        for (const atom of atoms) ClaimAtomSchema.parse(atom);
      }
      if (kind) seen.add(kind);
    }
    for (const kind of [
      'finding',
      'initialize',
      'scan',
      'coverage',
      'slice',
      'submit_claims result',
      'report',
      'progress',
      'submit_claims params',
      'expand',
      'callers',
      'guards',
      'list_validated',
      'inventory',
      'policy_draft',
      'policy_check',
    ]) {
      assert.ok(seen.has(kind), `docs/rpc.md has no valid ${kind} example`);
    }
  });
});

describe('schemas', () => {
  it('accept policy findings held at Plausible', () => {
    const [finding] = defaultFindings();
    assert.ok(finding);
    const policy = {
      ...finding,
      rule_id: 'policy.missing-authentication',
      class: 'broken-auth',
      claim_type: 'policy',
      tier: 'plausible',
      blocking_cause: 'policy-pilot',
    };
    assert.ok(FindingSchema.safeParse(policy).success);
  });

  it('accept stored cross-site scripting findings held at Plausible by a modelled store', () => {
    const [finding] = defaultFindings();
    assert.ok(finding);
    const stored = {
      ...finding,
      rule_id: 'py.xss-stored',
      class: 'xss-stored',
      claim_type: 'flow',
      tier: 'plausible',
      blocking_cause: 'modelled-store',
    };
    assert.ok(FindingSchema.safeParse(stored).success);
  });

  it("accept the blocking causes of a judge's outcome, and the ids a slice names for claims", () => {
    const [finding] = defaultFindings();
    assert.ok(finding);
    for (const [tier, cause] of [
      ['candidate', 'judge-unconfirmed'],
      ['unresolved', 'judge-objection'],
    ] as const) {
      assert.ok(BLOCKING_CAUSES.includes(cause), cause);
      assert.ok(FindingSchema.safeParse({ ...finding, tier, blocking_cause: cause }).success, cause);
      assert.ok(SubmitClaimsResultSchema.safeParse({ scan_id: 's-1', id: 'HK-0002', atoms: [], tier, blocking_cause: cause }).success);
    }
    const slice = {
      scan_id: 's-1',
      id: 'HK-0002',
      occurrence_id: 'hk1-000000000000000000000002',
      class: 'sql-injection',
      tier: 'candidate',
      redaction: 'redact-v1',
      witness: 'w-2',
      text: '',
      truncated: false,
      nodes: [],
      unresolved_calls: [],
      incomplete_regions: 0,
    };
    assert.ok(SliceResultSchema.safeParse(slice).success, 'an engine without the fields');
    assert.ok(SliceResultSchema.safeParse({ ...slice, source_atoms: ['py.src'], position: 'query-text' }).success);
    assert.ok(!SliceResultSchema.safeParse({ ...slice, position: 'everywhere' }).success);
    assert.ok(SliceResultSchema.safeParse({ ...slice, blocking_cause: 'judge-unconfirmed' }).success);
  });

  it('read a finding whose blocking cause only a newer engine knows', () => {
    const [finding] = defaultFindings();
    assert.ok(finding);
    const claims = { scan_id: 's-1', id: 'HK-0002', atoms: [], tier: 'plausible' };
    assert.ok(BLOCKING_CAUSES.includes('held-rule'));
    for (const cause of ['held-rule', 'a-cause-of-a-newer-engine']) {
      const parsed = FindingSchema.parse({ ...finding, tier: 'plausible', blocking_cause: cause });
      assert.equal(parsed.blocking_cause, cause);
      assert.equal(SubmitClaimsResultSchema.parse({ ...claims, blocking_cause: cause }).blocking_cause, cause);
    }
    // What is no name of a cause is still an error of the engine.
    for (const cause of ['', 'Weak edge', 'weak-edge\u001b[2J', 'a'.repeat(65), 7, null]) {
      assert.ok(!FindingSchema.safeParse({ ...finding, blocking_cause: cause }).success, String(cause));
    }
  });

  it("keep a JSON report's dispute of a finding, certified or not", () => {
    const [finding] = defaultFindings();
    assert.ok(finding);
    const dispute = {
      mechanism: 'guard',
      location: { path: 'app/views.py', line: 12 },
      reason: 'no recorded fact shows that this check decides whether the sink runs',
      certified: false,
    };
    const parsed = FindingSchema.parse({ ...finding, dispute });
    assert.deepEqual(parsed.dispute, dispute);
    const unlocated = { mechanism: dispute.mechanism, reason: dispute.reason, certified: true };
    assert.ok(FindingSchema.safeParse({ ...finding, dispute: unlocated }).success);
    assert.equal(FindingSchema.safeParse({ ...finding, dispute: { ...dispute, certified: 'no' } }).success, false);
    assert.equal(FindingSchema.parse(finding).dispute, undefined);
  });

  it('accept every reserved atom origin, blocking cause and a provenance beside the origin', () => {
    const [finding] = defaultFindings();
    assert.ok(finding);
    assert.deepEqual(
      [...ATOM_ORIGINS],
      ['builtin', 'user', 'heuristic', 'drafted', 'proposed', 'witnessed'],
    );
    for (const cause of ['unreviewed-atom', 'proposed-atom', 'preview-language']) {
      assert.ok(BLOCKING_CAUSES.includes(cause as (typeof BLOCKING_CAUSES)[number]), cause);
      const parsed = FindingSchema.safeParse({ ...finding, tier: 'plausible', blocking_cause: cause });
      assert.ok(parsed.success, cause);
    }
    const provenance = {
      model: 'a-model',
      prompt_hash: 'blake3-0123',
      run_id: 'run-7',
      docs_url: 'https://docs.example.org/client#send',
    };
    for (const origin of ['drafted', 'proposed', 'witnessed']) {
      const atoms = [
        ...finding.atoms,
        { id: 'py.lib.send', role: 'sink', origin, provenance },
        { id: 'py.lib.call', role: 'rule', origin },
      ];
      const parsed = FindingSchema.parse({ ...finding, atoms });
      assert.deepEqual(parsed.atoms.at(-2)?.provenance, provenance, origin);
      assert.equal(parsed.atoms.at(-1)?.provenance, undefined);
      assert.equal(parsed.atoms.at(-1)?.origin, origin);
    }
    // Each provenance field is optional, and an unknown origin is still refused.
    const partial = { id: 'a', role: 'rule', origin: 'proposed', provenance: { docs_url: 'https://x.example/' } };
    assert.ok(FindingSchema.safeParse({ ...finding, atoms: [partial] }).success);
    assert.equal(FindingSchema.safeParse({ ...finding, atoms: [{ ...partial, origin: 'invented' }] }).success, false);
  });

  it('accept the band of every language in the ledger and how a scan was derived', () => {
    const ledger = {
      schema: '0.1',
      universe: 'filesystem',
      files: [],
      skipped_dirs: [],
      totals: { universe: 0, analysed: 0, partial: 0, crashed: 0, capped: 0, skipped: 0, not_analysed: 0, skipped_dir_files: 0 },
      config: [],
      frameworks: [],
      call_sites: { strict: 0, wide: 0, weak: 0, unknown: 0 },
      unmodelled_calls: [],
      layers: [],
      classes: [],
      candidates: { total: 0, by_tier: [] },
    };
    assert.deepEqual([...LANGUAGE_BANDS], ['deep', 'table', 'preview']);
    assert.ok(CoverageLedgerSchema.safeParse(ledger).success, 'a ledger without language rows');
    for (const band of LANGUAGE_BANDS) {
      const parsed = CoverageLedgerSchema.parse({ ...ledger, languages: [{ language: 'python', band, files: 3 }] });
      assert.equal(parsed.languages?.[0]?.band, band);
    }
    assert.equal(
      CoverageLedgerSchema.safeParse({ ...ledger, languages: [{ language: 'python', band: 'full', files: 3 }] }).success,
      false,
    );
    // A not-analysed row names what is missing, in the engine's words.
    const row = { path: 'cmd/main.go', kind: 'other', size: 12, status: 'not-analysed', what: 'Go: no profile' };
    assert.ok(CoverageLedgerSchema.safeParse({ ...ledger, files: [row] }).success);

    const summary = {
      schema: '0.1',
      engine_version: '0.1.0',
      mode: 'offline',
      trusted: false,
      universe: 'filesystem',
      files: ledger.totals,
      findings: { total: 0, by_tier: [] },
      candidates: { total: 0, by_tier: [] },
      wall_ms: 1,
    };
    assert.ok(ScanSummarySchema.safeParse(summary).success, 'a summary without a derivation');
    assert.deepEqual([...DERIVATIONS], ['cold', 'warm']);
    for (const derivation of DERIVATIONS) {
      assert.equal(ScanSummarySchema.parse({ ...summary, derivation }).derivation, derivation);
    }
    assert.equal(ScanSummarySchema.safeParse({ ...summary, derivation: 'hot' }).success, false);
  });

  it('keep the sinks the witness search left without a witness, in the ledger and the summary', () => {
    const ledger = {
      schema: '0.1',
      universe: 'filesystem',
      files: [],
      skipped_dirs: [],
      totals: { universe: 0, analysed: 0, partial: 0, crashed: 0, capped: 0, skipped: 0, not_analysed: 0, skipped_dir_files: 0 },
      config: [],
      frameworks: [],
      call_sites: { strict: 0, wide: 0, weak: 0, unknown: 0 },
      unmodelled_calls: [],
      layers: [],
      classes: [],
      candidates: { total: 0, by_tier: [] },
    };
    assert.equal(CoverageLedgerSchema.parse(ledger).sinks_without_witness, undefined, 'absent when there are none');
    const row = { path: 'app/views.py', line: 42, class: 'sql-injection', sink: 'py.db.sqlalchemy-execute', state: 'capped' };
    const parsed = CoverageLedgerSchema.parse({ ...ledger, sinks_without_witness: [row] });
    assert.deepEqual(parsed.sinks_without_witness, [row]);
    assert.equal(
      CoverageLedgerSchema.safeParse({ ...ledger, sinks_without_witness: [{ ...row, class: 'invented' }] }).success,
      false,
    );

    const summary = {
      schema: '0.1',
      engine_version: '0.1.0',
      mode: 'offline',
      trusted: false,
      universe: 'filesystem',
      files: ledger.totals,
      findings: { total: 0, by_tier: [] },
      candidates: { total: 0, by_tier: [] },
      wall_ms: 1,
    };
    assert.equal(ScanSummarySchema.parse(summary).sinks_without_witness, undefined);
    assert.equal(ScanSummarySchema.parse({ ...summary, sinks_without_witness: 1 }).sinks_without_witness, 1);
    assert.equal(ScanSummarySchema.safeParse({ ...summary, sinks_without_witness: -1 }).success, false);
  });

  it('accept the baseline result that counts refuted findings under their own name', () => {
    const result = {
      scan_id: 's-1f3a5c7e9b2d4f60',
      path: '.hunterkai/baseline.json',
      entries: 12,
      added: 2,
      kept: 10,
      dropped: 1,
      dismissed: 1,
      refuted: 2,
      test_scope: 3,
      scan_trusted: false,
      confirmation: 'ci-yes',
    };
    assert.equal(BaselineResultSchema.parse(result).refuted, 2);
    const { refuted: _refuted, ...without } = result;
    assert.equal(BaselineResultSchema.safeParse(without).success, false);
  });

  it('check finding references as the engine does: HK- and 4 to 9 digits, or an occurrence id', () => {
    for (const ok of ['HK-0001', 'HK-12345', 'HK-123456789', 'hk1-0123456789abcdef01234567']) {
      assert.ok(FINDING_REF_PATTERN.test(ok), ok);
    }
    for (const bad of [
      '',
      'HK-1',
      'HK-12',
      'HK-123',
      'HK-1234567890',
      'HK-0001/../x',
      'HK-00 01',
      'hk-0001',
      'hk1-0123456789ABCDEF01234567',
      'hk1-0123456789abcdef0123456',
      'HK-0001\n',
    ]) {
      assert.equal(FINDING_REF_PATTERN.test(bad), false, JSON.stringify(bad));
    }
  });

  it('accept the mock engine findings and strip unknown fields', () => {
    for (const finding of defaultFindings()) {
      const parsed = FindingSchema.parse({ ...finding, future_field: 1 });
      assert.ok(!('future_field' in parsed));
    }
  });

  it('reject wrong enum casing and the wrong FileKind form', () => {
    const [finding] = defaultFindings();
    assert.ok(finding);
    assert.equal(FindingSchema.safeParse({ ...finding, tier: 'misuse_present' }).success, false);
    assert.equal(FindingSchema.safeParse({ ...finding, attempt: 'not-attempted' }).success, false);
    assert.equal(FindingSchema.safeParse({ ...finding, severity: 'Critical' }).success, false);
    assert.equal(FindingSchema.safeParse({ ...finding, cwe: [-1] }).success, false);
  });

  it('keep claim atoms strict', () => {
    const ok = { atom: 'decline', reason: 'out-of-scope' };
    assert.ok(ClaimAtomSchema.safeParse(ok).success);
    assert.equal(ClaimAtomSchema.safeParse({ ...ok, extra: 1 }).success, false);
    assert.equal(ClaimAtomSchema.safeParse({ atom: 'verdict', value: 'vulnerable' }).success, false);
    assert.equal(
      ClaimAtomSchema.safeParse({ atom: 'judgement_note', code: 'x'.repeat(65) }).success,
      false,
      'free text is bounded',
    );
    assert.equal(
      ClaimAtomSchema.safeParse({
        atom: 'reaches_position',
        sink: { scan_id: 's-1', node: 2 ** 32 },
        position: 'query-text',
      }).success,
      false,
    );
  });

  it('bounds scan ids', () => {
    assert.ok(ScanIdSchema.safeParse('s-1f3a5c7e9b2d4f60').success);
    for (const bad of ['', '-x', 'a/b', 'a'.repeat(129), 'x\ny', '../etc']) {
      assert.equal(ScanIdSchema.safeParse(bad).success, false, bad);
    }
  });
});
