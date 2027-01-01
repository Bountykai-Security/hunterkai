/** Which findings of a scan a check lists or names, and which it only counts. No engine is needed. */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { findingsOfChange, type ChangeFindings } from '../../src/check/change-findings.js';
import type { EngineClient } from '../../src/engine/client.js';
import type { Finding, FindingsParams, FindingsResult } from '../../src/types.js';
import { defaultFindings } from '../support/mock-engine.js';

/** A candidate whose evidence leads through these files. */
function flow(n: number, files: readonly string[], more: Partial<Finding> = {}): Finding {
  const places = files.map((file) => ({ path: file, span: { ...defaultFindings()[0]!.location.span } }));
  return {
    ...defaultFindings()[0]!,
    id: `HK-${n}`,
    tier: 'candidate',
    source: places[0]!,
    location: places.at(-1)!,
    witness: places.map((location) => ({ kind: 'call', location, note: 'passed on', edge: 'strict' })),
    ...more,
  };
}

/** What a check does with these findings of a change; the scan found `others` besides. */
async function sorted(findings: readonly Finding[], ignored: readonly string[], others: readonly Finding[] = []): Promise<ChangeFindings> {
  const answer = async ({ scan_id, tiers, dispositions, offset = 0, limit = 100, scope }: FindingsParams): Promise<FindingsResult> => {
    const all = [...findings, ...(scope === 'new' ? [] : others)].filter((finding) => (tiers?.includes(finding.tier) ?? true) && (dispositions?.includes(finding.disposition) ?? true));
    return { scan_id, total: all.length, offset, findings: all.slice(offset, offset + limit) };
  };
  return findingsOfChange({ findings: answer } as unknown as EngineClient, 'scan', new Set(ignored));
}

describe('the findings of a change', () => {
  it('count only when all their evidence lies in files that Git ignores', async () => {
    const inside = flow(1, ['notes/a.py', 'notes/b.py']);
    const across = flow(2, ['notes/a.py', 'app/b.py']);
    const back = flow(3, ['app/a.py', 'notes/b.py']);
    const elsewhere = flow(4, ['app/c.py']);
    const { findings, counted, others } = await sorted([inside, across, back], ['notes/a.py', 'notes/b.py'], [elsewhere]);
    assert.deepEqual(findings.map((finding) => finding.id).sort(), ['HK-2', 'HK-3']);
    assert.deepEqual(counted, { tests: 0, ignored: 1, closed: 0 });
    assert.equal(others, 1);
  });

  it('are sorted by what is known of them', async () => {
    const held = flow(2, ['app/a.py'], { tier: 'plausible', blocking_cause: 'held-rule', severity: 'medium' });
    const heldAndWorse = flow(7, ['app/a.py'], { tier: 'plausible', blocking_cause: 'held-rule', severity: 'high' });
    const undecided = flow(3, ['app/a.py'], { tier: 'plausible', blocking_cause: 'unknown-callee', severity: 'low' });
    const worse = flow(4, ['app/a.py'], { tier: 'plausible', blocking_cause: 'weak-edge', severity: 'high' });
    const notPushed = flow(5, ['notes/a.py'], { tier: 'plausible', blocking_cause: 'unknown-callee' });
    const all = await sorted([undecided, held, heldAndWorse, worse, notPushed, flow(1, ['app/a.py'])], ['notes/a.py']);
    const ids = [all.findings, all.undecided, all.held].map((findings) => findings.map((finding) => finding.id));
    assert.deepEqual(ids, [['HK-1'], ['HK-4', 'HK-3'], ['HK-7', 'HK-2']]);
    assert.deepEqual(all.counted, { tests: 0, ignored: 1, closed: 0 });
    assert.equal(all.complete, true);
  });

  it('are counted when a decision of the project closes them', async () => {
    const closed = [flow(1, ['app/a.py'], { disposition: 'human_dismissed' }), flow(2, ['app/a.py'], { disposition: 'baselined' })];
    const lessSure = flow(3, ['app/a.py'], { tier: 'plausible', disposition: 'human_dismissed' });
    const notPushed = flow(4, ['notes/a.py'], { disposition: 'human_dismissed' });
    const elsewhere = flow(5, ['app/b.py'], { disposition: 'baselined' });
    const { findings, undecided, held, counted, others } = await sorted([...closed, lessSure, notPushed, flow(6, ['app/a.py'])], ['notes/a.py'], [elsewhere]);
    assert.deepEqual([findings.map((finding) => finding.id), undecided, held, others], [['HK-6'], [], [], 0]);
    assert.deepEqual(counted, { tests: 0, ignored: 0, closed: 2 });
  });
});
