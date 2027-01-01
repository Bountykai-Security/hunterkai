import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { prepareHandover, type HandoverChoice, type PreparedHandover } from '../../src/handover/index.js';
import { MAX_HANDOVER_FINDINGS, parseFindingIds, selectFindings } from '../../src/handover/selection.js';
import type { Finding } from '../../src/types.js';
import { tempDir } from '../support/helpers.js';
import { FakeEngine, SQL_NOTE, finding, ledger, notes, occurrence } from './support/handover-fakes.js';

const PATH = [['source', 'a.py', 1, 'x'], ['sink', 'a.py', 2, 'y']] as const;

function flow(n: number, more: Partial<Finding> = {}): Finding {
  return finding(n, PATH, more);
}

function ids(findings: readonly Finding[]): string[] {
  return findings.map((f) => f.id);
}

describe('the findings of a hand-over', () => {
  it('are the open ones a report lists, without test code, the most severe first', () => {
    const all = [
      flow(1, { severity: 'low' }),
      flow(2, { severity: 'high' }),
      flow(3, { disposition: 'human_dismissed' }),
      flow(4, { disposition: 'baselined' }),
      flow(5, { scope: 'test' }),
      flow(6, { tier: 'plausible' }),
      flow(7, { tier: 'assist' }),
      flow(8, { tier: 'agent-observed', severity: 'medium' }),
      flow(9),
      flow(10, { severity: 'high' }),
    ];
    const chosen = selectFindings(all);
    assert.deepEqual(ids(chosen.findings), ['HK-0009', 'HK-0002', 'HK-0010', 'HK-0008', 'HK-0001']);
    assert.equal(chosen.left, 0);
  });

  it('are at most thirty, and the others are counted', () => {
    const all = Array.from({ length: 41 }, (_, i) => flow(i + 1, { severity: i === 40 ? 'critical' : 'medium' }));
    const chosen = selectFindings(all);
    assert.equal(chosen.findings.length, MAX_HANDOVER_FINDINGS);
    assert.equal(chosen.findings[0]?.id, 'HK-0041');
    assert.equal(chosen.left, 11);
  });

  it('can be chosen by severity, that one and the ones above it', () => {
    const all = [flow(1, { severity: 'medium' }), flow(2, { severity: 'high' }), flow(3), flow(4, { severity: 'info' })];
    const chosen = selectFindings(all, { severity: 'high' });
    assert.deepEqual(ids(chosen.findings), ['HK-0003', 'HK-0002']);
    assert.equal(chosen.left, 2);
  });

  it('have those of rules held for review beside them, by severity, and never beside findings a person named', () => {
    const held = (n: number, more: Partial<Finding> = {}): Finding => flow(n, { tier: 'plausible', blocking_cause: 'held-rule', ...more });
    const all = [
      flow(1),
      held(2, { severity: 'medium' }),
      held(3),
      held(4, { scope: 'test' }),
      held(5, { disposition: 'human_dismissed' }),
      flow(6, { tier: 'plausible', blocking_cause: 'unknown-callee' }),
      held(7, { severity: 'low' }),
    ];
    const chosen = selectFindings(all);
    assert.deepEqual([ids(chosen.findings), chosen.left, ids(chosen.lessSure), chosen.lessSureLeft], [['HK-0001'], 0, ['HK-0003', 'HK-0002', 'HK-0007'], 0]);
    const severe = selectFindings(all, { severity: 'high' });
    assert.deepEqual([ids(severe.lessSure), severe.lessSureLeft], [['HK-0003'], 2]);
    const named = selectFindings(all, { ids: ['HK-0007'] });
    assert.deepEqual([ids(named.findings), named.lessSure, named.lessSureLeft], [['HK-0007'], [], 0]);
  });

  it('have those of held rules apart as well when the app made the list, however many they are', () => {
    const all = [
      flow(1, { tier: 'plausible', blocking_cause: 'unknown-callee' }),
      ...Array.from({ length: 40 }, (_, i) => flow(i + 2, { tier: 'plausible', blocking_cause: 'held-rule', severity: i === 39 ? 'high' : 'low' })),
      flow(42),
    ];
    const listed = all.slice(0, 41).map((f) => f.occurrence_id);
    const chosen = selectFindings(all, { ids: listed, heldApart: true });
    assert.deepEqual([ids(chosen.findings), chosen.left, chosen.lessSureLeft], [['HK-0001'], 1, 0]);
    assert.deepEqual([chosen.lessSure.length, chosen.lessSure[0]?.id], [40, 'HK-0041'], 'the most severe one first');
    assert.deepEqual(selectFindings(all, { ids: listed.slice(1), heldApart: true }).findings, []);
  });

  it('can be named, in every tier, but not when they are closed, unknown or in test code', () => {
    const all = [flow(1), flow(2, { tier: 'plausible' }), flow(3, { disposition: 'human_dismissed' }), flow(4, { disposition: 'baselined' }), flow(5, { scope: 'test' }), flow(6)];
    const chosen = selectFindings(all, { ids: ['HK-0002', occurrence(1), 'HK-0001'] });
    assert.deepEqual(ids(chosen.findings), ['HK-0002', 'HK-0001'], 'in the order they were named, each once');
    assert.equal(chosen.left, 1, 'HK-0006 could be handed over as well');
    assert.throws(
      () => selectFindings(all, { ids: ['HK-0001', 'HK-0003', 'HK-0004', 'HK-0005', 'HK-0099'] }),
      /^UsageError: HK-0003 was dismissed by a person; HK-0004 is accepted in the baseline; HK-0005 is in test code; HK-0099 is not a finding of this scan\. Nothing was written\.$/,
    );
  });

  it('can be named and go on without the ones that are gone or closed, each with its reason', () => {
    const all = [flow(1), flow(3, { disposition: 'human_dismissed' }), flow(6)];
    const chosen = selectFindings(all, { ids: [occurrence(1), occurrence(3), occurrence(9)], skipUnavailable: true });
    assert.deepEqual(ids(chosen.findings), ['HK-0001']);
    assert.equal(chosen.left, 1);
    assert.deepEqual(chosen.leftOut, [
      { id: occurrence(3), why: 'was dismissed by a person', gone: false },
      { id: occurrence(9), why: 'is not a finding of this scan', gone: true },
    ]);
    assert.equal(selectFindings(all, { ids: [occurrence(1)], skipUnavailable: true }).leftOut, undefined);
  });

  it('reads a list of ids', () => {
    assert.deepEqual(parseFindingIds(`HK-0001, ${occurrence(2)},HK-0001,`), ['HK-0001', occurrence(2)]);
    assert.throws(() => parseFindingIds(' , '), /at least one finding id/);
    assert.throws(() => parseFindingIds('HK-1;rm'), /"HK-1;rm" is not a finding id/);
    assert.throws(() => parseFindingIds(Array.from({ length: 31 }, (_, i) => `HK-${String(i + 1).padStart(4, '0')}`).join(',')), /at most 30 findings, and you named 31/);
  });
});

const sources = (engine: FakeEngine) => ({ engine, notes: notes({ 'sql-parameterize': SQL_NOTE }), version: '0.1.0' });

describe('a scan with more findings than HunterKai reads of one', () => {
  const MORE = 'HunterKai chooses from the first 5,000 findings of a scan, and this one has more.';
  const prepare = (findings: Finding[], choice: HandoverChoice = {}): Promise<PreparedHandover> =>
    prepareHandover(sources(new FakeEngine([], [{ scanId: 'after', findings, ledger: ledger() }])), { root: tempDir(), trusted: false }, choice);
  const many = Array.from({ length: 5_040 }, (_, i) => flow(i + 1, { severity: 'medium', ...(i === 5_029 ? { disposition: 'human_dismissed' as const } : {}) }));

  it('does not count what it did not read as if it had', async () => {
    const { handover, compared } = await prepare(many);
    assert.equal(compared.complete, false);
    assert.equal(handover?.left, 4_970);
    assert.ok(handover.text.includes(`\nAt least 4970 more findings are not in this file: ${MORE} When the ones below are done, `), handover.text.slice(0, 800));
    // The findings it read are all closed but one: there can still be others.
    const closed = many.map((f, i) => (i > 0 && i < 5_000 ? { ...f, disposition: 'baselined' as const } : f));
    const one = await prepare(closed);
    assert.equal(one.handover?.findings.length, 1);
    assert.equal(one.handover.left, 0);
    assert.ok(one.handover.text.includes(`\n${MORE} When the ones below are done, `));
    assert.doesNotMatch((await prepare(many.slice(0, 5_000))).handover?.text ?? '', /At least|chooses from/);
  });

  it('finds a finding the person named among the others as well', async () => {
    const { handover, compared } = await prepare(many, { ids: ['HK-5020', occurrence(5_021), 'HK-0001'] });
    assert.deepEqual(ids(handover?.findings ?? []), ['HK-5020', 'HK-5021', 'HK-0001']);
    assert.equal(handover?.left, 4_999);
    assert.ok(compared.findings.some((f) => f.id === 'HK-5020' && f.files.length > 0), 'a later comparison knows it');
    await assert.rejects(prepare(many, { ids: ['HK-5030', 'HK-9999'] }), /HK-5030 was dismissed by a person; HK-9999 is not a finding of this scan\. Nothing was written\./);
  });
});

describe('ids a person read in the last scan', () => {
  it('name the same findings after a new scan numbered them anew', async () => {
    // The new scan has another finding first, so every id moved on by one.
    const before = { scanId: 'before', findings: [flow(1), flow(2)], ledger: ledger() };
    const after = { scanId: 'after', findings: [flow(1, { occurrence_id: occurrence(7) }), flow(2, { occurrence_id: occurrence(1) })], ledger: ledger() };
    const folder = { root: tempDir(), trusted: false };
    const prepared = await prepareHandover(sources(new FakeEngine([before], [after])), folder, { ids: ['HK-0001'] });
    assert.equal(prepared.scan.scanId, 'after');
    assert.deepEqual(prepared.handover?.findings.map((f) => f.occurrence_id), [occurrence(1)]);
    await assert.rejects(prepareHandover(sources(new FakeEngine([before], [after])), folder, { ids: ['HK-0002'] }), /HK-0002 is not found any more\. Nothing was written\./);
    await assert.rejects(prepareHandover(sources(new FakeEngine([before], [after])), folder, { ids: ['HK-0009'] }), /HK-0009 is not a finding of the last scan\. Nothing was written\./);
  });

  it('are refused when that scan cannot be read any more, but not the ids that stay the same', async () => {
    const before = { scanId: 'before', findings: [flow(1)], ledger: ledger(), damaged: 'list' as const };
    // What was HK-0001 in the damaged scan is HK-0002 now, and HK-0001 is another finding.
    const after = { scanId: 'after', findings: [flow(1, { occurrence_id: occurrence(7) }), flow(2, { occurrence_id: occurrence(1) })], ledger: ledger() };
    const folder = { root: tempDir(), trusted: false };
    await assert.rejects(
      prepareHandover(sources(new FakeEngine([before], [after])), folder, { ids: [occurrence(1), 'HK-0001'] }),
      /^UsageError: HK-0001 is an id of the last scan, which cannot be read any more, and such ids count anew in every scan\. `hunterkai scan` shows the ids there are now\. Nothing was written\.$/,
    );
    const prepared = await prepareHandover(sources(new FakeEngine([before], [after])), folder, { ids: [occurrence(1)] });
    assert.deepEqual(ids(prepared.handover?.findings ?? []), ['HK-0002']);
  });

  it('are those of the new scan when there was none before', async () => {
    const after = { scanId: 'after', findings: [flow(1), flow(2)], ledger: ledger() };
    const prepared = await prepareHandover(sources(new FakeEngine([], [after])), { root: tempDir(), trusted: false }, { ids: ['HK-0002'] });
    assert.deepEqual(ids(prepared.handover?.findings ?? []), ['HK-0002']);
  });

  it('gives no text when there is nothing to hand over', async () => {
    const after = { scanId: 'after', findings: [flow(1, { tier: 'plausible' })], ledger: ledger() };
    const prepared = await prepareHandover(sources(new FakeEngine([], [after])), { root: tempDir(), trusted: false });
    assert.equal(prepared.handover, undefined);
  });
});
