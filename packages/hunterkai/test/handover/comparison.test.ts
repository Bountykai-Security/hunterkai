import assert from 'node:assert/strict';
import { mkdirSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { comparedScan, comparisonLines, compareFindings, missingFiles, nothingLeft, type Comparison } from '../../src/handover/comparison.js';
import { checkHandover, type HandoverMemory } from '../../src/handover/index.js';
import { handoverDir, readHandoverRecord, saveHandoverRecord } from '../../src/handover/record.js';
import type { CoverageLedger, Finding } from '../../src/types.js';
import { tempDir } from '../support/helpers.js';
import { FakeEngine, analysed, finding, ledger, madeWith, occurrence, place } from './support/handover-fakes.js';

/** Finding `n`, a flow in one file with a statement of its own. */
function flow(n: number, file = `app/${n}.py`, more: Partial<Finding> = {}): Finding {
  return finding(n, [['source', file, 1, 'request.args'], ['sink', file, 2, `cursor.execute(q${n})`]], { rule_id: `py.rule-${n}`, ...more });
}

const FILES = ['app/1.py', 'app/2.py', 'app/3.py', 'app/4.py'];
const FULL = ledger(FILES.map((file) => analysed(file)));

interface Compared {
  before: readonly Finding[];
  after: readonly Finding[];
  /** The ledger of the later scan. */
  later?: CoverageLedger;
  earlier?: CoverageLedger;
  gone?: readonly string[];
  complete?: boolean;
  /** The hash of the route policy in force in the earlier and in the later scan. */
  policies?: readonly [earlier: string | undefined, later: string | undefined];
  /** An agent had the findings, and may leave those of held rules. */
  handedOver?: boolean;
}

/** The answer of `coverage` for a scan with this ledger. */
function coverage(of: CoverageLedger, policy?: string): Parameters<typeof comparedScan>[3] {
  return { ...madeWith(policy === undefined ? {} : { policy }), ledger: of };
}

function compare({ before, after, later = FULL, earlier = FULL, gone = [], complete = true, policies = [undefined, undefined], handedOver = false }: Compared): Comparison {
  return compareFindings({
    earlier: comparedScan('earlier', before, true, coverage(earlier, policies[0])),
    later: comparedScan('later', after, complete, coverage(later, policies[1])),
    ledger: later,
    asked: before.map((f) => f.occurrence_id),
    goneFiles: new Set(gone),
    ...(handedOver ? { mayStay: new Set(before.map((f) => f.occurrence_id)) } : {}),
  });
}

/** The numbers of the findings in each list. */
function lists(comparison: Comparison): Record<string, string[]> {
  const ids = (rows: Comparison['fresh']): string[] => rows.map((row) => row.finding.occurrence_id.replace(/^hk1-0*/, ''));
  return { gone: ids(comparison.noLongerFound), still: ids(comparison.stillFound), fresh: ids(comparison.fresh), unclear: ids(comparison.cannotTell) };
}

describe('what became of the findings of a hand-over', () => {
  it('says which id a finding has now, because every scan counts anew', () => {
    // Finding 1 is fixed, so the new scan calls finding 2 by the id finding 1 had.
    const result = compare({ before: [flow(1), flow(2), flow(3)], after: [flow(2, 'app/2.py', { id: 'HK-0001' }), flow(3)] });
    assert.deepEqual(comparisonLines(result).slice(0, 5), [
      'No longer found: 1',
      '  HK-0001  critical  SQL injection: request data reaches a query  app/1.py:2',
      'Still found: 2',
      '  HK-0002 (now HK-0001)  critical  SQL injection: request data reaches a query  app/2.py:2',
      '  HK-0003  critical  SQL injection: request data reaches a query  app/3.py:2',
    ]);
  });

  it('sorts a fixed, an unfixed, a new and an undecidable finding apart', () => {
    const later = ledger([analysed('app/1.py'), analysed('app/2.py'), { path: 'app/3.py', kind: { source: 'python' }, size: 1, status: 'partial', reason: 'parse-errors', ranges: [] }]);
    const result = compare({ before: [flow(1), flow(2), flow(3)], after: [flow(2), flow(4)], later });
    assert.deepEqual(lists(result), { gone: ['1'], still: ['2'], fresh: ['4'], unclear: ['3'] });
    assert.match(result.cannotTell[0]?.note ?? '', /could not analyse all of app\/3\.py, so the finding can be missing only for that reason/);
    assert.equal(nothingLeft(result), false);
    assert.deepEqual(comparisonLines(result), [
      'No longer found: 1',
      '  HK-0001  critical  SQL injection: request data reaches a query  app/1.py:2',
      'Still found: 1',
      '  HK-0002  critical  SQL injection: request data reaches a query  app/2.py:2',
      'New (with the ids of the new scan): 1',
      '  HK-0004  critical  SQL injection: request data reaches a query  app/4.py:2',
      'Cannot tell: 1',
      '  HK-0003  critical  SQL injection: request data reaches a query  app/3.py:2',
      '    HunterKai could not analyse all of app/3.py, so the finding can be missing only for that reason',
      "The new scan could not analyse all of app/3.py, so findings can be missing there. Look for code that HunterKai's parser could not read.",
      '"No longer found" means that HunterKai does not report it any more. It does not prove that the weakness is gone: read the change.',
    ]);
  });

  it('has nothing left when every finding is no longer found, also when there is a new one', () => {
    const result = compare({ before: [flow(1)], after: [flow(4)] });
    assert.deepEqual(lists(result), { gone: ['1'], still: [], fresh: ['4'], unclear: [] });
    assert.equal(nothingLeft(result), true);
  });

  it('shows a finding where it is now, under the id the person knows and the one it has now', () => {
    const now = { ...flow(9, 'app/1.py'), occurrence_id: occurrence(1), rule_id: 'py.rule-1', location: place('app/1.py', 40, 'cursor.execute(q1)') };
    const result = compare({ before: [flow(1)], after: [now] });
    assert.equal(comparisonLines(result)[2], '  HK-0001 (now HK-0009)  critical  SQL injection: request data reaches a query  app/1.py:40');
  });

  it('does not call a finding fixed that was only closed', () => {
    const closed = compare({
      before: [flow(1), flow(2)],
      after: [flow(1, undefined, { disposition: 'human_dismissed', guards_on_chop: ['check `a` in b'] }), flow(2, undefined, { disposition: 'baselined' })],
    });
    assert.deepEqual(lists(closed), { gone: [], still: ['1', '2'], fresh: [], unclear: [] });
    assert.deepEqual(
      closed.stillFound.map((row) => row.note),
      ['it is marked as dismissed now, which hides it and does not fix it', 'the baseline accepts it now, which hides it and does not fix it'],
    );
  });

  it('cannot tell whether a check that was added is good enough', () => {
    const guarded = (n: number, checks: string[], more: Partial<Finding> = {}): Finding => flow(n, undefined, { guards_on_chop: checks, ...more });
    const result = compare({
      before: [
        guarded(1, []),
        guarded(2, ['check `isKnown` in web/a:get#1']),
        guarded(3, ['check `isKnown` in web/a:get#1']),
        guarded(4, ['check `isOld` in web/a:get']),
        guarded(5, ['comparison in web/a:get']),
      ],
      after: [
        guarded(1, ['check `path.startsWith` in web/a:get']),
        // The same check, in a function that a new one before it gave another number.
        guarded(2, ['check `isKnown` in web/a:get#2']),
        // The same check in a second function without a name.
        guarded(3, ['check `isKnown` in web/a:get#1', 'check `isKnown` in web/a:get#2']),
        guarded(4, ['check `isStrict` in web/a:get'], { tier: 'plausible', blocking_cause: 'undecided-condition' }),
        // A second comparison was added: the engine lists each check of a function once.
        guarded(5, ['comparison in web/a:get']),
      ],
    });
    assert.deepEqual(lists(result), { gone: [], still: ['2', '5'], fresh: [], unclear: ['1', '3', '4'] });
    const judged = 'there is a check near its path, and HunterKai cannot work out whether it is good enough. A second check of the same kind goes unnoticed, so read the code';
    assert.deepEqual(result.stillFound.map((row) => row.note), [judged, judged]);
    assert.equal(
      result.cannotTell[0]?.note,
      'HunterKai still reports it, but there is a check near its path now that was not there before. HunterKai cannot work out whether the check is good enough: read it',
    );
    assert.match(result.cannotTell[2]?.note ?? '', /^HunterKai still reports it \(as "Plausible"\), but there is a check near its path now/);
    assert.equal(nothingLeft(result), false, 'such a finding counts as left');
  });

  it('cannot tell about a finding the engine is less sure of now', () => {
    const weaker = compare({ before: [flow(1), flow(2, undefined, { tier: 'plausible' })], after: [flow(1, undefined, { tier: 'plausible', blocking_cause: 'unknown-callee' }), flow(2, undefined, { tier: 'plausible' })] });
    assert.deepEqual(lists(weaker), { gone: [], still: ['2'], fresh: [], unclear: ['1'] });
    assert.equal(
      weaker.cannotTell[0]?.note,
      'HunterKai still reports it and is less sure of it now: it calls it "Plausible" (passes through a call HunterKai could not resolve). Read the change',
    );
  });

  it('cannot tell when a finding of the same kind took its place', () => {
    const inFile = flow(9, 'app/1.py', { rule_id: 'py.rule-1' });
    const first = compare({ before: [flow(1)], after: [inFile] });
    assert.deepEqual(lists(first), { gone: [], still: [], fresh: ['9'], unclear: ['1'] });
    assert.match(first.cannotTell[0]?.note ?? '', /a new finding of the same kind is at app\/1\.py:2: it may be the same weakness in code that was changed/);
    // The same statement in another file: the code was moved.
    const moved = { ...flow(9, 'app/4.py', { rule_id: 'py.rule-1' }), location: place('app/4.py', 8, 'cursor.execute(q1)') };
    assert.deepEqual(lists(compare({ before: [flow(1)], after: [moved], gone: ['app/1.py'] })).unclear, ['1']);
    // The call was moved into a helper in another file, and the data still enters where it did.
    const helper = finding(9, [['source', 'app/1.py', 1, 'request.args'], ['call', 'app/1.py', 2, 'run_query(cur, sql)'], ['sink', 'app/4.py', 2, 'cur.execute(sql)']], { rule_id: 'py.rule-1' });
    const inHelper = compare({ before: [flow(1)], after: [helper] });
    assert.deepEqual(lists(inHelper), { gone: [], still: [], fresh: ['9'], unclear: ['1'] });
    assert.match(inHelper.cannotTell[0]?.note ?? '', /a new finding of the same kind is at app\/4\.py:2: it may be the same weakness/);
    assert.deepEqual(lists(compare({ before: [flow(1)], after: [{ ...helper, rule_id: 'py.rule-9' }] })).gone, ['1'], 'one of another kind is not');
    // One that no list shows is named with the reason.
    const hidden = compare({ before: [flow(1)], after: [{ ...inFile, tier: 'plausible' }] });
    assert.deepEqual(lists(hidden).fresh, []);
    assert.match(hidden.cannotTell[0]?.note ?? '', /app\/1\.py:2, which HunterKai calls "Plausible": it may be/);
  });

  it('cannot tell which one of several alike findings is gone', () => {
    const alike = (n: number, line: number, cone: string): Finding => ({ ...flow(n, 'app/1.py', { rule_id: 'py.alike', cone_signature: cone }), location: place('app/1.py', line, 'run(cmd)') });
    const result = compare({ before: [alike(1, 5, 'two'), alike(2, 9, 'two')], after: [alike(1, 9, 'one')] });
    assert.deepEqual(lists(result).unclear, ['1', '2']);
    assert.match(result.cannotTell[0]?.note ?? '', /now finds fewer\. Their ids do not say which one is gone; look at app\/1\.py:9/);
  });

  it('cannot tell when a part of the later scan is missing', () => {
    const before = [flow(1)];
    const layers = (state: string): CoverageLedger => ledger(FULL.files, { layers: [{ name: 'taint', state, wall_ms: 1, work: 1 }] });
    assert.match(compare({ before, after: [], later: layers('unavailable') }).cannotTell[0]?.note ?? '', /a part of the new scan failed/);
    // Where a stage stops depends on all the code before that place, so it does not matter that it stopped before as well.
    for (const earlier of [FULL, layers('capped')]) {
      assert.equal(
        compare({ before, after: [], later: layers('capped'), earlier }).cannotTell[0]?.note,
        'the new scan reached a work limit (taint), so the finding can be missing only for that reason',
      );
    }
    const sink = { path: 'app/1.py', line: 2, class: 'sql-injection' as const, reason: 'capped' as const, sink_atom: 'x' };
    const withoutWitness = ledger(FULL.files, { sinks_without_witness: [sink] as unknown as NonNullable<CoverageLedger['sinks_without_witness']> });
    assert.match(compare({ before, after: [], later: withoutWitness }).cannotTell[0]?.note ?? '', /could not analyse all of app\/1\.py/);
    assert.match(compare({ before, after: [], complete: false }).cannotTell[0]?.note ?? '', /compares the first 5,000 findings/);
  });

  it('cannot tell when the later scan left more work out at a limit than the earlier one', () => {
    // Every stage ran to its end, but the engine did not follow every value (`docs/rpc.md`, `coverage`).
    const cut = (...rows: Array<[name: string, work: number]>): CoverageLedger =>
      ledger(FULL.files, { layers: [...FULL.layers, ...rows.map(([name, work]) => ({ name, state: 'capped', wall_ms: 0, work }))] });
    const paths = 'binding:max_paths_per_value';
    const more = compare({ before: [flow(1)], after: [], later: cut([paths, 1]) });
    assert.deepEqual(lists(more), { gone: [], still: [], fresh: [], unclear: ['1'] });
    assert.equal(more.cannotTell[0]?.note, `the new scan reached a work limit (${paths}), so the finding can be missing only for that reason`);
    assert.equal(nothingLeft(more), false);
    assert.deepEqual(lists(compare({ before: [flow(1)], after: [], earlier: cut([paths, 2]), later: cut([paths, 3]) })).unclear, ['1']);

    // As much was left out before: that is no new reason, but it is said.
    const same = compare({ before: [flow(1)], after: [], earlier: cut([paths, 3]), later: cut([paths, 3]) });
    assert.deepEqual(lists(same).gone, ['1']);
    assert.deepEqual(same.remarks, [`Both scans left work out at a limit (${paths}), so findings can be missing from both.`]);
    assert.deepEqual(compare({ before: [flow(1)], after: [flow(1)], earlier: cut([paths, 3]), later: cut([paths, 3]) }).remarks, []);

    // A coarser answer, an assumption, and what is said about Git and about a diff leave nothing out.
    const harmless = cut(['coarser:sinks:max_text_parts', 4], ['taint:assumed-base-url-prefix', 2], ['universe:git', 1], ['diff:base', 1]);
    const complete = compare({ before: [flow(1)], after: [], later: harmless });
    assert.deepEqual(lists(complete).gone, ['1']);
    assert.deepEqual(complete.remarks, []);

    // A local rule follows no data, and the list of routes matters to a route policy only.
    const local = finding(2, [], { location: place('app/2.py', 3, 'md5(x)') });
    const both = compare({ before: [flow(1), local], after: [], later: cut([paths, 1]) });
    assert.deepEqual(lists(both), { gone: ['2'], still: [], fresh: [], unclear: ['1'] });
    assert.deepEqual(lists(compare({ before: [local], after: [], later: cut(['misuse:imports-unresolved', 1]) })).unclear, ['2']);
    assert.deepEqual(lists(compare({ before: [flow(1)], after: [], later: cut(['route-inventory', 9], ['route-inventory:max_routes', 9]) })).gone, ['1']);
  });

  it('cannot tell about a finding of a route policy when the policy was not the same', () => {
    const missing = finding(1, [], { rule_id: 'policy.missing-authentication', claim_type: 'policy', tier: 'plausible', location: place('app/1.py', 5, 'def show():') });
    const gone = (policies: Compared['policies']): Comparison => compare({ before: [missing], after: [], ...(policies === undefined ? {} : { policies }) });
    assert.equal(
      gone(['blake3-a', undefined]).cannotTell[0]?.note,
      'no accepted route policy was in force in the new scan, and HunterKai reports this only with one',
    );
    assert.equal(
      gone(['blake3-a', 'blake3-b']).cannotTell[0]?.note,
      'the route policy is not the one the earlier scan used, so the finding can be missing only for that reason',
    );
    assert.deepEqual(lists(gone(['blake3-a', 'blake3-a'])).gone, ['1']);
    // Other findings do not depend on the policy.
    assert.deepEqual(lists(compare({ before: [flow(1)], after: [], policies: ['blake3-a', undefined] })).gone, ['1']);
  });

  it('names a changed file it could not analyse in full, and does not call the hand-over done', () => {
    // The weakness of finding 1 may have moved into the file that was read only in part.
    const broken = (file: string): CoverageLedger['files'][number] => ({ path: file, kind: { source: 'python' }, size: 1, status: 'partial', reason: 'parse-errors', ranges: [] });
    const document: CoverageLedger['files'][number] = { path: 'notes.md', kind: 'other', size: 1, status: 'not-analysed', what: 'other' };
    const result = compare({ before: [flow(1)], after: [], later: ledger([...FULL.files, broken('app/moved.py'), document]) });
    assert.deepEqual(lists(result), { gone: ['1'], still: [], fresh: [], unclear: [] });
    assert.deepEqual(result.unfinished, ['app/moved.py']);
    assert.equal(nothingLeft(result), false);
    assert.ok(comparisonLines(result).includes("The new scan could not analyse all of app/moved.py, so findings can be missing there. Look for code that HunterKai's parser could not read."));

    const asBefore = ledger([...FULL.files, broken('app/moved.py')]);
    const unchanged = compare({ before: [flow(1)], after: [], earlier: asBefore, later: asBefore });
    assert.deepEqual(unchanged.unfinished, [], 'the earlier scan could not analyse it either');
    assert.equal(nothingLeft(unchanged), true);
  });

  it('says that a new finding may have been there before in a file the earlier scan could not analyse', () => {
    const broken = ledger([...FULL.files.filter((file) => file.path !== 'app/2.py'), { path: 'app/2.py', kind: { source: 'python' }, size: 1, status: 'partial', reason: 'parse-errors', ranges: [] }]);
    const remark = 'The earlier scan could not analyse all of app/2.py, so a finding there that is called new may have been there before.';
    const repaired = compare({ before: [flow(1)], after: [flow(1), flow(2)], earlier: broken, later: FULL });
    assert.deepEqual(lists(repaired), { gone: [], still: ['1'], fresh: ['2'], unclear: [] });
    assert.deepEqual(repaired.remarks, [remark]);
    assert.ok(comparisonLines(repaired).includes(remark));
    assert.deepEqual(compare({ before: [flow(1)], after: [flow(1)], earlier: broken, later: FULL }).remarks, [], 'nothing is new');
    assert.deepEqual(compare({ before: [flow(1)], after: [flow(1), flow(2)] }).remarks, [], 'the earlier scan read everything');
  });

  it('cannot tell when the file of a finding does not exist any more', () => {
    const result = compare({ before: [flow(1)], after: [], later: ledger([]), gone: ['app/1.py'] });
    assert.deepEqual(lists(result), { gone: [], still: [], fresh: [], unclear: ['1'] });
    assert.equal(
      result.cannotTell[0]?.note,
      'app/1.py does not exist any more. HunterKai does not look into ignored and installed folders, so check that the code was not moved there',
    );
    assert.equal(nothingLeft(result), false);
  });

  it('cannot tell when requests now enter through a framework it does not follow', () => {
    const using = (...names: string[]): CoverageLedger => ledger(FULL.files, { frameworks: [{ name: 'flask', family: 'python', modelled: true }, ...names.map((name) => ({ name, family: 'python' as const, modelled: false }))] });
    const local = finding(2, [], { location: place('app/2.py', 3, 'md5(x)') });
    const moved = compare({ before: [flow(1), local], after: [], earlier: using(), later: using('Demo Server') });
    assert.deepEqual(lists(moved), { gone: ['2'], still: [], fresh: [], unclear: ['1'] });
    assert.equal(
      moved.cannotTell[0]?.note,
      'requests now also enter through Demo Server, which HunterKai does not follow, so the finding can be missing only for that reason',
    );
    // The project used it before: that is no new reason, but it is said.
    const before = compare({ before: [flow(1)], after: [], earlier: using('Demo Server'), later: using('Demo Server') });
    assert.deepEqual(lists(before).gone, ['1']);
    assert.deepEqual(before.remarks, ['HunterKai does not follow requests that enter through Demo Server, so a finding is also missing when its code uses that now.']);
  });

  it('lists as new only what a report lists by default', () => {
    const after = [flow(4, undefined, { scope: 'test' }), flow(5, undefined, { tier: 'assist' }), flow(6, undefined, { disposition: 'baselined' }), flow(7)];
    assert.deepEqual(lists(compare({ before: [], after })).fresh, ['7']);
  });

  it('escapes what the project wrote', () => {
    const lines = comparisonLines(compare({ before: [flow(1, 'app/\u001b[31m\n"No longer found".py')], after: [] }));
    assert.doesNotMatch(lines.join(''), /[\u0000-\u001f]/);
  });

  it('counts the findings of a long list it does not name', () => {
    const many = Array.from({ length: 60 }, (_, i) => flow(i + 1));
    const lines = comparisonLines(compare({ before: many, after: many }));
    assert.ok(lines.includes('  and 10 more'));
  });
});

describe('what became of the findings of rules held for review', () => {
  const held = (n: number, more: Partial<Finding> = {}): Finding => flow(n, undefined, { tier: 'plausible', blocking_cause: 'held-rule', ...more });
  const again = (comparison: Comparison): string | undefined => comparisonLines(comparison).find((line) => line.startsWith('Less sure, and still found'));

  it('says which are no longer found, and does not count those as left that an agent left as they are', () => {
    const result = compare({ before: [held(1), held(2), held(3)], after: [held(2), { ...held(3), id: 'HK-0001' }], handedOver: true });
    assert.deepEqual(lists(result), { gone: ['1'], still: ['2', '3'], fresh: [], unclear: [] });
    assert.equal(nothingLeft(result), true);
    assert.deepEqual(comparisonLines(result).slice(0, 5), [
      'No longer found: 1',
      '  HK-0001  critical  SQL injection: request data reaches a query  app/1.py:2',
      'Still found: 0',
      'Less sure, and still found: 2 (HK-0002, HK-0003 (now HK-0001)). That is no failure. Their rules still raise more false alarms than real findings of this kind on ordinary code.',
      'New: 0',
    ]);
    // A listed finding that is still there counts as ever.
    const mixed = compare({ before: [flow(1), held(2)], after: [flow(1), held(2)], handedOver: true });
    assert.equal(nothingLeft(mixed), false);
    assert.match(comparisonLines(mixed).join('\n'), /^Still found: 1\n {2}HK-0001 .*\nLess sure, and still found: 1 \(HK-0002\)\. That is no failure\. Its rule still raises /m);
  });

  it('names a few of many, and one that was only closed', () => {
    const many = Array.from({ length: 14 }, (_, i) => held(i + 1, i === 1 ? { disposition: 'open' } : {}));
    const after = many.map((f, i) => (i === 1 ? { ...f, disposition: 'human_dismissed' as const } : f));
    assert.match(again(compare({ before: many, after, handedOver: true })) ?? '', /: 14 \(HK-0001, HK-0002 closed now, (?:HK-\d+, ){7}HK-0010 and 4 more\)\. /);
  });

  it('counts one as left when HunterKai is surer of it now, and cannot tell after a failure', () => {
    const surer = compare({ before: [held(1)], after: [flow(1)], handedOver: true });
    assert.deepEqual([nothingLeft(surer), again(surer)], [false, undefined]);
    const failed = ledger(FILES.map((file) => analysed(file)), { layers: [{ name: 'taint', state: 'unavailable', wall_ms: 1, work: 0 }] });
    const unknown = compare({ before: [held(1)], after: [], later: failed, handedOver: true });
    assert.deepEqual(lists(unknown).unclear, ['1']);
    assert.equal(nothingLeft(unknown), false, 'a scan that failed never ends like a clean one');
  });

  it('counts them as any other finding where no agent had them', () => {
    const result = compare({ before: [held(1)], after: [held(1)] });
    assert.equal(nothingLeft(result), false);
    assert.match(comparisonLines(result).join('\n'), /^Still found: 1\n {2}HK-0001 /m);
  });

  it('names new ones apart from the new findings of a report', () => {
    const result = compare({ before: [flow(1)], after: [held(2), held(3), held(4, { scope: 'test' }), flow(4, undefined, { tier: 'plausible', blocking_cause: 'unknown-callee' })], handedOver: true });
    assert.deepEqual(lists(result).fresh, []);
    assert.ok(
      comparisonLines(result).includes('Less sure, and new (with the ids of the new scan): 2 (HK-0002, HK-0003). Their rules still raise more false alarms than real findings of this kind on ordinary code.'),
      comparisonLines(result).join('\n'),
    );
  });

  it('does not count one as left whose code was changed or moved, and does not call it new as well', () => {
    /** Finding `n` as the later scan has it: another id, in another place or with another statement. */
    const changed = (n: number, file: string, statement: string, more: Partial<Finding> = {}): Finding =>
      finding(n + 50, [['source', file, 1, 'request.args'], ['sink', file, 2, statement]], { rule_id: `py.rule-${n}`, tier: 'plausible', blocking_cause: 'held-rule', ...more });
    const renamedVariable = changed(1, 'app/1.py', 'cursor.execute(text)');
    const movedFunction = changed(1, 'app/2.py', 'cursor.execute(q1)');
    const renamedFile = changed(1, 'app/first.py', 'cursor.execute(q1)');
    const later = ledger([...FILES, 'app/first.py'].map((file) => analysed(file)));
    for (const [now, gone] of [[renamedVariable, []], [movedFunction, []], [renamedFile, ['app/1.py']]] as const) {
      const result = compare({ before: [flow(4), held(1)], after: [now, held(3)], later, gone, handedOver: true });
      assert.deepEqual(lists(result), { gone: ['4'], still: [], fresh: [], unclear: ['1'] });
      assert.equal(nothingLeft(result), true, now.location.path);
      const text = comparisonLines(result).join('\n');
      assert.ok(text.includes(`    a new finding of the same kind is at ${now.location.path}:2, which HunterKai calls "Plausible": it may be the same weakness in code that was changed. Leaving it is no failure\n`), text);
      assert.match(text, /^Less sure, and new \(with the ids of the new scan\): 1 \(HK-0003\)\. /m);
    }
    // Everything else that is in doubt counts as before.
    const left = (more: Partial<Compared>): boolean => nothingLeft(compare({ before: [held(1)], after: [renamedVariable], handedOver: true, ...more }));
    assert.equal(left({}), true);
    assert.equal(left({ handedOver: false }), false);
    assert.equal(left({ complete: false }), false);
    assert.equal(left({ after: [changed(1, 'app/1.py', 'cursor.execute(text)', { tier: 'candidate' })] }), false, 'HunterKai is surer of it now');
    assert.equal(left({ after: [renamedVariable, changed(11, 'app/1.py', 'run(text)', { rule_id: 'py.rule-1', tier: 'candidate' })] }), false, 'it can be the one that HunterKai is surer of');
    assert.equal(left({ before: [flow(1)] }), false, 'a finding that a report lists');
    assert.equal(left({ later: ledger([{ path: 'app/1.py', kind: { source: 'python' }, size: 1, status: 'partial', reason: 'parse-errors', ranges: [] }]) }), false);
    assert.equal(left({ later: ledger(FILES.map((file) => analysed(file)), { layers: [{ name: 'taint', state: 'capped', wall_ms: 1, work: 5 }] }) }), false);
    assert.equal(left({ later: ledger(FILES.map((file) => analysed(file)), { frameworks: [{ name: 'bottle', family: 'python', modelled: false }] }) }), false);
  });

  it('names a new finding of its own for each one whose code was changed, and calls only the others new', () => {
    /** Finding `n` of one held rule, all of them with the same statement unless they are given one. */
    const redirect = (n: number, file: string, statement = 'redirect(target)'): Finding =>
      finding(n, [['source', file, n * 10, 'request.args'], ['sink', file, n * 10 + 1, statement]], { rule_id: 'py.open-redirect', tier: 'plausible', blocking_cause: 'held-rule' });
    const later = ledger(['app/exits.py', 'app/leave.py', 'app/other.py'].map((file) => analysed(file)));
    const places = (comparison: Comparison): (string | undefined)[] => comparison.cannotTell.map(({ note }) => /^a new finding of the same kind is at (\S+), which /.exec(note ?? '')?.[1]);
    const fresh = (comparison: Comparison): string | undefined => comparisonLines(comparison).find((line) => line.startsWith('Less sure, and new'));
    const before = [1, 2, 3].map((n) => redirect(n, 'app/leave.py'));

    // The file has another name now, and in the second case one finding more.
    const renamed = [4, 5, 6].map((n) => redirect(n, 'app/exits.py'));
    for (const [after, more] of [[renamed, undefined], [[...renamed, redirect(7, 'app/exits.py')], '1 (HK-0007)']] as const) {
      const result = compare({ before, after, later, gone: ['app/leave.py'], handedOver: true });
      assert.deepEqual(places(result), ['app/exits.py:41', 'app/exits.py:51', 'app/exits.py:61']);
      assert.equal(nothingLeft(result), true);
      assert.equal(fresh(result)?.replace(/^.*new scan\): (.*?)\. .*$/, '$1'), more);
    }

    // The first one was changed where it is, and the second one was moved as it was.
    const [here, there] = [redirect(4, 'app/leave.py', 'redirect(address)'), redirect(5, 'app/other.py', 'redirect(place)')];
    const both = compare({ before: [redirect(2, 'app/leave.py', 'redirect(place)'), redirect(1, 'app/leave.py')], after: [here, there], later, handedOver: true });
    assert.deepEqual([places(both), fresh(both)], [['app/other.py:51', 'app/leave.py:41'], undefined]);

    // One was fixed and the others were changed: nothing tells which one it is.
    const fewer = compare({ before, after: renamed.slice(1), later, gone: ['app/leave.py'], handedOver: true });
    assert.deepEqual([places(fewer), fresh(fewer)], [['app/exits.py:51', 'app/exits.py:61', 'app/exits.py:51'], undefined]);
  });

  it('says why a rule is held only while it is', () => {
    const result = compare({ before: [held(1), held(2)], after: [held(1), held(2, { blocking_cause: 'unknown-callee' })], handedOver: true });
    assert.equal(nothingLeft(result), true);
    assert.equal(again(result), 'Less sure, and still found: 2 (HK-0001, HK-0002). That is no failure.');
  });
});

describe('the record of a hand-over', () => {
  const memory = (): HandoverMemory => ({ stateDir: tempDir('hunterkai-state-'), platform: process.platform });

  it('holds what a later comparison needs, and none of the code', async () => {
    const { stateDir, platform } = memory();
    const root = tempDir();
    const listed = [occurrence(1)];
    const scan = comparedScan('earlier', [flow(1), flow(2)], true, coverage(FULL));
    await saveHandoverRecord(stateDir, { version: 1, root, hunterkai: '0.1.0', written: 'digest', listed, scan }, platform);
    const record = await readHandoverRecord(stateDir, root, platform);
    assert.deepEqual(record?.scan.findings[0], scan.findings[0]);
    assert.deepEqual(record?.scan.findings[1], { ...scan.findings[1], files: [] });
    assert.doesNotMatch(JSON.stringify(record), /cursor|request\.args/);
    assert.equal(await readHandoverRecord(stateDir, tempDir(), platform), undefined);
  });

  it('can be read back when the scan left many files out, or found much under long names', async () => {
    const { stateDir, platform } = memory();
    const root = tempDir();
    const long = (n: number, length: number): string => `${'d/'.repeat(length / 2)}${n}.py`;
    const partly = Array.from({ length: 20_000 }, (_, i): CoverageLedger['files'][number] => ({ path: long(i, 1_800), kind: { source: 'python' }, size: 1, status: 'partial', reason: 'parse-errors', ranges: [] }));
    const broken = ledger(partly);
    const listed = [occurrence(1)];
    await saveHandoverRecord(stateDir, { version: 1, root, hunterkai: '0.1.0', written: 'digest', listed, scan: comparedScan('earlier', [flow(1)], true, coverage(broken)) }, platform);
    const record = await readHandoverRecord(stateDir, root, platform);
    assert.ok(record !== undefined, 'the record can be used');
    const more = ledger([...partly.slice(1), { ...(partly[0] as CoverageLedger['files'][number]), path: 'app/moved.py' }]);
    const later = compareFindings({ earlier: record.scan, later: comparedScan('later', [], true, coverage(more)), ledger: more, asked: listed });
    assert.deepEqual(later.unfinished, ['app/moved.py'], 'it still tells which files are new among them');

    const many = Array.from({ length: 5_000 }, (_, i) => flow(i + 1, long(i, 7_000)));
    await saveHandoverRecord(stateDir, { version: 1, root, hunterkai: '0.1.0', written: 'digest', listed, scan: comparedScan('earlier', many, true, coverage(FULL)) }, platform);
    const reduced = await readHandoverRecord(stateDir, root, platform);
    assert.deepEqual(reduced?.scan.findings.map((f) => f.occurrence_id), listed, 'the findings of the hand-over are kept');
    assert.equal(reduced?.scan.complete, false);
    const fresh = compareFindings({ earlier: reduced.scan, later: comparedScan('later', many, true, coverage(FULL)), ledger: FULL, asked: listed });
    assert.deepEqual(fresh.remarks, ['HunterKai does not know every finding of the earlier scan, so some that are called new may have been there before.']);
  });

  it('that cannot be used is not taken for one that does not exist', async () => {
    const place = memory();
    const root = tempDir();
    const folder = { root, trusted: true };
    const engine = new FakeEngine([]);
    const scan = comparedScan('earlier', [flow(1)], true, coverage(FULL));
    await saveHandoverRecord(place.stateDir, { version: 1, root, hunterkai: '0.1.0', written: 'digest', listed: [occurrence(1)], scan }, place.platform);
    const [file = ''] = readdirSync(handoverDir(place.stateDir)).map((name) => path.join(handoverDir(place.stateDir), name));
    for (const damage of ['{"version":1', '{"version":2}', 'null']) {
      writeFileSync(file, damage);
      await assert.rejects(checkHandover({ engine, version: '0.1.0' }, place, folder), (error: Error) => {
        assert.equal(
          error.message,
          `HunterKai wrote a findings file for ${root}, but what it keeps of it cannot be used (${file}), so there is nothing to compare with. \`hunterkai handover\` writes a new one`,
        );
        return true;
      });
      assert.equal(await readHandoverRecord(place.stateDir, root, place.platform), undefined);
    }
    assert.equal(engine.scanned.length, 0);
  });

  it('compares a new scan with the last hand-over, whatever the engine still knows of the earlier one', async () => {
    const place = memory();
    const root = tempDir();
    mkdirSync(path.join(root, 'app'));
    for (const file of FILES) writeFileSync(path.join(root, file), 'x\n');
    const engine = new FakeEngine([], [{ scanId: 'later', findings: [flow(2)], ledger: FULL }]);
    const folder = { root, trusted: true };
    await assert.rejects(checkHandover({ engine, version: '0.1.0' }, place, folder), /wrote no findings file for .* yet, so there is nothing to compare with/);
    assert.equal(engine.scanned.length, 0, 'nothing is scanned when there is nothing to compare');
    const scan = comparedScan('earlier', [flow(1), flow(2), flow(3)], true, coverage(FULL));
    await saveHandoverRecord(place.stateDir, { version: 1, root, hunterkai: '0.0.9', written: 'digest', listed: [occurrence(3), occurrence(2)], scan }, place.platform);
    const checked = await checkHandover({ engine, version: '0.1.0' }, place, folder);
    assert.deepEqual(lists(checked.comparison), { gone: ['3'], still: ['2'], fresh: [], unclear: [] });
    assert.equal(checked.listed, 2);
    assert.equal(checked.otherVersion, undefined, 'the scan of the hand-over was made by this version, whoever wrote the file');
  });

  it('says when another version made the scan of the hand-over', async () => {
    const otherVersion = async (earlier: string | null, later: string | null, writer = '0.1.0'): Promise<string | undefined> => {
      const place = memory();
      const root = tempDir();
      const scan = comparedScan('earlier', [flow(1)], true, { ...madeWith({ version: earlier }), ledger: FULL });
      await saveHandoverRecord(place.stateDir, { version: 1, root, hunterkai: writer, written: 'digest', listed: [occurrence(1)], scan }, place.platform);
      const engine = new FakeEngine([], [{ scanId: 'later', findings: [], ledger: FULL, version: later }]);
      return (await checkHandover({ engine, version: '0.1.0' }, place, { root, trusted: true })).otherVersion;
    };
    // The file was written by this version from a scan of the version before.
    assert.equal(await otherVersion('0.0.9', '0.1.0'), '0.0.9');
    assert.equal(await otherVersion('0.1.0', '0.1.0'), undefined);
    // An engine that does not say its version: the version of the program is all there is.
    assert.equal(await otherVersion(null, null, '0.0.8'), '0.0.8');
    assert.equal(await otherVersion(null, null), undefined);
  });

  it('names the files that do not exist any more', async () => {
    const root = tempDir();
    writeFileSync(path.join(root, 'a.py'), '');
    writeFileSync(path.join(root, 'b.py'), '');
    rmSync(path.join(root, 'b.py'));
    assert.deepEqual([...(await missingFiles(root, ['a.py', 'b.py', 'a.py/c.py', 'b.py']))], ['b.py', 'a.py/c.py']);
  });
});
