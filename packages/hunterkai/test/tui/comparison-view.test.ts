/** What became of a hand-over, in words. */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { comparedScan, compareFindings, type Comparison } from '../../src/handover/comparison.js';
import { comparedWith, comparisonPage, comparisonSummary } from '../../src/tui/comparison-view.js';
import { detailRows, rowText, type DetailLine } from '../../src/tui/detail-rows.js';
import { isDisplaySafe } from '../../src/tui/sanitize.js';
import type { FileRow, Finding } from '../../src/types.js';
import { analysed, finding, ledger, occurrence } from '../handover/support/handover-fakes.js';

const flow = (n: number, more: Partial<Finding> = {}): Finding =>
  finding(n, [['source', `app/${n}.py`, 1, 'request.args'], ['sink', `app/${n}.py`, 2, `run(q${n})`]], { rule_id: `py.rule-${n}`, title: `Finding number ${n}`, ...more });
const FILES = [1, 2, 3, 4, 5].map((n) => analysed(`app/${n}.py`));

function compare(before: readonly Finding[], after: readonly Finding[], files: readonly FileRow[] = FILES): Comparison {
  return compareFindings({
    earlier: comparedScan('s-1', before, true, { ledger: ledger(FILES) }),
    later: comparedScan('s-2', after, true, { ledger: ledger(files) }),
    ledger: ledger(files),
    asked: before.map((f) => f.occurrence_id),
  });
}

/** What a page says on rows of `width` columns, where every finding fits on one by default. */
function textOf(lines: readonly DetailLine[], width = 1000): string {
  return detailRows(lines, width).map((row) => rowText(row).trimEnd()).join('\n');
}

describe('what became of the findings of a hand-over', () => {
  it('is one sentence', () => {
    const partly: FileRow = { path: 'app/1.py', kind: { source: 'python' }, size: 10, status: 'partial', reason: 'parse-errors', ranges: [] };
    const cases: Array<[readonly number[], readonly number[], string, (readonly FileRow[])?]> = [
      [[1], [], 'The finding is no longer found.'],
      [[1, 2], [], 'None of the 2 findings is found any more.'],
      [[1], [1], 'The finding is still found.'],
      [[1, 2, 3], [1, 2, 3], 'All 3 findings are still found.'],
      [[1], [], 'HunterKai cannot tell whether the finding is still there.', [partly]],
      [[1, 2], [2], 'Of 2 findings, 1 is no longer found and 1 is still found.'],
      [[1, 2, 3], [3, 4], 'Of 3 findings, 1 is no longer found, 1 is still found and HunterKai cannot tell about 1. 1 finding is new.', [partly, ...FILES.slice(1)]],
      [[1, 2], [4, 5], 'None of the 2 findings is found any more. 2 findings are new.'],
      [[], [4], '1 finding is new.'],
      [[], [], ''],
    ];
    for (const [before, after, text, files] of cases) {
      assert.equal(comparisonSummary(compare(before.map((n) => flow(n)), after.map((n) => flow(n)), files), before.length), text);
    }
  });

  it('is four lists with places, reasons and the ids that count now, and never calls a finding fixed', () => {
    const partly: FileRow = { path: 'app/1.py', kind: { source: 'python' }, size: 10, status: 'partial', reason: 'parse-errors', ranges: [] };
    const before = [flow(1), flow(2), flow(3)];
    const after = [{ ...flow(3), id: 'HK-0001' }, { ...flow(4), id: 'HK-0002' }];
    const comparison = compare(before, after, [partly, ...FILES.slice(1)]);
    const page = comparisonPage({ comparison, otherVersion: '0.0.9' }, '0.1.0');
    const text = textOf(page);
    assert.match(text, /^HunterKai could not read all of app\/1\.py this time, so findings can be missing there\. Look for code that HunterKai's parser could not read\.$/m);
    assert.match(text, /\n\/\/\/ Still found \(1\)\n {3}CRITICAL {3}Finding number 3 {2}app\/3\.py:2 {2}HK-0001\n/);
    assert.match(text, /\n\/\/\/ Cannot tell \(1\): look at these yourself\n {3}CRITICAL {3}Finding number 1 {2}app\/1\.py:2\n {14}HunterKai could not analyse all of app\/1\.py/);
    assert.match(text, /\n\/\/\/ New \(1\): the earlier scan did not report it\n {3}CRITICAL {3}Finding number 4 {2}app\/4\.py:2 {2}HK-0002\n/);
    assert.match(text, /\n\/\/\/ No longer found \(1\)\n {3}CRITICAL {3}Finding number 2 {2}app\/2\.py:2\n/);
    assert.match(text, /It does not prove that the weakness is gone: read the change\./);
    assert.match(text, /dismiss it with a reason/);
    assert.match(text, /HunterKai 0\.0\.9 made the scan of the file and this is 0\.1\.0\./);
    assert.doesNotMatch(text, /\bfixed\b|\bsolved\b|\bsecure\b/);
    assert.match(textOf(page, 56), /\n {3}CRITICAL {3}Finding number 1 {2}app\/1\.py:2\n {14}HunterKai could not analyse all of\n {14}app\/1\.py/);
    for (const width of [36, 56, 76, 116]) {
      const packed = textOf(page, width).replace(/\s/g, '');
      for (const words of ['CRITICALFindingnumber1app/1.py:2HunterKaicouldnotanalyseallofapp/1.py', 'Findingnumber3app/3.py:2']) assert.ok(packed.includes(words), `${words} at ${width}`);
    }
  });

  it('begins every list with the worst', () => {
    const all = [flow(1, { severity: 'low' }), flow(2, { severity: 'critical' }), flow(3, { severity: 'medium' }), flow(4, { severity: 'critical' })];
    const listed = textOf(comparisonPage({ comparison: compare(all, all) }, '0.1.0')).match(/Finding number \d/g);
    assert.deepEqual(listed, ['Finding number 2', 'Finding number 4', 'Finding number 3', 'Finding number 1']);
  });

  it('ends every list with the ones HunterKai is less sure of now', () => {
    const unsure = { tier: 'plausible', blocking_cause: 'unknown-callee' } as const;
    const before = [flow(1, unsure), flow(2, { severity: 'low' }), flow(3, unsure)];
    const after = [flow(1, unsure), flow(2, { severity: 'low' }), flow(3), flow(4, unsure), flow(5, { severity: 'low' })];
    const comparison = compareFindings({
      earlier: comparedScan('s-1', before, true, { ledger: ledger(FILES) }),
      later: comparedScan('s-2', after, true, { ledger: ledger(FILES) }),
      ledger: ledger(FILES),
      asked: before.map((f) => f.occurrence_id),
      namesNew: () => true,
    });
    assert.deepEqual(
      textOf(comparisonPage({ comparison }, '0.1.0', false)).split('\n').filter((row) => row.startsWith('///') || row.includes('Finding number')),
      [
        '/// Still found (3)',
        '   CRITICAL   Finding number 3  app/3.py:2             HK-0003',
        '     LOW      Finding number 2  app/2.py:2             HK-0002',
        '   CRITICAL   Finding number 1  app/1.py:2  less sure  HK-0001',
        '/// New (2): the earlier scan did not report them',
        '     LOW      Finding number 5  app/5.py:2             HK-0005',
        '   CRITICAL   Finding number 4  app/4.py:2  less sure  HK-0004',
      ],
    );
  });

  it('says that a finding of a rule held for review is no failure when an agent left it as it is', () => {
    const held = { tier: 'plausible', blocking_cause: 'held-rule' } as const;
    const before = [flow(1, held), flow(2, held), flow(3, held)];
    const summary = (after: readonly Finding[], anAgentHadThem: boolean): string => {
      const comparison = compareFindings({
        earlier: comparedScan('s-1', before, true, { ledger: ledger(FILES) }),
        later: comparedScan('s-2', after, true, { ledger: ledger(FILES) }),
        ledger: ledger(FILES),
        asked: before.map((f) => f.occurrence_id),
        ...(anAgentHadThem ? { mayStay: new Set(before.map((f) => f.occurrence_id)) } : {}),
      });
      return comparisonSummary(comparison, before.length);
    };
    assert.equal(summary([flow(2, held), flow(3, held)], true), 'Of 3 findings, 1 is no longer found and 2 are still found. HunterKai is less sure of 2 that are still found, so leaving them is no failure.');
    assert.equal(summary([flow(2, held)], true), 'Of 3 findings, 2 are no longer found and 1 is still found. HunterKai is less sure of 1 that is still found, so leaving it is no failure.');
    // Between two scans of a person nobody was asked to look at them.
    assert.equal(summary([flow(2, held)], false), 'Of 3 findings, 2 are no longer found and 1 is still found.');
  });

  it('names the scan it was compared with', () => {
    assert.equal(comparedWith('the scan before', 'All 3 findings are still found.'), 'Compared with the scan before: all 3 findings are still found.');
    assert.equal(comparedWith('the scan before', 'HunterKai cannot tell whether the finding is still there.'), 'Compared with the scan before: HunterKai cannot tell whether the finding is still there.');
    const comparison = compare([flow(1)], [flow(1)]);
    const text = (handedOver: boolean, otherVersion?: string): string =>
      textOf(comparisonPage({ comparison, ...(otherVersion === undefined ? {} : { otherVersion }) }, '0.1.0', handedOver));
    assert.match(text(true), /Until then it is handed over again\./);
    assert.match(text(false), /dismiss it with a reason\.$/);
    assert.match(text(false, '0.0.9'), /\nHunterKai 0\.0\.9 made the earlier scan and this is 0\.1\.0\. Their rules can differ, so a finding can come or go for that reason alone\.$/);
  });

  it('escapes what the project wrote', () => {
    const hostile = flow(1, { title: 'T\u001b[2J\u202e' });
    hostile.location.path = 'a\u001b]0;x\u0007.py';
    const comparison = compare([hostile], []);
    for (const line of textOf(comparisonPage({ comparison }, '0.1.0')).split('\n')) assert.ok(isDisplaySafe(line), JSON.stringify(line));
    assert.equal(occurrence(1), hostile.occurrence_id);
  });
});
