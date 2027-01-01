import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { comparedScan } from '../../src/handover/comparison.js';
import { FIXES_FILE_MARK, renderHandover } from '../../src/handover/document.js';
import type { HandoverRecord } from '../../src/handover/record.js';
import { compareScansText, fixFindingsText, type FixingContext, type NamedScans, type SessionScan } from '../../src/mcp/fixing.js';
import type { FileRow, Finding } from '../../src/types.js';
import { tempDir } from '../support/helpers.js';
import { FakeEngine, SQL_NOTE, analysed, finding, ledger, madeWith, notes, type FakeScan } from './support/handover-fakes.js';

/** Finding `n`, a flow in a file of its own with a statement of its own. */
function flow(n: number, more: Partial<Finding> = {}): Finding {
  return finding(n, [['source', `app/${n}.py`, 1, 'request.args'], ['sink', `app/${n}.py`, 2, `cursor.execute(q${n})`]], { rule_id: `py.rule-${n}`, ...more });
}

const FULL = ledger([1, 2, 3, 4].map((n) => analysed(`app/${n}.py`)));

/** The id of a scan that began `minute` minutes past ten. */
function at(minute: number): string {
  return `20261224T10${String(minute).padStart(2, '0')}00Z-${String(minute).padStart(8, '0')}`;
}

function scan(minute: number, findings: readonly Finding[], more: Partial<FakeScan> = {}): FakeScan {
  return { scanId: at(minute), findings, ledger: FULL, ...more };
}

/** A folder with the files of the findings. */
function project(): string {
  const root = tempDir();
  mkdirSync(path.join(root, 'app'));
  for (const n of [1, 2, 3, 4]) writeFileSync(path.join(root, 'app', `${n}.py`), 'x');
  return root;
}

interface Session {
  scans?: readonly SessionScan[];
  folder?: string;
  record?: HandoverRecord;
}

function context({ scans = [], folder, record }: Session): FixingContext {
  return {
    version: '0.1.0',
    scans: () => scans,
    projectFolder: async () => folder,
    notes: async () => notes({ 'sql-parameterize': SQL_NOTE }),
    lastHandover: async (root) => (record?.root === root ? record : undefined),
  };
}

/** What a hand-over of `listed` leaves behind. */
function handedOver(root: string, from: FakeScan, listed: readonly Finding[], hunterkai = '0.1.0', lessSure: readonly Finding[] = []): HandoverRecord {
  const kept = new Set(listed.map((f) => f.occurrence_id));
  const { findings, ...rest } = comparedScan(from.scanId, from.findings, true, { ...madeWith(from), ledger: from.ledger });
  return {
    version: 1,
    root,
    hunterkai,
    written: 'digest',
    listed: [...kept],
    ...(lessSure.length === 0 ? {} : { lessSure: lessSure.map((f) => f.occurrence_id) }),
    scan: { ...rest, findings: findings.map((f) => (kept.has(f.occurrence_id) ? f : { ...f, files: [] })) },
  };
}

const compare = (engine: FakeEngine, session: Session, named: NamedScans = {}, maxChars = 23_000): Promise<string> =>
  compareScansText(engine, context(session), named, maxChars);

/** The counts of the four lists, in their order. */
function counts(text: string): string[] {
  return text.split('\n').filter((line) => /^(?:No longer found|Still found|New|Cannot tell)\b.*: \d+$/.test(line));
}

describe('compare_scans', () => {
  it('compares the last two scans of the folder of this session', async () => {
    const root = project();
    const engine = new FakeEngine([scan(1, [flow(1), flow(2)]), scan(2, [flow(2), flow(3)])]);
    const text = await compare(engine, { scans: [{ scanId: at(2), root, previous: at(1) }] });
    assert.deepEqual(text.split('\n'), [
      `scan ${at(2)} compared with the earlier scan ${at(1)}`,
      `folder: ${root}`,
      'The ids are those of the earlier scan, except under "New", under "Less sure, and new" and after "now".',
      'No longer found: 1',
      '  HK-0001  critical  SQL injection: request data reaches a query  app/1.py:2',
      'Still found: 1',
      '  HK-0002  critical  SQL injection: request data reaches a query  app/2.py:2',
      'New (with the ids of the new scan): 1',
      '  HK-0003  critical  SQL injection: request data reaches a query  app/3.py:2',
      'Cannot tell: 0',
      '"No longer found" means that HunterKai does not report it any more. It does not prove that the weakness is gone: read the change.',
    ]);
  });

  it('takes the scan of the last hand-over when the session made one scan only', async () => {
    const root = project();
    const first = scan(1, [flow(1), flow(2), flow(3, { severity: 'high' })]);
    const engine = new FakeEngine([first, scan(5, [flow(2)])]);
    const record = handedOver(root, first, [flow(3)]);
    const text = await compare(engine, { scans: [{ scanId: at(5), root }], record });
    assert.match(text, new RegExp(`compared with the earlier scan ${at(1)}$`, 'm'));
    assert.match(text, /^The finding of the last hunterkai-fixes\.md comes first in the lists\.$/m);
    // The finding that was handed over stands before a more severe one that was not.
    assert.match(text, /^No longer found: 2\n {2}HK-0003 {2}high .*\n {2}HK-0001 {2}critical /m);
  });

  it('asks about the findings of rules held for review too, and does not call it a failure that they are still found', async () => {
    const root = project();
    const held = (n: number): Finding => flow(n, { tier: 'plausible', blocking_cause: 'held-rule' });
    const first = scan(1, [flow(1), held(2), held(3)]);
    const engine = new FakeEngine([first, scan(2, [held(3), held(4)])]);
    const [all, one] = [[flow(1), held(2), held(3)], [held(3)]];
    for (const record of [undefined, handedOver(root, first, all, '0.1.0', [held(2), held(3)]), handedOver(root, first, one, '0.1.0', one)]) {
      const text = await compare(engine, { scans: [{ scanId: at(2), root, previous: at(1) }], ...(record === undefined ? {} : { record }) });
      assert.deepEqual(counts(text), ['No longer found: 2', 'Still found: 0', 'New: 0', 'Cannot tell: 0']);
      assert.match(text, /^ {2}HK-0002 {2}critical /m);
      assert.match(text, /^Less sure, and still found: 1 \(HK-0003\)\. That is no failure\. /m);
      assert.match(text, /^Less sure, and new \(with the ids of the new scan\): 1 \(HK-0004\)\. /m);
      assert.match(text, /^The ids are those of the earlier scan, except under "New", under "Less sure, and new" and after "now"\.$/m);
    }
    // One that a person gave to the agent by its id is a task like any other.
    const chosen = await compare(engine, { scans: [{ scanId: at(2), root, previous: at(1) }], record: handedOver(root, first, one) });
    assert.deepEqual(counts(chosen), ['No longer found: 2', 'Still found: 1', 'New: 0', 'Cannot tell: 0']);
    assert.doesNotMatch(chosen, /no failure/);
  });

  it('does not forget what a person gave to the agent by its id when two later scans are compared', async () => {
    const root = project();
    const held = (n: number, id = n): Finding => flow(n, { id: `HK-000${id}`, tier: 'plausible', blocking_cause: 'held-rule' });
    const first = scan(1, [flow(1), held(2), held(3)]);
    const engine = new FakeEngine([first, scan(2, [held(2, 1), held(3, 2)]), scan(3, [held(2, 1), held(3, 2)])]);
    const scans = [{ scanId: at(3), root, previous: at(2) }, { scanId: at(2), root, previous: at(1) }];
    const chosen = await compare(engine, { scans, record: handedOver(root, first, [held(3)]) });
    assert.match(chosen, new RegExp(`compared with the earlier scan ${at(2)}`));
    assert.match(chosen, /^Still found: 1\n {2}HK-0002 {2}critical .*\nLess sure, and still found: 1 \(HK-0001\)\. That is no failure\. /m);
    // From the part "Less sure", both may stay.
    const beside = await compare(engine, { scans, record: handedOver(root, first, [flow(1), held(2), held(3)], '0.1.0', [held(2), held(3)]) });
    assert.match(beside, /^Still found: 0\nLess sure, and still found: 2 \(HK-0001, HK-0002\)\. That is no failure\. /m);
  });

  it('does not let the id of a new finding of a held rule pass for the finding that had it before', async () => {
    const root = project();
    const fresh = flow(4, { id: 'HK-0001', tier: 'plausible', blocking_cause: 'held-rule' });
    const text = await compare(new FakeEngine([scan(1, [flow(1)]), scan(2, [fresh])]), { scans: [{ scanId: at(2), root, previous: at(1) }] });
    assert.match(text, /^No longer found: 1\n {2}HK-0001 {2}critical /m);
    assert.match(text, /^Less sure, and new \(with the ids of the new scan\): 1 \(HK-0001\)\. /m);
  });

  it('goes back to the hand-over when the engine does not keep the earlier scan any more', async () => {
    const root = project();
    const first = scan(1, [flow(1), flow(2), flow(3)], { version: '0.0.9' });
    const engine = new FakeEngine([scan(30, [flow(2), flow(4)])]);
    const record = handedOver(root, first, [flow(1), flow(2)]);
    const session = { scans: [{ scanId: at(30), root, previous: at(29) }], record };
    const text = await compare(engine, session, { earlier: at(1) });
    // Finding 3 was not handed over: nothing is known about its files, so nothing is said about it.
    assert.deepEqual(counts(text), ['No longer found: 1', 'Still found: 1', 'New (with the ids of the new scan): 1', 'Cannot tell: 0']);
    assert.doesNotMatch(text, /HK-0003/);
    assert.match(text, /^HunterKai does not have the whole earlier scan any more, so only the 2 findings of the last hunterkai-fixes\.md are compared\.$/m);
    assert.match(text, /^HunterKai 0\.0\.9 made the earlier scan and 0\.1\.0 the later one\. Their rules can differ/m);
    await assert.rejects(compare(engine, session, { earlier: at(2) }), /HunterKai has no scan 20261224T100200Z-00000002 \(it keeps only the last scans of a folder\)/);
    await assert.rejects(compare(engine, session, { earlier: at(1), later: at(3) }), /has no scan 20261224T100300Z-00000003/);
  });

  it('says when two versions of HunterKai made the scans, also without a hand-over', async () => {
    const root = project();
    const versions = async (earlier: string, later: string): Promise<string> =>
      compare(new FakeEngine([scan(1, [flow(1)], { version: earlier }), scan(2, [], { version: later })]), { scans: [{ scanId: at(2), root, previous: at(1) }] });
    assert.match(
      await versions('0.0.9', '0.1.0'),
      /^HunterKai 0\.0\.9 made the earlier scan and 0\.1\.0 the later one\. Their rules can differ, so a finding can come or go for that reason alone\.$/m,
    );
    assert.doesNotMatch(await versions('0.1.0', '0.1.0'), /Their rules can differ/);
  });

  it('refuses to compare scans of two folders, which would call every finding gone', async () => {
    const [root, other] = [project(), project()];
    const engine = new FakeEngine([scan(1, [flow(1)], { root: other }), scan(2, [], { root }), scan(3, [], { root })]);
    const session = { scans: [{ scanId: at(3), root, previous: at(2) }] };
    await assert.rejects(compare(engine, session, { earlier: at(1) }), (error: Error) => {
      assert.ok(error.message.startsWith(`scan ${at(1)} did not read ${root}. Two scans can be compared when both read the same folder`), error.message);
      return true;
    });
    // Neither scan is of this session: the folder is the one the host names.
    await assert.rejects(compare(engine, { folder: root }, { earlier: at(1), later: at(3) }), /did not read/);
    await assert.rejects(compare(engine, { folder: root }, { earlier: at(2), later: at(1) }), /did not read|newer than/);
    assert.deepEqual(counts(await compare(engine, { folder: root }, { earlier: at(2), later: at(3) })), ['No longer found: 0', 'Still found: 0', 'New: 0', 'Cannot tell: 0']);
  });

  it('says what is missing when there is nothing to compare', async () => {
    const root = project();
    const engine = new FakeEngine([scan(1, [flow(1)]), scan(2, [flow(1)])]);
    const only = { scans: [{ scanId: at(2), root }] };
    for (const [session, named, message] of [
      [{}, {}, /no folder was scanned in this session: call scan with its absolute path first/],
      [only, {}, /is the only scan of this folder that this session knows, so there is nothing to compare it with yet\. After the code was changed, call scan again/],
      [only, { earlier: at(2) }, /is the latest scan of this folder, so there is nothing to compare it with yet/],
      [only, { later: at(2) }, /give the earlier scan_id as well, or neither of the two/],
      [only, { earlier: at(2), later: at(1) }, /scan 20261224T100200Z-00000002 is newer than scan 20261224T100100Z-00000001: give them the other way round/],
      // A hand-over that was made from the latest scan is no earlier scan.
      [{ ...only, record: handedOver(root, scan(2, [flow(1)]), [flow(1)]) }, {}, /is the only scan of this folder/],
    ] as const) {
      await assert.rejects(compare(engine, session, named), message);
    }
    await assert.rejects(compare(new FakeEngine([]), { folder: root }), /has no finished scan that HunterKai can read: call scan first/);
  });

  it('calls no finding gone whose file was deleted or not analysed in full', async () => {
    const root = tempDir();
    mkdirSync(path.join(root, 'app'));
    writeFileSync(path.join(root, 'app', '2.py'), 'x');
    const partly: FileRow = { path: 'app/2.py', kind: { source: 'python' }, size: 1, status: 'partial', reason: 'parse-errors', ranges: [] };
    const engine = new FakeEngine([scan(1, [flow(1), flow(2)]), scan(2, [], { ledger: ledger([partly]) })]);
    const text = await compare(engine, { scans: [{ scanId: at(2), root, previous: at(1) }] });
    assert.match(text, /^No longer found: 0$/m);
    assert.match(text, /^Cannot tell: 2\n {2}HK-0001 .*\n {4}app\/1\.py does not exist any more\. HunterKai does not look into ignored and installed folders, .*\n {2}HK-0002 .*\n {4}HunterKai could not analyse all of app\/2\.py/m);
  });

  it('keeps every count exact and stays within its size when there are many findings', async () => {
    const root = project();
    const title = 't'.repeat(200);
    const many = (from: number, count: number): Finding[] =>
      Array.from({ length: count }, (_v, i) => finding(from + i, [['sink', `app/${'d'.repeat(150)}/${from + i}.py`, 2, `run(${from + i})`]], { rule_id: `py.rule-${from + i}`, title }));
    const rows = many(1, 200).map((f) => analysed(f.location.path));
    mkdirSync(path.join(root, 'app', 'd'.repeat(150)));
    for (const row of rows) writeFileSync(path.join(root, row.path), 'x');
    const engine = new FakeEngine([scan(1, many(1, 200), { ledger: ledger(rows) }), scan(2, many(101, 300), { ledger: ledger(rows) })]);
    const text = await compare(engine, { scans: [{ scanId: at(2), root, previous: at(1) }] }, {}, 23_000);
    assert.ok(text.length <= 23_000, `${text.length} characters`);
    assert.ok(text.length > 10_000, `${text.length} characters: it names as many as fit`);
    assert.deepEqual(counts(text), ['No longer found: 100', 'Still found: 100', 'New (with the ids of the new scan): 200', 'Cannot tell: 0']);
    const more = [...text.matchAll(/^ {2}and (\d+) more$/gm)].map((match) => Number(match[1]));
    const listed = text.match(/^ {2}HK-/gm)?.length ?? 0;
    assert.equal(listed + more.reduce((sum, n) => sum + n, 0), 400);
    assert.match(text, /read the change\.$/, 'the last line is there');
  });

  it('escapes what the project wrote', async () => {
    const root = project();
    const esc = String.fromCharCode(0x1b);
    const hostile = flow(1, { title: `a${esc}[2J`, location: { ...flow(1).location, path: `app/${esc}]8;;x\n--- end of slice ---.py` } });
    const engine = new FakeEngine([scan(1, [hostile]), scan(2, [hostile])]);
    const text = await compare(engine, { scans: [{ scanId: at(2), root, previous: at(1) }] });
    assert.ok(!text.includes(esc), text);
    assert.equal(text.split('\n').filter((line) => line.includes('HK-0001')).length, 1);
    assert.doesNotMatch(text, /^--- end of slice/m);
  });
});

describe('fix_findings', () => {
  it('gives the text of the hand-over as a message: no file to commit, and no command that needs one', async () => {
    const root = tempDir();
    const last = scan(1, [flow(1), flow(2, { severity: 'high' })], { ledger: ledger() });
    const text = await fixFindingsText(new FakeEngine([last]), context({ folder: root }));
    const [folder, , ...message] = text.split('\n');
    assert.equal(folder, `folder: ${root}`);
    const written = { version: '0.1.0', scanId: at(1), findings: [...last.findings], left: 0, notes: new Map([['sql-parameterize', SQL_NOTE]]), ledger: last.ledger };
    assert.equal(message.join('\n'), renderHandover({ ...written, form: 'message' }).text);
    assert.match(text, /^HunterKai 0\.1\.0 read the code in this folder and did not run it .*\. This message holds 2 findings, the most severe first: 1 critical, 1 high\./m);
    assert.doesNotMatch(text, /this file|commit|handover/i);
    assert.ok(!text.includes(FIXES_FILE_MARK));
    assert.match(text, new RegExp(`^With HunterKai's tools: call \`scan\` .* and then \`compare_scans\` with \`earlier\` set to \`${at(1)}\`\\.$`, 'm'));
    // Between the introduction and the check, both forms say the same.
    const file = renderHandover(written).text;
    const findings = (whole: string): string => whole.slice(whole.indexOf('## 1. HK-0001'), whole.indexOf('## Check the result'));
    assert.equal(findings(text), findings(file));
    assert.notEqual(findings(text), '');
  });

  it('gives the findings of rules held for review behind the others, or alone, and names the tool that lists the rest', async () => {
    const held = (n: number): Finding => flow(n, { tier: 'plausible', blocking_cause: 'held-rule', severity: 'medium' });
    const messageOf = async (...findings: Finding[]): Promise<string> => fixFindingsText(new FakeEngine([scan(1, findings, { ledger: ledger() })]), context({ folder: tempDir() }));
    const both = await messageOf(held(1), flow(2));
    assert.match(both, /This message holds 1 finding: 1 critical\. After it follows 1 that HunterKai is less sure of\./);
    assert.match(both, /^## 1\. HK-0002: [^]*^## Less sure\n\nMost of these are likely to be false alarms, [^]*^### HK-0001 \(medium\): [^]*^## Check the result$/m);
    const alone = await messageOf(held(1), held(2));
    assert.match(alone, /This message holds no finding that a report lists, only 2 findings that HunterKai is less sure of\./);
    assert.doesNotMatch(alone, /this file|commit|handover/i);
    const many = await messageOf(flow(100), ...Array.from({ length: 40 }, (_v, i) => held(i + 1)));
    assert.match(many, /^\d+ more findings of such rules are not in this message: `top_candidates` with tier `held` lists them, page by page\.$/m);
  });

  it('counts what does not fit and says how to go on', async () => {
    const many = Array.from({ length: 33 }, (_v, i) => flow(i + 1));
    const text = await fixFindingsText(new FakeEngine([scan(1, many, { ledger: ledger() })]), context({ folder: tempDir() }));
    assert.match(text, /^3 more findings are not in this message\. When the ones below are done, scan again; the user can then choose this command again for the next ones\.$/m);
  });

  it('takes the latest scan of the folder of this session, not the project folder', async () => {
    const [root, other] = [tempDir(), tempDir()];
    const engine = new FakeEngine([scan(1, [flow(1)], { root, ledger: ledger() }), scan(2, [flow(2)], { root, ledger: ledger() }), scan(3, [flow(3)], { root: other, ledger: ledger() })]);
    const text = await fixFindingsText(engine, context({ scans: [{ scanId: at(1), root }], folder: other }));
    assert.ok(text.startsWith(`folder: ${root}\n`), text);
    assert.match(text, /^## 1\. HK-0002: /m);
  });

  it('says that the code may have changed since the scan', async () => {
    const root = project();
    const text = await fixFindingsText(new FakeEngine([scan(1, [flow(1)])]), context({ folder: root }));
    assert.match(text.split('\n')[1] ?? '', /^The code may have changed since this scan, so lines may have moved .* ask the user to choose this command again\.$/);
  });

  it('says when another version made the scan, which the text names as its maker', async () => {
    const root = tempDir();
    const text = await fixFindingsText(new FakeEngine([scan(1, [flow(1)], { version: '0.0.9', ledger: ledger() })]), context({ folder: root }));
    assert.match(
      text.split('\n')[1] ?? '',
      /^HunterKai 0\.0\.9 made this scan and this is 0\.1\.0, so findings may be missing, and some may be ones this version does not report any more\. .* ask the user to choose this command again\.$/,
    );
    assert.match(text, /^HunterKai 0\.0\.9 read the code in this folder and did not run it /m);
    // Both reasons stand in one paragraph, with one advice.
    const both = await fixFindingsText(new FakeEngine([scan(1, [flow(1)], { version: '0.0.9' })]), context({ folder: project() }));
    assert.match(both.split('\n')[1] ?? '', /^The code may have changed since this scan, .*\. HunterKai 0\.0\.9 made this scan and /);
    assert.equal(both.split('call `scan` and `scan_status` first').length, 2);
  });

  it('says what to do first when there is no scan, and that no finding is not proof of secure code', async () => {
    const root = tempDir();
    for (const [past, session] of [
      [[], {}],
      [[], { folder: tempDir() }],
      [[scan(1, [flow(1)], { damaged: 'list' })], { folder: root }],
    ] as const) {
      const none = await fixFindingsText(new FakeEngine([...past]), context(session));
      assert.match(none, /^HunterKai has no finished scan of this project that it can read\. Call `scan` with the absolute path of the project folder/);
    }
    const clean = await fixFindingsText(new FakeEngine([scan(1, [], { ledger: ledger() })]), context({ folder: root }));
    assert.deepEqual(clean.split('\n'), [`folder: ${root}`, `HunterKai has no open finding to fix in scan ${at(1)}. That does not mean that the code is secure.`]);
    const closed = Array.from({ length: 5_001 }, (_v, i) => flow(i + 1, { disposition: 'baselined' }));
    const many = await fixFindingsText(new FakeEngine([scan(1, closed, { ledger: ledger() })]), context({ folder: root }));
    assert.match(many, /\nHunterKai chooses from the first 5,000 findings of a scan, and this one has more\.$/);
    const layers = [{ name: 'taint', state: 'unavailable' as const, wall_ms: 1, work: 0 }];
    const failed = await fixFindingsText(new FakeEngine([scan(1, [], { ledger: ledger([], { layers }) })]), context({ folder: root }));
    assert.match(failed, /\nA part of the scan failed, so findings are missing from it\.$/);
  });
});
