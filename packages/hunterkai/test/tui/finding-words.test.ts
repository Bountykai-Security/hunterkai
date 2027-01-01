/** Findings in plain words: how sure HunterKai is, the order of a list, and its summary. */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { detailRows, rowText, type TrailStep } from '../../src/tui/detail-rows.js';
import { findingPage, noteLines } from '../../src/tui/finding-page.js';
import { listLayout, listRows, listedFinding, matching } from '../../src/tui/finding-list.js';
import { findingDetail } from '../../src/tui/finding-view.js';
import { certaintyOf, findingSections, givingWords, heldForReview, listCaveat, listSummary, offerWords, toHandOver } from '../../src/tui/finding-words.js';
import { isDisplaySafe } from '../../src/tui/sanitize.js';
import { textWidth } from '../../src/tui/text-rows.js';
import { BLOCKING_CAUSES, TIERS, type BlockingCause, type Finding } from '../../src/types.js';
import { finding } from '../handover/support/handover-fakes.js';
import { NO_MODEL_FEATURES, SQL_NOTE } from '../support/app-fakes.js';

const flow = (n: number, more: Partial<Finding> = {}): Finding =>
  finding(n, [['source', 'app/a.py', 1, 'q = request.args["q"]'], ['sink', 'app/a.py', 9, 'run(q)', 'argument 0 of run']], more);

describe('how sure HunterKai is', () => {
  it('has a word and a sentence for every tier and every cause, without the terms of the engine', () => {
    for (const tier of TIERS) {
      for (const cause of [undefined, ...BLOCKING_CAUSES, 'a-newer-cause' as BlockingCause]) {
        const { word, meaning } = certaintyOf({ tier, ...(cause === undefined ? {} : { blocking_cause: cause }) });
        assert.ok(word.length > 0 && word.length <= 14, `${tier}: ${word}`);
        assert.ok(meaning.length > 0, `${tier} ${cause ?? ''}`);
        assert.doesNotMatch(`${word} ${meaning}`, /\btier|candidate|plausible|witness|atom|sink|taint|confirmed|certif|\bverified/i, `${tier} ${cause ?? ''}`);
      }
    }
  });

  it('never says more than the tier does', () => {
    assert.deepEqual(certaintyOf({ tier: 'candidate' }), { word: 'possible', meaning: 'outside data reaches a dangerous call; HunterKai has not judged it' });
    assert.match(certaintyOf({ tier: 'candidate', blocking_cause: 'judge-unconfirmed' }).meaning, /a model judged it and did not confirm it/);
    assert.doesNotMatch(certaintyOf({ tier: 'candidate', blocking_cause: 'judge-unconfirmed' }).meaning, /has not judged/);
    assert.match(certaintyOf({ tier: 'plausible', blocking_cause: 'unknown-callee' }).meaning, /could not follow/);
  });
});

describe('a list of findings', () => {
  it('puts the open ones a report lists first, then the ones HunterKai is less sure of, then the closed ones', () => {
    const list = [
      flow(1, { severity: 'low' }),
      flow(2, { severity: 'critical', tier: 'plausible' }),
      flow(3, { severity: 'critical', disposition: 'baselined' }),
      flow(4, { severity: 'high' }),
      flow(5, { severity: 'high', tier: 'agent-observed' }),
      flow(6, { severity: 'critical', disposition: 'human_dismissed', tier: 'plausible' }),
    ];
    assert.deepEqual(
      findingSections(list).map((section) => [section.title, section.findings.map((f) => f.id)]),
      [
        [undefined, ['HK-0004', 'HK-0005', 'HK-0001']],
        ['Less sure (1): read the others first', ['HK-0002']],
        ['Closed (2): 1 dismissed, 1 baselined', ['HK-0003', 'HK-0006']],
      ],
    );
    assert.equal(listSummary(list, 6), '6 findings, 3 to read first: 2 high, 1 low.');
    assert.equal(listSummary(list, 9000), '9000 findings; the list has the first 6, 3 of them to read first: 2 high, 1 low.');
    assert.equal(listSummary([flow(1)], 1), '1 finding: 1 critical.');
  });

  it('says why there is none to read first', () => {
    const less = (n: number): Finding => flow(n, { tier: 'plausible' });
    const closed = (n: number): Finding => flow(n, { disposition: 'human_dismissed' });
    assert.equal(listSummary([less(1)], 1), '1 finding, none to read first: HunterKai is less sure of it.');
    assert.equal(listSummary([less(1), less(2)], 2), '2 findings, none to read first: HunterKai is less sure of them.');
    assert.equal(listSummary([less(1), less(2), closed(3)], 3), '3 findings, none to read first: HunterKai is less sure of 2, and 1 is closed.');
    assert.equal(listSummary([less(1), closed(2), closed(3)], 3), '3 findings, none to read first: HunterKai is less sure of 1, and 2 are closed.');
    assert.equal(listSummary([closed(1)], 1), '1 finding, none to read first: it is closed.');
    assert.equal(listSummary([closed(1), closed(2)], 9000), '9000 findings; the list has the first 2, none to read first: they are closed.');
    assert.deepEqual(findingSections([less(1), closed(2)]).map((section) => section.title), ['Less sure (1)', 'Closed (1): 1 dismissed'], 'there are no others to read first');
  });

  it('gives the ones to read first to an agent, and the less sure ones when there are no others', () => {
    const ids = (findings: readonly Finding[]): string[] => toHandOver(findings).map((f) => f.id);
    const less = flow(2, { tier: 'plausible' });
    const closed = flow(3, { disposition: 'baselined' });
    const inTests = flow(4, { scope: 'test' });
    assert.deepEqual(ids([flow(1), less, closed, inTests]), ['HK-0001']);
    assert.deepEqual(ids([less, closed, inTests]), ['HK-0002']);
    assert.deepEqual(ids([closed, inTests]), []);
    assert.equal(givingWords(1, 1), 'give it to your coding agent');
    assert.equal(givingWords(5, 5), 'give them to your coding agent');
    assert.equal(givingWords(1, 5), 'give the first one to your coding agent');
    assert.equal(givingWords(4, 5), 'give the first 4 to your coding agent');
    assert.equal(givingWords(200, 200), 'give the first 30 to your coding agent');
  });

  it('gives those of held rules as tasks only when there are no others, and promises no number that the file decides', () => {
    const held = (n: number): Finding => flow(n, { tier: 'plausible', blocking_cause: 'held-rule' });
    const undecided = (n: number): Finding => flow(n, { tier: 'plausible', blocking_cause: 'unknown-callee' });
    const closed = flow(9, { disposition: 'baselined' });
    const many = Array.from({ length: 45 }, (_, i) => i + 1);
    for (const [findings, given, words] of [
      [[flow(1), held(2), undecided(3)], ['HK-0001'], 'give the first one to your coding agent'],
      [[held(1), undecided(2), held(3)], ['HK-0002'], 'give 1 of them to your coding agent'],
      [[undecided(1), undecided(2)], ['HK-0001', 'HK-0002'], 'give them to your coding agent'],
      [[held(1)], ['HK-0001'], 'give it to your coding agent'],
      [[held(1), held(2), closed], ['HK-0001', 'HK-0002'], 'give findings to your coding agent'],
      [[closed], [], undefined],
    ] as const) {
      assert.deepEqual(toHandOver(findings).map((f) => f.id), given);
      assert.equal(offerWords(findings), words);
    }
    assert.equal(offerWords(many.map(held)), 'give findings to your coding agent');
    assert.equal(offerWords([...many.map(undecided), held(46)]), 'give 30 of them to your coding agent');
    assert.equal(offerWords(many.slice(0, 5).map((n) => flow(n)), 5600), 'give the first 5 to your coding agent', 'the list has not all of them');
  });

  it('says of how many kinds many findings are', () => {
    const many = Array.from({ length: 30 }, (_, i) => flow(i + 1, { rule_id: `py.rule-${i % 4}` }));
    assert.equal(listSummary(many, 30), '30 findings, of 4 kinds: 30 critical.');
    // The severities of the others are not known here, so nobody may take these for those of all 5600.
    assert.equal(listSummary(many, 5600), '5600 findings; the list has the first 30, of 4 kinds: 30 critical.');
  });

  it('says that HunterKai has not judged the findings only while that is so, and nothing about what a person has checked', () => {
    assert.equal(listCaveat([flow(1), flow(2)]), 'HunterKai has not judged them, and some can be false alarms.');
    assert.equal(listCaveat([flow(1)]), 'HunterKai has not judged it, and it can be a false alarm.');
    assert.equal(listCaveat([flow(1), flow(2, { tier: 'validated' })]), 'A finding is a place to check, not a proven weakness.');
  });

  it('says that findings are held for review because of their rule', () => {
    const held = (n: number, rule_id = 'py.weak-hash'): Finding => flow(n, { tier: 'plausible', blocking_cause: 'held-rule', rule_id });
    assert.deepEqual(heldForReview([flow(1), flow(2, { tier: 'plausible', blocking_cause: 'unknown-callee' })], false), []);
    assert.deepEqual(heldForReview([flow(1), held(2)], false), ['Held for review: 1 finding of a rule that still raises more false alarms than real findings of this kind on ordinary code.']);
    assert.deepEqual(heldForReview([held(1), held(2), held(3, 'py.ssrf')], true), ['Held for review: at least 3 findings of rules that still raise more false alarms than real findings of this kind on ordinary code.']);
  });

  it('finds words in any order, in the title, the place, the severity, the word and the id', () => {
    const list = [flow(1, { title: 'SQL injection' }), flow(2, { severity: 'low', title: 'A weak hash', class: 'weak-crypto', rule_id: 'py.weak-hash' })];
    const ids = (words: string): string[] => matching(list, words).map((f) => f.id);
    assert.deepEqual(ids(''), ['HK-0001', 'HK-0002']);
    assert.deepEqual(ids('  INJECTION sql '), ['HK-0001']);
    assert.deepEqual(ids('low'), ['HK-0002']);
    assert.deepEqual(ids('app/a.py:9 possible'), ['HK-0001', 'HK-0002']);
    assert.deepEqual(ids('hk-0002'), ['HK-0002']);
    assert.deepEqual(ids('(.*'), [], 'the words are no pattern');
  });

  it('takes one row for each finding where all of them fit, and never cuts one', () => {
    const list = [flow(1), flow(2, { title: 'Another finding with a longer title than the first one has' })];
    const said = list.map(listedFinding);
    const wide = listLayout(said, 120);
    const rows = said.map((f) => listRows(f, wide));
    assert.deepEqual(rows.map((r) => r.length), [1, 1]);
    const places = rows.map((r) => (r[0] ?? []).map((cell) => cell.text).join('').indexOf('app/a.py'));
    assert.equal(places[0], places[1], 'the places stand below each other');
    for (const width of [20, 36, 60, 76]) {
      const layout = listLayout(said, width);
      for (const f of said) {
        const text = listRows(f, layout).map((row) => row.map((cell) => cell.text).join(''));
        for (const row of text) assert.ok(textWidth(row) <= width, `${textWidth(row)} of ${width}: ${row}`);
        const packed = text.join('').replace(/\s/g, '');
        for (const part of [f.title, 'app/a.py:9', f.id, 'possible', 'CRITICAL']) assert.ok(packed.includes(part.replace(/\s/g, '')), `${part} at ${width}: ${packed}`);
      }
    }
  });
});

describe('the page of a finding', () => {
  /** The page on rows that hold every sentence. */
  const text = (f: Finding, note?: string): string => detailRows(findingPage(f, note), 1000).map(rowText).join('\n');
  const trail = (f: Finding): readonly TrailStep[] => findingPage(f, undefined).flatMap((line) => (line.tone === 'trail' ? line.steps : []));

  it('says what HunterKai did not work out about a path', () => {
    const page = text(flow(1, { guards_on_chop: ['is_known(q)'], sanitizers_on_chop: ['html.escape'], region_complete: false, alt_witnesses: 2 }));
    assert.match(page, /There is a check near the path: is_known\(q\)\. HunterKai cannot work out whether it is good enough, so read it first\./);
    assert.match(page, /HunterKai saw something near the path that can make data safe \(escape\), but the data also reaches the call without it, or it does not fit this use\. Read which it is\./);
    assert.match(page, /A part of the path could not be read in full\./);
    assert.match(page, /Data from 2 other places reaches the same call\./);
    assert.match(text(flow(1)), /HunterKai saw no check on the path\. It does not see every check/);
    assert.match(text(flow(1, { tier: 'plausible', blocking_cause: 'unknown-callee' })), /HunterKai is less sure of this one: the data passes through a call that HunterKai could not follow\./);
  });

  it('does not call a protection unfit that stands on one of two branches, and keeps the names of the rules out', () => {
    const page = text(flow(1, { sanitizers_on_chop: ['py.demo.shell-quote', 'py.demo.html-escape'] }));
    assert.match(page, /near the path that can make data safe \(shell-quote; html-escape\), but the data also reaches the call without them, or they do not fit this use\. Read which it is\./);
    assert.doesNotMatch(page, /not for this one|py\.demo/);
    const details = findingDetail(flow(1, { sanitizers_on_chop: ['py.demo.shell-quote'] }), NO_MODEL_FEATURES);
    assert.match(details.map((line) => line.text).join('\n'), /sanitizer: py\.demo\.shell-quote/);
  });

  it('names what the danger of the call depends on, when HunterKai could not decide it', () => {
    const held = (note: string, blocking_cause: BlockingCause = 'undecided-condition'): string =>
      text(finding(1, [['source', 'app/a.py', 1, 'q = request.args["q"]'], ['sink', 'app/a.py', 9, 'run(q)', note]], { tier: 'plausible', blocking_cause }));
    const option = 'argument 0 of sink `js.run`; the sink applies only if field `shell` of argument 2 is true, which HunterKai could not decide here';
    assert.match(held(option), /less sure of this one: the call is dangerous only if field `shell` of argument 2 is true, which HunterKai could not decide here\./);
    assert.match(held(option.replace('the sink applies', 'the call is dangerous')), /less sure of this one: the call is dangerous only if field `shell` of argument 2 is true, which/);
    assert.match(held(option, 'unknown-callee'), /less sure of this one: the data passes through a call that HunterKai could not follow, and the call is dangerous only if field/);
    assert.match(
      held('argument 0 of sink `py.run`; the value does harm here only if the value is the program to run, which HunterKai could not decide'),
      /less sure of this one: the data does harm there only if the value is the program to run, which HunterKai could not decide\./,
    );
    const check = held('written to sink `py.fetch`; it is reached only if the check is_known("; the sink applies \u001b[2J") (app/urls.py:52) lets a harmful value through, which HunterKai could not decide');
    assert.match(check, /less sure of this one: the call is reached only if the check is_known\("; the sink applies "\) \(app\/urls\.py:52\) lets a harmful value through/);
    assert.doesNotMatch(held('argument 0 of sink `py.run`', 'heuristic-sink'), /depends|only if/);
    for (const page of [held(option), check]) {
      assert.doesNotMatch(page, /\bsink `|js\.run|py\.fetch/, 'the names of the rules stay out');
      assert.doesNotMatch(page, /saw no check/, 'the condition can be a check');
    }
  });

  it('names a check of the address that holds no finding', () => {
    const note = 'written to sink `py.fetch`; before it, the code looks at the address with is_inside(q, "\u001b[2J") (app/urls.py:52), and HunterKai does not judge whether that keeps internal addresses out';
    const page = text(finding(1, [['source', 'app/a.py', 1, 'q = request.args["q"]'], ['sink', 'app/a.py', 9, 'fetch(q)', note]]));
    assert.match(page, /Before the request, the code looks at the address with is_inside\(q, ""\) \(app\/urls\.py:52\), and HunterKai does not judge whether that keeps internal addresses out\./);
    assert.doesNotMatch(page, /saw no check|less sure|py\.fetch/);
  });

  it('shows the message of the engine where no fix note says it better', () => {
    assert.match(text(flow(1)), /Request data reaches the text of a query\./);
    assert.match(text(flow(1)), /Remove the cause at the place named above\./);
    assert.doesNotMatch(text(flow(1), SQL_NOTE), /Request data reaches the text of a query/);
    const line = finding(2, [], { message: 'MD5 is broken.' });
    assert.match(text(line, SQL_NOTE), /MD5 is broken\.\n\n {2}Data from outside the program/);
    assert.match(text(line), /It does not know where and how the code runs\./);
  });

  it('says that a finding was closed, and by whom', () => {
    assert.match(text(flow(1, { disposition: 'human_dismissed' })), /closed: a person dismissed it/);
    assert.match(text(flow(1, { disposition: 'baselined' })), /closed: the baseline of this project accepts it/);
  });

  it('shows a statement of several lines on several rows, and says how many are left out', () => {
    const snippet = 'cursor.execute(    "SELECT id FROM people WHERE name = %s",    name,    more,    )';
    const f = finding(3, [['source', 'a.py', 1, 'q = 1'], ['sink', 'a.py', 5, snippet]]);
    const sink = f.witness?.[1];
    assert.ok(sink !== undefined);
    sink.location.span.end_line = 9;
    const page = text(f);
    assert.match(page, /■ cursor\.execute\(\n {4}"SELECT id FROM people WHERE name = %s",\n {4}name,\n {4}… 2 more lines\n {4}a\.py:5 {2}reaches the dangerous call/);
    // Spaces inside a statement of one line stay as they are.
    const one = finding(4, [['sink', 'a.py', 5, 'run(a,    b)']]);
    assert.match(text(one), /■ run\(a, {4}b\)/);
  });

  it('never takes the text in quotes for lines of the code', () => {
    const rows = (snippet: string, lines: number): readonly string[] | undefined => {
      const f = finding(3, [['source', 'a.py', 1, 'q = 1'], ['sink', 'a.py', 5, snippet]]);
      const sink = f.witness?.[1];
      assert.ok(sink !== undefined);
      sink.location.span.end_line = 5 + lines - 1;
      return trail(f).at(-1)?.code;
    };
    // The spaces in the command are the project's own; those between the lines are the engine's.
    const command = 'exec("ls    -l    --colour=never    " + req.query.dir,';
    assert.deepEqual(rows(`${command}     { cwd: home },     done )`, 3), [command, '{ cwd: home },', 'done )']);
    assert.deepEqual(rows(`run("it\\"s    here" + a,     'b    c')`, 2), ['run("it\\"s    here" + a,', "'b    c')"]);
    // Text that can go on in the next line is taken apart where it does.
    assert.deepEqual(rows("db.query(`     SELECT * FROM people     WHERE name = '${name}'   `)", 4), ['db.query(`', 'SELECT * FROM people', "WHERE name = '${name}'", '… 1 more line']);
    assert.deepEqual(rows('run("""     SELECT id     FROM people     """ + q)', 4), ['run("""', 'SELECT id', 'FROM people', '… 1 more line']);
    // Two spaces before a remark are no line break, and an apostrophe in it hides nothing.
    assert.deepEqual(rows("run(     cmd,  # the caller's own     shell=True )", 3), ['run(', "cmd,  # the caller's own     shell=True )"]);
    // More places than line breaks: nobody can tell which of them are some.
    const table = 'run(     `a    b    c    d` + q )';
    assert.deepEqual(rows(table, 2), [table]);
  });

  it('never shows the code or the value of a secret, and escapes everything the project wrote', () => {
    const secret = finding(5, [], { class: 'hardcoded-secret', secret: { prefix: 'abcd', length: 24, hash: '0123456789abcdef' } });
    secret.location.snippet = 'TOKEN = "abcd-real-secret-value"';
    const page = text(secret);
    assert.doesNotMatch(page, /real-secret-value/);
    assert.match(page, /It begins like this: abcd…\(24 chars, #01234567\)/);
    const hostile = flow(6, { title: 'T\u001b]0;x\u0007', message: 'M\u202e', guards_on_chop: ['g\u001b[2J()'] });
    hostile.location.path = 'app/\u202ex\u001b[2J.py';
    hostile.location.symbol = 'sym\u200bbol';
    for (const step of hostile.witness ?? []) step.location.snippet = 'x\u001b[31m = 1 # \u2066';
    for (const row of detailRows(findingPage(hostile, '# T\u001b[2J\n\n## How to fix\n\n- a\u001b[2Jb\n'), 100)) assert.ok(isDisplaySafe(rowText(row)), JSON.stringify(rowText(row)));
  });

  it('breaks a fix note at the width of the window, not where the file does', () => {
    const lines = noteLines('A paragraph\nof two lines.\n\n- one **bold** item\n  that goes on\n1. first\n\n```js\nconst a = 1;\n\n  b();\n```\nafter');
    assert.deepEqual(
      lines.map(({ tone, text: line }) => `${tone}|${line}`),
      [
        'text|  A paragraph of two lines.',
        'text|',
        'text|  • one bold item that goes on',
        'text|  1. first',
        'text|',
        'code|    │ const a = 1;',
        'code|    │ ',
        'code|    │   b();',
        'text|',
        'text|  after',
      ],
    );
  });
});
