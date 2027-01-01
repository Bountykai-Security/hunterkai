/** The findings list and the page of one finding: what they say, their keys, and paging. */

import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

import type { ScanAbout } from '../../src/tui/app-controller.js';
import { FindingsBrowser } from '../../src/tui/findings-browser.js';
import { setColours } from '../../src/tui/theme.js';
import { SEVERITIES, type Finding } from '../../src/types.js';
import { KEYS, NO_MODEL_FEATURES, SQL_NOTE, badged, settle } from '../support/app-fakes.js';
import { finding } from '../handover/support/handover-fakes.js';
import { renderForTest, type Rendered } from '../support/ink-harness.js';
import { defaultFindings } from '../support/mock-engine.js';

const opened: Rendered[] = [];

afterEach(() => {
  for (const ui of opened.splice(0)) ui.unmount();
});

/** The browser on a terminal of `columns` by `rows`, with the row below it left free as in the app. */
async function browser(findings: readonly Finding[], columns: number, rows: number, more: { total?: number; about?: Partial<ScanAbout>; compared?: boolean } = {}): Promise<{ ui: Rendered; asked: string[] }> {
  const asked: string[] = [];
  const about: ScanAbout = { reading: 'All 3 files of code were read.', nothingChecked: false, incomplete: false, remarks: [], ...more.about };
  const ui = renderForTest(
    <FindingsBrowser
      results={{ scanId: 's-1', findings, total: more.total ?? findings.length, notes: new Map([['sql-parameterize', SQL_NOTE]]), about, compared: more.compared ?? false }}
      columns={columns}
      height={rows - 2}
      features={NO_MODEL_FEATURES}
      actions={{
        close: () => void asked.push('close'),
        scanAgain: () => void asked.push('scan'),
        command: (text) => void asked.push(text),
        handOver: ({ ids, target }) => void asked.push(`hand over ${ids?.join(',') ?? 'the first ones'} to ${target ?? 'somebody'}`),
        dismiss: (id, _place, after) => void asked.push(`dismiss ${id}, then ${after.finding ?? 'nothing'}`),
        openAgain: (id) => void asked.push(`open ${id} again`),
        showChanges: (place) => void asked.push(`changes from ${place?.finding ?? 'nowhere'}`),
      }}
    />,
    columns,
    rows,
  );
  opened.push(ui);
  await settle();
  return { ui, asked };
}

/** The rows of the screen without its margin and the mark of the chosen finding. */
function inside(frame: string): string[] {
  return frame.split('\n').map((line) => line.replace(/^ {2}(?:▌ )?/, ''));
}

/** The rows of a text joined, so that it does not matter where it was broken. */
function joined(rows: readonly string[]): string {
  return rows.map((row) => row.trim()).join(' ').replace(/\s+/g, ' ');
}

const PATH_OF_DATA = finding(2, [
  ['source', 'app/views.py', 18, 'name = request.args["name"]', 'request parameter'],
  ['call', 'app/views.py', 20, 'rows = find(name)'],
  ['sink', 'app/db.py', 31, 'cursor.execute(f"SELECT id FROM people WHERE name = \'{name}\'")', 'argument 0 of execute'],
]);
const RISKY_LINE = finding(1, [], {
  severity: 'medium',
  title: 'Weak hash used for a security purpose',
  message: 'A weak hash function is used.',
  fix_note: 'weak-crypto',
});
const LESS_SURE = finding(3, [['source', 'app/a.py', 1, 'q = request.args'], ['sink', 'app/a.py', 9, 'run(q)']], { tier: 'plausible', blocking_cause: 'unknown-callee', title: 'A command is built from request data' });
const DISMISSED = finding(4, [['source', 'app/b.py', 1, 'q = request.args'], ['sink', 'app/b.py', 9, 'run(q)']], { disposition: 'human_dismissed', title: 'A path is built from request data' });

for (const [columns, rows] of [
  [80, 24],
  [120, 40],
] as const) {
  describe(`the results at ${columns} by ${rows}`, () => {
    it('say how many there are, what they are and where, the severest first, without internal words', async () => {
      const { ui } = await browser([RISKY_LINE, PATH_OF_DATA, LESS_SURE, DISMISSED], columns, rows);
      const text = joined(inside(ui.frame()));
      assert.match(text, rows > 30 ? /4 findings, 2 to read first CRITICAL █+ 1 MEDIUM █+ 1 / : /4 findings, 2 to read first: 1 critical, 1 medium\./);
      assert.match(text, /HunterKai has not judged them, and some can be false alarms\. All 3 files of code were read\./);
      assert.match(text, /1 of 4/);
      const order = ['SQL injection: request data reaches a query', 'Weak hash used for a security purpose', 'Less sure (1)', 'A command is built', 'Closed (1): 1 dismissed', '[dismissed] A path is built'];
      assert.deepEqual(order.map((part) => text.indexOf(part)), order.map((part) => text.indexOf(part)).sort((a, b) => a - b));
      for (const part of order) assert.ok(text.includes(part), `${part}:\n${text}`);
      assert.match(text, /app\/db\.py:31/);
      assert.match(text, /possible: outside data reaches a dangerous call; HunterKai has not judged it/, 'the word beside the selected finding is explained');
      assert.doesNotMatch(text, /tier|candidate|misuse|plausible|witness|not yet judged/i);
      assert.match(text, /Enter read it a give the first 2 to your coding agent w save as a file d dismiss s scan again f find ↑↓ PgUp PgDn move Esc close/);
      await ui.type(KEYS.down);
      assert.match(joined(inside(ui.frame())), /risky line: the line is there; whether it does harm depends on where and how the code runs/);
      await ui.type(KEYS.down);
      assert.match(joined(inside(ui.frame())), /less sure: the data passes through a call that HunterKai could not follow/);
    });

    it('show one finding with what is wrong, the path with its code, what may make it harmless, and the fix', async () => {
      const { ui, asked } = await browser([RISKY_LINE, PATH_OF_DATA], columns, rows);
      await ui.type(KEYS.enter);
      const seen = new Set<string>();
      for (let i = 0; i < 40; i += 1) {
        const frame = ui.frame();
        assert.ok(frame.split('\n').length < rows, frame);
        for (const line of inside(frame)) if (!/rows \d+-/.test(line)) seen.add(line);
        assert.match(frame, /Esc {2}back to the list/);
        await ui.type(KEYS.down, 15);
      }
      const text = joined([...seen]);
      const parts = [
        /CRITICAL SQL injection: request data reaches a query/,
        /1 of 2 · HK-0002/,
        /app\/db\.py:31/,
        /possible: outside data reaches a dangerous call; HunterKai has not judged it/,
        /What is wrong/,
        /Data from outside the program becomes part of the text of an SQL statement/,
        /Evidence: the path of the data, step by step/,
        /● name = request\.args\["name"\]/,
        /app\/views\.py:18 the data enters here/,
        /● rows = find\(name\)/,
        /app\/views\.py:20/,
        /■ cursor\.execute\(f"SELECT id FROM people/,
        /app\/db\.py:31 reaches the dangerous call/,
        /What may make it harmless/,
        /HunterKai saw no check on the path/,
        /How to fix it/,
        /Use bind parameters for SQL\./,
        /• Keep the SQL text constant and pass every value as a bind parameter/,
        /│ cursor\.execute\("SELECT id FROM users WHERE email = \?", \(email,\)\)/,
      ];
      let from = 0;
      for (const part of parts) {
        const found = part.exec(text.slice(from));
        assert.ok(found, `${part} comes next in:\n${text}`);
        from += found.index;
      }
      assert.doesNotMatch(text, /pool\.execute/, 'the example is in the language of the file');
      assert.doesNotMatch(text, /\*\*|```|tier:|strict edge/);
      await ui.type('e');
      assert.match(ui.frame(), /tier: candidate, not yet judged/, 'the engine details keep their own words');
      await ui.type('e');
      assert.match(ui.frame(), /What is wrong/);
      await ui.type('n');
      assert.match(ui.frame(), /2 of 2 · HK-0001/);
      assert.match(ui.frame(), /risky line: the line is there/);
      await ui.type(KEYS.escape);
      assert.match(ui.frame(), /Enter {2}read it/);
      assert.deepEqual(asked, []);
      await ui.type(KEYS.escape);
      assert.deepEqual(asked, ['close']);
    });

    it('never call code without findings secure', async () => {
      const { ui, asked } = await browser([], columns, rows);
      assert.match(joined(inside(ui.frame())), /This scan has no findings\. That does not mean the code is secure\. All 3 files of code were read\./);
      assert.match(ui.frame(), /s {2}scan again {4}\/ {2}type a command, for example \/coverage {4}Esc {2}close/);
      await ui.type('s');
      await ui.type(KEYS.escape);
      assert.deepEqual(asked, ['scan', 'close']);
    });

    it('say that nothing was checked when no code was read', async () => {
      const reading = 'Nothing was checked: there is no Python, JavaScript or TypeScript code in this folder.';
      const { ui } = await browser([], columns, rows, { about: { reading, nothingChecked: true } });
      const text = joined(inside(ui.frame()));
      assert.match(text, /Nothing was checked\. There is no Python, JavaScript or TypeScript code in this folder\./);
      assert.match(text, /\/scan <another folder>/);
      assert.doesNotMatch(text, /no findings|secure/);
    });

    it('name what could mislead, without pushing the findings off the screen', async () => {
      const remarks = ['Request data entering through Koa is not followed.', ...Array.from({ length: 8 }, (_, i) => `Remark number ${i + 2} about this scan, which is long enough to take a whole row of the window or more.`)];
      const { ui } = await browser([RISKY_LINE, PATH_OF_DATA], columns, rows, { about: { remarks } });
      const text = joined(inside(ui.frame()));
      assert.match(text, /Note: Request data entering through Koa is not followed\./);
      assert.match(text, /Note: there are \d remarks about this scan above the list; Esc closes it\./);
      assert.match(text, /SQL injection: request data reaches a query/);
      assert.ok(ui.frame().split('\n').length < rows, ui.frame());
    });

    it('find the findings that hold some words, and show all of them again', async () => {
      const { ui, asked } = await browser([RISKY_LINE, PATH_OF_DATA, LESS_SURE, DISMISSED], columns, rows);
      await ui.type('f');
      assert.match(ui.frame(), /Find: words of a title, a path, a severity or an id/);
      for (const key of 'app/a sure') await ui.type(key, 15);
      let text = joined(inside(ui.frame()));
      assert.match(text, /1 of 4 findings has "app\/a sure"\./);
      assert.match(text, /A command is built from request data/);
      assert.doesNotMatch(text, /Weak hash/);
      await ui.type(KEYS.enter);
      assert.match(ui.frame(), /Esc {2}show all/);
      await ui.type(KEYS.enter);
      assert.match(ui.frame(), /1 of 1 · HK-0003/);
      await ui.type(KEYS.escape);
      await ui.type(KEYS.escape);
      text = joined(inside(ui.frame()));
      assert.match(text, /4 findings, 2 to read first/);
      assert.match(text, /3 of 4/, 'the finding that was selected stays selected');
      await ui.type('f');
      await ui.type('nothing like it');
      text = joined(inside(ui.frame()));
      assert.match(text, /None of the 4 findings has "nothing like it"\. What can be found: words of a title, a path, a severity or an id/);
      assert.match(text, /Find: nothing like it Esc show all ?$/, 'no key is offered that does nothing');
      await ui.type(KEYS.enter);
      await ui.type(KEYS.enter);
      assert.match(ui.frame(), /f {2}find something else {4}s {2}scan again {4}Esc {2}show all/, 'Enter opens nothing when nothing is found');
      assert.deepEqual(asked, []);
    });

    it('give the finding on the page, those a list was searched for, or the first ones to an agent', async () => {
      const { ui, asked } = await browser([RISKY_LINE, PATH_OF_DATA, LESS_SURE], columns, rows);
      await ui.type('a');
      await ui.type('w');
      assert.deepEqual(asked.splice(0), ['hand over the first ones to somebody', 'hand over the first ones to file']);
      await ui.type(KEYS.enter);
      await ui.type('n');
      await ui.type('w');
      assert.deepEqual(asked.splice(0), [`hand over ${RISKY_LINE.occurrence_id} to file`]);
      await ui.type(KEYS.escape, 60);
      await ui.type('f');
      await ui.type('request');
      assert.deepEqual(asked, [], 'letters are text while something is searched for');
      await ui.type(KEYS.enter);
      await ui.type('a');
      assert.deepEqual(asked.splice(0), [`hand over ${PATH_OF_DATA.occurrence_id},${LESS_SURE.occurrence_id} to somebody`]);
    });

    it('offer to give away what is there: the less sure ones when there are no others, and nothing that is closed', async () => {
      const less = await browser([LESS_SURE, DISMISSED], columns, rows);
      const list = joined(inside(less.ui.frame()));
      assert.match(list, /2 findings, none to read first: HunterKai is less sure of 1, and 1 is closed\./);
      assert.match(list, /Less sure \(1\) CRITICAL/, 'there are no others to read first');
      assert.match(list, /a give the first one to your coding agent w save as a file/);
      await less.ui.type('a');
      assert.deepEqual(less.asked.splice(0), ['hand over the first ones to somebody']);
      await less.ui.type(KEYS.enter);
      assert.match(less.ui.frame(), /a {2}give it to your coding agent/);
      await less.ui.type('n');
      assert.doesNotMatch(less.ui.frame(), /coding agent|save as a file/, 'the page of a closed finding');
      await less.ui.type('a');
      await less.ui.type('w');

      const closed = await browser([DISMISSED], columns, rows);
      assert.match(joined(inside(closed.ui.frame())), /1 finding, none to read first: it is closed\./);
      assert.match(closed.ui.frame(), /Enter {2}read it {4}d {2}open again/);
      await closed.ui.type('a');
      await closed.ui.type('w');
      assert.deepEqual([...less.asked, ...closed.asked], []);
    });

    it('dismiss the finding on display and go on with the next one, and open a dismissed one again', async () => {
      const { ui, asked } = await browser([RISKY_LINE, PATH_OF_DATA, DISMISSED], columns, rows);
      await ui.type('d');
      assert.deepEqual(asked.splice(0), [`dismiss ${PATH_OF_DATA.occurrence_id}, then ${RISKY_LINE.occurrence_id}`]);
      await ui.type(KEYS.enter);
      await ui.type('n');
      await ui.type('n');
      assert.match(ui.frame(), /d {2}open again/);
      await ui.type('d');
      assert.deepEqual(asked.splice(0), [`open ${DISMISSED.occurrence_id} again`]);
    });

    it('hand a typed command on, whole', async () => {
      const { ui, asked } = await browser([RISKY_LINE], columns, rows);
      await ui.type('/expl');
      await ui.type('ain HK-0001');
      await ui.type(KEYS.enter);
      assert.deepEqual(asked, ['/expl', 'ain HK-0001', '\r']);
    });
  });
}

const COUNT = 40;

/** Findings in two sections; titles and paths of three lengths, so that they take two to five rows. */
function findings(): Finding[] {
  const base = defaultFindings()[1] as Finding;
  return Array.from({ length: COUNT }, (_, i) => ({
    ...base,
    id: `HK-${String(i + 1).padStart(4, '0')}`,
    occurrence_id: `hk1-${String(i + 1).padStart(24, '0')}`,
    tier: i < 15 ? ('candidate' as const) : ('plausible' as const),
    title: `Request data reaches a query${' that reads every customer record of the account'.repeat(i % 3)}`,
    location: { ...base.location, path: `services/${'accounts/'.repeat(1 + (i % 4) * 2)}store.py` },
  }));
}

for (const [columns, height] of [
  [80, 22],
  [80, 9],
  [40, 22],
  [120, 28],
] as const) {
  describe(`the findings list at ${columns} columns and ${height} rows`, () => {
    it('shows every finding on the way from the first to the last page, and back', async () => {
      const { ui } = await browser(findings(), columns, height + 2);
      const idsOnScreen = (): string[] => ui.frame().match(/HK-\d{4}/g) ?? [];
      const selected = (): number => Number(/(\d+) of 40/.exec(ui.frame())?.[1]);
      const page = async (key: string, last: number): Promise<{ seen: Set<string>; presses: number }> => {
        const seen = new Set(idsOnScreen());
        let presses = 0;
        for (; selected() !== last && presses < COUNT; presses += 1) {
          await ui.type(key, 15);
          for (const id of idsOnScreen()) seen.add(id);
        }
        return { seen, presses };
      };
      const down = await page(KEYS.pageDown, COUNT);
      assert.equal(selected(), COUNT);
      assert.equal(down.seen.size, COUNT, 'every finding was on screen on the way down');
      const up = await page(KEYS.pageUp, 1);
      assert.equal(selected(), 1);
      assert.equal(up.seen.size, COUNT, 'every finding was on screen on the way up');
      if (columns >= 80 && height >= 20) assert.ok(down.presses <= COUNT / 2.5, `a page is more than one or two findings: ${down.presses} presses`);
    });
  });
}

/** `count` findings of every severity and kind, with hostile and long names where `hostile`. */
function many(count: number, hostile = false): Finding[] {
  return Array.from({ length: count }, (_, i) => {
    const file = hostile ? `app/\u202e${'very-long-folder-name/'.repeat(1 + (i % 5))}\u001b[2Jbad name\n${i}.py` : `app/file_${i}.py`;
    const steps: Parameters<typeof finding>[1] = [
      ['source', file, 1, 'q = request.args["q"]'],
      ['sink', file, 9, hostile ? `run(q)\u001b]0;owned\u0007${'x'.repeat(300)}` : 'run(q)', 'argument 0 of run'],
    ];
    return finding(i + 1, steps, {
      severity: SEVERITIES[i % SEVERITIES.length] ?? 'info',
      rule_id: `py.rule-${i % 7}`,
      ...(i % 3 === 2 ? { tier: 'plausible' as const, blocking_cause: 'unknown-callee' as const } : {}),
      ...(hostile ? { title: `Title \u001b[31m${i} \u200b${'\u7834\u58ca'.repeat(10)}` } : {}),
    });
  });
}

describe('the look of the results', () => {
  afterEach(() => setColours(true, 'every'));

  const LONG_FOLDER = `a-folder-${'with-a-long-name-'.repeat(4)}end`;
  for (const [columns, rows] of [
    [60, 24],
    [80, 24],
    [100, 30],
    [120, 40],
    [200, 50],
  ] as const) {
    it(`fits a window of ${columns} by ${rows} with few, with 200 and with badly named findings`, async () => {
      for (const list of [many(3), many(200), many(200, true)]) {
        const { ui } = await browser(list, columns, rows, { about: { folder: LONG_FOLDER, measured: '214 files · 1.8 s' } });
        const fits = (): void => {
          const lines = ui.frame().split('\n');
          assert.ok(lines.length <= rows - 2, `${lines.length} rows:\n${ui.frame()}`);
          // The marks and the wide letters take the columns that a terminal gives them.
          for (const line of lines) assert.ok([...line].reduce((sum, ch) => sum + (/[\u4e00-\u9fff]/.test(ch) ? 2 : 1), 0) <= columns, line);
          assert.doesNotMatch(ui.frame(), /\u001b|\u202e|\u200b|\u0007/);
        };
        fits();
        const top = ui.frame();
        assert.match(top, new RegExp(`${list.length} findings`));
        assert.match(top, /1 of \d+/);
        assert.match(top, /▌ +CRITICAL /, 'the first finding is chosen');
        assert.equal(badged(top)[0], 'HK-0001 CRITICAL');
        assert.match(top, /Esc +close/);
        await ui.type(KEYS.pageDown);
        fits();
        await ui.type(KEYS.enter);
        fits();
        assert.match(ui.frame(), /\d+ of \d+ · HK-\d{4}/);
        assert.match(ui.frame(), /\/\/\/ What is wrong/);
        assert.match(ui.frame(), /Esc +back to the list/);
        await ui.type('e');
        fits();
        ui.unmount();
      }
    });
  }

  it('draws a bar for each severity of the findings to read first, where the list keeps its room', async () => {
    const { ui } = await browser(many(10), 100, 30, { about: { folder: 'shop', measured: '214 files · 1.8 s' } });
    const lines = ui.frame().split('\n').map((line) => line.trimEnd());
    assert.equal(lines[1], `  /// 10 findings in shop, 7 to read first${' '.repeat(100 - 2 - 17 - 42)}214 files · 1.8 s`);
    assert.deepEqual(
      lines.slice(3, 8).map((line) => line.replace(/█+/, (bar) => `[${bar.length}]`)),
      ['    CRITICAL  [7]  1', '    HIGH      [14]  2', '    MEDIUM    [7]  1', '    LOW       [7]  1', '    INFO      [14]  2'],
    );
    assert.match(lines[10] ?? '', /^ {2}─+ 1 of 10 ─$/);
    await ui.type('f');
    await ui.type('critical');
    assert.doesNotMatch(ui.frame(), /█/, 'a list that was searched says how many were found');
    assert.match(ui.frame(), /\/\/\/ 2 of 10 findings have "critical"\./);
    assert.match(ui.frame(), /1 of 2/);
  });

  it('says how bad the findings are in words in a low window, without the bars', async () => {
    const { ui } = await browser(many(10), 80, 24, { about: { folder: 'shop', measured: '214 files · 1.8 s' } });
    assert.doesNotMatch(ui.frame(), /█/);
    assert.match(joined(inside(ui.frame())), /10 findings, 7 to read first: 1 critical, 2 high, 1 medium, 1 low, 2 info\./);
    assert.ok(badged(ui.frame()).length >= 4, ui.frame());
  });

  it('keeps its height while it scrolls, says how many findings are below, and ends with no heading', async () => {
    const COUNTED = 24;
    for (const [columns, rows] of [
      [60, 24],
      [80, 24],
      [100, 30],
    ] as const) {
      const { ui } = await browser(many(COUNTED), columns, rows);
      let headings = 0;
      for (let at = 1; at <= COUNTED; at += 1) {
        const lines = ui.frame().split('\n');
        const where = `${columns} by ${rows}, finding ${at}:\n${ui.frame()}`;
        assert.equal(lines.length, rows - 2, where);
        const badges = lines.flatMap((line, i) => (new RegExp(`^ {2}(?:▌ | {2}) *(?:${SEVERITIES.join('|')}) `, 'i').test(line) ? [i] : []));
        const chosen = badges.findIndex((i) => lines[i]?.startsWith('  ▌'));
        const below = COUNTED - at - (badges.length - 1 - chosen);
        assert.equal(Number(/^ {4}↓ (\d+) more$/m.exec(ui.frame().replace(/ +$/gm, ''))?.[1] ?? 0), below, where);
        for (const [i, line] of lines.entries()) {
          if (!/^ {2}\/\/\/ Less sure/.test(line)) continue;
          headings += 1;
          assert.ok(badges.includes(i + 1), where);
        }
        await ui.type(KEYS.down, 15);
      }
      assert.ok(headings > 0, 'the heading of the second part was on screen');
      ui.unmount();
    }
  });

  it('marks the chosen finding on each of its rows, and says the same without colours and with 16', async () => {
    const shown = async (): Promise<string> => {
      const { ui } = await browser(many(3), 80, 24);
      await ui.type(KEYS.down);
      const list = ui.frame();
      assert.deepEqual(list.split('\n').filter((line) => line.startsWith('  ▌')).map((line) => line.trim().replace(/ +/g, ' ')), ['▌ HIGH SQL injection: request data reaches a query', '▌ app/file_1.py:9 · possible · HK-0002']);
      await ui.type(KEYS.enter);
      const page = ui.frame();
      ui.unmount();
      return `${list}\n${page}`;
    };
    setColours(true, 'every');
    const every = await shown();
    setColours(true, '16');
    assert.equal(await shown(), every);
    setColours(false);
    assert.equal(await shown(), every);
  });
});
