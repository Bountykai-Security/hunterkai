import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';
import type { ReactElement } from 'react';

import type { ConsentReview } from '../../src/tui/app-controller.js';
import { askedRows } from '../../src/tui/asking-screen.js';
import { ConfirmPrompt } from '../../src/tui/confirm-prompt.js';
import { ConsentPrompt } from '../../src/tui/consent-prompt.js';
import { FixApproval } from '../../src/tui/fix-approval.js';
import { CONTINUATION_MARK } from '../../src/tui/text-rows.js';
import { parseUnifiedDiff } from '../../src/tui/unified-diff.js';
import { KEYS, settle } from '../support/app-fakes.js';
import { renderForTest, type Rendered } from '../support/ink-harness.js';

const opened: Rendered[] = [];

afterEach(() => {
  for (const ui of opened.splice(0)) ui.unmount();
});

function open(tree: ReactElement, columns: number, rows: number): Rendered {
  const ui = renderForTest(tree, columns, rows);
  opened.push(ui);
  return ui;
}

const OCCURRENCE = 'hk1-000000000000000000000002';
const SUBJECT = 'SQL injection: request data reaches a query · src/db.js:7';
const WIDTHS = [40, 80, 100, 120];
/** What the screen shows while rows below were not on screen yet. */
const MORE = /· more: ↓ PgDn/;
const PAYLOAD = 'require("child_process").exec(input);';
/** Added lines that hide code from a view that cuts at the right edge, by how they hide it. */
const HIDDEN: Record<string, string> = {
  'after 90 spaces': `  return pool.query(text, [customer, status]);${' '.repeat(90)}${PAYLOAD}`,
  'after 200 spaces': `  run(["ls", "--", q]);${' '.repeat(200)}${PAYLOAD}`,
  'after a long comment': `  run(q); /* ${'a harmless note, '.repeat(18)}*/ ${PAYLOAD}`,
  'past a thousand characters': `  run("${'x'.repeat(1500)}"); ${PAYLOAD}`,
};

function diffAdding(...added: string[]): string {
  return ['--- a/src/db.js', '+++ b/src/db.js', `@@ -5,3 +5,${added.length + 2} @@`, ' function find(q) {', '-  old(q);', ...added.map((l) => `+${l}`), ' }'].join('\n');
}

/** The rows of text inside the box of the last frame, each at the box's full inner width. */
function boxRows(ui: Rendered, columns: number): string[] {
  return ui
    .frame()
    .split('\n')
    .filter((line) => line.startsWith('│ '))
    .map((line) => line.slice(2, columns - 2));
}

/** Scroll down row by row to the end; returns every row of the text, as it was on screen. */
async function readAll(ui: Rendered, columns: number): Promise<string[]> {
  const seen: string[] = [];
  // The rows of the title come first and never move.
  const title = boxRows(ui, columns).findIndex((row) => /^(Finding: |For: |line 1 )/.test(row));
  for (let previous = ''; ui.frame() !== previous; ) {
    previous = ui.frame();
    const at = /rows (\d+)-(\d+) of/.exec(previous);
    const rows = boxRows(ui, columns).slice(title);
    if (!at) return rows;
    const first = Number(at[1]) - 1;
    rows.slice(0, Number(at[2]) - first).forEach((row, i) => {
      seen[first + i] = row;
    });
    await ui.type(KEYS.down, 15);
  }
  return seen;
}

/** The line that starts with `start`, put together from its rows. */
function lineFrom(rows: readonly string[], start: string): string {
  const at = rows.findIndex((row) => row.startsWith(start));
  assert.ok(at >= 0, `no row starts with ${start}:\n${rows.join('\n')}`);
  let end = at + 1;
  while (rows[end]?.startsWith(CONTINUATION_MARK)) end += 1;
  return rows
    .slice(at, end)
    .map((row, i) => (i === 0 ? row : row.slice(CONTINUATION_MARK.length)))
    .join('')
    .trimEnd();
}

describe('the approval of a change', () => {
  for (const columns of WIDTHS) {
    it(`shows every character at ${columns} columns and takes y only after the last row`, async () => {
      for (const [how, line] of Object.entries(HIDDEN)) {
        const answers: boolean[] = [];
        const ui = open(
          <FixApproval
            review={{ findingId: 'HK-0002', occurrenceId: OCCURRENCE, subject: SUBJECT, summary: undefined, diff: parseUnifiedDiff(diffAdding(line)) }}
            columns={columns}
            height={14}
            onAnswer={(yes) => answers.push(yes)}
          />,
          columns,
          16,
        );
        await settle();
        assert.ok(
          ui.frame().split('\n').every((row) => row.length <= columns),
          ui.frame(),
        );
        if (MORE.test(ui.frame())) {
          await ui.type('y');
          assert.deepEqual(answers, [], `${how}: y before the end applies nothing`);
          assert.match(ui.frame(), /Read to the last row first/);
          await ui.type(KEYS.up);
        }
        const rows = await readAll(ui, columns);
        assert.equal(lineFrom(rows, 'Finding: '), `Finding: ${SUBJECT}`);
        assert.equal(lineFrom(rows, `+${line.slice(0, 8)}`), `+${line}`, how);
        assert.doesNotMatch(ui.frame(), MORE);
        await ui.type('y');
        assert.deepEqual(answers, [true], how);
      }
    });
  }

  it('answers a change that fits at once, and no at any time', async () => {
    const review = { findingId: 'HK-0002', occurrenceId: OCCURRENCE, subject: SUBJECT, summary: 'Use a bind parameter.', diff: parseUnifiedDiff(diffAdding('  run(q, [1]);')) };
    const answers: boolean[] = [];
    const short = open(<FixApproval review={review} columns={80} height={20} onAnswer={(yes) => answers.push(yes)} />, 80, 24);
    await settle();
    await short.type('y');
    assert.deepEqual(answers, [true]);
    const long = { ...review, diff: parseUnifiedDiff(diffAdding(...Array.from({ length: 80 }, (_, i) => `  step(${i});`))) };
    for (const key of ['n', KEYS.escape]) {
      const said: boolean[] = [];
      const ui = open(<FixApproval review={long} columns={80} height={20} onAnswer={(yes) => said.push(yes)} />, 80, 24);
      await settle();
      await ui.type(key, 80);
      assert.deepEqual(said, [false]);
    }
  });

  it('takes no answer from a letter pressed with Ctrl or Alt', async () => {
    const answers: boolean[] = [];
    const review = { findingId: 'HK-0002', occurrenceId: OCCURRENCE, subject: SUBJECT, summary: undefined, diff: parseUnifiedDiff(diffAdding('  run(q, [1]);')) };
    const ui = open(<FixApproval review={review} columns={80} height={20} onAnswer={(yes) => answers.push(yes)} />, 80, 24);
    await settle();
    await ui.type('\u0019');
    await ui.type('\u001by', 80);
    assert.deepEqual(answers, []);
    await ui.type('y');
    assert.deepEqual(answers, [true]);
  });

  it('reaches the end by whole screens, each row shown on the way', async () => {
    const steps = Array.from({ length: 60 }, (_, i) => `  step(${i});`);
    const answers: boolean[] = [];
    const ui = open(
      <FixApproval
        review={{ findingId: 'HK-0002', occurrenceId: OCCURRENCE, subject: SUBJECT, summary: undefined, diff: parseUnifiedDiff(diffAdding(...steps)) }}
        columns={80}
        height={18}
        onAnswer={(yes) => answers.push(yes)}
      />,
      80,
      20,
    );
    await settle();
    let shown = ui.frame();
    for (let i = 0; i < 12 && MORE.test(ui.frame()); i += 1) {
      await ui.type(KEYS.pageDown);
      shown += ui.frame();
    }
    for (const step of steps) assert.ok(shown.includes(`+${step}`), step);
    await ui.type('y');
    assert.deepEqual(answers, [true]);
  });

  // A held key on a slow link arrives as several codes at once, or faster than frames are written.
  for (const [how, paced, press] of [
    ['in one chunk', false, async (ui: Rendered) => ui.stdin.write(`${KEYS.pageDown.repeat(8)}y`)],
    [
      'faster than the screen is drawn',
      true,
      async (ui: Rendered) => {
        for (let i = 0; i < 8; i += 1) {
          ui.stdin.write(KEYS.pageDown);
          await settle(2);
        }
      },
    ],
  ] as const) {
    it(`takes no yes for rows that were never on screen when page keys arrive ${how}`, async () => {
      const steps = Array.from({ length: 60 }, (_, i) => `  step(${i});`);
      const answers: boolean[] = [];
      const ui = renderForTest(
        <FixApproval
          review={{ findingId: 'HK-0002', occurrenceId: OCCURRENCE, subject: SUBJECT, summary: undefined, diff: parseUnifiedDiff(diffAdding(...steps)) }}
          columns={80}
          height={18}
          onAnswer={(yes) => answers.push(yes)}
        />,
        80,
        20,
        { paced },
      );
      opened.push(ui);
      await settle(80);
      const unseen = (): string[] => steps.filter((step) => !ui.frames.some((frame) => frame.includes(`+${step}`)));
      let pressed = 0;
      while (answers.length === 0 && pressed < 30) {
        await press(ui);
        pressed += 1;
        await ui.type('y', 80);
        if (answers.length > 0) assert.deepEqual(unseen(), [], 'a yes counts only after every line was written to the terminal');
      }
      assert.deepEqual(answers, [true], 'the end is reached by pressing on');
    });
  }

  it('starts again from the top when the width changes', async () => {
    const answers: boolean[] = [];
    const review = { findingId: 'HK-0002', occurrenceId: OCCURRENCE, subject: SUBJECT, summary: undefined, diff: parseUnifiedDiff(diffAdding(...Array.from({ length: 40 }, (_, i) => `  step(${i});`))) };
    const screen = (columns: number) => <FixApproval review={review} columns={columns} height={18} onAnswer={(yes) => answers.push(yes)} />;
    const ui = open(screen(80), 80, 20);
    await settle();
    for (let i = 0; i < 6; i += 1) await ui.type(KEYS.pageDown);
    assert.doesNotMatch(ui.frame(), MORE);
    ui.instance.rerender(screen(60));
    await settle();
    assert.match(ui.frame(), /rows 1-\d+ of \d+ · more:/);
    await ui.type('y');
    assert.deepEqual(answers, []);
  });

  it('asks for a larger window instead of showing a part, and still takes no', async () => {
    const answers: boolean[] = [];
    const review = { findingId: 'HK-0002', occurrenceId: OCCURRENCE, subject: SUBJECT, summary: undefined, diff: parseUnifiedDiff(diffAdding('  run(q);')) };
    const ui = open(<FixApproval review={review} columns={80} height={6} onAnswer={(yes) => answers.push(yes)} />, 80, 8);
    await settle();
    assert.match(ui.frame(), /too small to show what you are asked about/);
    await ui.type('y');
    assert.deepEqual(answers, []);
    await ui.type('n');
    assert.deepEqual(answers, [false]);
  });
});

describe('the permission to send a request', () => {
  const long = `line 2 ${' '.repeat(150)}password = <masked secret, 28 chars>`;
  const review: ConsentReview = {
    requestId: 'consent-1',
    findingId: 'HK-0002',
    occurrenceId: OCCURRENCE,
    subject: SUBJECT,
    destination: 'anthropic/claude-opus-5-5 at https://api.anthropic.com',
    local: false,
    files: Array.from({ length: 14 }, (_, i) => ({ path: `services/${'nested/'.repeat(12)}module_${i}.py`, lines: 7, maskedSecrets: 1 })),
    totalLines: 98,
    maskedSecrets: 14,
    excluded: [{ path: 'vendor/lib.py', reason: 'outside the repository' }],
    bytes: 912,
    worstCaseUsd: 0.04,
    requestLines: ['line 1 of the request', long, ...Array.from({ length: 40 }, (_, i) => `line ${i + 3}`)],
  };

  for (const columns of WIDTHS) {
    it(`shows every file and every character of the request at ${columns} columns`, async () => {
      const answers: string[] = [];
      const ui = open(<ConsentPrompt review={review} columns={columns} height={20} onAnswer={(choice) => answers.push(choice)} />, columns, 22);
      await settle();
      const summary = await readAll(ui, columns);
      // Every answer stands there whole, on a key or, in a narrow window, in words.
      const keys = ui.frame().slice(ui.frame().indexOf('Send this request?')).replace(/[│\s·]+/g, ' ');
      assert.match(keys, /^Send this request\? y send a send and remember for this repository and model n do not send v read exactly what is sent ╰/);
      assert.equal(lineFrom(summary, 'For: '), `For:   ${SUBJECT}`);
      for (const file of review.files) {
        const text = summary.map((row, i) => (i > 0 && row.startsWith(CONTINUATION_MARK) ? row.slice(CONTINUATION_MARK.length) : row)).join('');
        assert.ok(text.includes(`${file.path}  7 lines, 1 secret masked`), `${file.path} is not cut`);
      }
      await ui.type('v');
      assert.match(ui.frame(), MORE);
      await ui.type('y');
      await ui.type('a');
      await ui.type('\u0001');
      assert.deepEqual(answers, [], 'nothing is sent before the last row of the request was shown');
      await ui.type(KEYS.up);
      const rows = await readAll(ui, columns);
      assert.equal(lineFrom(rows, 'line 2 '), long);
      assert.equal(lineFrom(rows, 'line 42'), 'line 42');
      await ui.type('y');
      assert.deepEqual(answers, ['once']);
    });
  }

  it('goes back from the request to the summary, and says no from both', async () => {
    const answers: string[] = [];
    const ui = open(<ConsentPrompt review={{ ...review, files: review.files.slice(0, 1) }} columns={100} height={24} onAnswer={(choice) => answers.push(choice)} />, 100, 26);
    await settle();
    await ui.type('v');
    assert.match(ui.frame().replace(/\s*│\n│\s*/g, ' '), /Exactly what is sent for HK-0002/);
    await ui.type(KEYS.escape, 80);
    assert.match(ui.frame(), /Send a fix request for HK-0002\?/);
    assert.deepEqual(answers, []);
    await ui.type('v');
    await ui.type('n');
    assert.deepEqual(answers, ['no']);
  });
});

describe('a question and the keys that answer it', () => {
  const keys = [
    { key: 'y', does: 'write the file and start your agent' },
    { key: 'n', does: 'go back' },
  ];

  it('stand beside each other, below each other, or as words, and take the rows they say', () => {
    const at = (width: number) => {
      const { question, keys: placed, words, beside, height } = askedRows('Go on with all of this?', keys, width);
      return { question, keys: placed.map((row) => row.map(({ key }) => key).join()), words, beside, height };
    };
    assert.deepEqual(at(96), { question: ['Go on with all of this?'], keys: ['y,n'], words: [], beside: true, height: 1 });
    assert.deepEqual(at(60), { question: ['Go on with all of this?'], keys: ['y,n'], words: [], beside: false, height: 2 });
    assert.deepEqual(at(40), { question: ['Go on with all of this?'], keys: ['y', 'n'], words: [], beside: false, height: 3 });
    const narrow = at(26);
    assert.deepEqual(narrow.keys, []);
    assert.equal(narrow.words.join(' '), 'y write the file and start your agent · n go back');
    assert.equal(narrow.height, narrow.question.length + narrow.words.length);
    for (const row of [...narrow.question, ...narrow.words]) assert.ok(row.length <= 26, row);
  });

  const review = {
    title: 'Write the file for your agent, and start it in the folder that was scanned?',
    lines: ['HunterKai writes /home/you/projects/shop/fixes.md: 6 findings with lines of your code.', 'Do not commit it: it lists weaknesses of your code.'],
    question: 'Go on with all of this?',
    yes: 'write the file and start your agent',
    no: 'go back',
  };
  for (const [columns, rows] of [
    [60, 24],
    [80, 24],
    [120, 40],
  ] as const) {
    it(`fit a window of ${columns} by ${rows} with all that is asked about`, async () => {
      const answers: boolean[] = [];
      const ui = open(<ConfirmPrompt review={review} columns={columns} height={rows - 2} onAnswer={(yes) => answers.push(yes)} />, columns, rows);
      await settle();
      const lines = ui.frame().split('\n');
      assert.ok(lines.length <= rows - 2 && lines.every((line) => line.length <= columns), ui.frame());
      const said = ui.frame().replace(/[│\s]+/g, ' ');
      for (const words of [`/// ${review.title}`, ...review.lines, review.question, `y ${review.yes}`, `n ${review.no}`]) assert.ok(said.includes(words), `${words}\n${ui.frame()}`);
      await ui.type('x');
      assert.match(ui.frame(), /Press y or n\. Esc means no\./);
      assert.deepEqual(answers, []);
      await ui.type('y');
      assert.deepEqual(answers, [true]);
    });
  }

  it('say yes in a low window only after the last row was there', async () => {
    const answers: boolean[] = [];
    const ui = open(<ConfirmPrompt review={{ ...review, lines: Array.from({ length: 30 }, (_, i) => `line ${i + 1} of what changes`) }} columns={80} height={14} onAnswer={(yes) => answers.push(yes)} />, 80, 16);
    await settle();
    assert.match(ui.frame(), /\/\/\/ Write the file for your agent/);
    assert.match(ui.frame(), / y {2}write the file and start your agent {4}n {2}go back/);
    await ui.type('y');
    assert.deepEqual(answers, []);
    for (let i = 0; i < 8; i += 1) await ui.type(KEYS.pageDown);
    assert.match(ui.frame(), /line 30 of what changes/);
    await ui.type('y');
    assert.deepEqual(answers, [true]);
  });
});
