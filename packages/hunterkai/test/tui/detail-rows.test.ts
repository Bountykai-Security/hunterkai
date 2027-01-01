/** The rows of a page: headings, code, and the path of the data at every width. */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { detailRows, rowText, type DetailLine, type TrailStep } from '../../src/tui/detail-rows.js';
import { barColumns } from '../../src/tui/severity.js';

const step = (code: string[], place: string, words: string, danger = false): TrailStep => ({ code, place, words, danger });
const STEPS = [
  step(['request.args["q"]'], 'views.py:12', 'the data enters here'),
  step(['search(q)'], 'views.py:14', 'is passed on'),
  step(['cursor.execute(f"... {q}")'], 'store.py:31', 'reaches the dangerous call', true),
];
const rows = (lines: DetailLine[], width: number, airy = false): string[] => detailRows(lines, width, airy).map(rowText);
const trail = (steps: TrailStep[], width: number, airy = false): string[] => rows([{ tone: 'trail', steps }], width, airy);

describe('the path of the data', () => {
  it('has the code, the place and what happens beside each other where they fit', () => {
    const wide = [
      '  ● request.args["q"]           views.py:12  the data enters here',
      '  │',
      '  ● search(q)                   views.py:14  is passed on',
      '  │',
      '  ■ cursor.execute(f"... {q}")  store.py:31  reaches the dangerous call',
    ];
    assert.deepEqual(trail(STEPS, 80), wide);
    assert.deepEqual(trail(STEPS, 80, true), wide);
  });

  it('goes on below the code where not, as one line from the first place to the last', () => {
    assert.deepEqual(trail(STEPS, 60), [
      '  ● request.args["q"]',
      '  │ views.py:12  the data enters here',
      '  ● search(q)',
      '  │ views.py:14  is passed on',
      '  ■ cursor.execute(f"... {q}")',
      '    store.py:31  reaches the dangerous call',
    ]);
    assert.deepEqual(trail(STEPS, 60, true).filter((row) => row === '  │').length, 2);
  });

  it('keeps every letter of long code and of long places', () => {
    const code = `cursor.execute("SELECT ${'column, '.repeat(20)}" + q)`;
    const place = `services/${'accounts/'.repeat(10)}store.py:31`;
    const steps = [step(['q = 1', code], place, 'reaches the dangerous call', true)];
    for (const width of [20, 36, 56, 76]) {
      const drawn = trail(steps, width);
      for (const row of drawn) assert.ok([...row].length <= width, row);
      const packed = drawn.join('').replace(/[\s»■]/g, '');
      for (const part of [code, place, 'reaches the dangerous call']) assert.ok(packed.includes(part.replace(/\s/g, '')), `${part} at ${width}:\n${drawn.join('\n')}`);
    }
  });

  it('begins with the place where the code is not shown', () => {
    assert.deepEqual(trail([step([], 'settings.py:3', '', true)], 80), ['  ■ settings.py:3']);
  });
});

describe('the rows of a page', () => {
  it('have the claw mark before a heading, and room above it', () => {
    const lines: DetailLine[] = [
      { tone: 'text', text: 'first' },
      { tone: 'heading', text: 'What is wrong' },
      { tone: 'text', text: '  A paragraph that goes on below its first word.' },
    ];
    assert.deepEqual(rows(lines, 30), ['first', '', '/// What is wrong', '  A paragraph that goes on', '  below its first word.']);
    assert.deepEqual(rows(lines, 30, true).slice(1, 5), ['', '/// What is wrong', '', '  A paragraph that goes on']);
    assert.deepEqual(rows([{ tone: 'heading', text: 'A heading that is longer than a row' }], 24), ['/// A heading that is', '    longer than a row']);
  });

  it('show code to take over like other code, with a mark before every row of it', () => {
    const [row] = detailRows([{ tone: 'remedy', text: '    │ run(q)' }], 40);
    assert.deepEqual(row, [
      { look: 'small', text: '    │ ' },
      { look: 'remedy', text: 'run(q)' },
    ]);
    assert.deepEqual(rows([{ tone: 'code', text: '  │ aaaaaaaaaaaaaaaaaaaa' }], 16), ['  │ aaaaaaaaaaa', '  │ » aaaaaaaaa']);
  });
});

describe('the bars of the severities', () => {
  const counts = (critical: number, low: number) => [
    { severity: 'critical' as const, count: critical },
    { severity: 'low' as const, count: low },
  ];

  it('are as long as the counts say, never longer than the row, and never gone', () => {
    assert.deepEqual(barColumns(counts(2, 1), 96), [14, 7]);
    assert.deepEqual(barColumns(counts(30, 15), 96), [56, 28]);
    assert.deepEqual(barColumns(counts(4000, 1), 96), [56, 1]);
    for (const width of [20, 36, 56, 200]) {
      const [longest = 0] = barColumns(counts(4000, 1), width);
      assert.ok(longest >= 1 && 2 + 8 + 2 + longest + 2 + 4 <= width, `${longest} of ${width}`);
    }
  });
});
