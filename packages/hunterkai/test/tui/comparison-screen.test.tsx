/** The page about what became of the findings: a margin, badges, and every finding within reach. */

import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

import type { ComparisonView } from '../../src/tui/app-controller.js';
import type { NotedFinding } from '../../src/tui/finding-list.js';
import { ComparisonScreen } from '../../src/tui/handover-screens.js';
import { SEVERITIES } from '../../src/types.js';
import { KEYS, settle } from '../support/app-fakes.js';
import { renderForTest, type Rendered } from '../support/ink-harness.js';

const opened: Rendered[] = [];

afterEach(() => {
  for (const ui of opened.splice(0)) ui.unmount();
});

const listed = (count: number, more: (n: number) => Partial<NotedFinding>): NotedFinding[] =>
  Array.from({ length: count }, (_, i) => ({
    id: `HK-${String(i + 1).padStart(4, '0')}`,
    severity: SEVERITIES[i % SEVERITIES.length] ?? 'info',
    title: `SQL injection: request data reaches a query, number ${i + 1}`,
    place: `app/routes/orders_${i + 1}.py:${i + 1}`,
    word: '',
    ...more(i + 1),
  }));

const view = (still: number, fromList = false): ComparisonView => ({
  summary: `Of ${still + 1} findings, 1 is no longer found and ${still} are still found.`,
  lines: [
    { tone: 'heading', text: `Still found (${still})` },
    { tone: 'findings', findings: listed(still, (n) => ({ word: n % 4 === 0 ? 'less sure' : '', note: n % 3 === 0 ? 'You closed it, so it is not handed over again.' : undefined })) },
    { tone: 'heading', text: 'No longer found (1)' },
    { tone: 'findings', findings: listed(1, () => ({ id: '', title: 'The last one of the page', place: `services/${'accounts/'.repeat(12)}store.py:31` })) },
    { tone: 'text', text: '' },
    { tone: 'text', text: 'It does not prove that the weakness is gone: read the change.' },
  ],
  open: still,
  lessSure: 0,
  fromList,
});

describe('the page about what became of the findings', () => {
  for (const [columns, rows] of [
    [60, 24],
    [80, 24],
    [100, 30],
    [120, 40],
  ] as const) {
    it(`fits a window of ${columns} by ${rows}, and shows every finding on the way down`, async () => {
      const height = rows - 2;
      const done: string[] = [];
      const say = (what: string) => (): void => void done.push(what);
      const actions = { close: say('close'), readFindings: say('read'), handOver: say('give'), scanAgain: say('scan'), command: say('command') };
      const ui = renderForTest(<ComparisonScreen view={view(12)} columns={columns} height={height} actions={actions} />, columns, rows);
      opened.push(ui);
      await settle();
      const seen: string[] = [];
      for (let i = 0; i < 12; i += 1) {
        const lines = ui.frame().split('\n');
        assert.ok(lines.length <= height && lines.every((line) => [...line].length <= columns), ui.frame());
        assert.match(ui.frame().replace(/\s+/g, ' '), /^ \/\/\/ Of 13 findings, 1 is no longer found and 12 are still found\./, 'the head stays');
        assert.match(ui.frame(), /Enter {1,2}read what is left/);
        assert.match(ui.frame(), /Esc {1,2}close/);
        seen.push(ui.frame());
        await ui.type(KEYS.pageDown);
      }
      const all = seen.join('\n').replace(/\s+/g, ' ');
      for (let n = 1; n <= 12; n += 1) assert.ok(all.includes(`HK-${String(n).padStart(4, '0')}`), `HK ${n}`);
      for (const words of ['Still found (12)', 'less sure', 'You closed it, so it is not handed over again.', 'No longer found (1)', 'The last one of the page', 'read the change.']) assert.ok(all.includes(words), words);
      assert.ok(all.replace(/\s/g, '').includes(`services/${'accounts/'.repeat(12)}store.py:31`), 'a long path is whole');
      await ui.type('a');
      await ui.type('s');
      await ui.type(KEYS.enter);
      await ui.type(KEYS.escape, 60);
      assert.deepEqual(done, ['give', 'scan', 'read', 'close']);
    });
  }

  it('keeps the way back in a low window', async () => {
    const nothing = (): void => undefined;
    const actions = { close: nothing, readFindings: nothing, handOver: nothing, scanAgain: nothing, command: nothing };
    const ui = renderForTest(<ComparisonScreen view={view(12, true)} columns={80} height={9} actions={actions} />, 80, 11);
    opened.push(ui);
    await settle();
    assert.ok(ui.frame().split('\n').length <= 9, ui.frame());
    assert.match(ui.frame(), /CRITICAL +SQL injection/);
    assert.match(ui.frame(), /Esc {2}back to the list/);
  });
});
