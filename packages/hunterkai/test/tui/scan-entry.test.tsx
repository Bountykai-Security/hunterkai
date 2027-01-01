/** What a finished scan leaves in the transcript: who was scanned, how bad it is, and the first findings. */

import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

import type { TranscriptEntry } from '../../src/tui/app-controller.js';
import type { ListedFinding } from '../../src/tui/finding-list.js';
import { SeverityBars } from '../../src/tui/severity.js';
import { EntryView } from '../../src/tui/transcript.js';
import { settle } from '../support/app-fakes.js';
import { renderForTest, type Rendered } from '../support/ink-harness.js';

const opened: Rendered[] = [];

afterEach(() => {
  for (const ui of opened.splice(0)) ui.unmount();
});

const FINDINGS: ListedFinding[] = [
  { id: 'HK-0002', severity: 'critical', title: 'SQL injection: request data reaches a query', place: 'store.py:31', word: 'proven' },
  { id: 'HK-0001', severity: 'low', title: 'Weak hash used for a security purpose', place: `services/${'accounts/'.repeat(8)}auth.py:12`, word: 'risky line' },
];

const entry = (more: Partial<Extract<TranscriptEntry, { kind: 'scan' }>> = {}): TranscriptEntry => ({
  id: 1,
  kind: 'scan',
  title: 'Scan of shop-api',
  measured: '214 files · 1.8 s',
  before: ['3 findings to read first: 2 critical, 1 low.', 'All 214 files of code were read.'],
  severities: [
    { severity: 'critical', count: 2 },
    { severity: 'low', count: 1 },
  ],
  findings: FINDINGS,
  more: 1,
  remarks: ['Something that a person should know about this scan before they rely on it.'],
  after: ['HunterKai has not judged them, and some can be false alarms.', 'Scan s-1 took 1.8 seconds.'],
  ...more,
});

async function shown(of: TranscriptEntry, columns: number): Promise<string[]> {
  const ui = renderForTest(<EntryView entry={of} columns={columns} />, columns, 40);
  opened.push(ui);
  await settle();
  return ui.frame().split('\n').map((line) => line.trimEnd());
}

describe('what a finished scan leaves in the transcript', () => {
  it('begins with whose code it was, how much was read and how long it took', async () => {
    const lines = await shown(entry(), 80);
    assert.deepEqual(lines.slice(0, 9), [
      '',
      `  /// Scan of shop-api${' '.repeat(80 - 4 - 20 - 17)}214 files · 1.8 s`,
      '  3 findings to read first: 2 critical, 1 low.',
      '  All 214 files of code were read.',
      '',
      `    CRITICAL  ${'█'.repeat(14)}  2`,
      `    LOW       ${'█'.repeat(7)}  1`,
      '',
      '     CRITICAL   SQL injection: request data reaches a query',
    ]);
    const words = lines.join(' ').replace(/\s+/g, ' ');
    for (const part of ['store.py:31 · proven · HK-0002', ' LOW Weak hash used for a security purpose', 'risky line · HK-0001 and 1 more: /findings lists them all.', 'Note: Something that a person should know', 'Scan s-1 took 1.8 seconds.']) {
      assert.ok(words.includes(part), `${part}\n${lines.join('\n')}`);
    }
  });

  it('keeps every word at every width', async () => {
    const title = `Scan of ${'a-long-name-of-a-folder-'.repeat(4)}end`;
    for (const columns of [40, 60, 80, 120, 200]) {
      const lines = await shown(entry({ title }), columns);
      for (const line of lines) assert.ok([...line].length <= columns, line);
      const packed = lines.join('').replace(/\s/g, '');
      for (const part of [title, ...FINDINGS.flatMap((f) => [f.title, f.place, f.word, f.id]), 'before they rely on it.']) assert.ok(packed.includes(part.replace(/\s/g, '')), `${part} at ${columns}`);
    }
  });

  it('has no bars and no list where there is nothing to read first', async () => {
    const lines = await shown(entry({ severities: [], findings: [], more: 0, before: ['No findings. That does not mean the code is secure.'], remarks: [], after: [] }), 80);
    assert.deepEqual(lines.slice(0, 3), ['', `  /// Scan of shop-api${' '.repeat(39)}214 files · 1.8 s`, '  No findings. That does not mean the code is secure.']);
    assert.doesNotMatch(lines.join('\n'), /█|CRITICAL/);
  });

  it('says the numbers of the bars to a screen reader, and draws nothing for it', async () => {
    const ui = renderForTest(<SeverityBars counts={[{ severity: 'critical', count: 2 }]} width={76} />, 80, 24, { readAloud: true });
    opened.push(ui);
    await settle();
    assert.equal(ui.frame().trim().replace(/\s+/g, ' '), 'CRITICAL 2');
  });
});
