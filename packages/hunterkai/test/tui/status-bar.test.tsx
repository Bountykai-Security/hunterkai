import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

import type { ScanStatus, StatusView } from '../../src/tui/app-controller.js';
import { StatusBar, scanStatusText, spendText } from '../../src/tui/status-bar.js';
import { settle } from '../support/app-fakes.js';
import { renderForTest, type Rendered } from '../support/ink-harness.js';

const opened: Rendered[] = [];

afterEach(() => {
  for (const ui of opened.splice(0)) ui.unmount();
});

function status(change: Partial<StatusView> = {}): StatusView {
  return {
    repository: 'project',
    trusted: true,
    mode: 'byok',
    usesOwnModel: true,
    model: 'anthropic/claude-opus-5-5',
    spentUsd: 0.4251,
    spentIsUpperBound: false,
    capUsd: 10,
    scan: { state: 'done', findings: 3, nothingChecked: false },
    ...change,
  };
}

describe('status bar', () => {
  it('shows every part on a wide terminal, in one line', async () => {
    const ui = renderForTest(<StatusBar status={status()} />, 140, 5);
    opened.push(ui);
    await settle();
    assert.equal(ui.frame().trim(), 'HUNTERKAI   project · trusted · mode byok · model anthropic/claude-opus-5-5 · spent $0.43 of $10.00 · 3 findings');
  });

  it('leaves out the model and the spend in a version of the app that calls no model', async () => {
    const ui = renderForTest(<StatusBar status={status({ mode: 'offline', usesOwnModel: false })} />, 140, 5);
    opened.push(ui);
    await settle();
    assert.equal(ui.frame().trim(), 'HUNTERKAI   project · trusted · mode offline · 3 findings');
  });

  it('wraps whole parts on a narrow terminal instead of cutting the scan state off', async () => {
    const ui = renderForTest(<StatusBar status={status()} />, 60, 5);
    opened.push(ui);
    await settle();
    const frame = ui.frame();
    assert.ok(frame.trim().split('\n').length >= 2, frame);
    assert.match(frame, /3 findings/);
    assert.match(frame, /spent \$0\.43 of \$10\.00/);
    assert.doesNotMatch(frame, /…/);
  });

  it('keeps its badge, and every part its place, whatever the scan does', () => {
    const when = '30 November at 15:41';
    const scans: readonly ScanStatus[] = [
      { state: 'looking' },
      { state: 'none' },
      { state: 'running' },
      { state: 'done', findings: 4, nothingChecked: false, when },
      { state: 'done', findings: 12, nothingChecked: false },
      { state: 'done', findings: 0, nothingChecked: true, when },
      { state: 'done', findings: 0, nothingChecked: false, incomplete: true, when },
      { state: 'failed' },
      { state: 'cancelled' },
    ];
    for (const columns of [60, 70, 80, 100, 120]) {
      for (const repository of ['shop', 'project', 'customer-portal', 'a-rather-long-name-of-a-folder']) {
        const before = scans.map((scan) => {
          const ui = renderForTest(<StatusBar status={status({ repository, trusted: false, mode: 'offline', usesOwnModel: false, scan })} />, columns, 5);
          opened.push(ui);
          const frame = ui.frame();
          assert.doesNotMatch(frame, /…/);
          return frame.slice(0, frame.indexOf('mode offline'));
        });
        assert.deepEqual(before, before.map(() => before[0]), `${columns} columns`);
      }
    }
  });

  it('says when an earlier scan was made only where that takes no row of its own', () => {
    const scan: ScanStatus = { state: 'done', findings: 4, nothingChecked: false, when: '30 November at 15:41' };
    for (const [columns, repository, expected] of [
      [60, 'project', ['///   project · untrusted · mode offline · 4 findings']],
      [80, 'project', ['HUNTERKAI   project · untrusted · mode offline · 4 findings']],
      [100, 'project', ['HUNTERKAI   project · untrusted · mode offline · 4 findings (30 November at 15:41)']],
      [60, 'a-rather-long-name-of-a-folder', ['HUNTERKAI   a-rather-long-name-of-a-folder · untrusted ·', 'mode offline · 4 findings (30 November at 15:41)']],
    ] as const) {
      const ui = renderForTest(<StatusBar status={status({ repository, trusted: false, mode: 'offline', usesOwnModel: false, scan })} />, columns, 5);
      opened.push(ui);
      assert.deepEqual(ui.frame().trimEnd().split('\n').map((line) => line.trim()), expected, `${columns} columns`);
    }
  });

  it('marks a spend that includes a booked upper bound, and never shows a percentage', () => {
    assert.equal(spendText(status({ spentIsUpperBound: true })), '≤$0.43 of $10.00');
    assert.doesNotMatch(spendText(status({ spentUsd: 5 })), /%/);
  });

  it('describes each scan state', () => {
    assert.equal(scanStatusText({ state: 'looking' }), 'looking for the last scan');
    assert.equal(scanStatusText({ state: 'none' }), 'no scan yet');
    assert.equal(scanStatusText({ state: 'running' }), 'scanning');
    assert.equal(scanStatusText({ state: 'done', findings: 1, nothingChecked: false }), '1 finding');
    assert.equal(scanStatusText({ state: 'done', findings: 0, nothingChecked: true }), 'nothing checked', 'no findings in code nobody read say nothing');
    assert.equal(scanStatusText({ state: 'done', findings: 0, nothingChecked: false, incomplete: true }), '0 findings, not complete');
    assert.equal(scanStatusText({ state: 'failed' }), 'last scan failed');
    assert.equal(scanStatusText({ state: 'cancelled' }), 'last scan cancelled');
  });
});
