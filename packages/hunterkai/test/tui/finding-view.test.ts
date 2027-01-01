import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { diffLineColour } from '../../src/tui/diff-view.js';
import { closedCounts, findingDetail, findingSummary, isOpen, tierLabel, tierReason } from '../../src/tui/finding-view.js';
import { isDisplaySafe } from '../../src/tui/sanitize.js';
import { parseUnifiedDiff } from '../../src/tui/unified-diff.js';
import type { BlockingCause, Finding } from '../../src/types.js';
import { EVERY_FEATURE, NO_MODEL_FEATURES } from '../support/app-fakes.js';
import { defaultFindings } from '../support/mock-engine.js';

function finding(id: string, change: Partial<Finding> = {}): Finding {
  const base = defaultFindings()[1] as Finding;
  return { ...base, id, ...change };
}

describe('findings by tier', () => {
  it('labels engine-only flows honestly and never renders Confirmed', () => {
    assert.equal(tierLabel('candidate'), 'candidate, not yet judged');
    assert.equal(tierLabel('confirmed'), 'withheld');
  });

  it('never calls a candidate a model judged "not yet judged"', () => {
    const judged = finding('HK-0005', { tier: 'candidate', blocking_cause: 'judge-unconfirmed' });
    const text = findingDetail(judged, NO_MODEL_FEATURES).map((l) => l.text).join('\n');
    assert.match(text, /tier: candidate, judged, not raised \(a model judged it and it was not raised: a decline, a load-bearing claim that did not verify, or a check on the path that may be a guard\)/);
    assert.doesNotMatch(text, /not yet judged/);
    // A failed call leaves it not judged; a decline is a judgement (`judge-unconfirmed`).
    const failed = finding('HK-0007', { tier: 'candidate', blocking_cause: 'not-judged' });
    const failedText = findingDetail(failed, NO_MODEL_FEATURES).map((l) => l.text).join('\n');
    assert.match(failedText, /tier: candidate, not yet judged \(no model judged it: /);
    assert.doesNotMatch(failedText, /declin/);
  });

  it('says why a finding is only plausible, also for a cause it does not know', () => {
    const reason = (cause: string): string => {
      const f = finding('HK-0008', { tier: 'plausible', blocking_cause: cause as BlockingCause });
      return findingDetail(f, NO_MODEL_FEATURES).map((l) => l.text).join('\n');
    };
    assert.match(
      reason('held-rule'),
      /tier: Plausible \(this rule still raises more false alarms than real findings of this kind on ordinary code\)/,
    );
    for (const cause of ['a-newer-cause', 'constructor']) {
      assert.ok(
        reason(cause).includes(`tier: Plausible (a witness exists but something blocks a stronger tier: ${cause})`),
        reason(cause),
      );
    }
  });

  it('marks a finding that is not open, and counts them by why', () => {
    const list = [
      finding('HK-0001', { title: 'A title', disposition: 'human_dismissed' }),
      finding('HK-0002', { title: 'A title', disposition: 'baselined' }),
      finding('HK-0003', { title: 'A title', disposition: 'refuted_with_engine_certificate' }),
      finding('HK-0004', { title: 'A title' }),
      finding('HK-0005', { title: 'A title', disposition: 'human_dismissed' }),
    ];
    assert.deepEqual(list.map((f) => findingSummary(f).title), ['[dismissed] A title', '[baselined] A title', '[refuted] A title', 'A title', '[dismissed] A title']);
    assert.deepEqual(list.filter(isOpen).map((f) => f.id), ['HK-0004']);
    assert.equal(closedCounts(list), '2 dismissed, 1 baselined, 1 refuted');
    assert.equal(closedCounts([finding('HK-0004')]), '');
  });

  it('gives the first blocking cause as the tier reason', () => {
    const [, , , plausible] = defaultFindings();
    assert.equal(tierReason(plausible as Finding), 'passes through a call HunterKai could not resolve');
    assert.equal(tierReason(finding('HK-0005')), 'an engine-only flow that no model has judged');
  });

  it('shows the whole check a finding waits on', () => {
    const base = finding('HK-0008');
    const place = `app/${'folder/'.repeat(20)}urls.py:52`;
    const note = `written to sink \`py.demo.fetch\`; it is reached only if the check is_known(url) (${place}) lets a harmful value through, which HunterKai could not decide`;
    const waiting = finding('HK-0008', {
      tier: 'plausible',
      blocking_cause: 'undecided-condition',
      witness: (base.witness ?? []).map((step) => (step.kind === 'sink' ? { ...step, note } : step)),
    });
    assert.equal(tierReason(waiting), 'it applies only under a condition HunterKai could not decide');
    const text = findingDetail(waiting, NO_MODEL_FEATURES).map((l) => l.text).join('\n');
    assert.ok(text.includes(note), text);
  });
});

describe('finding detail', () => {
  it('shows the evidence chain, the tier reason, the fix note and precision "unmeasured"', () => {
    const text = findingDetail(finding('HK-0002'), EVERY_FEATURE).map((l) => l.text).join('\n');
    assert.match(text, /tier: candidate, not yet judged \(an engine-only flow that no model has judged\)/);
    assert.match(text, /Evidence chain \(2 steps, source first\)/);
    assert.match(text, /1\. source {2}app\/views\.py:18 {2}\[strict edge\]/);
    assert.match(text, /2\. sink {2}app\/db\.py:31/);
    assert.match(text, /sql-injection: HunterKai's guidance is rules\/fix-notes\/sql-injection\.md in the HunterKai repository/);
    assert.match(text, /\/fix HK-0002 asks your model for a change that follows it/);
    assert.match(text, /precision: unmeasured/);
    assert.doesNotMatch(text, /\d+(\.\d+)?\s?%/, 'no percentage is ever shown');
  });

  it('names the fix note but not /fix in a version of the app without it', () => {
    const text = findingDetail(finding('HK-0002'), NO_MODEL_FEATURES).map((l) => l.text).join('\n');
    assert.match(text, /rules\/fix-notes\/sql-injection\.md/);
    assert.doesNotMatch(text, /\/fix HK/);
    assert.doesNotMatch(text, /your model/);
  });

  it('escapes hostile repository text in paths, symbols and snippets', () => {
    const hostile = finding('HK-0007', {
      title: 'Title \u001b]0;owned\u0007',
      location: {
        path: 'app/\u202egnp.py\u001b[2J',
        span: { start_byte: 0, end_byte: 1, start_line: 3, start_col: 1, end_line: 3, end_col: 2 },
        symbol: 'sym\u200bbol',
        snippet: 'x = 1\u001b[31m # \u2066hidden\u2069',
      },
    });
    const lines = findingDetail(hostile, EVERY_FEATURE);
    for (const line of lines) assert.ok(isDisplaySafe(line.text), JSON.stringify(line.text));
    const summary = findingSummary(hostile);
    for (const part of Object.values(summary)) assert.ok(isDisplaySafe(part));
    assert.match(summary.place, /\\u\{202e\}/);
  });

  it('never shows the snippet of a secret, only its masked form', () => {
    const secret = finding('HK-0008', {
      class: 'hardcoded-secret',
      claim_type: 'misuse',
      tier: 'misuse-present',
      witness: undefined,
      location: {
        path: 'settings.py',
        span: { start_byte: 0, end_byte: 1, start_line: 1, start_col: 1, end_line: 1, end_col: 2 },
        snippet: 'TOKEN = "abcd-real-secret-value"',
      },
      secret: { prefix: 'abcd', length: 24, hash: '0123456789abcdef' },
    });
    const text = findingDetail(secret, EVERY_FEATURE).map((l) => l.text).join('\n');
    assert.ok(!text.includes('real-secret-value'));
    assert.match(text, /masked value: abcd…\(24 chars, #01234567\)/);
  });
});

describe('unified diffs', () => {
  it('types each line and counts additions and removals', () => {
    const diff = parseUnifiedDiff(
      ['--- a/app/db.py', '+++ b/app/db.py', '@@ -1,3 +1,3 @@', ' keep', '--- removed line that looks like a header', '+added', ' tail', '\\ No newline at end of file'].join('\n'),
    );
    assert.deepEqual(
      diff.lines.map((l) => l.kind),
      ['file', 'file', 'hunk', 'context', 'remove', 'add', 'context', 'note'],
    );
    assert.equal(diff.added, 1);
    assert.equal(diff.removed, 1);
    assert.deepEqual(diff.files, ['app/db.py']);
  });

  it('colours additions green, removals red and hunk headers cyan', () => {
    const diff = parseUnifiedDiff('--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\n');
    assert.deepEqual(
      diff.lines.map((line) => diffLineColour(line) ?? 'plain'),
      ['plain', 'plain', 'cyan', 'red', 'green'],
    );
  });

  it('escapes every line and bounds the length', () => {
    const diff = parseUnifiedDiff(`+++ b/x\n@@ -1 +1 @@\n+\u001b[2Jevil\u202e\n${'+x\n'.repeat(50)}`, 10);
    assert.equal(diff.lines.length, 10);
    assert.ok(diff.omitted > 0);
    for (const line of diff.lines) assert.ok(isDisplaySafe(line.text));
  });
});
