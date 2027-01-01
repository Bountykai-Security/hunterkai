import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { adaptChatSession, normalizeChatEvent, type ChatEvent } from '../../src/tui/chat-port.js';
import { settle, summaryOf } from '../support/app-fakes.js';

describe("the chat engine's own event vocabulary", () => {
  it('maps text, tool, cost, note and notice events', () => {
    assert.deepEqual(normalizeChatEvent({ type: 'text-delta', turnId: 't', text: 'hi' }), { type: 'assistant_delta', text: 'hi' });
    assert.deepEqual(normalizeChatEvent({ type: 'assistant-message', turnId: 't', text: 'whole' }), { type: 'assistant_done', text: 'whole' });
    assert.deepEqual(normalizeChatEvent({ type: 'turn-end', turnId: 't', outcome: 'budget' }), { type: 'turn_end', outcome: 'budget' });
    assert.deepEqual(normalizeChatEvent({ type: 'tool-call', turnId: 't', callId: 'c1', name: 'explain', input: '{"id":"HK-0001"}' }), {
      type: 'tool_call',
      id: 'c1',
      name: 'explain',
      summary: '{"id":"HK-0001"}',
    });
    assert.deepEqual(normalizeChatEvent({ type: 'tool-progress', turnId: 't', callId: 'c1', phase: 'parse', done: 3, total: null }), {
      type: 'tool_progress',
      id: 'c1',
      phase: 'parse',
      done: 3,
      total: null,
    });
    assert.deepEqual(
      normalizeChatEvent({ type: 'tool-result', turnId: 't', callId: 'c1', name: 'scan', ok: false, output: 'failed', truncated: false }),
      { type: 'tool_result', id: 'c1', name: 'scan', ok: false, summary: 'failed' },
    );
    assert.deepEqual(normalizeChatEvent({ type: 'cost', cost: { spentMicros: 1_250_000, upperBoundMicros: 0, budgetMicros: 10_000_000 } }), {
      type: 'cost',
      totalUsd: 1.25,
      upperBound: false,
    });
    assert.deepEqual(normalizeChatEvent({ type: 'cost', cost: { spentMicros: 30_000, upperBoundMicros: 10_000 } }), {
      type: 'cost',
      totalUsd: 0.03,
      upperBound: true,
    });
    assert.deepEqual(
      normalizeChatEvent({ type: 'ai-note', turnId: 't', source: 'unverified-reference', title: 'HK-9999', text: 'unknown id' }),
      { type: 'note', text: 'unknown id', title: 'HK-9999', source: 'unverified-reference' },
    );
    assert.deepEqual(normalizeChatEvent({ type: 'ai-note', text: 'x', source: 'made-up' }), { type: 'note', text: 'x' });
    assert.deepEqual(normalizeChatEvent({ type: 'notice', text: 'history not loaded' }), { type: 'notice', text: 'history not loaded' });
    assert.deepEqual(normalizeChatEvent({ type: 'fix-applied', proposalId: 'p', backupId: 'b', files: ['a.py', 'b.py'] }), {
      type: 'notice',
      text: 'The change was written to a.py, b.py.',
    });
    assert.equal(normalizeChatEvent({ type: 'turn-start', turnId: 't', kind: 'chat' }), undefined);
    assert.equal(normalizeChatEvent({ type: 'fix-consent', requestId: 'r', decision: 'allowed' }), undefined);
  });

  it('maps fix proposals, refusals, results and consent requests', () => {
    assert.deepEqual(
      normalizeChatEvent({
        type: 'fix-proposal',
        proposal: { proposalId: 'p1', findingId: 'HK-0002', occurrenceId: 'hk1-x', scanId: 's', diff: '+a', files: [] },
      }),
      { type: 'fix_proposal', proposal: { findingId: 'HK-0002', occurrenceId: 'hk1-x', diff: '+a', proposalId: 'p1' } },
    );
    assert.deepEqual(
      normalizeChatEvent({ type: 'fix-refused', findingId: 'HK-0002', reason: 'the diff does not apply', problems: ['hunk 1 at line 3'] }),
      { type: 'fix_refused', findingId: 'HK-0002', reason: 'the diff does not apply (hunk 1 at line 3)' },
    );
    assert.deepEqual(
      normalizeChatEvent({
        type: 'fix-result',
        result: {
          proposalId: 'p1',
          findingId: 'HK-0002',
          files: ['app/db.py'],
          backupDir: '/state/backups/b1',
          rescan: { state: 'done', scanId: 's2', baselineScanId: 's1', occurrenceGone: true, notFullyAnalysed: ['app/db.py'], newFindings: [], newFindingsTotal: 2, incomplete: true },
        },
      }),
      {
        type: 'fix_result',
        findingId: 'HK-0002',
        outcome: {
          applied: true,
          rescan: 'fixed',
          notFullyAnalysed: ['app/db.py'],
          newFindings: 2,
          incomplete: true,
          files: ['app/db.py'],
          backupDir: '/state/backups/b1',
        },
      },
    );
    assert.deepEqual(
      normalizeChatEvent({ type: 'fix-result', result: { findingId: 'HK-1', rescan: { state: 'failed', message: 'engine stopped' } } }),
      { type: 'fix_result', findingId: 'HK-1', outcome: { applied: true, rescan: 'not-run', detail: 'The re-scan failed: engine stopped' } },
    );
    assert.deepEqual(
      normalizeChatEvent({
        type: 'fix-consent-request',
        request: {
          requestId: 'r1',
          findingId: 'HK-0002',
          provider: 'openai',
          model: 'm',
          endpoint: 'http://localhost:11434',
          local: true,
          system: 'S',
          user: 'U',
          files: [{ path: 'a.py', lines: 4, maskedSecrets: 0 }, 'junk', { lines: 3 }],
          totalLines: 4,
          maskedSecrets: 0,
          excluded: [{ path: 'b.py', reason: 'binary' }],
          bytes: 100,
          worstCaseMicros: 0,
        },
      }),
      {
        type: 'consent_request',
        request: {
          requestId: 'r1',
          findingId: 'HK-0002',
          provider: 'openai',
          model: 'm',
          endpoint: 'http://localhost:11434',
          local: true,
          files: [{ path: 'a.py', lines: 4, maskedSecrets: 0 }],
          totalLines: 4,
          maskedSecrets: 0,
          excluded: [{ path: 'b.py', reason: 'binary' }],
          bytes: 100,
          worstCaseUsd: 0,
          text: 'S\n\nU',
          complete: true,
        },
      },
    );
    assert.equal(normalizeChatEvent({ type: 'fix-consent-request', request: { findingId: 'HK-1' } }), undefined, 'a request needs an id');
  });

  it('bounds hostile numbers and lists', () => {
    assert.equal(normalizeChatEvent({ type: 'cost', cost: { spentMicros: -5 } }), undefined);
    assert.equal(normalizeChatEvent({ type: 'cost', cost: { spentMicros: Number.POSITIVE_INFINITY } }), undefined);
    assert.equal(normalizeChatEvent({ type: 'tool-progress', callId: 'c', done: 'many' }), undefined);
    const many = Array.from({ length: 10_000 }, (_, i) => ({ path: `f${i}.py`, lines: 1, maskedSecrets: 0 }));
    const event = normalizeChatEvent({ type: 'fix-consent-request', request: { requestId: 'r', files: many, totalLines: 1e300 } });
    assert.equal(event?.type, 'consent_request');
    if (event?.type === 'consent_request') {
      assert.equal(event.request.files.length, 200);
      assert.equal(event.request.totalLines, 0, 'an absurd count reads as unknown, not as a huge number');
    }
  });
});

/** A session in the chat engine's shape: listeners, kebab-case events, answers by id. */
function engineShapedSession() {
  const listeners = new Set<(event: unknown) => void>();
  const emit = (event: unknown): void => listeners.forEach((listener) => listener(event));
  const calls: unknown[] = [];
  return {
    calls,
    emit,
    subscribe(listener: (event: unknown) => void) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    async send() {},
    async fix(findingId: string) {
      calls.push(['fix', findingId]);
      return undefined;
    },
    async answerConsent(requestId: string, answer: unknown) {
      calls.push(['consent', requestId, answer]);
    },
    async applyFix(proposalId: string) {
      calls.push(['apply', proposalId]);
      setTimeout(
        () =>
          emit({
            type: 'fix-result',
            result: { proposalId, findingId: 'HK-0002', files: ['a.py'], rescan: { state: 'done', occurrenceGone: false, newFindingsTotal: 0 } },
          }),
        5,
      );
    },
    async rejectFix(proposalId: string) {
      calls.push(['reject', proposalId]);
    },
  };
}

describe('fix flow through the chat engine', () => {
  it('takes the proposal from an event, applies it by proposal id and waits for the re-scan result', async () => {
    const session = engineShapedSession();
    const events: ChatEvent[] = [];
    const port = adaptChatSession(session, (e) => events.push(e));
    const pending = port.fix('HK-0002');
    session.emit({ type: 'fix-proposal', proposal: { proposalId: 'p7', findingId: 'HK-0002', diff: '+safe' } });
    const proposal = await pending;
    assert.equal(proposal.proposalId, 'p7');
    assert.deepEqual(await proposal.apply(), { applied: true, rescan: 'still-present', newFindings: 0, files: ['a.py'] });
    assert.deepEqual(session.calls, [
      ['fix', 'HK-0002'],
      ['apply', 'p7'],
    ]);
    assert.ok(!events.some((e) => e.type === 'fix_proposal' || e.type === 'fix_result'), 'awaited events are not shown twice');
  });

  it('matches a fix asked for by occurrence id, whichever id an event names the finding by', async () => {
    const names = { findingId: 'HK-0002', occurrenceId: 'hk1-x' };
    const session = engineShapedSession();
    const events: ChatEvent[] = [];
    const port = adaptChatSession(session, (e) => events.push(e));
    const proposed = port.fix('hk1-x');
    session.emit({ type: 'fix-proposal', proposal: { proposalId: 'p7', ...names, diff: '+safe' } });
    assert.equal((await proposed).proposalId, 'p7');
    assert.deepEqual(events, [], 'the proposal went to the call, not to the transcript');
    const declined = port.fix('hk1-x');
    session.emit({ type: 'fix-consent-request', request: { requestId: 'r1', ...names } });
    await port.answerConsent('r1', { allow: false, remember: false });
    await assert.rejects(declined, /chose not to send/);
  });

  it('fails the fix with the reason when the change is refused', async () => {
    const session = engineShapedSession();
    const port = adaptChatSession(session, () => undefined);
    const pending = port.fix('HK-0002');
    session.emit({ type: 'fix-refused', findingId: 'HK-0002', reason: 'the diff touches a file outside the evidence', problems: [] });
    await assert.rejects(pending, /outside the evidence/);
  });

  it('fails the fix when the turn ends without a proposal', async () => {
    const session = engineShapedSession();
    const port = adaptChatSession(session, () => undefined);
    const pending = port.fix('HK-0002');
    session.emit({ type: 'turn-end', turnId: 't', outcome: 'budget' });
    await assert.rejects(pending, /did not fit in the remaining budget/);
  });

  it('passes consent answers by request id, and a no ends the fix at once', async () => {
    const session = engineShapedSession();
    const events: ChatEvent[] = [];
    const port = adaptChatSession(session, (e) => events.push(e));
    const pending = port.fix('HK-0002');
    session.emit({ type: 'fix-consent-request', request: { requestId: 'r9', findingId: 'HK-0002' } });
    assert.equal(events.at(-1)?.type, 'consent_request');
    await port.answerConsent('r9', { allow: false, remember: true });
    await assert.rejects(pending, /chose not to send/);
    assert.deepEqual(session.calls.at(-1), ['consent', 'r9', { allow: false, remember: false }], 'a no is never remembered');
  });

  it('says so when the session cannot take a consent answer', async () => {
    const port = adaptChatSession({ subscribe: () => () => undefined, async send() {}, async fix() {} }, () => undefined);
    await assert.rejects(() => port.answerConsent('r1', { allow: true, remember: false }), /cannot take an answer/);
  });

  it('reads events from an events() method', async () => {
    const raw = {
      events() {
        return (async function* () {
          yield { type: 'text-delta', turnId: 't', text: 'from a reader' };
        })();
      },
      async send() {},
      async fix() {},
    };
    const events: ChatEvent[] = [];
    adaptChatSession(raw, (e) => events.push(e));
    await settle(10);
    assert.deepEqual(events, [{ type: 'assistant_delta', text: 'from a reader' }]);
  });

  it('ends a pending fix when the session closes', async () => {
    const session = engineShapedSession();
    const port = adaptChatSession(session, () => undefined);
    const pending = port.fix('HK-0002');
    await port.close();
    await assert.rejects(pending, /closed/);
  });
});

describe('scan progress events', () => {
  it('maps the re-scan progress and the scan a tool finished', () => {
    assert.deepEqual(normalizeChatEvent({ type: 'scan_progress', phase: 'taint', done: 4, total: 9 }), {
      type: 'scan_progress',
      phase: 'taint',
      done: 4,
      total: 9,
    });
    assert.deepEqual(normalizeChatEvent({ type: 'scan-progress', phase: 'parse', done: 1.9, total: null }), {
      type: 'scan_progress',
      phase: 'parse',
      done: 1,
      total: null,
    });
    const summary = summaryOf([]);
    assert.deepEqual(normalizeChatEvent({ type: 'scan_finished', turnId: 't', callId: 'c1', scanId: 's-9', summary }), {
      type: 'scan_finished',
      scanId: 's-9',
      summary,
    });
  });

  it('drops progress and finished-scan events that are malformed', () => {
    assert.equal(normalizeChatEvent({ type: 'scan_progress', phase: 'parse' }), undefined);
    assert.equal(normalizeChatEvent({ type: 'scan_progress', phase: 'parse', done: -1, total: 3 }), undefined);
    assert.equal(normalizeChatEvent({ type: 'scan_progress', phase: 'parse', done: Number.NaN, total: 3 }), undefined);
    assert.equal(normalizeChatEvent({ type: 'tool_progress', callId: 'c1', phase: 'parse', done: 'many' }), undefined);
    assert.equal(normalizeChatEvent({ type: 'scan_finished', scanId: 's-9', summary: { findings: 'many' } }), undefined);
    assert.equal(normalizeChatEvent({ type: 'scan_finished', summary: summaryOf([]) }), undefined);
    assert.equal(normalizeChatEvent({ type: 'scan_finished', scanId: 's-9', summary: null }), undefined);
  });
});
