import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { compareScans, matchFindings } from '../../src/chat/fix/rescan.js';
import type { KnownFindings } from '../../src/chat/tools.js';
import type { Finding } from '../../src/types.js';
import { flowFinding } from './support/chat-fakes.js';

const FIRST = 'hk1-000000000000000000000b01';
const SECOND = 'hk1-000000000000000000000b02';

/** A finding in server.js: its id, line and cone signature, and the statement it reports. */
function finding(occurrence: string, line: number, cone: string, snippet = 'exec(req.query.command)'): Omit<Finding, 'id'> {
  const place = { path: 'server.js', line };
  const f = flowFinding({ occurrence, source: place, sink: place });
  return { ...f, cone_signature: `cone1-${cone}`, location: { ...f.location, snippet } };
}

function scan(scanId: string, findings: Array<Omit<Finding, 'id'>>): KnownFindings {
  return { scanId, findings: findings.map((f, i) => ({ ...f, id: `HK-000${i + 1}` })), complete: true };
}

function compare(before: Array<Omit<Finding, 'id'>>, after: Array<Omit<Finding, 'id'>>, fixed = FIRST) {
  return compareScans({
    baseline: scan('s-before', before),
    after: scan('s-after', after),
    findingId: 'HK-0001',
    occurrenceId: fixed,
    stillPresent: after.some((f) => f.occurrence_id === fixed),
  });
}

describe('comparing the scans before and after a fix', () => {
  const two = [finding(FIRST, 6, 'two'), finding(SECOND, 10, 'two')];

  it('names no finding as fixed or kept when one of several alike findings is gone', () => {
    // Whichever of the two is gone, the other one has the first id, with another signature.
    for (const fixed of [FIRST, SECOND]) {
      const result = compare(two, [finding(FIRST, 10, 'one')], fixed);
      assert.match(result.summary, /The re-scan reports fewer, and their ids do not say which one is gone: check that the one you fixed is not HK-0001 at server\.js:10\./);
      assert.doesNotMatch(result.summary, /still reports|no longer reports/);
      assert.equal(result.stillPresent, true, 'the finding is not shown as fixed');
      assert.equal(result.unclear, true);
    }
  });

  it('says that a finding is gone when no other took its id', () => {
    assert.match(compare(two, []).summary, /no longer reports HK-0001/);
    // Another route with the same statement has an id of its own, and keeps its signature.
    const routes = [finding(FIRST, 6, 'a'), finding(SECOND, 10, 'b')];
    const result = compare(routes, [finding(SECOND, 9, 'b')]);
    assert.match(result.summary, /no longer reports HK-0001/);
    assert.equal(result.stillPresent, false);
  });

  it('says that a finding is still there when only its evidence changed', () => {
    const routes = [finding(FIRST, 6, 'a'), finding(SECOND, 10, 'b')];
    assert.match(compare(routes, [finding(FIRST, 6, 'c'), finding(SECOND, 10, 'b')]).summary, /still reports HK-0001/);
    assert.match(compare([finding(FIRST, 6, 'a')], [finding(FIRST, 6, 'c')]).summary, /still reports HK-0001/);
  });
});

describe('matching all findings of two scans', () => {
  const id = (n: number): string => `hk1-${n.toString(16).padStart(24, '0')}`;

  it('says for each earlier finding what became of it, and which findings are new', () => {
    const before = [finding(id(1), 1, 'a', 'one()'), finding(id(2), 2, 'b', 'two()'), finding(id(3), 3, 'c', 'pair()'), finding(id(4), 4, 'c', 'pair()')];
    const after = [finding(id(2), 9, 'b', 'two()'), finding(id(3), 3, 'd', 'pair()'), finding(id(5), 5, 'e', 'five()')];
    const matched = matchFindings(scan('s-before', before).findings, scan('s-after', after).findings);
    assert.equal(matched.outcome(id(1)).state, 'gone');
    const kept = matched.outcome(id(2));
    assert.equal(kept.state === 'reported' && kept.now.location.span.start_line, 9, 'the finding is the later one');
    for (const alike of [id(3), id(4)]) assert.equal(matched.outcome(alike).state, 'unclear', 'one of two alike findings is gone, and the ids do not say which');
    assert.deepEqual(matched.fresh.map((f) => f.occurrence_id), [id(5)]);
  });

  it('matches scans with thousands of findings in one pass', () => {
    const many = Array.from({ length: 5000 }, (_, i) => finding(id(i + 1), i + 1, `${i}`, `call(${i})`));
    const matched = matchFindings(scan('s-before', many).findings, scan('s-after', many.slice(1)).findings);
    assert.equal(many.filter((f) => matched.outcome(f.occurrence_id).state === 'gone').length, 1);
    assert.equal(matched.fresh.length, 0);
  });
});
