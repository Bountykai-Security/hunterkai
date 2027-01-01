import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { MAX_LISTED_PER_ROUTE, pageCount, pointerList, policyLine, routePage, routeTitle } from '../../src/tui/routes-view.js';
import { isDisplaySafe } from '../../src/tui/sanitize.js';
import type { InventoryResult, PolicySummary } from '../../src/types.js';
import { fakePointer, fakeRoute } from '../support/app-fakes.js';

function inventory(change: Partial<InventoryResult> = {}): InventoryResult {
  return {
    scan_id: 's-0123456789abcdef',
    total: 2,
    offset: 0,
    routes: [fakeRoute(1), fakeRoute(2)],
    routes_omitted: 0,
    test_code_registrations: 0,
    pointers: [fakePointer(2, 1)],
    pointers_total: 1,
    unresolved_total: 0,
    frameworks: ['python/flask'],
    policy: { state: 'none', rules: 0, violations: 0 },
    text: '',
    truncated: false,
    ...change,
  };
}

describe('route inventory view', () => {
  it('titles routes by method and path, actions and paths that are not constants', () => {
    assert.equal(routeTitle(fakeRoute(1)), 'GET     /notes/1');
    assert.match(routeTitle(fakeRoute(1, { action: true, path: null, method: 'POST' })), /^POST {4}\(action: called with POST/);
    assert.match(routeTitle(fakeRoute(1, { path: null })), /\(path not a constant\)$/);
  });

  it('shows each pointer under its own route only', () => {
    const view = routePage(inventory(), 1);
    const lines = view.text.split('\n');
    const pointer = lines.findIndex((l) => l.includes('Assist pointer 1:'));
    const second = lines.findIndex((l) => l.startsWith('GET     /notes/2'));
    assert.ok(second >= 0 && pointer > second, 'the pointer about route 2 follows route 2');
    assert.equal(view.pages, 1);
    assert.match(view.text, /1 Assist pointer in all/);
  });

  it('counts pages and says what was left out', () => {
    assert.equal(pageCount(0), 1);
    assert.equal(pageCount(20), 1);
    assert.equal(pageCount(21), 2);
    const view = routePage(
      inventory({ total: 45, offset: 20, unresolved_total: 2, routes_omitted: 3, test_code_registrations: 4, pointers_total: 300 }),
      2,
    );
    assert.match(view.text, /Routes 21-22 of 45 \(page 2 of 3\)/);
    assert.match(view.text, /2 registration\(s\) could not be resolved/);
    assert.match(view.text, /3 route\(s\) were left out at the inventory's bound/);
    assert.match(view.text, /4 registration\(s\) in test, fixture or example code/);
    assert.match(view.text, /Only the first 1 pointers are shown/);
    assert.match(view.text, /Next: \/routes next \(or \/routes 3\)/);
  });

  it('bounds the checks and object reads listed under one route', () => {
    const base = fakeRoute(1);
    const many = fakeRoute(1, {
      checks: Array.from({ length: MAX_LISTED_PER_ROUTE + 3 }, () => base.checks[0]!),
      object_reads: Array.from({ length: MAX_LISTED_PER_ROUTE + 2 }, () => base.object_reads[0]!),
    });
    const text = routePage(inventory({ total: 1, routes: [many], pointers: [], pointers_total: 0 }), 1).text;
    assert.equal(text.match(/flask_login\.login_required/g)?.length, MAX_LISTED_PER_ROUTE);
    assert.match(text, /and 3 more checks/);
    assert.match(text, /and 2 more object reads/);
  });

  it('says that no check was recognised, not that there is none', () => {
    const text = routePage(inventory({ total: 1, routes: [fakeRoute(1, { checks: [] })], pointers: [], pointers_total: 0 }), 1).text;
    assert.match(text, /checks {3}none recognised/);
    assert.doesNotMatch(text, /none found/);
  });

  it('describes every policy state honestly', () => {
    const states: Array<[PolicySummary, RegExp]> = [
      [{ state: 'none', rules: 0, violations: 0 }, /no route policy/],
      [{ state: 'draft', rules: 2, violations: 0, source: '.hunterkai/policy.yaml' }, /still a draft and counts for nothing/],
      [{ state: 'unaccepted', rules: 2, violations: 0 }, /not accepted and counts for nothing/],
      [{ state: 'changed', rules: 2, violations: 0 }, /changed after it was accepted/],
      [{ state: 'invalid', rules: 0, violations: 0, detail: 'line 3: unknown field' }, /not valid and counts for nothing \(line 3: unknown field\)/],
      [{ state: 'ignored-untrusted', rules: 0, violations: 0 }, /was not read: the scan was untrusted/],
      [{ state: 'accepted', rules: 1, violations: 2, accepted_by: 'r' }, /accepted by r, 1 rule; 2 violations in this scan, held at Plausible/],
    ];
    for (const [policy, expected] of states) assert.match(policyLine(policy), expected);
    // Without a scan, no count of violations is claimed.
    const checked = policyLine({ state: 'accepted', rules: 1, violations: 0 }, false);
    assert.match(checked, /its violations are findings at Plausible/);
    assert.doesNotMatch(checked, /0 violations/);
  });

  it('lists pointers ranked, with their counts and never a percentage', () => {
    const view = pointerList(inventory({ pointers: [fakePointer(1, 1), fakePointer(2, 2)], pointers_total: 2 }));
    assert.match(view.text, / {2}1\. unchecked-object-read {2}model Note {2}2 of 3 sibling\(s\)/);
    assert.match(view.text, / {2}2\. unchecked-object-read/);
    assert.doesNotMatch(view.text, /%/);
    assert.match(pointerList(inventory({ pointers: [], pointers_total: 0 })).text, /No Assist pointer/);
  });

  it('escapes every repository string', () => {
    const hostile = fakeRoute(1, {
      method: 'GET\u001b[2J',
      path: '/x\u001b]8;;http://example.invalid\u0007y\u202e',
      handler: { name: 'h\u0000', location: { path: 'a\u2028b.py', line: 1, col: 1 } },
      object_reads: [{ ...fakeRoute(1).object_reads[0]!, model: 'M\u0085' }],
    });
    const view = routePage(
      inventory({ scan_id: 's-0123456789abcdef', routes: [hostile], frameworks: ['f\u001b[1m'], policy: { state: 'accepted', rules: 1, violations: 0, accepted_by: 'x\u202ey' } }),
      1,
    );
    assert.ok(isDisplaySafe(view.text), view.text);
    assert.ok(!view.text.includes('example.invalid\u0007'));
    assert.match(view.text, /\\u\{2028\}/);
  });
});
