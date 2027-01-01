import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

import { UsageError } from '../../src/errors.js';
import { App } from '../../src/tui/app.js';
import { AppController } from '../../src/tui/app-controller.js';
import { ROUTES_PAGE_SIZE } from '../../src/tui/routes-view.js';
import { isDisplaySafe } from '../../src/tui/sanitize.js';
import { FakeServices, NO_MODEL_FEATURES, allOutput, fakePointer, fakePolicyCheck, fakeRoute, settle, waitUntil } from '../support/app-fakes.js';
import { renderForTest, type Rendered } from '../support/ink-harness.js';

const opened: Rendered[] = [];

afterEach(() => {
  for (const ui of opened.splice(0)) ui.unmount();
});

async function startApp(services = new FakeServices()) {
  const controller = new AppController(services, { version: '0.1.0', features: NO_MODEL_FEATURES, exitWindowMs: 300 });
  const ui = renderForTest(<App controller={controller} services={services} />, 240, 60);
  opened.push(ui);
  await controller.start();
  await settle();
  const until = (text: string | RegExp) =>
    waitUntil(
      () => (typeof text === 'string' ? ui.frame().includes(text) : text.test(ui.frame())),
      () => ui.frame(),
    );
  return { ui, controller, services, until };
}

async function scanned(services = new FakeServices()) {
  const app = await startApp(services);
  await app.ui.submit('/scan');
  await app.until('Scan s-fake-1');
  return app;
}

describe('/routes', () => {
  it('needs a scan, then lists each route with its handler, checks, object reads and pointers', async () => {
    const { ui, services, until } = await startApp();
    await ui.submit('/routes');
    await until('There are no results yet');
    await ui.submit('/scan');
    await until('Scan s-fake-1');
    await ui.submit('/routes');
    await until('Routes of scan s-fake-1');
    const frame = ui.frame();
    assert.match(frame, /Routes 1-2 of 2 \(page 1 of 1\); python\/flask\./);
    assert.match(frame, /GET {5}\/notes\/1/);
    assert.match(frame, /handler {2}app\.views\.note_1 {2}\(app\/views\.py:12\)/);
    assert.match(frame, /checks {3}authentication: decorator flask_login\.login_required/);
    assert.match(frame, /reads {4}Note by a request key, ownership not checked/);
    assert.match(frame, /Assist pointer 1: 2 of 3 sibling routes check ownership/);
    assert.match(frame, /Policy: no route policy/);
    assert.match(frame, /Assist pointers are review pointers: neither is a finding/);
    assert.doesNotMatch(frame, /%/, 'no percentage is printed');
    assert.ok(services.calls.includes(`routes s-fake-1 0 ${ROUTES_PAGE_SIZE}`));
  });

  it('pages through a long inventory with a page number, next and prev', async () => {
    const services = new FakeServices();
    services.routeList = Array.from({ length: ROUTES_PAGE_SIZE * 2 + 3 }, (_, i) => fakeRoute(i + 1));
    const { ui, until } = await scanned(services);
    await ui.submit('/routes');
    await until(`Routes 1-${ROUTES_PAGE_SIZE} of ${ROUTES_PAGE_SIZE * 2 + 3} (page 1 of 3)`);
    assert.match(ui.frame(), /Next: \/routes next \(or \/routes 2\)/);
    await ui.submit('/routes next');
    await until(`Routes ${ROUTES_PAGE_SIZE + 1}-${ROUTES_PAGE_SIZE * 2} of`);
    await ui.submit('/routes 3');
    await until(`(page 3 of 3)`);
    assert.ok(services.calls.includes(`routes s-fake-1 ${ROUTES_PAGE_SIZE * 2} ${ROUTES_PAGE_SIZE}`));
    await ui.submit('/routes next');
    await until('The route inventory has 3 pages: /routes 3 shows the last.');
    await ui.submit('/routes prev');
    await until(`Routes ${ROUTES_PAGE_SIZE + 1}-${ROUTES_PAGE_SIZE * 2} of`);
    await ui.submit('/routes sideways');
    await until('Use /routes (the first page)');
  });

  it('lists the ranked Assist pointers as review pointers', async () => {
    const services = new FakeServices();
    services.routePointers = [fakePointer(1, 1), fakePointer(2, 2)];
    const { ui, until } = await scanned(services);
    await ui.submit('/routes pointers');
    await until('Assist pointers of scan s-fake-1');
    const frame = ui.frame();
    assert.match(frame, /2 Assist pointers, ranked by how far the route deviates/);
    assert.match(frame, / {2}1\. unchecked-object-read {2}model Note {2}2 of 3 sibling\(s\)/);
    assert.match(frame, /never a finding/);
  });

  it('says plainly when a scan found no route', async () => {
    const services = new FakeServices();
    services.routeList = [];
    services.routePointers = [];
    const { ui, until } = await scanned(services);
    await ui.submit('/routes');
    await until('The scan found no route');
    assert.match(ui.frame(), /this does not mean the project has no endpoint/);
  });

  it('escapes hostile paths, handlers and names', async () => {
    const services = new FakeServices();
    services.routeList = [
      fakeRoute(1, {
        path: '/a\u001b]0;title\u0007/\u202eb',
        handler: { name: 'views.\u001b[2Jhandler\u200b', location: { path: 'app/\u001b[31mv.py', line: 3, col: 1 } },
        checks: [{ kind: 'unclassified', via: 'middleware', basis: 'none', name: 'mw\u0007', rule: null, location: null }],
      }),
    ];
    services.policyCheck = fakePolicyCheck('accepted', { accepted_by: 'eve\u001b[2J\u202e', violations: 1 });
    const { ui, until } = await scanned(services);
    await ui.submit('/routes');
    await until('Routes of scan s-fake-1');
    const output = allOutput(ui.frames).replace(/\u001b\[[0-9;]*m/g, '');
    assert.ok(isDisplaySafe(output), 'no raw control, bidi or escape characters reach the terminal');
    assert.ok(!output.includes('title\u0007'));
    assert.match(output, /\\u\{202e\}/);
    assert.match(output, /1 violation in this scan, held at Plausible \(route checks are read from the code's shape and can be wrong\)/);
    assert.match(output, /unclassified: middleware mw\\u\{7\}, purpose not known/);
  });
});

describe('/policy', () => {
  it('shows the policy as a scan finds it, and where it is', async () => {
    const services = new FakeServices();
    const { ui, until } = await startApp(services);
    await ui.submit('/policy');
    await until('Route policy');
    assert.match(ui.frame(), /Policy file: \.hunterkai\/policy\.yaml/);
    assert.match(ui.frame(), /In force: no\. no route policy/);
    assert.match(ui.frame(), /Write a draft from the last scan with \/policy draft/);
    services.policyCheck = fakePolicyCheck('accepted', { accepted_by: 'reviewer' });
    await ui.submit('/policy status outside');
    await until('In force: yes.');
    assert.ok(services.calls.includes('policyStatus /work/project outside'));
    await ui.submit('/policy sideways');
    await until('Use /policy (its status)');
  });

  it('writes a draft from the last scan only after a yes, and never over a policy unless asked', async () => {
    const services = new FakeServices();
    const { ui, until } = await startApp(services);
    await ui.submit('/policy draft');
    await until('There are no results yet');
    await ui.submit('/scan');
    await until('Scan s-fake-1');
    await ui.submit('/policy draft');
    await until('Write a draft route policy?');
    assert.match(ui.frame(), /counts for nothing until you review every rule/);
    await ui.type('n');
    await until('No draft written. Nothing was changed.');
    assert.equal(services.drafts.length, 0);
    await ui.submit('/policy draft');
    await until('Write a draft route policy?');
    await ui.type('y');
    await until('Wrote a draft route policy to .hunterkai/policy.yaml: 2 suggested rules for 2 routes');
    assert.deepEqual(services.drafts, [{ root: '/work/project', scanId: 's-fake-1', outside: false, replace: false }]);
    await ui.submit('/policy draft');
    await until('A route policy already exists at .hunterkai/policy.yaml (draft)');
    assert.equal(services.drafts.length, 1, 'an existing policy is not replaced without asking for it');
    await ui.submit('/policy draft replace');
    await until('Replace the route policy with a new draft?');
    await ui.type('y');
    await waitUntil(() => services.drafts.length === 2, () => ui.frame());
    assert.equal(services.drafts[1]?.replace, true);
  });

  it('accepts a reviewed policy only after a yes on this terminal', async () => {
    const services = new FakeServices();
    services.policyCheck = fakePolicyCheck('unaccepted');
    const { ui, until } = await startApp(services);
    await ui.submit('/policy accept');
    await until('Accept this route policy?');
    const frame = ui.frame();
    assert.match(frame, /Route policy to review/);
    assert.match(frame, /route rule 1: path \/health require public/);
    assert.match(frame, /accepted by tester, now, and the hash of its bytes/);
    assert.match(frame, /held at Plausible \(route checks are read from the code's shape and can be wrong\)/);
    await ui.type('n');
    await until('Not accepted. Nothing was written.');
    assert.equal(services.acceptances.length, 0);
    await ui.submit('/policy accept');
    await until('Accept this route policy?');
    await ui.type('y');
    await until('Accepted .hunterkai/policy.yaml as tester');
    assert.deepEqual(services.acceptances, [{ root: '/work/project', hash: `blake3-${'ab'.repeat(32)}`, outside: false }]);
    await ui.submit('/policy accept');
    await until('Already accepted and unchanged');
  });

  it('says when the policy changed while it was being reviewed', async () => {
    const services = new FakeServices();
    services.policyCheck = fakePolicyCheck('changed');
    services.stateAfterAcceptance = 'changed';
    const { ui, until } = await startApp(services);
    await ui.submit('/policy accept');
    await until('it changed after it was last accepted');
    await ui.type('y');
    await until('The policy changed while it was being reviewed');
  });

  it('refuses a draft, an invalid, an unread or a missing policy without asking', async () => {
    const services = new FakeServices();
    const { ui, until } = await startApp(services);
    const cases: Array<[Parameters<typeof fakePolicyCheck>[0], string]> = [
      ['none', 'There is no route policy at .hunterkai/policy.yaml'],
      ['draft', 'The policy is still a draft'],
      ['invalid', 'The policy is not valid, so it cannot be accepted'],
      ['ignored-untrusted', 'because the repository is not trusted'],
    ];
    for (const [state, message] of cases) {
      services.policyCheck = fakePolicyCheck(state);
      await ui.submit('/policy accept');
      await until(message);
    }
    assert.equal(services.acceptances.length, 0);
    assert.doesNotMatch(ui.frame(), /Accept this route policy\?/);
  });

  it('refuses the acceptance when the app runs under an agent host, before showing anything', async () => {
    const services = new FakeServices();
    services.policyCheck = fakePolicyCheck('unaccepted');
    services.acceptorError = new UsageError(
      "accepting a route policy is a person's decision, and CLAUDECODE is set: an agent host runs this app.",
    );
    const { ui, until } = await startApp(services);
    await ui.submit('/policy accept');
    await until('Not accepted: accepting a route policy is a person');
    assert.match(ui.frame(), /CLAUDECODE is set/);
    assert.ok(!services.calls.some((c) => c.startsWith('policyStatus')), 'nothing is read or shown');
    assert.equal(services.acceptances.length, 0);
  });
});

describe('/scan --diff', () => {
  it('runs a diff scan, says what it selected and loads the selected findings', async () => {
    const services = new FakeServices();
    const { ui, until } = await startApp(services);
    await ui.submit('/scan --diff origin/main');
    await until('Scan s-fake-1');
    assert.ok(services.calls.includes('scan . audit=false diff=origin/main'));
    assert.match(ui.frame().replace(/\s+/g, ' '), /Only the findings of a change are listed \(diff against origin\/main \(merge base aaaaaaaaaaaa\): 2 changed files; 1 finding\(s\) selected, 1 new/);
    assert.ok(services.calls.includes('findings s-fake-1 selected'));
    await ui.submit('/audit sub --diff=main');
    await waitUntil(() => services.calls.includes('scan sub audit=true diff=main'), () => ui.frame());
  });

  it('takes a folder with spaces in its path, however it is written', async () => {
    const services = new FakeServices();
    const { ui } = await startApp(services);
    for (const [typed, asked] of [
      ['/scan my shop', 'scan my shop audit=false'],
      ['/scan "my shop"', 'scan my shop audit=false'],
      ["/scan '../my  shop' --diff main", 'scan ../my  shop audit=false diff=main'],
      ['/audit --diff=main my\\ shop', 'scan my shop audit=true diff=main'],
      ['/scan "../tea-shop"', 'scan ../tea-shop audit=false'],
      ['/scan app - copy', 'scan app - copy audit=false'],
      ['/scan "-old shop"', 'scan -old shop audit=false'],
      ['/scan ~/tidy', 'scan ~/tidy audit=false'],
    ] as const) {
      const before = services.calls.length;
      await ui.submit(typed);
      await waitUntil(
        () => services.calls.slice(before).includes(asked),
        () => `${typed}\n${services.calls.slice(before).join('\n')}\n${ui.frame()}`,
      );
    }
  });

  it('refuses a base Git would read as an option, and other malformed arguments, without scanning', async () => {
    const services = new FakeServices();
    const { ui, until } = await startApp(services);
    await ui.submit('/scan --diff --upload-pack=x');
    await until("--diff: the base revision cannot start with '-'");
    await ui.submit('/scan --diff');
    await until('Give a Git base revision after --diff');
    await ui.submit('/scan --verbose');
    await until('Unknown option --verbose');
    for (const two of ['/scan "one" "two"', '/scan "one" two', '/scan one --diff main two']) {
      await ui.submit('/clear');
      await ui.submit(two);
      await until('Give at most one path');
    }
    assert.ok(!services.calls.some((c) => c.startsWith('scan ')), 'nothing was scanned');
  });
});
