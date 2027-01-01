import assert from 'node:assert/strict';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { AGENT_HOST_MARKERS, agentHostMarker, confirmationPlan, isCiRun } from '../src/commands/dismiss.js';
import {
  BaselineListSchema,
  BaselineResultSchema,
  DismissResultSchema,
  DismissalListSchema,
  RemoveDismissalResultSchema,
  VerifyResultSchema,
} from '../src/engine/review-schema.js';
import { trustLine } from '../src/commands/host.js';
import type { CliIo } from '../src/io.js';
import { packageInfo } from '../src/package-info.js';
import type { Finding } from '../src/types.js';
import { readRecord, runCli, sampleRepo, tempDir, testHome, withoutGit, writeMockEngine } from './support/helpers.js';
import { defaultFindings, type MockOptions } from './support/mock-engine.js';

/** A home with a mock engine that records what it receives. */
function setup(options: MockOptions = {}) {
  const dir = tempDir();
  const record = path.join(dir, 'record.jsonl');
  const engine = writeMockEngine(dir, { ...options, recordFile: record });
  const home = testHome(engine);
  return { home, record };
}

function requests(record: string, method: string) {
  return readRecord(record).filter((e) => e.type === 'request' && e.method === method);
}

/** Scan once so the mock knows a scan of the repository. */
async function scanned(options: MockOptions = {}) {
  const { home, record } = setup(options);
  const repo = sampleRepo();
  const result = await runCli(['scan', repo], { env: home.env });
  assert.equal(result.code, 0, result.stderr);
  return { home, record, repo };
}

/** An environment without `CI`, whatever the machine running the tests sets. */
function withoutCi(env: Record<string, string>): Record<string, string> {
  const copy = { ...env };
  delete copy.CI;
  return copy;
}

function fakeIo(tty: boolean, env: Record<string, string>): CliIo {
  const stream = { isTTY: tty } as unknown as CliIo['stdin'];
  return { stdin: stream, stdout: stream as never, stderr: stream as never, env, cwd: '/', platform: 'linux', arch: 'x64', now: () => new Date() };
}

describe('the confirmation rule of review records', () => {
  it('asks on a terminal, takes --yes only on a CI run without one, and refuses otherwise', () => {
    assert.deepEqual(confirmationPlan(fakeIo(true, {}), false, 'a dismissal'), { kind: 'ask' });
    assert.deepEqual(confirmationPlan(fakeIo(true, { CI: 'true' }), true, 'a dismissal'), { kind: 'ask' });
    assert.deepEqual(confirmationPlan(fakeIo(false, { CI: 'true' }), true, 'a dismissal'), { kind: 'ci-yes' });
    assert.equal(confirmationPlan(fakeIo(false, { CI: 'true' }), false, 'a dismissal').kind, 'refuse');
    assert.equal(confirmationPlan(fakeIo(false, {}), true, 'a dismissal').kind, 'refuse');
    for (const value of ['', '0', 'false', 'FALSE', ' ']) {
      assert.equal(isCiRun({ CI: value }), false, JSON.stringify(value));
      assert.equal(confirmationPlan(fakeIo(false, { CI: value }), true, 'a dismissal').kind, 'refuse');
    }
    for (const value of ['true', '1', 'yes', 'github']) assert.equal(isCiRun({ CI: value }), true, value);
  });

  it('refuses a command an agent host runs, on a terminal or not and with --yes or not', () => {
    for (const marker of AGENT_HOST_MARKERS) {
      for (const [tty, env] of [
        [true, { [marker]: '1' }],
        [false, { [marker]: '1', CI: 'true' }],
        [false, { [marker]: 'seatbelt' }],
      ] as const) {
        for (const yes of [false, true]) {
          const plan = confirmationPlan(fakeIo(tty, env), yes, 'a dismissal');
          assert.equal(plan.kind, 'refuse', `${marker} tty=${tty} yes=${yes}`);
          assert.match(plan.kind === 'refuse' ? plan.reason : '', new RegExp(`${marker} is set: an agent host runs this command`));
        }
      }
      assert.equal(agentHostMarker({ [marker]: '' }), undefined, 'an empty value marks nothing');
      assert.equal(agentHostMarker({ [marker]: '  ' }), undefined);
    }
    assert.equal(agentHostMarker({ CI: 'true', TERM: 'xterm' }), undefined);
  });
});

describe('the human step over MCP and in the chat', () => {
  it('gives agent hosts and models no tool that writes a review record', async () => {
    const { TOOL_DEFINITIONS } = await import('../src/chat/tools.js');
    const chatTools = TOOL_DEFINITIONS.map((t) => t.name);
    const source = readFileSync(path.join(packageInfo().root, 'src', 'mcp', 'server.ts'), 'utf8');
    const mcpTools = [...source.matchAll(/registerTool\(\s*'([a-z_]+)'/g)].map((m) => m[1]);
    assert.ok(mcpTools.length >= 10, `the MCP tool list was read: ${mcpTools.join(', ')}`);
    assert.ok(chatTools.length >= 5, `the chat tool list was read: ${chatTools.join(', ')}`);
    for (const name of [...mcpTools, ...chatTools]) {
      assert.doesNotMatch(String(name), /dismiss|baseline|ignore|accept|suppress|disposition/, `${name} is not a review tool`);
    }
    // Neither calls the engine's review-record writers.
    for (const method of ['dismiss(', 'removeDismissal(', 'writeBaseline(']) {
      assert.ok(!source.includes(`.${method}`), `the MCP server never calls ${method}`);
    }
  });
});

describe('hunterkai dismiss', () => {
  it('shows the finding, asks on a terminal, and lets the engine write the record on yes', async () => {
    const { home, record, repo } = await scanned();
    const result = await runCli(
      ['dismiss', 'HK-0002', '--reason', 'names are checked against an allowlist', '--path', repo, '--by', 'reviewer'],
      { env: withoutCi(home.env), tty: true, stdin: 'y\n' },
    );
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stderr, /Dismiss this finding of scan s-mock-1\?/);
    assert.match(result.stderr, /HK-0002 {2}candidate, not yet judged {2}SQL injection/);
    assert.match(result.stderr, /Dismiss\? \[y\/N\]/);
    assert.match(result.stdout, /dismissed HK-0002 \(hk1-000000000000000000000002\): wrote \.hunterkai\/dismissals\/hk1-000000000000000000000002\.json/);
    const [sent] = requests(record, 'dismiss');
    assert.deepEqual(sent?.params, {
      root: repo,
      id: 'hk1-000000000000000000000002',
      scan_id: 's-mock-1',
      reason: 'names are checked against an allowlist',
      author: 'reviewer',
      confirmation: 'terminal',
    });
  });

  it('changes nothing when the person says no, even with --yes on a terminal', async () => {
    const { home, record, repo } = await scanned();
    for (const extra of [[], ['--yes']]) {
      const result = await runCli(['dismiss', 'HK-0002', '--reason', 'r', '--path', repo, ...extra], {
        env: { ...home.env, CI: 'true' },
        tty: true,
        stdin: 'n\n',
      });
      assert.equal(result.code, 0, result.stderr);
      assert.match(result.stdout, /not dismissed; nothing was changed/);
      if (extra.length > 0) assert.match(result.stderr, /--yes does not skip the question on a terminal/);
    }
    assert.equal(requests(record, 'dismiss').length, 0);
  });

  it('refuses without a terminal unless --yes is given on a CI run', async () => {
    const { home, record, repo } = await scanned();
    const base = ['dismiss', 'HK-0002', '--reason', 'r', '--path', repo];
    const refused = await runCli(base, { env: withoutCi(home.env) });
    assert.equal(refused.code, 2);
    assert.match(refused.stderr, /a person's decision/);
    const yesOutsideCi = await runCli([...base, '--yes'], { env: withoutCi(home.env) });
    assert.equal(yesOutsideCi.code, 2);
    assert.match(yesOutsideCi.stderr, /only on a CI run/);
    const ciWithoutYes = await runCli(base, { env: { ...home.env, CI: 'true' } });
    assert.equal(ciWithoutYes.code, 2);
    assert.equal(requests(record, 'dismiss').length, 0);

    const ci = await runCli([...base, '--yes'], { env: { ...home.env, CI: 'true' } });
    assert.equal(ci.code, 0, ci.stderr);
    assert.match(ci.stderr, /confirmed with --yes on a CI run/);
    assert.equal(requests(record, 'dismiss')[0]?.params?.confirmation, 'ci-yes');
  });

  it('refuses in a command an agent host runs, even with --yes on a CI run', async () => {
    const { home, record, repo } = await scanned();
    const base = ['dismiss', 'HK-0002', '--reason', 'r', '--path', repo];
    const onTerminal = await runCli(base, { env: { ...home.env, CLAUDECODE: '1' }, tty: true, stdin: 'y\n' });
    assert.equal(onTerminal.code, 2);
    assert.match(onTerminal.stderr, /CLAUDECODE is set: an agent host runs this command/);
    const inCi = await runCli([...base, '--yes'], { env: { ...home.env, CI: 'true', CODEX_SANDBOX_NETWORK_DISABLED: '1' } });
    assert.equal(inCi.code, 2);
    assert.match(inCi.stderr, /CODEX_SANDBOX_NETWORK_DISABLED is set/);
    const baseline = await runCli(['baseline', repo, '--scan', 's-mock-1', '--yes'], {
      env: { ...home.env, CI: '1', CODEX_SANDBOX: 'seatbelt' },
    });
    assert.equal(baseline.code, 2);
    assert.equal(requests(record, 'dismiss').length, 0);
    assert.equal(requests(record, 'write_baseline').length, 0);
    // Listing and removing change no decision into a dismissal: they stay available.
    const list = await runCli(['dismiss', '--list', '--path', repo], { env: { ...home.env, CLAUDECODE: '1' } });
    assert.equal(list.code, 0, list.stderr);
  });

  it('checks the id, the reason and the options before the engine starts', async () => {
    const { home, record } = setup();
    const repo = sampleRepo();
    for (const argv of [
      ['dismiss', '../../etc/passwd', '--reason', 'r', '--path', repo],
      ['dismiss', 'hk1-../../x', '--reason', 'r', '--path', repo],
      ['dismiss', 'HK-0002', '--path', repo],
      ['dismiss', 'HK-0002', '--reason', '   ', '--path', repo],
      ['dismiss', 'HK-0002', '--reason', 'two\nlines', '--path', repo],
      ['dismiss', 'HK-0002', '--reason', 'x'.repeat(4097), '--path', repo],
      ['dismiss', 'HK-0002', '--reason', 'r', '--by', 'a\u001bb', '--path', repo],
      ['dismiss', 'HK-0002', '--reason', 'r', '--scan', '../x', '--path', repo],
      ['dismiss', 'HK-0002', '--list', '--path', repo],
      ['dismiss', '--list', '--remove', 'HK-0002', '--path', repo],
      ['dismiss', '--remove', 'HK-0002', '--yes', '--path', repo],
      ['dismiss', '--path', repo],
    ]) {
      const result = await runCli(argv, { env: home.env, tty: true, stdin: 'y\n' });
      assert.equal(result.code, 2, `${argv.join(' ')}: ${result.stderr}`);
    }
    assert.equal(readRecord(record).length, 0, 'the engine never started');
  });

  it('lists dismissals with lapsed ones marked and repository text escaped', async () => {
    const { home, repo } = await scanned();
    const result = await runCli(['dismiss', '--list', '--path', repo], { env: home.env });
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, /2 dismissals in .*: 1 active, 1 lapsed/);
    assert.match(result.stdout, /LAPSED {2}hk1-000000000000000000000002 {2}\(the evidence, the scope or the number of findings just like it changed since it was dismissed: the finding is open again\)/);
    assert.match(result.stdout, /1 lapsed: the findings are open again/);
    const trust = trustLine(repo, process.platform);
    assert.ok(result.stdout.includes(`this repository is not trusted, so scans ignore its dismissals until you run:\n${trust}\n`), result.stdout);
    assert.ok(!result.stdout.includes('\u001b'), 'repository text is escaped');
  });

  it('removes a dismissal without asking, and says when there was none', async () => {
    const { home, record, repo } = await scanned();
    const removed = await runCli(['dismiss', '--remove', 'hk1-000000000000000000000001', '--path', repo], { env: withoutCi(home.env) });
    assert.equal(removed.code, 0, removed.stderr);
    assert.match(removed.stdout, /removed \.hunterkai\/dismissals\/hk1-000000000000000000000001\.json/);
    const none = await runCli(['dismiss', '--remove', 'HK-0003', '--path', repo], { env: withoutCi(home.env) });
    assert.equal(none.code, 0, none.stderr);
    assert.match(none.stdout, /no dismissal of hk1-000000000000000000000003 is recorded; nothing was changed/);
    assert.equal(requests(record, 'remove_dismissal').length, 2);
  });
});

describe('hunterkai baseline', () => {
  it('scans, asks, and lets the engine write the baseline', async () => {
    const { home, record } = setup();
    const repo = sampleRepo();
    const result = await runCli(['baseline', repo, '--by', 'ci'], { env: withoutCi(home.env), tty: true, stdin: 'yes\n' });
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stderr, /Accept 4 finding\(s\) of scan s-mock-1 as the baseline/);
    const trust = trustLine(repo, process.platform);
    assert.ok(result.stderr.includes(`This repository is not trusted, so scans ignore the baseline until you run:\n${trust}\n`), result.stderr);
    assert.match(result.stdout, /wrote \.hunterkai\/baseline\.json: 4 entries \(4 added, 0 kept, 0 dropped/);
    assert.match(result.stdout, /0 dismissed and 0 refuted finding\(s\) left out\)/);
    assert.equal(requests(record, 'scan').length, 1);
    assert.deepEqual(requests(record, 'write_baseline')[0]?.params, {
      root: repo,
      scan_id: 's-mock-1',
      author: 'ci',
      confirmation: 'terminal',
    });
  });

  it('follows the confirmation rule and can use an earlier scan', async () => {
    const { home, record, repo } = await scanned();
    const refused = await runCli(['baseline', repo, '--scan', 's-mock-1'], { env: withoutCi(home.env) });
    assert.equal(refused.code, 2);
    assert.equal(requests(record, 'write_baseline').length, 0);
    const ci = await runCli(['baseline', repo, '--scan', 's-mock-1', '--yes'], { env: { ...home.env, CI: '1' } });
    assert.equal(ci.code, 0, ci.stderr);
    assert.equal(requests(record, 'scan').length, 1, 'no second scan with --scan');
    assert.equal(requests(record, 'write_baseline')[0]?.params?.confirmation, 'ci-yes');
  });

  it('shows the entries with lapsed ones marked', async () => {
    const { home, repo } = await scanned();
    const result = await runCli(['baseline', repo, '--show'], { env: home.env });
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, /4 baseline entries in \.hunterkai\/baseline\.json: 3 active, 1 lapsed/);
    assert.match(result.stdout, /LAPSED: the evidence, the scope or the number of findings just like it changed, the finding is open again/);
  });
});

describe('hunterkai verify', () => {
  it('exits 0 when the bundle re-derives with no difference', async () => {
    const { home, record, repo } = await scanned();
    const result = await runCli(['verify', 's-mock-1', '--path', repo], { env: home.env });
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, /re-derived as scan s-mock-2 with no difference/);
    assert.deepEqual(withoutGit(requests(record, 'verify')[0]?.params), { root: repo, scan_id: 's-mock-1', trusted: false });
  });

  it('re-derives trusted only when hunterkai trust covers the checkout, never because the bundle says so', async () => {
    const { home, record, repo } = await scanned();
    const dir = tempDir();
    const file = path.join(dir, 'trusted.bundle.json');
    writeFileSync(file, JSON.stringify({ format: 'hunterkai-verify-bundle', version: 1, scan_id: 's-mock-1', config: { trusted: true } }));
    const before = await runCli(['verify', file, '--path', repo], { env: home.env });
    assert.equal(before.code, 0, before.stderr);
    assert.equal((await runCli(['trust', repo], { env: home.env })).code, 0);
    const after = await runCli(['verify', file, '--path', repo], { env: home.env });
    assert.equal(after.code, 0, after.stderr);
    assert.deepEqual(
      requests(record, 'verify').map((r) => r.params?.trusted),
      [false, true],
    );
  });

  it('exits 1 and lists every difference', async () => {
    const differences = [
      { kind: 'changed-finding', subject: 'hk1-000000000000000000000002', detail: 'HK-0002 is re-derived with another tier', expected: 'validated', found: 'candidate' },
      { kind: 'file', subject: 'app/\u001b[2Jviews.py', detail: 'an analysed file changed' },
    ];
    const { home, repo } = await scanned({ verifyDifferences: differences });
    const result = await runCli(['verify', 's-mock-1', '--path', repo], { env: home.env });
    assert.equal(result.code, 1);
    assert.match(result.stdout, /differs in 2 places/);
    assert.match(result.stdout, /changed-finding hk1-000000000000000000000002/);
    assert.ok(!result.stdout.includes('\u001b'), 'engine text is sanitized before it is printed');
    assert.match(result.stderr, /2 difference\(s\)/);
    const json = await runCli(['verify', 's-mock-1', '--path', repo, '--format', 'json'], { env: home.env });
    assert.equal(json.code, 1);
    const parsed = JSON.parse(json.stdout) as { ok: boolean; differences: unknown[] };
    assert.equal(parsed.ok, false);
    assert.equal(parsed.differences.length, 2);
  });

  it('reads a bundle file by absolute path and refuses what is neither a file nor a scan id', async () => {
    const { home, record, repo } = await scanned();
    const dir = tempDir();
    const file = path.join(dir, 'scan.bundle.json');
    writeFileSync(file, JSON.stringify({ format: 'hunterkai-verify-bundle', version: 1, scan_id: 's-mock-1' }));
    const result = await runCli(['verify', 'scan.bundle.json', '--path', repo], { env: home.env, cwd: dir });
    assert.equal(result.code, 0, result.stderr);
    assert.deepEqual(withoutGit(requests(record, 'verify')[0]?.params), { root: repo, bundle: file, trusted: false });
    const bad = await runCli(['verify', '../not a scan id/x', '--path', repo], { env: home.env });
    assert.equal(bad.code, 2);
  });
});

describe('test code in hunterkai scan', () => {
  const testFinding: Finding = {
    ...(defaultFindings()[1] as Finding),
    id: 'HK-0005',
    occurrence_id: 'hk1-000000000000000000000005',
    location: { path: 'tests/test_db.py', span: { start_byte: 0, end_byte: 1, start_line: 3, start_col: 1, end_line: 3, end_col: 2 } },
    scope: 'test',
  };

  it('leaves test findings out of the summary and of --fail-on by default', async () => {
    const { home, record } = setup({ testFindings: [testFinding], findings: [] });
    const repo = sampleRepo();
    const result = await runCli(['scan', repo, '--fail-on', 'candidate'], { env: home.env });
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stderr, /no findings \(this does not mean the code is secure\)/);
    assert.match(result.stderr, /1 more in test, fixture or example code, not listed and not counted by --fail-on/);
    const report = requests(record, 'report')[0]?.params;
    assert.equal(report?.include_tests, undefined);
    const failOn = requests(record, 'findings').at(-1)?.params;
    assert.equal(failOn?.include_tests, undefined);
  });

  it('lists them and lets them fail the run with --include-tests', async () => {
    const { home, record } = setup({ testFindings: [testFinding], findings: [] });
    const result = await runCli(['scan', sampleRepo(), '--fail-on', 'candidate', '--include-tests'], { env: home.env });
    assert.equal(result.code, 1, result.stderr);
    assert.match(result.stderr, /1 candidate, not yet judged/);
    assert.equal(requests(record, 'report')[0]?.params?.include_tests, true);
    assert.equal(requests(record, 'findings').at(-1)?.params?.include_tests, true);
  });

  it('says when dismissals or baseline entries lapsed, and writes a verify bundle on request', async () => {
    const { home, record } = setup({ review: { dismissed: 1, baselined: 2, lapsed: 1 } });
    const dir = tempDir();
    const result = await runCli(['scan', sampleRepo(), '--bundle', 'out.bundle.json'], { env: home.env, cwd: dir });
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stderr, /1 dismissed and 2 baselined finding\(s\) are not open/);
    assert.match(result.stderr, /1 dismissal\(s\) or baseline entry LAPSED: the evidence, the scope or the number of findings just like them changed/);
    const bundle = path.join(dir, 'out.bundle.json');
    assert.equal(requests(record, 'bundle')[0]?.params?.output, bundle);
    assert.ok(existsSync(bundle));
    assert.match(readFileSync(bundle, 'utf8'), /hunterkai-verify-bundle/);
  });
});

describe('docs/rpc.md review-record and verify examples', () => {
  it('match the runtime schemas', () => {
    const doc = readFileSync(path.join(packageInfo().root, '..', '..', 'docs', 'rpc.md'), 'utf8');
    const examples = [...doc.matchAll(/```json\n([\s\S]*?)```/g)].map((m) => JSON.parse(m[1] ?? '') as Record<string, unknown>);
    const seen = new Set<string>();
    for (const example of examples) {
      const has = (...keys: string[]): boolean => keys.every((k) => k in example);
      if (has('occurrence_id', 'replaced', 'journal')) {
        DismissResultSchema.parse(example);
        seen.add('dismiss');
      } else if (has('occurrence_id', 'removed')) {
        RemoveDismissalResultSchema.parse(example);
        seen.add('remove_dismissal');
      } else if (has('dismissals', 'counts')) {
        DismissalListSchema.parse(example);
        seen.add('list_dismissals');
      } else if (has('entries', 'added', 'kept')) {
        BaselineResultSchema.parse(example);
        seen.add('write_baseline');
      } else if (has('entries', 'file', 'counts')) {
        BaselineListSchema.parse(example);
        seen.add('read_baseline');
      } else if (has('differences', 'rescan_id')) {
        VerifyResultSchema.parse(example);
        seen.add('verify');
      }
    }
    assert.deepEqual([...seen].sort(), ['dismiss', 'list_dismissals', 'read_baseline', 'remove_dismissal', 'verify', 'write_baseline']);
  });
});
