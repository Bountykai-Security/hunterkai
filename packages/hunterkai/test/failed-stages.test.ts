/**
 * A scan in which a stage failed never looks like a clean one: the engine names what failed in the
 * scan summary, and every command that runs a scan says it and ends with status 3, or with 1 when a
 * finding matched `--fail-on` all the same. No baseline and no draft policy is taken from it.
 */

import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { outsidePolicyFile } from '../src/policy.js';
import { daysAfterShippedPrices, readRecord, runCli, sampleRepo, tempDir, testHome, writeMockEngine } from './support/helpers.js';
import type { MockOptions } from './support/mock-engine.js';
import { scriptedAnthropic } from './support/scripted-provider.js';

const FAILURE = 'The search for data flows failed, so only local rules were checked and findings may be missing.';
const NOTICE = 'Request data entering through Koa is not followed, so flows from those requests are not checked.';

/** A home whose engine reports a failed stage in every scan, unless `options` says otherwise. */
function setup(options: MockOptions = {}) {
  const dir = tempDir();
  const record = path.join(dir, 'record.jsonl');
  const engine = writeMockEngine(dir, { failures: [FAILURE], ...options, recordFile: record });
  return { home: testHome(engine), record };
}

function requests(record: string, method: string) {
  return readRecord(record).filter((e) => e.type === 'request' && e.method === method);
}

function count(text: string, part: string): number {
  return text.split(part).length - 1;
}

describe('a scan in which a stage failed', () => {
  it('writes its report, says once what failed and exits with 3', async () => {
    const { home, record } = setup({ findings: [], sourceFiles: 1, notices: [NOTICE] });
    const repo = sampleRepo();
    const cwd = tempDir();
    const cases: string[][] = [
      [],
      ['--format', 'md'],
      ['--format', 'json'],
      ['--format', 'sarif'],
      ['--output', 'report.txt'],
      ['--fail-on', 'candidate'],
      ['--diff', 'main'],
      ['--diff', 'main', '--fail-on', 'none'],
      ['--audit'],
    ];
    for (const args of cases) {
      const result = await runCli(['scan', repo, ...args], { env: home.env, cwd });
      const what = `${args.join(' ')}\n${result.stderr}`;
      assert.equal(result.code, 3, what);
      assert.equal(count(result.stderr, `hunterkai: ${FAILURE}\n`), 1, what);
      assert.equal(count(result.stderr, FAILURE), 1, what);
      if (args[0] === '--output') assert.ok(existsSync(path.join(cwd, 'report.txt')), what);
      else assert.ok(result.stdout.length > 0, what);
    }
    assert.equal(requests(record, 'report').length, cases.length, 'every report is rendered');
  });

  it('exits with 1 when a finding matched --fail-on all the same, and says what failed too', async () => {
    const { home } = setup();
    const repo = sampleRepo();
    for (const args of [['--fail-on', 'candidate'], ['--diff', 'main']]) {
      const result = await runCli(['scan', repo, ...args], { env: home.env });
      assert.equal(result.code, 1, result.stderr);
      assert.equal(count(result.stderr, FAILURE), 1, result.stderr);
      assert.match(result.stderr, /--fail-on: /);
    }
    assert.equal((await runCli(['scan', repo, '--fail-on', 'validated'], { env: home.env })).code, 3);
  });

  it('exits with 3 after a judged scan', async () => {
    const { home, record } = setup();
    const { fetch } = scriptedAnthropic(() => 'complete');
    const result = await runCli(['scan', sampleRepo(), '--byok', '--budget', '1'], {
      env: { ...home.env, HUNTERKAI_ANTHROPIC_API_KEY: 'sk-ant-api03-FAILED-STAGE-TEST-KEY-hunterkai-000' },
      deps: { fetch },
      now: daysAfterShippedPrices(8),
    });
    assert.equal(result.code, 3, result.stderr);
    assert.equal(count(result.stderr, FAILURE), 1, result.stderr);
    assert.ok(requests(record, 'submit_claims').length > 0, 'the candidates were judged');
    assert.match(result.stdout, /^HunterKai mock report\n/);
  });

  it('keeps what an engine says escaped, and an engine that names no failure ends with 0', async () => {
    const hostile = setup({ findings: [], failures: ['failed \u001b[2J here\nand here'] });
    const result = await runCli(['scan', sampleRepo()], { env: hostile.home.env });
    assert.equal(result.code, 3);
    assert.ok(!result.stderr.includes('\u001b'), result.stderr);
    const earlier = setup({ findings: [], failures: undefined, notices: [NOTICE] });
    assert.equal((await runCli(['scan', sampleRepo()], { env: earlier.home.env })).code, 0);
    const complete = setup({ findings: [], failures: [] });
    assert.equal((await runCli(['scan', sampleRepo()], { env: complete.home.env })).code, 0);
  });

  it('gives no baseline: nothing is asked or written', async () => {
    const { home, record } = setup();
    const repo = sampleRepo();
    for (const run of [
      { env: { ...home.env, CI: '1' }, args: ['--yes'] },
      { env: home.env, args: [], tty: true, stdin: 'yes\n' },
    ]) {
      const { args, ...options } = run;
      const result = await runCli(['baseline', repo, ...args], options);
      assert.equal(result.code, 3, result.stderr);
      assert.match(result.stderr, /no baseline was written, because scan s-mock-\d is not complete\. The search for data flows failed/);
      assert.doesNotMatch(result.stderr, /Accept \d+ finding/);
    }
    assert.equal(requests(record, 'write_baseline').length, 0);
  });

  it('is named before a list of accepted findings that compares with it', async () => {
    const line = `scan s-mock-1 is not complete, so a finding can be missing from it and still be in the code. ${FAILURE}\n`;
    const repo = sampleRepo();
    for (const failures of [[FAILURE], undefined]) {
      const { home } = setup({ failures });
      await runCli(['scan', repo], { env: home.env });
      for (const args of [
        ['baseline', repo, '--show'],
        ['dismiss', '--list', '--path', repo],
      ]) {
        const result = await runCli(args, { env: home.env });
        assert.equal(result.code, 0, result.stderr);
        assert.equal(result.stdout.startsWith(line), failures !== undefined, result.stdout);
        assert.equal(count(result.stdout, 'not complete'), failures === undefined ? 0 : 1, result.stdout);
        assert.match(result.stdout, /compared with scan s-mock-1/);
      }
    }
  });

  it('gives no draft route policy', async () => {
    const { home, record } = setup();
    const repo = sampleRepo();
    const result = await runCli(['policy', 'init', repo], { env: home.env });
    assert.equal(result.code, 3, result.stderr);
    assert.match(result.stderr, /no draft route policy was written, because scan s-mock-1 is not complete\. The search for data flows failed/);
    assert.equal(requests(record, 'policy_draft').length, 0);
    assert.ok(!existsSync(outsidePolicyFile(home.configDir, repo, process.platform)));
  });

  it('is no match for a bundle: verify exits with 3, and with 1 when it found a difference', async () => {
    const complete = setup({ failures: undefined });
    const repo = sampleRepo();
    const bundle = path.join(tempDir(), 'verify.json');
    assert.equal((await runCli(['scan', repo, '--bundle', bundle], { env: complete.home.env })).code, 0);
    assert.equal((await runCli(['verify', bundle, '--path', repo], { env: complete.home.env })).code, 0);

    const failing = await runCli(['verify', bundle, '--path', repo], { env: setup().home.env });
    assert.equal(failing.code, 3, failing.stderr);
    assert.equal(count(failing.stderr, `hunterkai: ${FAILURE}\n`), 1, failing.stderr);
    assert.doesNotMatch(failing.stderr, /difference\(s\)/);
    const json = await runCli(['verify', bundle, '--path', repo, '--format', 'json'], { env: setup().home.env });
    assert.deepEqual((JSON.parse(json.stdout) as { failures?: string[] }).failures, [FAILURE]);

    const verifyDifferences = [{ kind: 'file', subject: 'app/views.py', detail: 'an analysed file changed' }];
    const differing = await runCli(['verify', bundle, '--path', repo], { env: setup({ verifyDifferences }).home.env });
    assert.equal(differing.code, 1, differing.stderr);
    assert.equal(count(differing.stderr, FAILURE), 1, differing.stderr);
    assert.match(differing.stderr, /1 difference\(s\)/);
  });
});
