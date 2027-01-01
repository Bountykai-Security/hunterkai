/**
 * `hunterkai policy status|init|accept`: where a repository's route policy lives, drafts written
 * from the engine's inventory, and acceptance as a person's step at a terminal only.
 */

import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';

import { repositoryKey } from '../src/chat/history.js';
import type { CliIo } from '../src/io.js';
import { run } from '../src/main.js';
import { acceptancePath, outsidePolicyFile } from '../src/policy.js';
import { collect, readRecord, runCli, sampleRepo, tempDir, testHome, withoutGit, writeMockEngine, type RunResult } from './support/helpers.js';

const platform = process.platform;
const NOW = new Date('2026-11-29T10:00:00.000Z');

/** A home with a mock engine that records its requests. */
function home() {
  const dir = tempDir('hunterkai-policy-');
  const record = path.join(dir, 'record.jsonl');
  const engine = writeMockEngine(dir, { recordFile: record });
  return { home: testHome(engine), record };
}

/** Run the CLI in-process as if in a terminal, with `stdin` typed in. */
async function runInTerminal(argv: string[], env: Record<string, string>, stdin: string): Promise<RunResult> {
  const input = new PassThrough() as PassThrough & { isTTY?: boolean; setRawMode?: (mode: boolean) => unknown };
  const stdout = new PassThrough() as PassThrough & { isTTY?: boolean };
  const stderr = new PassThrough() as PassThrough & { isTTY?: boolean };
  input.isTTY = true;
  input.setRawMode = () => input;
  stdout.isTTY = true;
  stderr.isTTY = true;
  const out = collect(stdout);
  const err = collect(stderr);
  input.end(stdin);
  const io: CliIo = {
    stdin: input,
    stdout,
    stderr,
    env: { ...env, TERM: 'xterm-256color' },
    cwd: process.cwd(),
    platform,
    arch: process.arch,
    now: () => NOW,
  };
  const code = await run(argv, io);
  await new Promise((resolve) => setImmediate(resolve));
  return { code, stdout: out(), stderr: err() };
}

function withoutDraftLine(file: string): void {
  writeFileSync(file, readFileSync(file, 'utf8').replace(/^draft: true\n/m, ''));
}

describe('hunterkai policy', () => {
  it('keeps the policy of an untrusted repository outside it, and drafts it from the inventory', async () => {
    const { home: h, record } = home();
    const repo = sampleRepo();
    const status = await runCli(['policy', 'status', repo], { env: h.env });
    assert.equal(status.code, 0, status.stderr);
    assert.match(status.stdout, /: none/);
    assert.match(status.stdout, /Draft one with: hunterkai policy init --outside/);

    const init = await runCli(['policy', 'init', repo], { env: h.env });
    assert.equal(init.code, 0, init.stderr);
    const file = outsidePolicyFile(h.configDir, repo, platform);
    assert.ok(file.includes(repositoryKey(repo, platform)));
    assert.ok(existsSync(file), 'the draft is kept in the configuration directory');
    assert.ok(!existsSync(path.join(repo, '.hunterkai')), 'nothing is written into an untrusted repository');
    assert.match(readFileSync(file, 'utf8'), /^draft: true$/m);
    assert.match(init.stdout, /wrote a draft route policy to .*: 2 suggested rules for 2 routes/);
    assert.match(init.stdout, /counts for nothing until you review every rule/);
    assert.match(init.stderr, /the repository is not trusted, so the policy is kept in your configuration/);
    const requests = readRecord(record);
    const scan = requests.find((e) => e.method === 'scan');
    assert.deepEqual(scan?.params?.config, { mode: 'offline', trusted: false });
    assert.ok(requests.some((e) => e.method === 'policy_draft'));

    // A second init does not overwrite the policy unless asked to.
    const again = await runCli(['policy', 'init', repo], { env: h.env });
    assert.equal(again.code, 2);
    assert.match(again.stderr, /a route policy already exists/);
    const forced = await runCli(['policy', 'init', repo, '--force'], { env: h.env });
    assert.equal(forced.code, 0, forced.stderr);

    // Every scan of the repository reads the policy kept outside it, audits included.
    const audit = await runCli(['audit', repo], { env: h.env });
    assert.equal(audit.code, 0, audit.stderr);
    const scans = readRecord(record).filter((e) => e.method === 'scan');
    assert.deepEqual(scans.at(-1)?.params?.config, { mode: 'offline', trusted: false, policy_file: file });

    // So does the re-derivation of a scan's verify bundle: the bundle never holds the path.
    const verify = await runCli(['verify', 's-mock-1', '--path', repo], { env: h.env });
    assert.equal(verify.code, 0, verify.stderr);
    const verifies = readRecord(record).filter((e) => e.method === 'verify');
    assert.deepEqual(withoutGit(verifies.at(-1)?.params), { root: repo, scan_id: 's-mock-1', policy_file: file, trusted: false });
  });

  it('keeps the policy of a trusted repository in the repository', async () => {
    const { home: h } = home();
    const repo = sampleRepo();
    assert.equal((await runCli(['trust', repo], { env: h.env })).code, 0);
    const init = await runCli(['policy', 'init', repo], { env: h.env });
    assert.equal(init.code, 0, init.stderr);
    const file = path.join(repo, '.hunterkai', 'policy.yaml');
    assert.ok(existsSync(file));
    assert.match(init.stdout, /wrote a draft route policy to \.hunterkai\/policy\.yaml/);
    assert.ok(!existsSync(outsidePolicyFile(h.configDir, repo, platform)));
    // --outside keeps it in the configuration even for a trusted repository.
    const outside = await runCli(['policy', 'init', repo, '--outside'], { env: h.env });
    assert.equal(outside.code, 0, outside.stderr);
    assert.ok(existsSync(outsidePolicyFile(h.configDir, repo, platform)));
    assert.match(outside.stderr, /scans do not read it while a policy is kept outside the repository/);
  });

  it('accepts only at a terminal, never in a non-interactive run', async () => {
    const { home: h, record } = home();
    const repo = sampleRepo();
    await runCli(['policy', 'init', repo], { env: h.env });
    const file = outsidePolicyFile(h.configDir, repo, platform);
    withoutDraftLine(file);
    const piped = await runCli(['policy', 'accept', repo, '--by', 'Ada'], { env: h.env, stdin: 'y\n' });
    assert.equal(piped.code, 2);
    assert.match(piped.stderr, /a person's step at a terminal/);
    assert.match(piped.stderr, /never done over MCP or in a non-interactive run/);
    assert.ok(!existsSync(acceptancePath(file)));
    // In CI, even with a terminal.
    const ci = await runInTerminal(['policy', 'accept', repo, '--by', 'Ada'], { ...h.env, CI: 'true' }, 'y\n');
    assert.equal(ci.code, 2);
    assert.ok(!existsSync(acceptancePath(file)));
    // The refusal comes before the engine is even asked about the policy.
    assert.ok(!readRecord(record).some((e) => e.method === 'policy_check'));
  });

  it('refuses an acceptance an agent host runs, even at a terminal', async () => {
    const { home: h, record } = home();
    const repo = sampleRepo();
    await runCli(['policy', 'init', repo], { env: h.env });
    const file = outsidePolicyFile(h.configDir, repo, platform);
    withoutDraftLine(file);
    for (const marker of ['CLAUDECODE', 'CODEX_SANDBOX']) {
      const run = await runInTerminal(['policy', 'accept', repo, '--by', 'Ada'], { ...h.env, [marker]: '1' }, 'y\n');
      assert.equal(run.code, 2, marker);
      assert.match(run.stderr, new RegExp(`${marker} is set: an agent host runs this command`));
      assert.match(run.stderr, /Nothing was written/);
      assert.ok(!existsSync(acceptancePath(file)), marker);
    }
    assert.ok(!readRecord(record).some((e) => e.method === 'policy_check'));
  });

  it('refuses a draft, writes the record on yes, and nothing on no', async () => {
    const { home: h } = home();
    const repo = sampleRepo();
    await runCli(['policy', 'init', repo], { env: h.env });
    const file = outsidePolicyFile(h.configDir, repo, platform);
    const record = acceptancePath(file);

    const draft = await runInTerminal(['policy', 'accept', repo, '--by', 'Ada Reviewer'], h.env, 'y\n');
    assert.equal(draft.code, 2, draft.stderr);
    assert.match(draft.stderr, /still a draft/);
    assert.ok(!existsSync(record));

    withoutDraftLine(file);
    const no = await runInTerminal(['policy', 'accept', repo, '--by', 'Ada Reviewer'], h.env, 'n\n');
    assert.equal(no.code, 0, no.stderr);
    assert.match(no.stdout, /not accepted; nothing was written/);
    assert.ok(!existsSync(record));

    const yes = await runInTerminal(['policy', 'accept', repo, '--by', 'Ada Reviewer'], h.env, 'y\n');
    assert.equal(yes.code, 0, yes.stderr);
    assert.match(yes.stderr, /Accept this route policy as Ada Reviewer\?/);
    assert.match(yes.stderr, /held at Plausible \(route checks are read from the code's shape and can be wrong\)/);
    assert.match(yes.stdout, /accepted: /);
    const written = JSON.parse(readFileSync(record, 'utf8')) as Record<string, unknown>;
    assert.equal(written.version, 1);
    assert.match(String(written.policy_hash), /^blake3-[0-9a-f]{64}$/);
    assert.equal(written.accepted_by, 'Ada Reviewer');
    assert.equal(written.accepted_at, NOW.toISOString());
    assert.deepEqual(Object.keys(written).sort(), ['accepted_at', 'accepted_by', 'policy_hash', 'version']);

    const twice = await runInTerminal(['policy', 'accept', repo, '--by', 'Ada Reviewer'], h.env, 'y\n');
    assert.equal(twice.code, 0, twice.stderr);
    assert.match(twice.stdout, /already accepted by Ada Reviewer/);

    const status = await runCli(['policy', 'status', repo], { env: h.env });
    assert.match(status.stdout, /: accepted/);

    // An edit after acceptance: the policy counts for nothing until it is accepted again.
    writeFileSync(file, `${readFileSync(file, 'utf8')}# edited\n`);
    assert.match((await runCli(['policy', 'status', repo], { env: h.env })).stdout, /: changed/);
    const reaccept = await runInTerminal(['policy', 'accept', repo, '--by', 'Ada Reviewer'], h.env, 'y\n');
    assert.equal(reaccept.code, 0, reaccept.stderr);
    assert.match(reaccept.stderr, /changed after it was last accepted/);
    assert.match((await runCli(['policy', 'status', repo], { env: h.env })).stdout, /: accepted/);
  });

  it('says what is missing or wrong instead of accepting', async () => {
    const { home: h } = home();
    const repo = sampleRepo();
    const none = await runInTerminal(['policy', 'accept', repo, '--by', 'Ada'], h.env, 'y\n');
    assert.equal(none.code, 2);
    assert.match(none.stderr, /there is no route policy/);

    const file = outsidePolicyFile(h.configDir, repo, platform);
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, 'routes: oops\n');
    const invalid = await runInTerminal(['policy', 'accept', repo, '--by', 'Ada'], h.env, 'y\n');
    assert.equal(invalid.code, 2);
    assert.match(invalid.stderr, /not valid/);
    assert.ok(!existsSync(acceptancePath(file)));

    for (const by of ['', '   ', 'Ada\u001b[31m', 'A\u202eda', 'x'.repeat(129)]) {
      const bad = await runInTerminal(['policy', 'accept', repo, '--by', by], h.env, 'y\n');
      assert.equal(bad.code, 2, JSON.stringify(by));
    }
  });
});
