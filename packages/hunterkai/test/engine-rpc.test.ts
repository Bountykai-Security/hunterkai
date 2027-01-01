import assert from 'node:assert/strict';
import { execFileSync, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { EventEmitter, once } from 'node:events';
import { chmodSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';

import { DEFAULT_TIMEOUTS, EngineClient } from '../src/engine/client.js';
import { minimalEngineEnv } from '../src/engine/env.js';
import {
  EngineCrashedError,
  EngineIncompatibleError,
  EngineProtocolError,
  EngineRpcError,
  EngineTimeoutError,
  EngineUnavailableError,
} from '../src/engine/errors.js';
import { PLATFORM_ADVICE, type LaunchSpec } from '../src/engine/locate.js';
import { RpcConnection, startFailure } from '../src/engine/rpc.js';
import { locateGit } from '../src/engine/git.js';
import { EngineSupervisor } from '../src/engine/supervisor.js';
import type { ProgressParams } from '../src/types.js';
import { readRecord, sha256, tempDir, writeMockEngine } from './support/helpers.js';
import type { MockOptions } from './support/mock-engine.js';

/** Why a test cannot close a directory to its own user here: on Windows a mode does not do it, and root enters every one. */
const EVERY_DIRECTORY_OPENS =
  process.platform === 'win32' || process.getuid?.() === 0 ? 'this user can enter every directory' : false;

function connect(options: MockOptions, extra: { maxLineBytes?: number; notifications?: Array<[string, unknown]> } = {}): RpcConnection {
  const dir = tempDir();
  const engine = writeMockEngine(dir, options);
  return RpcConnection.spawn(
    { command: process.execPath, args: [engine.path, 'serve'], cwd: dir, env: minimalEngineEnv(process.env, process.platform) },
    {
      ...(extra.maxLineBytes ? { maxLineBytes: extra.maxLineBytes } : {}),
      onNotification: (method, params) => extra.notifications?.push([method, params]),
    },
  );
}

async function initialize(conn: RpcConnection): Promise<void> {
  await conn.request('initialize', { schema: '0.1', client: { name: 'test', version: '0' }, state_dir: tempDir() }, { timeoutMs: 15_000 });
}

/** The error of a request whose engine writes `stderr` and ends with `status`; a stand-in plays the process. */
async function failureAtExit(status: number, stderr = ''): Promise<Error> {
  const child = Object.assign(new EventEmitter(), { stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough() });
  const conn = new RpcConnection(child as unknown as ChildProcessWithoutNullStreams, { command: '/opt/engine', cwd: '.' });
  const failure = conn.request('initialize', {}).then(() => new Error('the request was answered'), (error: Error) => error);
  child.stderr.end(stderr);
  await once(child.stderr, 'end');
  child.emit('close', status, null);
  return failure;
}

function launch(engine: { path: string }): LaunchSpec {
  return {
    command: process.execPath,
    args: [engine.path, 'serve'],
    engine: { path: engine.path, realPath: engine.path, sha256: '', source: 'config' },
  };
}

describe('RpcConnection', () => {
  it('matches responses, delivers notifications and maps errors', async () => {
    const notifications: Array<[string, unknown]> = [];
    const conn = connect({}, { notifications });
    await initialize(conn);
    const scan = (await conn.request('scan', { root: tempDir(), config: {} }, { timeoutMs: 15_000 })) as { scan_id: string };
    assert.equal(scan.scan_id, 's-mock-1');
    const phases = notifications.map(([, p]) => (p as ProgressParams).phase);
    assert.equal(phases[0], 'started');
    assert.equal(phases.at(-1), 'done');
    await assert.rejects(
      conn.request('findings', { scan_id: 's-unknown' }, { timeoutMs: 15_000 }),
      (error: Error) => error instanceof EngineRpcError && error.kind === 'unknown_scan' && error.code === -32002,
    );
    await conn.request('shutdown', undefined, { timeoutMs: 5000 });
    const exit = await conn.close();
    assert.equal(exit.code, 0);
  });

  it('stops the engine on a line that is not JSON', async () => {
    const conn = connect({ garbageOn: 'findings' });
    await initialize(conn);
    await assert.rejects(conn.request('findings', { scan_id: 'x' }, { timeoutMs: 15_000 }), EngineProtocolError);
    await conn.exited;
    assert.ok(conn.closed);
  });

  it('times out a request that is never answered, and kills the engine', async () => {
    const conn = connect({ hangOn: 'findings' });
    await initialize(conn);
    const started = Date.now();
    await assert.rejects(conn.request('findings', { scan_id: 'x' }, { timeoutMs: 300 }), EngineTimeoutError);
    assert.ok(Date.now() - started < 10_000);
    await conn.exited;
  });

  it('detects a crash and keeps the redacted end of stderr', async () => {
    const counter = path.join(tempDir(), 'count');
    const conn = connect({
      crashOn: { method: 'findings', times: 1, counterFile: counter },
      stderrAtStart: 'token=supersecretvalue123\n',
    });
    await initialize(conn);
    await assert.rejects(conn.request('findings', { scan_id: 'x' }, { timeoutMs: 15_000 }), (error: Error) => {
      assert.ok(error instanceof EngineCrashedError);
      assert.match(error.message, /exited with status 70/);
      assert.match(error.message, /crashing on findings/);
      assert.ok(!error.message.includes('supersecretvalue123'));
      return true;
    });
  });

  it('fails pending requests when the engine exits at start', async () => {
    const conn = connect({ exitAtStart: 3 });
    await assert.rejects(initialize(conn), EngineCrashedError);
  });

  it('reports an engine that cannot be started', async () => {
    const start = async (command: string): Promise<unknown> => {
      const env = minimalEngineEnv(process.env, process.platform);
      return RpcConnection.spawn({ command, args: ['serve'], cwd: tempDir(), env }).request('initialize', {}, { timeoutMs: 15_000 });
    };
    const reported = (pattern: RegExp) => (error: Error) => error instanceof EngineCrashedError && pattern.test(error.message);
    await assert.rejects(start(path.join(tempDir(), 'no-such-engine')), reported(/could not be started/));

    // Node.js throws this one at once instead of sending an event.
    const file = path.join(tempDir(), 'engine.exe');
    writeFileSync(file, 'not a program');
    if (process.platform === 'win32') {
      await assert.rejects(start(file), reported(/could not be started \(UNKNOWN\): Windows refused to run .*engine\.exe/));
    } else {
      await assert.rejects(start(path.join(file, 'engine')), reported(/could not be started/));
      chmodSync(file, 0o644);
      await assert.rejects(start(file), reported(/could not be started \(EACCES\): the system refused to run .*engine\.exe/));
    }
  });

  it('says what to do when the system refuses the engine', () => {
    const spec = { command: '/opt/engine', cwd: tempDir() };
    const message = (code: string, platform: NodeJS.Platform): string =>
      startFailure(Object.assign(new Error('spawn failed'), { code }), spec, platform).message;
    for (const code of ['UNKNOWN', 'EPERM', 'EACCES']) {
      assert.match(message(code, 'win32'), new RegExp(`\\(${code}\\).*/opt/engine.*Allow this one there`));
    }
    assert.match(message('EACCES', 'linux'), /\/opt\/engine.*executable.*noexec/);
    assert.match(message('EPERM', 'linux'), /\/opt\/engine.*security policy/);
    for (const [code, platform] of [['ENOENT', 'win32'], ['UNKNOWN', 'linux']] as const) {
      assert.match(message(code, platform), new RegExp(`\\(${code}\\)$`), 'no advice without a known cause');
    }
  });

  it('says what to do when the system lacks a library that the engine needs', async () => {
    const onWindows = await failureAtExit(3221225781);
    assert.match(onWindows.message, /could not be started \(status 3221225781, 0xC0000135\).*updates of Windows/);

    const loader = (version: string) => `/opt/engine: /lib/x86_64-linux-gnu/libc.so.6: version \`${version}' not found (required by /opt/engine)\n`;
    const onOlderLinux = await failureAtExit(1, loader('GLIBC_2.32') + loader('GLIBC_2.34'));
    assert.match(onOlderLinux.message, /^the engine could not be started \(GLIBC_2\.32 not found\): .*glibc.* older/);
    assert.ok(onOlderLinux.message.endsWith(`. ${PLATFORM_ADVICE}`), onOlderLinux.message);

    const anotherReason = await failureAtExit(1, 'the version `2.34\' of the file was not found\n');
    assert.equal(anotherReason.message, "the engine exited with status 1; its last messages:\nthe version `2.34' of the file was not found");
  });

  it('refuses lines longer than the limit', async () => {
    const conn = connect({}, { maxLineBytes: 200 });
    await assert.rejects(initialize(conn), EngineProtocolError);
  });

  it('keeps a long scan alive while progress arrives, and stops a silent one', async () => {
    const live = connect({ progressSteps: 8, progressDelayMs: 60 });
    await initialize(live);
    await live.request('scan', { root: tempDir(), config: {} }, { idleTimeoutMs: 400 });
    await live.close();
    const silent = connect({ hangOn: 'scan' });
    await initialize(silent);
    await assert.rejects(silent.request('scan', { root: tempDir(), config: {} }, { idleTimeoutMs: 300 }), /sent nothing/);
  });
});

describe('EngineSupervisor', () => {
  function supervisor(options: MockOptions, extra: { maxRestarts?: number; env?: Record<string, string>; stateDir?: string } = {}) {
    const dir = tempDir();
    const record = path.join(dir, 'record.jsonl');
    const engine = writeMockEngine(dir, { ...options, recordFile: record });
    const progress: ProgressParams[] = [];
    const sup = new EngineSupervisor({
      launch: launch(engine),
      stateDir: extra.stateDir ?? path.join(dir, 'state'),
      clientVersion: '0.1.0',
      env: extra.env ?? process.env,
      platform: process.platform,
      ...(extra.maxRestarts !== undefined ? { maxRestarts: extra.maxRestarts } : {}),
      onProgress: (p) => progress.push(p),
    });
    return { sup, record, progress, client: new EngineClient(sup, DEFAULT_TIMEOUTS) };
  }

  it('starts lazily, initializes, and shuts down cleanly', async () => {
    const { sup, record, progress, client } = supervisor({});
    assert.deepEqual(readRecord(record), [], 'nothing starts before the first request');
    const scan = await client.scan({ root: tempDir(), config: { mode: 'offline', trusted: false } });
    assert.equal(scan.summary.mode, 'offline');
    assert.ok(progress.some((p) => p.phase === 'started' && p.scan_id === scan.scan_id));
    const init = readRecord(record).find((e) => e.method === 'initialize');
    assert.equal(init?.params?.schema, '0.1');
    assert.ok(typeof init?.params?.state_dir === 'string');
    await sup.shutdown();
    await sup.shutdown();
    const entries = readRecord(record);
    assert.ok(entries.some((e) => e.method === 'shutdown'));
  });

  it('gives the engine a minimal environment without keys', async () => {
    const { sup, record, client } = supervisor({}, {
      env: {
        ...process.env,
        HUNTERKAI_ANTHROPIC_API_KEY: 'sk-ant-api03-thisisnotarealkey000000',
        ANTHROPIC_API_KEY: 'sk-ant-api03-genericnotrealkey0000000',
        GITHUB_TOKEN: 'ghp_notarealtokennotarealtoken00',
      },
    });
    await client.scan({ root: tempDir(), config: {} });
    await sup.shutdown();
    const start = readRecord(record).find((e) => e.type === 'start');
    assert.ok(start?.env);
    const values = new Map(Object.entries(start.env).map(([n, v]) => [n.toUpperCase(), v]));
    for (const forbidden of ['HUNTERKAI_ANTHROPIC_API_KEY', 'ANTHROPIC_API_KEY', 'GITHUB_TOKEN', 'HOME', 'USERPROFILE', 'USERNAME', 'NODE_OPTIONS']) {
      assert.ok(!values.get(forbidden), `${forbidden} must not reach the engine`);
    }
    for (const [name, value] of values) {
      if (/(KEY|TOKEN|SECRET)$/.test(name)) assert.equal(value, '', `${name} must not reach the engine`);
    }
    const serialized = JSON.stringify(start.env);
    assert.ok(!serialized.includes('notarealkey'));
    assert.ok(!serialized.includes('notarealtoken'));
  });

  it('names the state directory, not the engine, when this user cannot open it or one above it', { skip: EVERY_DIRECTORY_OPENS }, async () => {
    const above = path.join(tempDir(), 'home');
    const stateDir = path.join(above, 'state');
    mkdirSync(stateDir, { recursive: true });
    for (const closed of [stateDir, above]) {
      const { client } = supervisor({}, { stateDir });
      chmodSync(closed, 0o000);
      try {
        await assert.rejects(client.scan({ root: tempDir(), config: {} }), (error: Error) => {
          assert.ok(error instanceof EngineCrashedError, String(error));
          for (const part of ['could not be started (EACCES)', `state directory ${stateDir}.`, 'sudo', 'HUNTERKAI_STATE_DIR']) {
            assert.ok(error.message.includes(part), error.message);
          }
          assert.doesNotMatch(error.message, /executable|noexec/);
          return true;
        });
      } finally {
        chmodSync(closed, 0o700);
      }
    }
  });

  it('refuses an engine that speaks another schema, without restarting it', async () => {
    const { sup, record, client } = supervisor({ schema: '9.9' });
    await assert.rejects(client.scan({ root: tempDir(), config: {} }), EngineIncompatibleError);
    await assert.rejects(client.findings({ scan_id: 's-1' }), EngineIncompatibleError);
    assert.equal(readRecord(record).filter((e) => e.type === 'start').length, 1);
    await sup.shutdown();
  });

  it('restarts after a crash and retries an idempotent request', async () => {
    const counter = path.join(tempDir(), 'count');
    const { sup, client } = supervisor({ crashOn: { method: 'findings', times: 1, counterFile: counter } });
    const scan = await client.scan({ root: tempDir(), config: {} });
    const page = await client.findings({ scan_id: scan.scan_id });
    assert.equal(page.total, 4, 'the restarted engine still knows the earlier scan');
    assert.equal(sup.restarts, 1);
    assert.equal(readFileSync(counter, 'utf8'), '2');
    await sup.shutdown();
  });

  it('gives up after the restart cap', async () => {
    const counter = path.join(tempDir(), 'count');
    const { sup, record, client } = supervisor({ crashOn: { method: 'findings', times: 1000, counterFile: counter } }, { maxRestarts: 3 });
    const scan = await client.scan({ root: tempDir(), config: {} });
    const errors: Error[] = [];
    for (let i = 0; i < 6; i++) {
      try {
        await client.findings({ scan_id: scan.scan_id });
      } catch (error) {
        errors.push(error as Error);
      }
    }
    assert.equal(errors.length, 6);
    assert.ok(errors.some((e) => e instanceof EngineUnavailableError), 'the cap is reported');
    const starts = readRecord(record).filter((e) => e.type === 'start').length;
    assert.ok(starts <= 4, `at most 1 start and 3 restarts, saw ${starts}`);
    await sup.shutdown();
  });

  it('validates results and reports a malformed one as a protocol error', async () => {
    const { sup, client } = supervisor({ findings: [{ id: 'HK-0001' } as never] });
    const scan = await client.scan({ root: tempDir(), config: {} });
    await assert.rejects(client.findings({ scan_id: scan.scan_id }), /invalid findings result/);
    await sup.shutdown();
  });

  it('names the Git program on the search path in every scan and verify, never one inside the tree', async () => {
    // The engine's own minimal search path holds only the system directories, where Git is
    // usually not installed: the client names the one it finds on the user's.
    const name = process.platform === 'win32' ? 'git.exe' : 'git';
    const tools = tempDir('hunterkai-tools-');
    writeFileSync(path.join(tools, name), 'tool');
    const root = tempDir('hunterkai-root-');
    mkdirSync(path.join(root, 'bin'));
    writeFileSync(path.join(root, 'bin', name), 'planted');
    const located = realpathSync(path.join(tools, name));

    const { sup, record, client } = supervisor({}, { env: envWithSearchPath(path.join(root, 'bin'), tools) });
    const scan = await client.scan({ root, config: {} });
    await client.verify({ root, scan_id: scan.scan_id });
    const explicit = path.join(tempDir('hunterkai-other-'), name);
    await client.scan({ root, config: {}, git: explicit });
    await sup.shutdown();
    const sent = (method: string) => readRecord(record).filter((e) => e.type === 'request' && e.method === method);
    assert.deepEqual(sent('scan').map((e) => e.params?.git), [located, explicit]);
    assert.deepEqual(sent('verify').map((e) => e.params?.git), [located]);

    // Only a Git inside the scanned tree: none is named, and the engine looks on its own.
    const bare = supervisor({}, { env: envWithSearchPath(path.join(root, 'bin')) });
    await bare.client.scan({ root, config: {} });
    await bare.sup.shutdown();
    const [unnamed] = readRecord(bare.record).filter((e) => e.type === 'request' && e.method === 'scan');
    assert.ok(unnamed?.params !== undefined && !('git' in unnamed.params), JSON.stringify(unnamed?.params));
  });
});

/** This process's environment with its search path replaced by `dirs`. */
function envWithSearchPath(...dirs: string[]): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value !== undefined && key.toUpperCase() !== 'PATH') env[key] = value;
  }
  env.PATH = dirs.join(process.platform === 'win32' ? ';' : ':');
  return env;
}

const ENGINE = process.env.HUNTERKAI_TEST_ENGINE;

/**
 * Runs when `HUNTERKAI_TEST_ENGINE` names an engine binary (for example
 * `target/debug/hunterkai-engine` after `cargo build -p hunterkai-engine`); skipped otherwise.
 */
describe('EngineClient on a real engine', { skip: ENGINE ? false : 'set HUNTERKAI_TEST_ENGINE to an engine binary' }, () => {
  it('lists a Git working tree with Git through the minimal engine environment, and verifies it', async () => {
    const engine = realpathSync(path.resolve(ENGINE as string));
    const git = await locateGit(process.env, process.platform, tempDir());
    assert.ok(git !== undefined, 'git must be installed to test the Git listing');
    const repo = tempDir('hunterkai-repo-');
    mkdirSync(path.join(repo, 'app'));
    writeFileSync(path.join(repo, 'app', 'views.py'), 'def search(q):\n    return q\n');
    writeFileSync(path.join(repo, '.gitignore'), 'node_modules/\n');
    // The test's own Git, with no user or system configuration.
    const own = (...args: string[]): void => {
      execFileSync(
        git,
        ['-c', 'user.name=HunterKai Tests', '-c', 'user.email=tests@example.invalid', '-c', 'commit.gpgsign=false', ...args],
        {
          cwd: repo,
          stdio: 'ignore',
          env: { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: process.platform === 'win32' ? 'NUL' : '/dev/null' },
        },
      );
    };
    own('init', '-q', '.');
    own('add', '-A');
    own('commit', '-q', '-m', 'app');
    mkdirSync(path.join(repo, 'node_modules', 'pkg'), { recursive: true });
    writeFileSync(path.join(repo, 'node_modules', 'pkg', 'index.js'), 'module.exports = 1;\n');

    const supervisor = new EngineSupervisor({
      launch: { command: engine, args: ['serve'], engine: { path: engine, realPath: engine, sha256: sha256(engine), source: 'config' } },
      stateDir: path.join(tempDir(), 'state'),
      clientVersion: '0.1.0',
      env: process.env,
      platform: process.platform,
    });
    const client = new EngineClient(supervisor, DEFAULT_TIMEOUTS);
    try {
      const scan = await client.scan({ root: repo, config: {} });
      assert.equal(scan.summary.universe, 'git');
      const coverage = await client.coverage({ scan_id: scan.scan_id, files: true });
      const deps = coverage.ledger.skipped_dirs.find((d) => d.path === 'node_modules');
      assert.equal(deps?.uncounted, true, JSON.stringify(coverage.ledger.skipped_dirs));
      const verified = await client.verify({ root: repo, scan_id: scan.scan_id });
      assert.equal(verified.ok, true, verified.text);
    } finally {
      await supervisor.shutdown();
    }
  });
});
