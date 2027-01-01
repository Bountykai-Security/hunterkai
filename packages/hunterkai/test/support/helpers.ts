/**
 * Shared test helpers: temporary directories, a mock engine pinned in a temporary configuration,
 * and an in-memory process view for running the CLI in-process.
 */

import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { after } from 'node:test';

import type { CliIo } from '../../src/io.js';
import { run, type CliDeps } from '../../src/main.js';
import type { MockOptions } from './mock-engine.js';

const created: string[] = [];

after(() => {
  for (const dir of created.splice(0)) {
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
    } catch {
      // Best effort: a Windows process may still hold a file for a moment.
    }
  }
});

/** A new empty directory (canonical path), removed after the test file. */
export function tempDir(prefix = 'hunterkai-test-'): string {
  const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), prefix)));
  created.push(dir);
  return dir;
}

/** The compiled test tree's root (`test-build`). */
export const BUILD_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

/**
 * The date of the price table this package ships. Tests that price calls from that table place
 * their clock relative to it, so that taking the prices again needs no change to a test.
 */
export const SHIPPED_PRICE_DATE = (
  JSON.parse(readFileSync(path.join(BUILD_ROOT, '..', 'prices.json'), 'utf8')) as { date: string }
).date;

/** Noon UTC, `days` days after the shipped price table's date. */
export function daysAfterShippedPrices(days: number): Date {
  return new Date(Date.parse(`${SHIPPED_PRICE_DATE}T12:00:00Z`) + days * 24 * 60 * 60 * 1000);
}

/** The compiled CLI entry, for process-level tests. */
export const CLI_PATH = path.join(BUILD_ROOT, 'src', 'cli.js');

/** The compiled mock engine module. */
export const MOCK_ENGINE_MODULE = path.join(BUILD_ROOT, 'test', 'support', 'mock-engine.js');

/** SHA-256 of a file. */
export function sha256(file: string): string {
  return createHash('sha256').update(readFileSync(file)).digest('hex');
}

/** Write a mock engine wrapper script with fixed options; returns its path and hash. */
export function writeMockEngine(dir: string, options: MockOptions = {}, name = 'engine.mjs'): { path: string; sha256: string } {
  const file = path.join(dir, name);
  const moduleUrl = pathToFileURL(MOCK_ENGINE_MODULE).href;
  writeFileSync(
    file,
    `import { runMockEngine } from ${JSON.stringify(moduleUrl)};\nrunMockEngine(${JSON.stringify(options)});\n`,
  );
  return { path: file, sha256: sha256(file) };
}

/** A temporary HunterKai home: configuration and state directories, plus the env that points at them. */
export interface TestHome {
  root: string;
  configDir: string;
  stateDir: string;
  /** Environment for the CLI: the two directory overrides plus what Node needs on this OS. */
  env: Record<string, string>;
}

/** Variables a child Node.js process needs on this OS, and the one that keeps every test from asking npm for updates. */
export function baseEnv(): Record<string, string> {
  const env: Record<string, string> = { HUNTERKAI_NO_UPDATE_CHECK: '1' };
  for (const name of ['PATH', 'Path', 'SystemRoot', 'SYSTEMROOT', 'windir', 'TEMP', 'TMP', 'TMPDIR', 'HOME', 'USERPROFILE']) {
    const value = process.env[name];
    if (value !== undefined) env[name] = value;
  }
  return env;
}

/** Create a temporary HunterKai home, optionally with a configured mock engine. */
export function testHome(engine?: { path: string; sha256: string }, extraConfig: Record<string, unknown> = {}): TestHome {
  const root = tempDir('hunterkai-home-');
  const configDir = path.join(root, 'config');
  const stateDir = path.join(root, 'state');
  mkdirSync(configDir, { recursive: true });
  const config: Record<string, unknown> = { version: 1, ...extraConfig };
  if (engine) config.engine = { path: engine.path, sha256: engine.sha256 };
  writeFileSync(path.join(configDir, 'config.json'), JSON.stringify(config, null, 2));
  return {
    root,
    configDir,
    stateDir,
    env: { ...baseEnv(), HUNTERKAI_CONFIG_DIR: configDir, HUNTERKAI_STATE_DIR: stateDir },
  };
}

/** A directory to scan, with a little synthetic code. */
export function sampleRepo(): string {
  const dir = tempDir('hunterkai-repo-');
  mkdirSync(path.join(dir, 'app'), { recursive: true });
  writeFileSync(path.join(dir, 'app', 'views.py'), 'def search(q):\n    return q\n');
  return dir;
}

/** Captured output of an in-process run. */
export interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
}

/** Collects everything written to a stream. */
export function collect(stream: PassThrough): () => string {
  const chunks: Buffer[] = [];
  stream.on('data', (chunk: Buffer) => chunks.push(Buffer.from(chunk)));
  return () => Buffer.concat(chunks).toString('utf8');
}

/** Options of [`runCli`]. */
export interface RunCliOptions {
  env: Record<string, string>;
  cwd?: string;
  stdin?: string;
  deps?: CliDeps;
  now?: Date;
  /** Present standard input and standard error as terminals (a person at the keyboard). */
  tty?: boolean;
  /** Present standard output as a terminal too. */
  ttyOutput?: boolean;
  /** The width that those terminals say they have (default: they say none). */
  columns?: number;
}

/** Run the CLI in-process with in-memory streams. */
export async function runCli(argv: string[], options: RunCliOptions): Promise<RunResult> {
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  const out = collect(stdout);
  const err = collect(stderr);
  const terminal = { isTTY: true, ...(options.columns === undefined ? {} : { columns: options.columns }) };
  if (options.tty) {
    Object.assign(stdin, { isTTY: true });
    Object.assign(stderr, terminal);
  }
  if (options.ttyOutput) Object.assign(stdout, terminal);
  if (options.stdin !== undefined) stdin.end(options.stdin);
  else stdin.end();
  const io: CliIo = {
    stdin,
    stdout,
    stderr,
    env: options.env,
    cwd: options.cwd ?? process.cwd(),
    platform: process.platform,
    arch: process.arch,
    now: () => options.now ?? new Date(),
  };
  const code = await run(argv, io, options.deps ?? {});
  // Let the streams flush their last chunks.
  await new Promise((resolve) => setImmediate(resolve));
  return { code, stdout: out(), stderr: err() };
}

/** Read the JSON-lines record file a mock engine wrote. */
export function readRecord(file: string): Array<{ type: string; method?: string; params?: Record<string, unknown>; env?: Record<string, string>; cwd?: string; argv?: string[] }> {
  if (!existsSync(file)) return [];
  return readFileSync(file, 'utf8')
    .split('\n')
    .filter((line) => line.trim() !== '')
    .map((line) => JSON.parse(line) as { type: string });
}

/**
 * A recorded request's params without `git`, the Git program the engine client adds to `scan`
 * and `verify` when it finds one on the search path, for comparing the rest exactly. A `git`
 * that is there must be an absolute path.
 */
export function withoutGit(params: Record<string, unknown> | undefined): Record<string, unknown> | undefined {
  if (params === undefined) return undefined;
  const { git, ...rest } = params;
  if (git !== undefined && !(typeof git === 'string' && path.isAbsolute(git))) {
    throw new Error(`the Git program must be named by absolute path, not ${JSON.stringify(git)}`);
  }
  return rest;
}

/** Wait until `predicate` holds, polling every 10 ms, for at most `ms`. */
export async function waitFor(predicate: () => boolean, ms = 5000): Promise<void> {
  const deadline = Date.now() + ms;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error('timed out waiting for a condition');
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}
