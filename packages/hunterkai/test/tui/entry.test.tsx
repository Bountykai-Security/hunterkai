import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';

import { APP_FEATURES, usesOwnModel } from '../../src/features.js';
import type { CliIo } from '../../src/io.js';
import { run } from '../../src/main.js';
import { packageInfo } from '../../src/package-info.js';
import { interactiveBlocker } from '../../src/tui/terminal.js';
import { runCli, testHome, tempDir, waitFor } from '../support/helpers.js';
import { FakeStdin, FakeStdout } from '../support/ink-harness.js';
import { answer, description, startRegistry } from '../support/npm-registry.js';

function terminalIo(env: Record<string, string>, cwd: string): { io: CliIo; stdin: FakeStdin; stdout: FakeStdout } {
  const stdout = new FakeStdout(100, 30);
  stdout.isTTY = true;
  const stderr = new PassThrough();
  const stdin = new FakeStdin();
  const io: CliIo = {
    stdin: stdin as unknown as CliIo['stdin'],
    stdout: stdout as unknown as CliIo['stdout'],
    stderr,
    env,
    cwd,
    platform: process.platform,
    arch: process.arch,
    now: () => new Date(),
  };
  return { io, stdin, stdout };
}

describe('hunterkai with no command', () => {
  it('prints the plain help where it is not a terminal, exactly as before', async () => {
    const home = testHome();
    const result = await runCli([], { env: home.env });
    assert.equal(result.code, 2);
    assert.equal(result.stdout, '');
    assert.match(result.stderr, /Usage: hunterkai/);
    assert.match(result.stderr, /The interactive app opens when you run hunterkai with no command in a terminal; here standard output is not a terminal/);
  });

  it('treats --allow-stale-prices alone as opening the app, and says why it did not open where it cannot', async () => {
    const home = testHome();
    const result = await runCli(['--allow-stale-prices'], { env: home.env });
    assert.equal(result.code, 2);
    assert.match(result.stderr, /The interactive app opens when you run hunterkai with no command in a terminal; here standard output is not a terminal/);
    if (usesOwnModel(APP_FEATURES)) {
      const help = await runCli(['--help'], { env: home.env });
      assert.match(help.stdout, /hunterkai --allow-stale-prices\s+opens it and accepts a model price table 90 or more days old,/);
    }
  });

  it('names in --help only what the app of this version has', async () => {
    const home = testHome();
    const help = (await runCli(['--help'], { env: home.env })).stdout;
    // The command list wraps long descriptions, so words may be split across lines.
    const flat = help.replace(/\s+/g, ' ');
    assert.match(help, /Interactive app:\n {2}hunterkai {2,}opens it in a terminal\n/);
    assert.equal(help.includes('--allow-stale-prices'), usesOwnModel(APP_FEATURES), 'the flag has a use only where the app calls a model');
    assert.equal(flat.includes('the conversations the chat keeps'), usesOwnModel(APP_FEATURES));
    assert.equal(flat.includes('list or delete stored conversations (this version stores none)'), !usesOwnModel(APP_FEATURES));
  });

  it('opens the app with --allow-stale-prices in a terminal', async () => {
    const home = testHome();
    const { io, stdin, stdout } = terminalIo({ ...home.env, TERM: 'xterm-256color' }, tempDir('hunterkai-app-'));
    const done = run(['--allow-stale-prices'], io);
    assert.equal(stdout.frames[0], 'Starting HunterKai…', 'something is said at once');
    const screen = (): string => stdout.frames.join('');
    await waitFor(() => screen().includes('Welcome to HunterKai'));
    assert.equal(stdout.frames[1], '\r\u001b[2K', 'and taken away before the app draws');
    stdin.write('\u001b');
    await waitFor(() => screen().includes('Setup skipped'));
    stdin.write('/exit');
    await new Promise((resolve) => setTimeout(resolve, 40));
    stdin.write('\r');
    assert.equal(await done, 0);
  });

  it('keeps every command non-interactive', async () => {
    const home = testHome();
    const result = await runCli(['config', 'path'], { env: home.env });
    assert.equal(result.code, 0);
    assert.ok(!result.stdout.includes('Welcome to HunterKai'));
  });

  it('decides from the streams and the environment whether the app can open', () => {
    const tty = { isTTY: true, setRawMode: () => undefined } as unknown as CliIo['stdin'];
    const out = { isTTY: true } as unknown as CliIo['stdout'];
    const base = { stdin: tty, stdout: out, stderr: out, cwd: '/', platform: 'linux' as const, arch: 'x64', now: () => new Date() };
    assert.equal(interactiveBlocker({ ...base, env: { TERM: 'xterm-256color' } }), undefined);
    assert.match(interactiveBlocker({ ...base, env: { TERM: 'dumb' } }) ?? '', /TERM=dumb/);
    assert.match(interactiveBlocker({ ...base, env: { CI: 'true' } }) ?? '', /CI/);
    assert.equal(interactiveBlocker({ ...base, env: { CI: 'false' } }), undefined);
    assert.match(interactiveBlocker({ ...base, stdout: {} as CliIo['stdout'], env: {} }) ?? '', /standard output/);
    assert.match(interactiveBlocker({ ...base, stdin: { isTTY: true } as unknown as CliIo['stdin'], env: {} }) ?? '', /standard input/);
  });

  it('opens the app in a terminal, starting with setup, and leaves on /exit', async () => {
    const home = testHome();
    const cwd = tempDir('hunterkai-app-');
    const { io, stdin, stdout } = terminalIo({ ...home.env, TERM: 'xterm-256color' }, cwd);
    const done = run([], io);
    const screen = (): string => stdout.frames.join('');
    await waitFor(() => screen().includes('Welcome to HunterKai'));
    stdin.write('\u001b');
    await waitFor(() => screen().includes('Setup skipped'));
    stdin.write('/exit');
    await new Promise((resolve) => setTimeout(resolve, 40));
    stdin.write('\r');
    assert.equal(await done, 0);
  });

  it('asks npm for a newer version from the second start on, and shows the answer without control characters', async (t) => {
    const registry = await startRegistry(t, answer(description('0.1.1', { '0.1.0': { deprecated: 'Loses findings.\u001b]0;title\u0007\u001b[2J Please\nupdate.' } })));
    const { HUNTERKAI_NO_UPDATE_CHECK: _off, ...env } = testHome().env;
    const cwd = tempDir('hunterkai-app-');
    const deps = { updateRegistry: registry.address, pkg: { ...packageInfo(), version: '0.1.0' } };
    /** Open the app, wait for a text, and leave with Esc and /exit. */
    const start = async (text: string): Promise<string> => {
      const { io, stdin, stdout } = terminalIo({ ...env, TERM: 'xterm-256color' }, cwd);
      Object.assign(io.stderr, { isTTY: true });
      const done = run([], io, deps);
      const screen = (): string => stdout.frames.join('');
      await waitFor(() => screen().includes('Welcome to HunterKai') && screen().includes(text));
      stdin.write('\u001b');
      await waitFor(() => screen().includes('Setup skipped'));
      stdin.write('/exit');
      await new Promise((resolve) => setTimeout(resolve, 40));
      stdin.write('\r');
      assert.equal(await done, 0);
      return screen();
    };
    assert.doesNotMatch(await start('Once a day, HunterKai asks npm'), /is available/);
    assert.equal(registry.connections(), 0, 'the first start asks nothing');
    const second = await start('Update: npm install -g hunterkai@0.1.1');
    assert.match(second.replace(/\s+/g, ' '), /has withdrawn version 0\.1\.0, which you have\. The message: "Loses findings\. Please update\."/);
    assert.ok(!second.includes('\u0007') && !second.includes('title'));
    assert.equal(registry.requests.length, 1);
    assert.match(await start('Update: npm install -g hunterkai@0.1.1'), /has withdrawn version/, 'shown from the kept answer');
    assert.equal(registry.connections(), 1);
  });
});

