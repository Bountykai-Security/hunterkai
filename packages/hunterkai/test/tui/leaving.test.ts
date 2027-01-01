/** What stays in the terminal when the app ends. */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import type { CommandContext } from '../../src/commands/context.js';
import { runInteractive } from '../../src/tui/run-interactive.js';
import { FakeServices, KEYS, settle, waitUntil } from '../support/app-fakes.js';
import { FakeStdin, FakeStdout } from '../support/ink-harness.js';

describe('leaving the app', () => {
  it('writes the last lines once, also when a key was pressed just before', async () => {
    const stdout = new FakeStdout(80, 24);
    stdout.isTTY = true;
    const stdin = new FakeStdin();
    const services = new FakeServices();
    const io = { stdin, stdout, stderr: new FakeStdout(80, 24), env: {}, cwd: services.cwd, platform: process.platform, arch: process.arch, now: () => new Date() };
    const written = (): string => stdout.frames.join('');
    const until = (text: string): Promise<void> => waitUntil(() => written().includes(text), written);

    const done = runInteractive({ io, pkg: { version: '0.1.0' } } as unknown as CommandContext, { services });
    await until('Type /help for commands');
    stdin.write('/scan');
    await settle(80);
    stdin.write('\r');
    await until('Enter  read it');
    await settle(80);
    stdin.write(KEYS.escape);
    await until('Press Enter to read the 4 findings');
    await settle(80);
    // Typed fast, so that the drawing of the last letter still waits when the app ends.
    for (const key of '/exit') {
      stdin.write(key);
      await settle(10);
    }
    stdin.write('\r');
    assert.equal(await done, 0);
    assert.equal(written().split('The results are kept.').length - 1, 1);
  });
});
