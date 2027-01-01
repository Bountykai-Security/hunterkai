/**
 * A child process that runs the interactive app on a fake terminal and prints, as JSON, everything
 * the terminal received. The colours an app writes are settled when its modules load, from the
 * environment of the process, so a test of `NO_COLOR` needs a process of its own.
 */

import type { CommandContext } from '../../src/commands/context.js';
import { runInteractive } from '../../src/tui/run-interactive.js';
import { FakeServices, KEYS, settle, waitUntil } from './app-fakes.js';
import { FakeStdin, FakeStdout } from './ink-harness.js';

const stdout = new FakeStdout(100, 30);
stdout.isTTY = true;
const stdin = new FakeStdin();
const services = new FakeServices();
const io = { stdin, stdout, stderr: new FakeStdout(100, 30), env: process.env, cwd: services.cwd, platform: process.platform, arch: process.arch, now: () => new Date() };
const ctx = { io, pkg: { version: '0.1.0' } } as unknown as CommandContext;

const written = (): string => stdout.frames.join('');
const until = (text: string): Promise<void> => waitUntil(() => written().includes(text), written);

/** Press keys one by one, each after the screen had time to change. */
const press = async (...keys: string[]): Promise<void> => {
  for (const key of keys) {
    stdin.write(key);
    await settle(80);
  }
};

const done = runInteractive(ctx, { services });
await until('Type /help for commands');
await press('/scan\r');
await until('read it');
await settle(80);
await press(KEYS.enter, 'n');
await until('What is wrong');
await press('e');
await until('Evidence chain');
await press('q', 'q', '/');
await until('▌ /scan');
await press(KEYS.ctrlC, '/nothing\r');
await until('Unknown command /nothing');
await press('/exit\r');
await done;
process.stdout.write(JSON.stringify(written()));
