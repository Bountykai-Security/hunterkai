/**
 * One question to npm, asked by the program `ask-npm.ts` in a process of its own beside the
 * command. It never keeps the command waiting: nothing here holds the event loop open, and `drop`
 * ends the process at once.
 *
 * @module
 */

import { spawn, type ChildProcess } from 'node:child_process';
import type { Socket } from 'node:net';
import { fileURLToPath } from 'node:url';

import { minimalEngineEnv } from '../engine/env.js';
import type { Env } from '../paths.js';

/** The program, next to this module in the installed package. */
const PROGRAM = fileURLToPath(new URL('./ask-npm.js', import.meta.url));

/** When a program that does not end by itself is ended. */
const TIME_LIMIT_MS = 5000;

/** The most the program writes: that it is connected, and a short answer. */
const MAX_OUTPUT_CHARS = 16 * 1024;

/** Options of [`askNpm`]. */
export interface QuestionOptions {
  /** The installed version. It is not sent: the program looks it up in the answer. */
  installed: string;
  /** The working directory of the program: HunterKai's state directory, never a folder that is scanned. */
  directory: string;
  env: Env;
  platform: NodeJS.Platform;
  /** Called when the connection stands. The request is sent only when it gives true. */
  beforeSending: () => Promise<boolean>;
  /** The address of a registry on this computer that takes npm's place (tests). */
  registry?: string;
}

/** A question that was asked. */
export interface Question {
  /** What the program answered, not checked yet; `undefined` without an answer. Never rejects. */
  readonly answer: Promise<unknown>;
  /** End the question now. */
  drop(): void;
}

/** Ask npm which version of HunterKai is the latest, and whether the installed one is withdrawn. */
export function askNpm(options: QuestionOptions): Question {
  // This very Node.js, by its absolute path. The environment holds nothing of the person's: no key,
  // no proxy, no option for Node.js and no setting of npm.
  const child: ChildProcess = spawn(
    process.execPath,
    [PROGRAM, options.installed, ...(options.registry === undefined ? [] : [options.registry])],
    {
      cwd: options.directory,
      env: minimalEngineEnv(options.env, options.platform),
      stdio: ['pipe', 'pipe', 'ignore'],
      windowsHide: true,
    },
  );
  let settle: (answer: unknown) => void = () => undefined;
  const answer = new Promise<unknown>((resolve) => (settle = resolve));
  const limit = setTimeout(() => finish(undefined), TIME_LIMIT_MS);
  const finish = (value: unknown): void => {
    clearTimeout(limit);
    child.kill('SIGKILL');
    settle(value);
  };
  const giveUp = (): void => finish(undefined);
  child.on('error', giveUp);
  child.on('close', giveUp);
  const question: Question = { answer, drop: giveUp };
  const stdin = child.stdin as Socket | null | undefined;
  const stdout = child.stdout as Socket | null | undefined;
  if (!stdin || !stdout) {
    // The system has no pipes left. The error follows.
    giveUp();
    return question;
  }
  stdin.on('error', giveUp);
  stdout.on('error', giveUp);
  for (const handle of [limit, child, stdin, stdout]) handle.unref();

  let output = '';
  let connected = false;
  stdout.setEncoding('utf8');
  stdout.on('data', (text: string) => {
    output += text;
    if (output.length > MAX_OUTPUT_CHARS) return giveUp();
    for (let end = output.indexOf('\n'); end !== -1; end = output.indexOf('\n')) {
      const line = output.slice(0, end);
      output = output.slice(end + 1);
      if (connected) return finish(parseLine(line));
      connected = true;
      options.beforeSending().then((send) => (send ? stdin.write('send\n') : giveUp()), giveUp);
    }
  });
  return question;
}

function parseLine(line: string): unknown {
  try {
    return JSON.parse(line);
  } catch {
    return undefined;
  }
}
