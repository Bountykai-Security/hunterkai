/**
 * The CLI's view of its process: streams, environment, working directory and clock. Commands
 * take it as a parameter so tests can run them in-process.
 *
 * @module
 */

import type { Env } from './paths.js';
import { escapeLine, withoutRunnerCommands } from './escape.js';
import { redactor } from './redact.js';
import { NARROWEST_WINDOW, wrapLines } from './terminal-text.js';

/** A writable stream that may be a terminal, with the width of its window. */
export type OutStream = NodeJS.WritableStream & { isTTY?: boolean; columns?: number };
/** A readable stream that may be a terminal. */
export type InStream = NodeJS.ReadableStream & { isTTY?: boolean; setRawMode?: (mode: boolean) => unknown };

/** The process as the CLI sees it. */
export interface CliIo {
  stdin: InStream;
  stdout: OutStream;
  stderr: OutStream;
  env: Env;
  /** Absolute working directory. */
  cwd: string;
  platform: NodeJS.Platform;
  arch: string;
  now: () => Date;
}

/** The real process. */
export function processIo(): CliIo {
  return {
    stdin: process.stdin,
    stdout: process.stdout,
    stderr: process.stderr,
    env: process.env,
    cwd: process.cwd(),
    platform: process.platform,
    arch: process.arch,
    now: () => new Date(),
  };
}

/**
 * `text` with its lines broken between words when `stream` is a terminal, after `join` has undone
 * the breaks it has. A pipe, a file and a terminal without a width get `text` as it is.
 */
function forReading(text: string, stream: OutStream, join: (text: string) => string = (whole) => whole): string {
  const columns = stream.isTTY === true ? (stream.columns ?? 0) : 0;
  // A row can begin with what stood inside a line, so commands for a runner are looked for again.
  return columns < NARROWEST_WINDOW ? text : withoutRunnerCommands(wrapLines(join(text), columns));
}

/**
 * Writes to stdout and stderr; everything on stderr is redacted, and nothing it writes is a command
 * for the runner of a CI job ([`withoutRunnerCommands`]).
 */
export class Printer {
  constructor(private readonly io: CliIo) {}

  /**
   * Write text for people that the CLI or the engine rendered to stdout. On a terminal its lines
   * break between words; `join` first undoes breaks that were made for another width.
   */
  out(text: string, join?: (text: string) => string): void {
    this.io.stdout.write(forReading(withoutRunnerCommands(text), this.io.stdout, join));
  }

  /**
   * Write JSON, SARIF or Markdown to stdout as it is, on a terminal too: one line break more can
   * change what it means. JSON went through `sanitizeJsonText`.
   */
  data(text: string): void {
    this.io.stdout.write(withoutRunnerCommands(text));
  }

  /** Write one line to stdout, redacted. */
  line(text: string): void {
    this.io.stdout.write(`${withoutRunnerCommands(redactor.redact(text))}\n`);
  }

  /** Write one informational line to stderr, redacted. */
  info(text: string): void {
    this.io.stderr.write(`${withoutRunnerCommands(redactor.redact(text))}\n`);
  }

  /**
   * Write one sentence to stderr, redacted. On a terminal it breaks between words, but not inside a
   * command of HunterKai in backticks. A line with another command that a person may copy goes
   * through [`info`] instead.
   */
  sentence(text: string): void {
    this.io.stderr.write(`${forReading(withoutRunnerCommands(redactor.redact(text)), this.io.stderr)}\n`);
  }

  /** Write an error line to stderr, redacted, with the program name. */
  error(text: string): void {
    this.io.stderr.write(`hunterkai: ${withoutRunnerCommands(redactor.redact(text))}\n`);
  }

  /** True when stderr is a terminal (progress lines are shown only then). */
  get interactive(): boolean {
    return this.io.stderr.isTTY === true;
  }
}

/** Show an untrusted value (a path, an id) inside a message: escaped and length-capped. */
export function show(value: string): string {
  return escapeLine(value, 512);
}
