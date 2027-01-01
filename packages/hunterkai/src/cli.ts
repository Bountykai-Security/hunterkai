#!/usr/bin/env node
/**
 * Entry point of the `hunterkai` command.
 *
 * A reader that stops early (`hunterkai scan | head`) closes the pipe. The rest of the output is
 * then dropped, and the command goes on to its end and to its own exit status: what reads a report
 * never turns a failed gate into one that passed. Output that cannot be written for any other
 * reason, such as a full disk, ends the command with 3 and one line on standard error.
 *
 * @module
 */

import { writeSync } from 'node:fs';

import { EXIT, errorMessage } from './errors.js';
import { processIo, show } from './io.js';
import { run } from './main.js';

for (const [stream, name] of [
  [process.stdout, 'standard output'],
  [process.stderr, 'standard error'],
] as const) {
  stream.on('error', (error: NodeJS.ErrnoException) => {
    if (error.code === 'EPIPE') return;
    try {
      writeSync(process.stderr.fd, `hunterkai: cannot write to ${name}: ${show(errorMessage(error))}\n`);
    } catch {
      // Standard error cannot be written either: the exit status alone says it.
    }
    process.exit(EXIT.failure);
  });
}

process.exitCode = await run(process.argv.slice(2), processIo());
