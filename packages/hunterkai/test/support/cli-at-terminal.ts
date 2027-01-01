/**
 * Runs the command line as `cli.ts` does, but as if a person sat at a terminal:
 * `node cli-at-terminal.js <CliDeps as JSON> <arguments>`.
 */

import type { CliDeps } from '../../src/commands/context.js';
import { processIo } from '../../src/io.js';
import { run } from '../../src/main.js';

const [deps = '{}', ...argv] = process.argv.slice(2);
for (const stream of [process.stdin, process.stdout, process.stderr]) Object.defineProperty(stream, 'isTTY', { value: true });
process.exitCode = await run(argv, processIo(), JSON.parse(deps) as CliDeps);
