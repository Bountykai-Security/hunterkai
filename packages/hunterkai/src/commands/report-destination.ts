/**
 * Where `--output` and `--bundle` send what they write. It is decided before the scan, so that a
 * path nobody can write to does not cost the work of one.
 *
 * The engine writes files, named pipes and devices itself, because it opens them by their path. An
 * open file of this process (`/dev/stdout`, `/dev/fd/63` for the `>(...)` of a shell) means nothing
 * to it, or something else: its own standard output carries its answers to the CLI.
 *
 * @module
 */

import { constants } from 'node:fs';
import { access, lstat, stat } from 'node:fs/promises';
import path from 'node:path';

import { HunterkaiError, errorCode } from '../errors.js';
import { show } from '../io.js';

/** Who writes: the engine by path, or the CLI to one of its own open files. */
export type ReportDestination = 'engine' | 'standard-output' | 'descriptor';

const STANDARD_OUTPUT = new Set(['/dev/stdout', '/dev/fd/1', '/proc/self/fd/1']);
const STANDARD_INPUT = new Set(['/dev/stdin', '/dev/fd/0', '/proc/self/fd/0']);
const DESCRIPTOR = /^(?:\/dev\/stderr|\/dev\/fd\/\d+|\/proc\/self\/fd\/\d+)$/;

/** True for the path of an open file of this process other than its standard output. */
function isDescriptor(file: string): boolean {
  return STANDARD_INPUT.has(file) || DESCRIPTOR.test(file);
}

/** Why nothing can be written to `file`, or `undefined`. */
async function obstacle(file: string): Promise<string | undefined> {
  try {
    const found = await lstat(file);
    if (found.isDirectory()) return 'it is a folder';
    if (found.isBlockDevice() || found.isSocket()) return 'it is no file, pipe or terminal';
    // A pipe or a device is opened as it is; its folder does not matter.
    if (!found.isFile() && !found.isSymbolicLink()) return undefined;
  } catch (error) {
    if (errorCode(error) !== 'ENOENT') return `it cannot be looked up (${errorCode(error) ?? 'unknown error'})`;
  }
  const folder = path.dirname(file);
  try {
    await access(folder, constants.W_OK);
    return undefined;
  } catch (error) {
    return errorCode(error) === 'ENOENT' ? `there is no folder ${show(folder)}` : `the folder ${show(folder)} is not writable`;
  }
}

/** Why nothing can be written to the open file that `file` names, or `undefined`. */
async function descriptorObstacle(file: string): Promise<string | undefined> {
  if (STANDARD_INPUT.has(file)) return 'it is standard input';
  try {
    const found = await stat(file);
    if (found.isDirectory()) return 'it is a folder';
    // A socket cannot be opened by a path, not even by this one.
    return found.isFile() || found.isFIFO() || found.isCharacterDevice() ? undefined : 'it is no file, pipe or terminal';
  } catch (error) {
    const code = errorCode(error);
    return code === 'ENOENT' || code === 'EBADF' ? 'it is not open' : `it cannot be looked up (${code ?? 'unknown error'})`;
  }
}

/** Who writes the report to the absolute path `file`. An error when nobody can. */
export async function reportDestination(file: string, platform: NodeJS.Platform): Promise<ReportDestination> {
  if (platform !== 'win32' && STANDARD_OUTPUT.has(file)) return 'standard-output';
  const open = platform !== 'win32' && isDescriptor(file);
  const reason = await (open ? descriptorObstacle(file) : obstacle(file));
  if (reason === undefined) return open ? 'descriptor' : 'engine';
  throw new HunterkaiError(
    `--output ${show(file)} cannot be written: ${reason}; without --output the report goes to standard output`,
  );
}

/** Check the absolute path of `--bundle`. An error when the engine cannot write there. */
export async function checkBundleDestination(file: string, platform: NodeJS.Platform): Promise<void> {
  const open = platform !== 'win32' && (STANDARD_OUTPUT.has(file) || isDescriptor(file));
  const reason = open ? 'the bundle needs the path of a file' : await obstacle(file);
  if (reason !== undefined) throw new HunterkaiError(`--bundle ${show(file)} cannot be written: ${reason}`);
}
