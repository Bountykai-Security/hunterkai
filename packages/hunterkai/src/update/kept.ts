/**
 * What HunterKai keeps about its question to npm: when it may ask again, and the last answer.
 *
 * The file lies in the state directory, outside every scanned tree. That it exists means that the
 * person was told about the question, so no run asks without it. A file that is damaged counts as
 * missing: the person is told again.
 *
 * Several runs can go on at the same time. Whoever changes the file holds a lock and reads it again
 * first, so only one of them asks.
 *
 * @module
 */

import { mkdir, open, rm, stat } from 'node:fs/promises';
import path from 'node:path';

import { z } from 'zod';

import { errorCode } from '../errors.js';
import { readJsonFileBounded, writeJsonAtomic } from '../file-system.js';

/** Largest file that is read. */
const MAX_FILE_BYTES = 16 * 1024;

/** How often a run tries to get the lock, and the pause between two attempts. */
const LOCK_ATTEMPTS = 10;
const LOCK_PAUSE_MS = 20;

/** A lock of this age was left behind by a run that was stopped while it held it. */
const ABANDONED_LOCK_MS = 60_000;

const AnswerSchema = z.object({
  /** The version that was installed when npm was asked: `withdrawn` is about this one. */
  installed: z.string().max(100),
  /** The version the publisher offers. */
  latest: z.string().max(100).optional(),
  /** The publisher withdrew the installed version: its message, or `true` when it wrote none. */
  withdrawn: z.union([z.string().max(4000), z.literal(true)]).optional(),
});

/** An answer of npm. Its texts come from the network: `news.ts` checks them before they are shown. */
export type Answer = z.infer<typeof AnswerSchema>;

const KeptSchema = z.object({
  version: z.literal(1),
  /** No question before this time (ISO 8601). */
  next_question_at: z.string().max(40).refine((text) => !Number.isNaN(Date.parse(text))),
  /** The last answer. A question without an answer leaves it as it was. */
  answer: AnswerSchema.optional().catch(undefined),
});

/** What is kept. */
export type Kept = z.infer<typeof KeptSchema>;

/** The answer of the program that asked npm, or `undefined` when it has not the expected form. */
export function parseAnswer(installed: string, raw: unknown): Answer | undefined {
  return typeof raw === 'object' && raw !== null ? AnswerSchema.safeParse({ ...raw, installed }).data : undefined;
}

/** The file inside the state directory. */
export function keptFile(stateDir: string): string {
  return path.join(stateDir, 'update-check.json');
}

/** What is kept, or `undefined` when the person was not told yet. */
export async function readKept(stateDir: string): Promise<Kept | undefined> {
  try {
    return KeptSchema.safeParse(await readJsonFileBounded(keptFile(stateDir), MAX_FILE_BYTES)).data;
  } catch {
    return undefined;
  }
}

/** Take the lock. False when another run holds it, or when the directory cannot be written. */
async function takeLock(file: string): Promise<boolean> {
  for (let attempt = 0; attempt < LOCK_ATTEMPTS; attempt++) {
    try {
      const handle = await open(file, 'wx', 0o600);
      await handle.close();
      return true;
    } catch (error) {
      // On Windows a lock that is being removed answers with a refusal.
      const held = errorCode(error) === 'EEXIST' || (process.platform === 'win32' && errorCode(error) === 'EPERM');
      if (!held) return false;
    }
    await new Promise((resolve) => setTimeout(resolve, LOCK_PAUSE_MS));
  }
  const age = await stat(file).then((info) => Math.abs(Date.now() - info.mtimeMs), () => 0);
  // The next run gets the lock. This one does not take it: another run may be doing the same.
  if (age > ABANDONED_LOCK_MS) await rm(file, { force: true });
  return false;
}

/**
 * Change what is kept, one run at a time. `change` gets what is kept now and returns what to keep
 * instead, or `undefined` to leave it. True when it was written.
 */
export async function changeKept(stateDir: string, change: (kept: Kept | undefined) => Kept | undefined): Promise<boolean> {
  const lock = path.join(stateDir, 'update-check.lock');
  try {
    await mkdir(stateDir, { recursive: true, mode: 0o700 });
    if (!(await takeLock(lock))) return false;
    try {
      const next = change(await readKept(stateDir));
      if (next === undefined) return false;
      await writeJsonAtomic(keptFile(stateDir), next);
      return true;
    } finally {
      await rm(lock, { force: true });
    }
  } catch {
    return false;
  }
}
