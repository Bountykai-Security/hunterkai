/**
 * The repository a chat session is about: its canonical root, and whether the user trusts it.
 *
 * A session keeps its history and fix backups in the user's state directory, so that directory
 * must lie outside the repository. Trust comes only from the user's own trust records
 * (`hunterkai trust <path>`), never from the caller or from the repository: audit mode, or a
 * configuration directory inside the repository, means untrusted.
 *
 * @module
 */

import { stat } from 'node:fs/promises';
import path from 'node:path';

import { UsageError, errorCode } from '../errors.js';
import { show } from '../io.js';
import { canonicalPath, isPathInside } from '../paths.js';
import { TrustStore } from '../trust.js';

/** The repository of a session. */
export interface SessionRepository {
  /** Canonical absolute path. */
  readonly root: string;
  /** The user marked it trusted, and the session is not in audit mode. */
  readonly trusted: boolean;
  /** The session was opened in audit (untrusted) mode. */
  readonly audit: boolean;
}

/** The user's directories. */
export interface UserDirectories {
  readonly config: string;
  readonly state: string;
}

/** Resolve the repository of a session. Throws a usage error the user can act on. */
export async function resolveRepository(
  rootArg: string,
  dirs: UserDirectories,
  platform: NodeJS.Platform,
  audit: boolean,
): Promise<SessionRepository> {
  if (rootArg.length === 0 || rootArg.length > 4096 || !path.isAbsolute(rootArg)) {
    throw new UsageError('the repository of a chat session must be given as an absolute path');
  }
  let info;
  try {
    info = await stat(rootArg);
  } catch (error) {
    if (errorCode(error) === 'ENOENT') throw new UsageError(`${show(rootArg)} does not exist`);
    throw new UsageError(`cannot read ${show(rootArg)}`);
  }
  if (!info.isDirectory()) throw new UsageError(`${show(rootArg)} is not a directory`);
  const root = canonicalPath(rootArg);
  if (isPathInside(canonicalPath(dirs.state), root, platform)) {
    throw new UsageError(
      'the HunterKai state directory lies inside the repository, and the chat history and fix backups ' +
        'must live outside it; set HUNTERKAI_STATE_DIR to a directory outside it',
    );
  }
  const configInside = isPathInside(canonicalPath(dirs.config), root, platform);
  let trusted = false;
  if (!audit && !configInside) {
    const store = await TrustStore.load(dirs.config, platform);
    trusted = store.isTrusted(root);
  }
  return { root, trusted, audit };
}
