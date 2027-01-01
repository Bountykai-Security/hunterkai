/**
 * Route policies on the CLI's side: where a repository's policy lives, and its acceptance record
 * (docs/engine-design.md, section 11).
 *
 * A repository's route policy lives in one of two places:
 *
 * - **in the repository**, `.hunterkai/policy.yaml`, which a scan reads only when the repository
 *   is trusted (`hunterkai trust`), like every in-tree record;
 * - **outside it**, in the user's configuration directory (`policies/<key>/policy.yaml`, the key
 *   being a hash of the repository's canonical path), which every scan of that repository reads,
 *   `hunterkai audit` included, because the repository cannot write it. While one exists, the
 *   in-tree policy is not read.
 *
 * Either way the acceptance record lies beside the policy (`policy-acceptance.json`). The engine
 * alone reads and judges a policy; the CLI only finds it, writes the drafts the engine renders,
 * and writes the acceptance record a person confirms at a terminal.
 *
 * @module
 */

import { lstat } from 'node:fs/promises';
import path from 'node:path';

import { repositoryKey } from './chat/history.js';
import { errorCode } from './errors.js';

/** The in-tree policy, relative to the repository root. */
export const IN_TREE_POLICY = path.join('.hunterkai', 'policy.yaml');

/** The directory of the user's configuration that holds policies kept outside repositories. */
export const POLICIES_DIR = 'policies';

/** Where a repository's route policy is. */
export interface PolicyLocation {
  /** Absolute path of the policy file (it may not exist yet). */
  file: string;
  /** Kept in the user's configuration, outside the repository. */
  outside: boolean;
}

/** The policy file kept outside a repository, in the user's configuration directory. */
export function outsidePolicyFile(configDir: string, root: string, platform: NodeJS.Platform): string {
  return path.join(configDir, POLICIES_DIR, repositoryKey(root, platform), 'policy.yaml');
}

/** The acceptance record of a policy file: `<stem>-acceptance.json` beside it. */
export function acceptancePath(policyFile: string): string {
  const name = path.basename(policyFile);
  const dot = name.lastIndexOf('.');
  const stem = dot > 0 ? name.slice(0, dot) : name;
  return path.join(path.dirname(policyFile), `${stem}-acceptance.json`);
}

/** True when something exists at `file` (a link is not followed). */
export async function exists(file: string): Promise<boolean> {
  try {
    await lstat(file);
    return true;
  } catch (error) {
    if (errorCode(error) === 'ENOENT' || errorCode(error) === 'ENOTDIR') return false;
    throw error;
  }
}

/** The policy kept outside a repository, when there is one. */
export async function existingOutsidePolicy(
  configDir: string,
  root: string,
  platform: NodeJS.Platform,
): Promise<string | undefined> {
  const file = outsidePolicyFile(configDir, root, platform);
  return (await exists(file)) ? file : undefined;
}

/**
 * The policy a command works on: the one outside the repository when `outside` is asked for or
 * one exists; else the in-tree one of a trusted repository; else (an untrusted repository, whose
 * in-tree policy no scan reads) the one outside it.
 */
export async function locatePolicy(
  configDir: string,
  root: string,
  platform: NodeJS.Platform,
  trusted: boolean,
  outside: boolean,
): Promise<PolicyLocation> {
  const kept = outsidePolicyFile(configDir, root, platform);
  if (outside || (await exists(kept)) || !trusted) return { file: kept, outside: true };
  return { file: path.join(root, IN_TREE_POLICY), outside: false };
}
