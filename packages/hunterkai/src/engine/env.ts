/**
 * The environment the engine process starts with.
 *
 * The engine gets a minimal environment built from an allowlist, never a filtered copy of the
 * user's: whatever the user's shell holds (provider keys, cloud credentials, tokens) never reaches
 * it. A final filter drops any name that looks like a credential, so a later edit of the allowlist
 * cannot let one through either.
 *
 * @module
 */

import path from 'node:path';

import { getEnv, type Env } from '../paths.js';

/** Variables Windows programs need to start and to find temporary directories. */
const WINDOWS_ALLOWLIST = ['SystemRoot', 'SystemDrive', 'windir', 'TEMP', 'TMP'] as const;

/**
 * On Windows, Node's process spawner (libuv) copies these from the parent when the child's
 * environment lacks them. The engine needs none of them, so they are passed empty instead.
 */
const WINDOWS_BLANKED = ['HOMEDRIVE', 'HOMEPATH', 'LOGONSERVER', 'USERDOMAIN', 'USERNAME', 'USERPROFILE'] as const;

/** Variables other systems need. `PATH` is fixed, not inherited. */
const POSIX_ALLOWLIST = ['TMPDIR'] as const;

/** Names that must never reach the engine, whatever the allowlist says. */
const CREDENTIAL_NAME = /(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?|AUTH)$|API_?KEY|^HUNTERKAI_/i;

/** True when an environment variable name must never reach the engine. */
export function isCredentialName(name: string): boolean {
  return CREDENTIAL_NAME.test(name);
}

/**
 * Build the engine's environment from `source` (the CLI's own environment).
 *
 * - Windows: `SystemRoot`, `SystemDrive`, `windir`, `TEMP`, `TMP`, and a `PATH` of the system
 *   directories only; the user-profile variables Node would otherwise add are passed empty;
 * - elsewhere: `PATH=/usr/bin:/bin` and `TMPDIR` when it is set.
 *
 * Values that contain a NUL or a newline are dropped.
 */
export function minimalEngineEnv(source: Env, platform: NodeJS.Platform): Record<string, string> {
  const env: Record<string, string> = {};
  const allowlist: readonly string[] = platform === 'win32' ? WINDOWS_ALLOWLIST : POSIX_ALLOWLIST;
  for (const name of allowlist) {
    const value = getEnv(source, name, platform);
    if (value !== undefined && value !== '' && !/[\0\r\n]/.test(value)) env[name] = value;
  }
  if (platform === 'win32') {
    const systemRoot = env.SystemRoot ?? env.windir;
    if (systemRoot !== undefined && path.win32.isAbsolute(systemRoot)) {
      env.PATH = [path.win32.join(systemRoot, 'System32'), systemRoot].join(';');
    }
    for (const name of WINDOWS_BLANKED) env[name] = '';
  } else {
    env.PATH = '/usr/bin:/bin';
  }
  for (const name of Object.keys(env)) {
    if (isCredentialName(name)) delete env[name];
  }
  return env;
}
