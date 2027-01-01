/**
 * Where BYOK provider keys come from.
 *
 * Only HunterKai-specific sources count: `HUNTERKAI_ANTHROPIC_API_KEY` /
 * `HUNTERKAI_OPENAI_API_KEY`, then the user's configuration file. A generic `ANTHROPIC_API_KEY`
 * or `OPENAI_API_KEY` in the environment is never read: a key the user exported for another tool
 * must not make HunterKai send code anywhere. Every key read is registered with the redactor.
 *
 * @module
 */

import type { ProviderId, UserConfig } from '../config.js';
import { getEnv, type Env } from '../paths.js';
import { redactor } from '../redact.js';

/** The environment variable that holds each provider's key. */
export const KEY_ENV_VARS: Readonly<Record<ProviderId, string>> = {
  anthropic: 'HUNTERKAI_ANTHROPIC_API_KEY',
  openai: 'HUNTERKAI_OPENAI_API_KEY',
};

/** A key and where it came from. */
export interface ProviderKey {
  value: string;
  source: 'environment' | 'config';
}

/** Where the key of a run came from, and how to set another (the environment wins over the file). */
export function keyOrigin(provider: ProviderId, source: ProviderKey['source']): string {
  const set = `hunterkai config set keys.${provider} -`;
  return source === 'environment'
    ? `The key came from the environment variable ${KEY_ENV_VARS[provider]}; to use another, change that variable, or remove it and run: ${set}`
    : `The key came from keys.${provider} in your HunterKai configuration; to use another, run: ${set}`;
}

/** Find the key for `provider`, or `undefined`. */
export function resolveProviderKey(
  provider: ProviderId,
  env: Env,
  platform: NodeJS.Platform,
  config: UserConfig,
): ProviderKey | undefined {
  const fromEnv = getEnv(env, KEY_ENV_VARS[provider], platform)?.trim();
  if (fromEnv) {
    redactor.add(fromEnv);
    return { value: fromEnv, source: 'environment' };
  }
  const fromConfig = config.keys?.[provider]?.trim();
  if (fromConfig) {
    redactor.add(fromConfig);
    return { value: fromConfig, source: 'config' };
  }
  return undefined;
}

/** Register every HunterKai key present, so they are redacted even when BYOK is off. */
export function registerKnownKeys(env: Env, platform: NodeJS.Platform, config: UserConfig): void {
  for (const provider of Object.keys(KEY_ENV_VARS) as ProviderId[]) {
    resolveProviderKey(provider, env, platform, config);
  }
}
