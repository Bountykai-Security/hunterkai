/**
 * The user's HunterKai configuration file (`<config dir>/config.json`).
 *
 * It holds provider settings, optional provider keys, the price-table override and, for
 * development, an explicit engine path. It lives outside every scanned tree (see `paths.ts`): a
 * repository can never route traffic, change the engine or lower a result through it.
 *
 * @module
 */

import path from 'node:path';

import { z } from 'zod';

import { UsageError } from './errors.js';
import { readJsonFileBounded, writeJsonAtomic } from './file-system.js';

/** Largest configuration file HunterKai reads. */
const MAX_CONFIG_BYTES = 256 * 1024;

/** Providers the BYOK funnel can call. */
export const PROVIDER_IDS = ['anthropic', 'openai'] as const;
/** A BYOK provider id. */
export type ProviderId = (typeof PROVIDER_IDS)[number];

/**
 * The longest a call may take. The answer of a call arrives whole, and Node.js gives up on a
 * response that sends nothing for 300 seconds, so a longer time would have no effect.
 */
export const MAX_CALL_TIMEOUT_MS = 300_000;
const CALL_TIMEOUT_LIMIT = 'HunterKai waits at most 300 seconds for the answer to a call';

const Sha256Schema = z.string().regex(/^[0-9a-f]{64}$/, 'must be 64 lowercase hex characters');

const ConfigSchema = z.strictObject({
  version: z.literal(1),
  byok: z
    .strictObject({
      provider: z.enum(PROVIDER_IDS).optional(),
      model: z.string().min(1).max(200).optional(),
      base_url: z.string().min(1).max(2000).optional(),
      max_output_tokens: z.number().int().min(1).max(128_000).optional(),
      timeout_ms: z
        .number()
        .int()
        .min(1000)
        .max(MAX_CALL_TIMEOUT_MS, `must be at most ${MAX_CALL_TIMEOUT_MS}: ${CALL_TIMEOUT_LIMIT}`)
        .optional(),
      concurrency: z.number().int().min(1).max(16).optional(),
      skeptic: z.boolean().optional(),
    })
    .optional(),
  keys: z
    .strictObject({
      anthropic: z.string().min(1).max(4096).optional(),
      openai: z.string().min(1).max(4096).optional(),
    })
    .optional(),
  engine: z
    .strictObject({
      path: z.string().min(1).max(4096).optional(),
      sha256: Sha256Schema.optional(),
    })
    .optional(),
  prices: z
    .strictObject({
      file: z.string().min(1).max(4096).optional(),
      allow_stale: z.boolean().optional(),
    })
    .optional(),
  updates: z.strictObject({ check: z.boolean().optional() }).optional(),
});

/** The parsed configuration file. */
export type UserConfig = z.infer<typeof ConfigSchema>;

/** An empty configuration. */
export function emptyConfig(): UserConfig {
  return { version: 1 };
}

/** Path of the configuration file inside the configuration directory. */
export function configFile(configDir: string): string {
  return path.join(configDir, 'config.json');
}

/** Load the configuration; a missing file is an empty configuration. */
export async function loadConfig(configDir: string): Promise<UserConfig> {
  const file = configFile(configDir);
  const raw = await readJsonFileBounded(file, MAX_CONFIG_BYTES);
  if (raw === undefined) return emptyConfig();
  const parsed = ConfigSchema.safeParse(raw);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    const where = issue && issue.path.length > 0 ? issue.path.map(String).join('.') : '(root)';
    throw new UsageError(
      `${file} is not a valid HunterKai configuration (${where}: ${issue?.message ?? 'invalid'}); ` +
        'fix it or remove it',
    );
  }
  return parsed.data;
}

/** Save the configuration atomically, readable by the user only. */
export async function saveConfig(configDir: string, config: UserConfig): Promise<void> {
  const checked = ConfigSchema.parse(config);
  await writeJsonAtomic(configFile(configDir), checked, { mode: 0o600, dirMode: 0o700 });
}

/** How a settable key's value is parsed and shown. */
export type KeyKind = 'string' | 'url' | 'int' | 'bool' | 'provider' | 'secret' | 'path' | 'sha256';

/** A key `hunterkai config set` accepts. */
export interface ConfigKey {
  section: 'byok' | 'keys' | 'engine' | 'prices' | 'updates';
  field: string;
  kind: KeyKind;
  description: string;
  /**
   * Only a person may change it: it says where code is sent, which program runs as the engine, or
   * whether HunterKai asks npm for newer versions. A command an agent host runs is refused.
   */
  personOnly?: true;
  min?: number;
  max?: number;
  /** Why there is no larger value, for the message that refuses one. */
  maxReason?: string;
}

/** Every key `hunterkai config` reads and writes, in display order. */
export const CONFIG_KEYS: Readonly<Record<string, ConfigKey>> = {
  'byok.provider': {
    section: 'byok',
    field: 'provider',
    kind: 'provider',
    description: 'BYOK provider: anthropic or openai (an OpenAI-compatible API)',
  },
  'byok.model': {
    section: 'byok',
    field: 'model',
    kind: 'string',
    description: 'model id sent to the provider',
  },
  'byok.base_url': {
    section: 'byok',
    field: 'base_url',
    kind: 'url',
    description: 'provider API base URL (https, or http to this machine only)',
    personOnly: true,
  },
  'byok.max_output_tokens': {
    section: 'byok',
    field: 'max_output_tokens',
    kind: 'int',
    min: 1,
    max: 128_000,
    description: 'hard cap on output tokens per call',
  },
  'byok.timeout_ms': {
    section: 'byok',
    field: 'timeout_ms',
    kind: 'int',
    min: 1000,
    max: MAX_CALL_TIMEOUT_MS,
    maxReason: CALL_TIMEOUT_LIMIT,
    description: `how long a call may take, in milliseconds (default ${MAX_CALL_TIMEOUT_MS}, which is also the most)`,
  },
  'byok.concurrency': {
    section: 'byok',
    field: 'concurrency',
    kind: 'int',
    min: 1,
    max: 16,
    description: 'calls in flight at once, at most (default 4; fewer while the provider is rate limited or overloaded)',
  },
  'byok.skeptic': {
    section: 'byok',
    field: 'skeptic',
    kind: 'bool',
    description:
      'after each hunter, let the model object to a finding by citing a node of its evidence path; the finding leaves the ' +
      'default list only when the engine certifies the objection (default false; --skeptic and --no-skeptic override it)',
  },
  'keys.anthropic': {
    section: 'keys',
    field: 'anthropic',
    kind: 'secret',
    description: 'Anthropic API key (HUNTERKAI_ANTHROPIC_API_KEY takes precedence)',
  },
  'keys.openai': {
    section: 'keys',
    field: 'openai',
    kind: 'secret',
    description: 'OpenAI-compatible API key (HUNTERKAI_OPENAI_API_KEY takes precedence)',
  },
  'engine.path': {
    section: 'engine',
    field: 'path',
    kind: 'path',
    description: 'development engine (absolute path); setting it pins its SHA-256',
    personOnly: true,
  },
  'engine.sha256': {
    section: 'engine',
    field: 'sha256',
    kind: 'sha256',
    description: 'expected SHA-256 of engine.path',
    personOnly: true,
  },
  'prices.file': {
    section: 'prices',
    field: 'file',
    kind: 'path',
    description: 'your own dated price table (absolute path to a JSON file)',
  },
  'prices.allow_stale': {
    section: 'prices',
    field: 'allow_stale',
    kind: 'bool',
    description: 'accept a price table that is 90 or more days old',
  },
  'updates.check': {
    section: 'updates',
    field: 'check',
    kind: 'bool',
    description: 'ask npm at most once a day, in a terminal, whether there is a newer version of HunterKai (default true)',
    personOnly: true,
  },
};

/** Look up a settable key, or throw a usage error listing the valid ones. */
export function configKey(name: string): ConfigKey {
  const key = CONFIG_KEYS[name];
  if (!key) {
    throw new UsageError(
      `unknown configuration key "${name}"; valid keys: ${Object.keys(CONFIG_KEYS).join(', ')}`,
    );
  }
  return key;
}

/** Check that a base URL is https, or plain http to this machine only. */
export function checkBaseUrl(value: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new UsageError(`"${value}" is not a URL`);
  }
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
    throw new UsageError('a provider base URL must use https (plain http only to localhost)');
  }
  if (url.username !== '' || url.password !== '') {
    throw new UsageError('a provider base URL must not carry credentials');
  }
  if (url.search !== '' || url.hash !== '') {
    throw new UsageError('a provider base URL must not have a query or a fragment');
  }
  return url.toString().replace(/\/+$/, '');
}

/** Parse a value given on the command line for `key` (secrets are handled by the caller). */
export function parseConfigValue(name: string, key: ConfigKey, value: string): string | number | boolean {
  switch (key.kind) {
    case 'provider': {
      if (!(PROVIDER_IDS as readonly string[]).includes(value)) {
        throw new UsageError(`${name} must be one of: ${PROVIDER_IDS.join(', ')}`);
      }
      return value;
    }
    case 'int': {
      if (!/^\d+$/.test(value)) throw new UsageError(`${name} must be a whole number`);
      const n = Number(value);
      if ((key.min !== undefined && n < key.min) || (key.max !== undefined && n > key.max)) {
        const why = key.max !== undefined && n > key.max && key.maxReason !== undefined ? `: ${key.maxReason}` : '';
        throw new UsageError(`${name} must be between ${key.min ?? 0} and ${key.max ?? n}${why}`);
      }
      return n;
    }
    case 'bool': {
      if (value === 'true') return true;
      if (value === 'false') return false;
      throw new UsageError(`${name} must be true or false`);
    }
    case 'url':
      return checkBaseUrl(value);
    case 'sha256': {
      const lower = value.toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(lower)) {
        throw new UsageError(`${name} must be 64 hex characters`);
      }
      return lower;
    }
    case 'path': {
      if (!path.isAbsolute(value)) throw new UsageError(`${name} must be an absolute path`);
      return path.normalize(value);
    }
    case 'string': {
      if (value.length === 0 || value.length > 200 || /[\p{Cc}\s]/u.test(value)) {
        throw new UsageError(`${name} must be 1 to 200 characters with no spaces or controls`);
      }
      return value;
    }
    case 'secret':
      return value;
  }
}

/** Read a key's current value. */
export function getConfigValue(config: UserConfig, key: ConfigKey): unknown {
  const section = config[key.section] as Record<string, unknown> | undefined;
  return section?.[key.field];
}

/** A copy of `config` with `key` set to `value` (or removed when `value` is undefined). */
export function withConfigValue(
  config: UserConfig,
  key: ConfigKey,
  value: string | number | boolean | undefined,
): UserConfig {
  const next = structuredClone(config) as Record<string, unknown>;
  const section = { ...((next[key.section] as Record<string, unknown> | undefined) ?? {}) };
  if (value === undefined) delete section[key.field];
  else section[key.field] = value;
  if (Object.keys(section).length === 0) delete next[key.section];
  else next[key.section] = section;
  return ConfigSchema.parse(next);
}
