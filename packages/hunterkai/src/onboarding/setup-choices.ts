/**
 * What setup decides, and how it is saved.
 *
 * Everything goes to the user's configuration directory, outside every repository: provider
 * settings and the key to `config.json` (where `hunterkai scan --byok` reads them), trust to
 * `trust.json`, and the app's own settings to `app.json`. A key is registered with the redactor
 * the moment it is known, and no message ever repeats it.
 *
 * @module
 */

import { ANTHROPIC_DEFAULT_MODEL } from '../byok/anthropic.js';
import type { McpHost } from '../commands/mcp.js';
import {
  checkBaseUrl,
  configFile,
  configKey,
  loadConfig,
  saveConfig,
  withConfigValue,
  type ProviderId,
  type UserConfig,
} from '../config.js';
import { redactor } from '../redact.js';
import { TrustStore } from '../trust.js';
import { displayLine } from '../tui/sanitize.js';
import { SETUP_REVISION, formatDollars, loadSettings, saveSettings, type AppMode, type AppSettings } from './app-settings.js';

/** The model provider chosen in setup. */
export interface ProviderChoice {
  id: ProviderId;
  model: string;
  /** API base URL: unset for Anthropic, set for OpenAI-compatible servers and local models. */
  baseUrl?: string;
  /** A key typed in setup. Absent: keep the key already configured (or none, for a local model). */
  key?: string;
}

/** Everything setup decides. */
export interface SetupChoices {
  /** The folder setup was started in (canonical). */
  root: string;
  /** Trust the folder (true), stop trusting it (false), or leave it as it is (undefined). */
  trustFolder?: boolean;
  mode: AppMode;
  /** For the `byok` and `local` modes. */
  provider?: ProviderChoice;
  /** For the `agent` mode. */
  agentHost?: McpHost;
  budgetUsd: number;
}

/** Where setup saves, and when. */
export interface SetupStore {
  configDir: string;
  platform: NodeJS.Platform;
  now: () => Date;
}

/**
 * Who can read the configuration file, for a sentence about it. HunterKai limits it to the user
 * where the system has file modes. On Windows it sets no permissions of its own: the file has those
 * of its folder, by default the user's application data folder.
 */
export function configFileAccess(platform: NodeJS.Platform): string {
  return platform === 'win32'
    ? 'with the permissions of the folder it is in (by default your application data folder)'
    : 'readable by you only';
}

/** The default model of a provider, when HunterKai has one. */
export function defaultModel(provider: ProviderId): string | undefined {
  return provider === 'anthropic' ? ANTHROPIC_DEFAULT_MODEL : undefined;
}

/** Check a model id: 1 to 200 characters, no spaces or controls. Returns an error message or undefined. */
export function checkModelId(value: string): string | undefined {
  const model = value.trim();
  if (model.length === 0) return 'type a model id';
  if (model.length > 200 || /[\p{Cc}\p{Cf}\s]/u.test(model)) return 'a model id has 1 to 200 characters and no spaces';
  return undefined;
}

function set(config: UserConfig, name: string, value: string | undefined): UserConfig {
  return withConfigValue(config, configKey(name), value);
}

/**
 * Apply the provider choice to a configuration (pure). The base URL is checked again here: https,
 * or plain http to this machine only.
 */
export function withProviderChoice(config: UserConfig, choice: ProviderChoice): UserConfig {
  let next = set(config, 'byok.provider', choice.id);
  next = set(next, 'byok.model', choice.model.trim());
  next = set(next, 'byok.base_url', choice.baseUrl === undefined ? undefined : checkBaseUrl(choice.baseUrl));
  if (choice.key !== undefined && choice.key.trim().length > 0) {
    next = set(next, `keys.${choice.id}`, choice.key.trim());
  }
  return next;
}

/**
 * What saving `choices` would change that only a person may change, named as a refusal names it:
 * which repositories are trusted, and where code is sent (`byok.base_url`). `undefined` when it
 * changes neither.
 */
export async function personOnlyChange(store: SetupStore, choices: SetupChoices): Promise<string | undefined> {
  if (choices.trustFolder === true) {
    const trust = await TrustStore.load(store.configDir, store.platform);
    if (!trust.isTrusted(choices.root)) return 'Trusting a repository';
  }
  if ((choices.mode === 'byok' || choices.mode === 'local') && choices.provider) {
    const config = await loadConfig(store.configDir);
    const changed = withProviderChoice(config, choices.provider);
    if (changed.byok?.base_url !== config.byok?.base_url) return 'Changing byok.base_url';
  }
  return undefined;
}

/**
 * Save setup. Returns one line per thing saved, for the transcript; no line contains a key.
 */
export async function saveSetupChoices(store: SetupStore, choices: SetupChoices): Promise<string[]> {
  const lines: string[] = [];
  const key = choices.provider?.key?.trim();
  if (key) redactor.add(key);

  if (choices.trustFolder !== undefined) {
    const trust = await TrustStore.load(store.configDir, store.platform);
    if (choices.trustFolder) {
      const added = await trust.add(choices.root, store.now());
      lines.push(added ? 'This folder is now trusted.' : 'This folder was already trusted.');
    } else if (await trust.remove(choices.root)) {
      lines.push('This folder is no longer trusted.');
    }
  }

  if ((choices.mode === 'byok' || choices.mode === 'local') && choices.provider) {
    const config = await loadConfig(store.configDir);
    await saveConfig(store.configDir, withProviderChoice(config, choices.provider));
    const where = choices.provider.baseUrl ? ` at ${displayLine(choices.provider.baseUrl, 300)}` : '';
    lines.push(`Model: ${choices.provider.id}/${displayLine(choices.provider.model, 200)}${where}.`);
    if (key) lines.push(`Your ${choices.provider.id} key is saved in ${displayLine(configFile(store.configDir), 500)} (${configFileAccess(store.platform)}).`);
  }

  const previous: AppSettings = await loadSettings(store.configDir).catch(() => undefined) ?? {
    version: 1,
    setup_revision: 0,
    mode: 'offline',
    budget_usd: choices.budgetUsd,
  };
  const settings: AppSettings = {
    version: 1,
    setup_revision: SETUP_REVISION,
    mode: choices.mode,
    budget_usd: choices.budgetUsd,
    ...(choices.agentHost ? { agent_host: choices.agentHost } : previous.agent_host ? { agent_host: previous.agent_host } : {}),
  };
  await saveSettings(store.configDir, settings);
  const callsModel = choices.mode === 'byok' || choices.mode === 'local';
  lines.push(`Mode: ${choices.mode}.${callsModel ? ` Spending cap: ${formatDollars(choices.budgetUsd)}.` : ''}`);
  return lines;
}
