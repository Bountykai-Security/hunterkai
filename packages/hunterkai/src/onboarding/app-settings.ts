/**
 * Settings of the interactive app (`<config dir>/app.json`): whether setup has run, the mode, the
 * default budget and the agent host. Provider settings and keys stay in `config.json`, where the
 * commands read them; this file holds only what the app adds.
 *
 * Like every HunterKai setting it lives in the user's configuration directory, outside every
 * scanned tree, so a repository can never change it.
 *
 * @module
 */

import path from 'node:path';

import { z } from 'zod';

import { UsageError } from '../errors.js';
import { usesOwnModel, type AppFeatures } from '../features.js';
import { readJsonFileBounded, writeJsonAtomic } from '../file-system.js';
import { MCP_HOSTS } from '../commands/mcp.js';

/** Largest settings file read. */
const MAX_SETTINGS_BYTES = 64 * 1024;

/** The revision of the setup flow; a lower revision in the file shows setup again. */
export const SETUP_REVISION = 1;

/** How the app works with models. */
export const APP_MODES = ['offline', 'byok', 'local', 'agent'] as const;
/** A mode of the app. */
export type AppMode = (typeof APP_MODES)[number];

/** The modes a version with these features offers: the app's own model calls need a feature that uses them. */
export function availableModes(features: AppFeatures): readonly AppMode[] {
  return usesOwnModel(features) ? APP_MODES : APP_MODES.filter((mode) => mode !== 'byok' && mode !== 'local');
}

/** The mode the app works in: the saved one, or offline when this version does not offer it. */
export function effectiveMode(saved: AppMode, features: AppFeatures): AppMode {
  return availableModes(features).includes(saved) ? saved : 'offline';
}

/** Default spending cap in US dollars (the same default as `scan --byok`). */
export const DEFAULT_BUDGET_USD = 10;
/** Highest spending cap accepted, in US dollars. */
export const MAX_BUDGET_USD = 100_000;

/** What each mode means, for status lines and help. */
export const APP_MODE_LABELS: Readonly<Record<AppMode, string>> = {
  offline: 'offline',
  byok: 'own API key',
  local: 'local model',
  agent: 'inside your agent',
};

const SettingsSchema = z.strictObject({
  version: z.literal(1),
  setup_revision: z.number().int().min(0).max(1000),
  mode: z.enum(APP_MODES),
  budget_usd: z.number().positive().max(MAX_BUDGET_USD),
  agent_host: z.enum(MCP_HOSTS).optional(),
});

/** The parsed settings file. */
export type AppSettings = z.infer<typeof SettingsSchema>;

/** Settings before setup has run. */
export function defaultSettings(): AppSettings {
  return { version: 1, setup_revision: 0, mode: 'offline', budget_usd: DEFAULT_BUDGET_USD };
}

/** Path of the settings file inside the configuration directory. */
export function settingsFile(configDir: string): string {
  return path.join(configDir, 'app.json');
}

/** Load the settings; a missing file gives the defaults (setup not run). */
export async function loadSettings(configDir: string): Promise<AppSettings> {
  const file = settingsFile(configDir);
  const raw = await readJsonFileBounded(file, MAX_SETTINGS_BYTES);
  if (raw === undefined) return defaultSettings();
  const parsed = SettingsSchema.safeParse(raw);
  if (!parsed.success) {
    throw new UsageError(`${file} is not a valid HunterKai app settings file; fix it or remove it to run setup again`);
  }
  return parsed.data;
}

/** Save the settings atomically, readable by the user only (on Windows, with the permissions of the folder). */
export async function saveSettings(configDir: string, settings: AppSettings): Promise<void> {
  await writeJsonAtomic(settingsFile(configDir), SettingsSchema.parse(settings), { mode: 0o600, dirMode: 0o700 });
}

/** True when setup has to run (first start, or the setup flow changed since). */
export function needsSetup(settings: AppSettings): boolean {
  return settings.setup_revision < SETUP_REVISION;
}

/**
 * Parse a budget the user typed ("10", "2.50", "$5"). Returns the amount in US dollars, or an
 * error message.
 */
export function parseBudget(text: string): { usd: number } | { error: string } {
  const value = text.trim().replace(/^\$/, '');
  if (!/^\d{1,6}(\.\d{1,2})?$/.test(value)) return { error: 'type a dollar amount such as 10 or 2.50' };
  const usd = Number(value);
  if (!Number.isFinite(usd) || usd <= 0) return { error: 'the budget must be more than 0' };
  if (usd > MAX_BUDGET_USD) return { error: `the budget must be at most ${MAX_BUDGET_USD} dollars` };
  return { usd };
}

/** A dollar amount for display, always with two decimals ("$10.00"). */
export function formatDollars(usd: number): string {
  return `$${(Math.round(usd * 100) / 100).toFixed(2)}`;
}
