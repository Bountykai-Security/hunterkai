/**
 * `hunterkai config`: read and write the user's configuration (outside every scanned tree).
 *
 * Keys are never taken from the command line, where they would land in shell history: `config
 * set keys.<provider> -` reads the key from standard input (without echo on a terminal), and
 * `config get` shows it masked.
 *
 * The provider's base URL and the engine decide where code is sent and which program runs, so
 * changing them is a person's step: a command an agent host runs is refused (`dismiss.ts`, rule 1).
 *
 * @module
 */

import { stat } from 'node:fs/promises';

import { loadPriceTable } from '../byok/prices.js';
import {
  CONFIG_KEYS,
  configFile,
  configKey,
  getConfigValue,
  loadConfig,
  parseConfigValue,
  saveConfig,
  withConfigValue,
  type ConfigKey,
} from '../config.js';
import { sha256File } from '../engine/hash.js';
import { EXIT, UsageError, errorCode, type ExitCode } from '../errors.js';
import { show, type InStream } from '../io.js';
import { maskSecret, redactor } from '../redact.js';
import type { CommandContext } from './context.js';
import { refuseUnderAgentHost } from './dismiss.js';

/** Largest secret read from standard input. */
const MAX_SECRET_BYTES = 8192;

/** Read a secret from a terminal without echo, or from piped standard input. */
export async function readSecret(stdin: InStream, prompt: (text: string) => void): Promise<string> {
  if (stdin.isTTY && typeof stdin.setRawMode === 'function') {
    prompt('type the key and press Enter (it is not shown): ');
    return readSecretRaw(stdin);
  }
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of stdin) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : (chunk as Buffer);
    total += buf.length;
    if (total > MAX_SECRET_BYTES) throw new UsageError('the key on standard input is too long');
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString('utf8').trim();
}

function readSecretRaw(stdin: InStream): Promise<string> {
  return new Promise((resolve, reject) => {
    let value = '';
    const setRaw = stdin.setRawMode as (mode: boolean) => unknown;
    const finish = (error?: Error): void => {
      stdin.removeListener('data', onData);
      setRaw.call(stdin, false);
      stdin.pause();
      if (error) reject(error);
      else resolve(value.trim());
    };
    const onData = (chunk: Buffer | string): void => {
      for (const ch of chunk.toString()) {
        if (ch === '\r' || ch === '\n' || ch === '\u0004') return finish();
        if (ch === '\u0003') return finish(new UsageError('cancelled'));
        if (ch === '\u007f' || ch === '\b') value = value.slice(0, -1);
        else if (value.length < MAX_SECRET_BYTES) value += ch;
      }
    };
    setRaw.call(stdin, true);
    stdin.resume();
    stdin.on('data', onData);
  });
}

function displayValue(name: string, value: unknown): string {
  if (value === undefined) return '(not set)';
  const key = CONFIG_KEYS[name];
  if (key?.kind === 'secret' && typeof value === 'string') return maskSecret(value);
  return show(String(value));
}

/** `config get [key]`. */
export async function configGet(ctx: CommandContext, name: string | undefined): Promise<ExitCode> {
  const config = await loadConfig(ctx.dirs().config);
  for (const value of [config.keys?.anthropic, config.keys?.openai]) redactor.add(value);
  const names = name === undefined ? Object.keys(CONFIG_KEYS) : [name];
  for (const n of names) {
    const key = configKey(n);
    ctx.print.line(`${n} = ${displayValue(n, getConfigValue(config, key))}`);
  }
  return EXIT.ok;
}

/** Refuse a change to a key only a person may change, in a command an agent host runs. */
function checkWhoChanges(ctx: CommandContext, name: string, key: ConfigKey): void {
  if (key.personOnly) refuseUnderAgentHost(ctx.io.env, `Changing ${name}`, 'this command');
}

/** `config set <key> <value>`. */
export async function configSet(ctx: CommandContext, name: string, rawValue: string): Promise<ExitCode> {
  const key = configKey(name);
  checkWhoChanges(ctx, name, key);
  const dir = ctx.dirs().config;
  const config = await loadConfig(dir);
  let value: string | number | boolean;
  if (key.kind === 'secret') {
    if (rawValue !== '-') {
      throw new UsageError(
        `${name} is read from standard input, never from the command line (it would stay in your shell history): ` +
          `hunterkai config set ${name} -`,
      );
    }
    const secret = await readSecret(ctx.io.stdin, (text) => ctx.io.stderr.write(text));
    if (ctx.io.stdin.isTTY) ctx.io.stderr.write('\n');
    if (secret.length === 0) throw new UsageError('no key was given');
    if (/[\s\p{Cc}]/u.test(secret)) throw new UsageError('a key must not contain spaces or control characters');
    redactor.add(secret);
    value = secret;
  } else {
    value = parseConfigValue(name, key, rawValue);
  }
  let next = withConfigValue(config, key, value);
  if (name === 'engine.path') {
    const file = value as string;
    let info;
    try {
      info = await stat(file);
    } catch (error) {
      throw new UsageError(`${show(file)} ${errorCode(error) === 'ENOENT' ? 'does not exist' : 'cannot be read'}`);
    }
    if (!info.isFile()) throw new UsageError(`${show(file)} is not a file`);
    const digest = await sha256File(file);
    next = withConfigValue(next, configKey('engine.sha256'), digest);
    ctx.print.line(`pinned engine.sha256 = ${digest}`);
    ctx.print.line('Run this command again after you rebuild the engine; a changed file is refused.');
  }
  if (name === 'prices.file') {
    const table = await loadPriceTable(value as string);
    ctx.print.line(`price table dated ${table.date} with ${Object.keys(table.models).length} model(s)`);
  }
  await saveConfig(dir, next);
  ctx.print.line(`${name} = ${displayValue(name, value)}`);
  return EXIT.ok;
}

/** `config unset <key>`. */
export async function configUnset(ctx: CommandContext, name: string): Promise<ExitCode> {
  const key = configKey(name);
  checkWhoChanges(ctx, name, key);
  const dir = ctx.dirs().config;
  let next = withConfigValue(await loadConfig(dir), key, undefined);
  if (name === 'engine.path') next = withConfigValue(next, configKey('engine.sha256'), undefined);
  await saveConfig(dir, next);
  ctx.print.line(`${name} removed`);
  return EXIT.ok;
}

/** `config path`. */
export function configPath(ctx: CommandContext): ExitCode {
  const dirs = ctx.dirs();
  ctx.print.line(`configuration file: ${show(configFile(dirs.config))}`);
  ctx.print.line(`state directory:    ${show(dirs.state)}`);
  return EXIT.ok;
}
