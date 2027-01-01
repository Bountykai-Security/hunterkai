/**
 * `hunterkai mcp` (serve MCP over stdio) and `hunterkai mcp install --host <host>`.
 *
 * Installation registers this CLI as a stdio server, by the absolute path of the running Node.js
 * and of this file, the way each host documents it:
 *
 * - Claude Code: its own command, `claude mcp add --transport stdio --scope user hunterkai --
 *   <command> <args>` (options before the name, the server command after `--`); Claude Code keeps
 *   user-scope servers in `~/.claude.json` (by default) and refuses a name that already exists in
 *   that scope, so a failed run names `claude mcp remove hunterkai --scope user`.
 * - Codex: its own command, `codex mcp add hunterkai -- <command> <args>`; Codex keeps servers
 *   in `~/.codex/config.toml` (by default) under `[mcp_servers.hunterkai]`.
 * - Cursor: the documented user-level `~/.cursor/mcp.json`, `mcpServers.hunterkai` =
 *   `{"type": "stdio", "command", "args"}`. Only that entry is added or replaced; every other key
 *   and server is written back as it was. When the file is a symbolic link, the file it links to
 *   is the one rewritten, so the link stays.
 *
 * Each run prints the host command it ran with the host's own answer, or the file it wrote with
 * whether it added or replaced the entry. HunterKai never reads or writes a host's credential or
 * account files, and never another server's entry.
 *
 * The registration names this copy of HunterKai by its path, for as long as it stays registered.
 * So a copy in an `npx` cache or in a project's `node_modules` is not registered, and a copy
 * without a usable engine is, with a warning.
 *
 * @module
 */

import { realpathSync } from 'node:fs';
import { lstat, realpath } from 'node:fs/promises';
import { homedir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { findFixNotesDir, fixNoteReader } from '../chat/fix-notes.js';
import { resolveEngine } from '../engine/locate.js';
import { EXIT, HunterkaiError, UsageError, errorMessage, type ExitCode } from '../errors.js';
import { readJsonFileBounded, writeJsonAtomic } from '../file-system.js';
import { readHandoverRecord } from '../handover/record.js';
import { passingCopy } from '../install-location.js';
import { show } from '../io.js';
import { isPathInside } from '../paths.js';
import { resolveScanPath } from '../mcp/scan-path.js';
import { locateGit } from '../engine/git.js';
import { EngineIntegrityError } from '../engine/errors.js';
import { loadUserConfig, prepareScanTarget, startEngine, type CommandContext, type EngineSession } from './context.js';
import { displayCommand, findOnPath, hostEnv, hostWorkingDirectory, runHostCommand, withoutProjectPrograms } from './host.js';
import { MCP_HOSTS, type McpHost } from './option-choices.js';
import type { ProgressParams } from '../types.js';

export { MCP_HOSTS, type McpHost } from './option-choices.js';

/** The server name hosts register. */
const SERVER_NAME = 'hunterkai';

/** Largest Cursor configuration file read. */
const MAX_CURSOR_CONFIG_BYTES = 1024 * 1024;

/** Absolute, canonical path of this CLI's entry file (`cli.js` next to the commands directory). */
export function cliEntryPath(): string {
  const file = fileURLToPath(new URL('../cli.js', import.meta.url));
  try {
    return realpathSync(file);
  } catch {
    return file;
  }
}

/** The command a host runs to start this server: `<node> <cli.js> mcp`. */
export function serverCommand(): { command: string; args: string[] } {
  return { command: process.execPath, args: [cliEntryPath(), 'mcp'] };
}

/** Run the MCP server over stdio until the host closes stdin, or no longer reads the answers. */
export async function mcpServeCommand(ctx: CommandContext): Promise<ExitCode> {
  // Loaded only here: the app and the hand-over use other parts of this module and start faster without it.
  const { StdioServerTransport } = await import('@modelcontextprotocol/sdk/server/stdio.js');
  const { createMcpServer, DEFAULT_SCAN_WAIT_MS } = await import('../mcp/server.js');
  const config = await loadUserConfig(ctx);
  let session: EngineSession | undefined;
  let starting: Promise<EngineSession> | undefined;
  let progressSink: ((p: ProgressParams) => void) | undefined;
  const engine = async (): Promise<EngineSession> => {
    if (session) return session;
    starting ??= startEngine(ctx, { config, onProgress: (p) => progressSink?.(p) }).then((s) => (session = s));
    return starting;
  };
  const mcp = createMcpServer({
    version: ctx.pkg.version,
    engine: async () => (await engine()).client,
    prepareScan: async (target, audit) => {
      const folder = await resolveScanPath(target, ctx.io.env, ctx.io.platform);
      const prepared = await prepareScanTarget(ctx, folder, audit);
      if (audit) {
        const running = await engine();
        if (isPathInside(running.launch.engine.realPath, prepared.root, ctx.io.platform)) {
          throw new EngineIntegrityError('refusing to audit a tree that contains the running engine');
        }
      }
      return {
        root: prepared.root,
        trusted: prepared.trusted,
        ...(prepared.policyFile !== undefined ? { policyFile: prepared.policyFile } : {}),
      };
    },
    gitProgram: (root) => locateGit(ctx.io.env, ctx.io.platform, root),
    fixNotes: async () => fixNoteReader(await findFixNotesDir(ctx.pkg.root)),
    lastHandover: (root) => readHandoverRecord(ctx.dirs().state, root, ctx.io.platform),
    scanWaitMs: ctx.deps.mcpScanWaitMs ?? DEFAULT_SCAN_WAIT_MS,
  });
  progressSink = mcp.onProgress;
  const transport = new StdioServerTransport(ctx.io.stdin as NodeJS.ReadStream, ctx.io.stdout as NodeJS.WriteStream);
  const closed = new Promise<void>((resolve) => {
    ctx.io.stdin.once('end', resolve);
    ctx.io.stdin.once('close', resolve);
    ctx.io.stdout.once('error', () => resolve());
    transport.onclose = () => resolve();
  });
  await mcp.server.connect(transport);
  await closed;
  await mcp.server.close().catch(() => undefined);
  await session?.supervisor.shutdown();
  return EXIT.ok;
}

/** Options of `mcp install`. */
export interface McpInstallOptions {
  host: McpHost;
  dryRun?: boolean;
}

/** The host command that registers the server, for hosts that have one. */
export function hostRegistration(host: 'claude-code' | 'codex', command: string, args: readonly string[]): { file: string; args: string[] } {
  if (host === 'claude-code') {
    return { file: 'claude', args: ['mcp', 'add', '--transport', 'stdio', '--scope', 'user', SERVER_NAME, '--', command, ...args] };
  }
  return { file: 'codex', args: ['mcp', 'add', SERVER_NAME, '--', command, ...args] };
}

/** Where a host keeps the registration its command writes, as its documentation says. */
export function hostConfigLocation(host: 'claude-code' | 'codex'): string {
  return host === 'claude-code'
    ? 'Claude Code keeps it in ~/.claude.json by default, user scope'
    : `Codex keeps it in ~/.codex/config.toml by default, [mcp_servers.${SERVER_NAME}]`;
}

/** The documented command that removes this server's user-scope registration from Claude Code. */
export const CLAUDE_CODE_REMOVE = `claude mcp remove ${SERVER_NAME} --scope user`;

/** Cursor's user-level MCP configuration file. */
export function cursorConfigPath(home: string): string {
  return path.join(home, '.cursor', 'mcp.json');
}

/** The entry Cursor's configuration gets for this server. */
export function cursorServerEntry(command: string, args: readonly string[]): Record<string, unknown> {
  return { type: 'stdio', command, args: [...args] };
}

/** What setting the HunterKai server in Cursor's configuration changes. */
export interface CursorChange {
  /** The whole configuration to write back. */
  config: Record<string, unknown>;
  /** True when an entry named `hunterkai` was there before. */
  replaced: boolean;
  /** Other servers, written back unchanged. */
  kept: number;
}

/** Cursor's configuration with the HunterKai server set; every other key and server is kept as it was. */
export function cursorServerChange(existing: unknown, command: string, args: readonly string[]): CursorChange {
  if (existing !== undefined && (typeof existing !== 'object' || existing === null || Array.isArray(existing))) {
    throw new HunterkaiError('the Cursor MCP configuration is not a JSON object; not changing it');
  }
  const base = { ...((existing as Record<string, unknown> | undefined) ?? {}) };
  const servers = base.mcpServers;
  if (servers !== undefined && (typeof servers !== 'object' || servers === null || Array.isArray(servers))) {
    throw new HunterkaiError('mcpServers in the Cursor MCP configuration is not an object; not changing it');
  }
  const current = { ...((servers as Record<string, unknown> | undefined) ?? {}) };
  const replaced = Object.prototype.hasOwnProperty.call(current, SERVER_NAME);
  const kept = Object.keys(current).filter((name) => name !== SERVER_NAME).length;
  base.mcpServers = { ...current, [SERVER_NAME]: cursorServerEntry(command, args) };
  return { config: base, replaced, kept };
}

/**
 * The file to rewrite for `file`: when `file` is itself a symbolic link (a configuration kept in
 * a dotfiles repository, say), the file it links to, so that the link stays a link; otherwise
 * `file`. A link that leads nowhere counts as no file.
 */
export async function linkTarget(file: string): Promise<string> {
  try {
    if (!(await lstat(file)).isSymbolicLink()) return file;
    return await realpath(file);
  } catch {
    return file;
  }
}

/** The user's home directory. */
function userHome(ctx: CommandContext): string {
  return ctx.deps.home ?? homedir();
}

/** Refuse to register a program that lies in an `npx` cache or in a project's `node_modules`. */
export function checkRegisteredProgram(file: string, host: McpHost, platform: NodeJS.Platform): void {
  const copy = passingCopy(file, platform);
  if (copy === undefined) return;
  const where =
    copy.kind === 'npx-cache'
      ? 'this copy of HunterKai lies in the cache of npx, which npm may clear at any time'
      : `${show(file)} belongs to the project in ${show(copy.holder)}, which can change it`;
  throw new HunterkaiError(
    `${where}, and the agent host would start it from there each time. Nothing was registered. ` +
      'Install HunterKai for your user, then register that copy:\n' +
      'npm install -g hunterkai\n' +
      `hunterkai mcp install --host ${host}`,
  );
}

/** Why the registered server could not scan, when no usable engine is found; else `undefined`. */
async function missingEngine(ctx: CommandContext): Promise<string | undefined> {
  try {
    await resolveEngine({
      packageRoot: ctx.pkg.root,
      packageVersion: ctx.pkg.version,
      config: await loadUserConfig(ctx),
      platform: ctx.io.platform,
      arch: ctx.io.arch,
    });
    return undefined;
  } catch (error) {
    return errorMessage(error);
  }
}

/** Run `mcp install`. */
export async function mcpInstallCommand(ctx: CommandContext, options: McpInstallOptions): Promise<ExitCode> {
  const { command, args } = serverCommand();
  const platform = ctx.io.platform;
  for (const file of [cliEntryPath(), command]) checkRegisteredProgram(file, options.host, platform);
  const missing = await missingEngine(ctx);
  if (missing !== undefined) {
    ctx.print.info(`warning: the registered server will start, but it cannot scan until this is solved: ${show(missing)}`);
  }
  if (options.host === 'cursor') {
    const link = cursorConfigPath(userHome(ctx));
    const file = await linkTarget(link);
    if (file !== link) ctx.print.line(`${show(link)} links to ${show(file)}; using that file`);
    const entry = `mcpServers.${SERVER_NAME} = stdio server ${show(displayCommand(command, args, platform))}`;
    // Read only to merge; the other entries are written back unchanged and never printed.
    const existing = await readJsonFileBounded(file, MAX_CURSOR_CONFIG_BYTES).catch((error: unknown) => {
      throw new HunterkaiError(`cannot use ${show(file)} (${error instanceof Error ? error.message : 'unreadable'}); not changing it`);
    });
    const change = cursorServerChange(existing, command, args);
    const verb = change.replaced ? 'replace' : 'add';
    const others = `${change.kept} other server${change.kept === 1 ? '' : 's'} kept unchanged`;
    if (options.dryRun) {
      ctx.print.line(`would write: ${show(file)} (${verb} ${entry}; ${others})`);
      return EXIT.ok;
    }
    await writeJsonAtomic(file, change.config, { mode: 0o600, dirMode: 0o700 });
    ctx.print.line(`wrote: ${show(file)} (${change.replaced ? 'replaced' : 'added'} ${entry}; ${others})`);
    ctx.print.line('Restart Cursor, or reload its MCP servers, to use HunterKai.');
    return EXIT.ok;
  }
  const registration = hostRegistration(options.host, command, args);
  if (options.dryRun) {
    ctx.print.line(`would run: ${show(displayCommand(registration.file, registration.args, platform))}`);
    return EXIT.ok;
  }
  const env = withoutProjectPrograms(ctx.io.env, platform, ctx.io.cwd, userHome(ctx));
  const executable = findOnPath(registration.file, env, platform);
  if (!executable) {
    throw new HunterkaiError(
      `${registration.file} was not found on PATH; install ${options.host} first, or run this yourself:\n  ` +
        show(displayCommand(registration.file, registration.args, platform)),
    );
  }
  const runner = ctx.deps.runHostCommand ?? runHostCommand;
  ctx.print.line(`ran: ${show(displayCommand(executable, registration.args, platform))}`);
  const cwd = hostWorkingDirectory(userHome(ctx), executable);
  const result = await runner(executable, registration.args, hostEnv(env), cwd);
  for (const text of [result.stdout, result.stderr]) {
    const trimmed = text.trim();
    if (trimmed) ctx.print.line(trimmed.split(/\r?\n/).slice(0, 20).map((l) => `  ${show(l)}`).join('\n'));
  }
  if (result.code !== 0) {
    const hint =
      options.host === 'claude-code'
        ? `; Claude Code refuses a name that is already registered: \`${CLAUDE_CODE_REMOVE}\` removes it, then install again`
        : '';
    throw new HunterkaiError(`${registration.file} exited with status ${result.code ?? 'unknown'}; HunterKai was not registered${hint}`);
  }
  ctx.print.line(`registered the ${SERVER_NAME} MCP server with ${options.host} (${hostConfigLocation(options.host)})`);
  return EXIT.ok;
}

/** Parse `--host`. */
export function parseHost(value: string): McpHost {
  if ((MCP_HOSTS as readonly string[]).includes(value)) return value as McpHost;
  throw new UsageError(`--host must be one of ${MCP_HOSTS.join(', ')}`);
}
