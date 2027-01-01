/**
 * "Use HunterKai inside my agent": register the MCP server with an agent host from setup.
 *
 * This is `hunterkai mcp install --host <host>` run in-process, with its output captured for the
 * app instead of printed: the same host command (`claude mcp add`, `codex mcp add`) or the same
 * Cursor configuration entry, the same checks. Setup shows the dry run first and asks before it
 * runs anything.
 *
 * @module
 */

import { PassThrough } from 'node:stream';

import { asHunterkaiError, commandContext, type CommandContext } from '../commands/context.js';
import { mcpInstallCommand, type McpHost } from '../commands/mcp.js';
import { EXIT } from '../errors.js';
import { displayLine } from '../tui/sanitize.js';

/** The hosts setup offers, with their display names. */
export const AGENT_HOSTS: ReadonlyArray<{ id: McpHost; name: string }> = [
  { id: 'claude-code', name: 'Claude Code' },
  { id: 'codex', name: 'Codex' },
  { id: 'cursor', name: 'Cursor (now Grok Build)' },
];

/** The hosts by name, for a sentence: "Claude Code, Codex or ...". */
export const AGENT_HOST_NAMES = `${AGENT_HOSTS.slice(0, -1)
  .map((host) => host.name)
  .join(', ')} or ${AGENT_HOSTS.at(-1)?.name ?? ''}`;

/** What an install (or a dry run) did. */
export interface AgentInstallResult {
  ok: boolean;
  /** Output lines, escaped. */
  lines: string[];
}

/** Most output lines kept. */
const MAX_LINES = 60;

/** Run `mcp install` for `host` with output captured. `dryRun` only says what would happen. */
export async function installAgentHost(ctx: CommandContext, host: McpHost, dryRun: boolean): Promise<AgentInstallResult> {
  const output = new PassThrough();
  const chunks: Buffer[] = [];
  output.on('data', (chunk: Buffer) => {
    if (chunks.length < 1000) chunks.push(Buffer.from(chunk));
  });
  const captured = commandContext({ ...ctx.io, stdout: output, stderr: output }, ctx.deps);
  let ok: boolean;
  let failure: string | undefined;
  try {
    ok = (await mcpInstallCommand(captured, { host, ...(dryRun ? { dryRun: true } : {}) })) === EXIT.ok;
  } catch (error) {
    ok = false;
    failure = asHunterkaiError(error).message;
  }
  output.end();
  await new Promise((resolve) => setImmediate(resolve));
  const text = Buffer.concat(chunks).toString('utf8');
  const lines = text
    .split(/\r?\n/)
    .filter((line) => line.trim().length > 0)
    .map((line) => displayLine(line, 1000));
  if (failure !== undefined) lines.push(...failure.split('\n').map((line) => displayLine(line, 1000)));
  return { ok, lines: lines.slice(0, MAX_LINES) };
}
