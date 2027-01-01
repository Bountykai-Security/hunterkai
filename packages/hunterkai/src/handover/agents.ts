/**
 * Handing the file to a coding agent: finding its program, connecting HunterKai to it for one
 * session, and starting it in the scanned folder.
 *
 * An agent can change files and run programs, so HunterKai starts one only where the person said
 * that they trust the code, and only from their own terminal ([`agentRefusal`]). It never passes an
 * option that skips the agent's own questions, and it changes no setting of the agent.
 *
 * The program is found through the person's `PATH`. A folder on it that is relative, that is the
 * current folder, or that lies in the scanned folder does not count, and neither does a program that
 * leads into the scanned folder: a project must not decide which program HunterKai starts. The agent
 * gets the same shorter `PATH`, because a program such as npm's `codex.cmd` looks for `node` itself.
 *
 * How HunterKai is connected, for this session only:
 *
 * - Claude Code reads a file of ours in the user's state directory (`--mcp-config`);
 * - Codex gets two settings on its command line (`-c`);
 * - Cursor has no such option. Its program has HunterKai's tools when the person registered HunterKai
 *   with Cursor; without them the agent uses the command that the file names.
 *
 * @module
 */

import { realpathSync } from 'node:fs';
import path from 'node:path';

import { agentHostMarker, hasTerminal } from '../commands/dismiss.js';
import { displayCommand, findOnPath, hostEnv, runInTerminal, withoutProjectPrograms, type RunInTerminal, type TerminalProgramEnd } from '../commands/host.js';
import { cursorConfigPath, serverCommand } from '../commands/mcp.js';
import type { McpHost } from '../commands/option-choices.js';
import { readJsonFileBounded, writeJsonAtomic } from '../file-system.js';
import { show, type CliIo } from '../io.js';
import { canonicalPath, getEnv, isPathInside, pathApi, type Env, type HunterkaiDirs } from '../paths.js';
import { FIXES_FILE_NAME } from './fixes-file.js';
import { scanStart, type HandoverFolder, type LastScan } from './last-scan.js';
import { handoverDir } from './record.js';

/** The first message an agent gets: fixed, so nothing of the project is in it. */
export const FIRST_PROMPT = `Read ${FIXES_FILE_NAME} in this folder and follow it.`;

/** The name HunterKai has as a tool of the agent. */
const SERVER_NAME = 'hunterkai';

/** Largest configuration file of Cursor read. */
const MAX_CURSOR_CONFIG_BYTES = 1024 * 1024;

/** The agents, as people know them, and the name of their program. */
const AGENTS: Readonly<Record<McpHost, { readonly label: string; readonly program: string }>> = {
  'claude-code': { label: 'Claude Code', program: 'claude' },
  codex: { label: 'Codex', program: 'codex' },
  cursor: { label: 'Cursor', program: 'cursor-agent' },
};

/** The agent's name for people, such as "Claude Code". */
export function agentLabel(agent: McpHost): string {
  return AGENTS[agent].label;
}

/** The command that starts the agent by hand in the scanned folder. */
export function commandByHand(agent: McpHost, platform: NodeJS.Platform): string {
  return displayCommand(AGENTS[agent].program, [FIRST_PROMPT], platform);
}

/** True when a scan began before the person trusted the folder: that it did not trust it says nothing then. */
function beforeTrust(folder: HandoverFolder, scanId: string | undefined): boolean {
  const start = scanId === undefined ? undefined : scanStart(scanId);
  // The id names the second in which the scan began.
  return start !== undefined && folder.trustedSince !== undefined && start + 1000 <= folder.trustedSince;
}

/**
 * Why no agent is started here, or `undefined`. `last` is the last scan of the folder: after an audit
 * the person treats the code as untrusted, whatever they said before. Writing the file is still allowed.
 */
export function agentRefusal(io: CliIo, folder: HandoverFolder, last: (Partial<LastScan> & Pick<LastScan, 'trusted'>) | undefined): string | undefined {
  const marker = agentHostMarker(io.env);
  if (marker !== undefined) return `${marker} is set: an agent runs this command already, and an agent does not start another one`;
  const why = 'an agent can change files and run programs, so HunterKai starts one only in code you trust';
  const command = (name: string): string => `\`${show(displayCommand('hunterkai', [name, folder.root], io.platform))}\``;
  if (!folder.trusted) {
    return `${why}, and this folder is not marked as trusted. If you know this code, run ${command('trust')} first`;
  }
  if (last !== undefined && !last.trusted && !beforeTrust(folder, last.scanId)) {
    return `${why}, and the last scan of this folder treated it as untrusted (\`hunterkai audit\`, or a scan from before you trusted it). If you trust this code, run ${command('scan')} first`;
  }
  if (!hasTerminal(io)) return 'an agent needs a terminal to ask you its questions, and there is none here';
  return undefined;
}

/** An agent's program that can be started. */
export interface AgentProgram {
  readonly agent: McpHost;
  /** The program (absolute). */
  readonly file: string;
  /** Its environment: the person's own, without HunterKai's keys and without the folders left out of `PATH`. */
  readonly env: Record<string, string>;
  /** Folders on `PATH` that lie in the scanned folder. The agent does not find programs there by name. */
  readonly leftOut: readonly string[];
}

/** Where to look for an agent's program. */
export interface AgentSearch {
  readonly env: Env;
  readonly platform: NodeJS.Platform;
  /** The canonical scanned folder. */
  readonly root: string;
  /** The current folder. */
  readonly cwd: string;
  /** The person's home folder: programs in a repository around it are their own. */
  readonly home: string;
}

/** Find an agent's program, or `undefined` when it is not installed outside the scanned folder. */
export function findAgent(agent: McpHost, search: AgentSearch): AgentProgram | undefined {
  const { platform, root } = search;
  const api = pathApi(platform);
  const searched = hostEnv(search.env);
  const current = canonicalPath(search.cwd);
  const leftOut: string[] = [];
  const separator = platform === 'win32' ? ';' : ':';
  const folders = (getEnv(searched, 'PATH', platform) ?? '').split(separator).filter((dir) => {
    if (dir === '' || !api.isAbsolute(dir)) return false;
    const real = canonicalPath(dir);
    if (isPathInside(real, root, platform) || isPathInside(dir, root, platform)) {
      leftOut.push(dir);
      return false;
    }
    return !(isPathInside(real, current, platform) && isPathInside(current, real, platform));
  });
  for (const name of Object.keys(searched)) {
    if (platform === 'win32' ? name.toLowerCase() === 'path' : name === 'PATH') searched[name] = folders.join(separator);
  }
  // Neither does a program of a dependency, or of the repository around the scanned folder.
  const env = hostEnv(withoutProjectPrograms(searched, platform, root, search.home));
  const file = findOnPath(AGENTS[agent].program, env, platform);
  if (file === undefined || leadsInto(file, root, platform)) return undefined;
  return { agent, file, env, leftOut };
}

/** True when a file is in `root`, or is a link to one there. */
function leadsInto(file: string, root: string, platform: NodeJS.Platform): boolean {
  try {
    return isPathInside(realpathSync(file), root, platform);
  } catch {
    return true;
  }
}

/** How an agent is started for a hand-over. */
export interface AgentSession {
  readonly args: readonly string[];
  /** Variables it gets besides those of its program: HunterKai's folders, so that `hunterkai` in its shell finds this hand-over. */
  readonly env?: Readonly<Record<string, string>>;
  /** What the person should know about HunterKai's tools in this session. */
  readonly notice?: string;
}

/** What HunterKai needs to connect itself to an agent. */
export interface AgentConnection {
  /** HunterKai's directories: its server uses the same scans and the same trusted folders. */
  readonly dirs: HunterkaiDirs;
  /** The person's home folder, where Cursor keeps its settings. */
  readonly home: string;
}

/** A TOML string. A literal one, where a backslash of a Windows path is itself, whenever the text allows it. */
function tomlString(text: string): string {
  return /['\u0000-\u001f\u007f]/.test(text) ? JSON.stringify(text).replaceAll('\u007f', '\\u007f') : `'${text}'`;
}

/** Whether Cursor's configuration names HunterKai. The other servers in it are not looked at. */
async function registeredWithCursor(home: string): Promise<boolean> {
  const config = await readJsonFileBounded(cursorConfigPath(home), MAX_CURSOR_CONFIG_BYTES).catch(() => undefined);
  const servers = typeof config === 'object' && config !== null ? (config as { mcpServers?: unknown }).mcpServers : undefined;
  return typeof servers === 'object' && servers !== null && Object.hasOwn(servers, SERVER_NAME);
}

/** The arguments an agent is started with: the first message, and HunterKai as its tool for this session. */
export async function agentSession(agent: McpHost, connection: AgentConnection): Promise<AgentSession> {
  const { command, args } = serverCommand();
  // The agent gets them for the commands it runs. They are said to the server outright, because an agent
  // does not pass every variable of its environment on to one.
  const env = { HUNTERKAI_CONFIG_DIR: connection.dirs.config, HUNTERKAI_STATE_DIR: connection.dirs.state };
  if (agent === 'claude-code') {
    const file = path.join(handoverDir(connection.dirs.state), 'claude-code-mcp.json');
    await writeJsonAtomic(file, { mcpServers: { [SERVER_NAME]: { type: 'stdio', command, args, env } } });
    // `--mcp-config` takes every argument that follows it, so the first message comes before it.
    return { args: [FIRST_PROMPT, '--mcp-config', file], env };
  }
  if (agent === 'codex') {
    const settings = [
      `mcp_servers.${SERVER_NAME}.command=${tomlString(command)}`,
      `mcp_servers.${SERVER_NAME}.args=[${args.map(tomlString).join(', ')}]`,
      ...Object.entries(env).map(([name, value]) => `mcp_servers.${SERVER_NAME}.env.${name}=${tomlString(value)}`),
    ];
    return { args: [...settings.flatMap((setting) => ['-c', setting]), FIRST_PROMPT], env };
  }
  const registered = await registeredWithCursor(connection.home);
  return {
    args: [FIRST_PROMPT],
    env,
    ...(registered
      ? {}
      : {
          notice:
            "Cursor does not know HunterKai's tools yet. The agent can use the command that the file names instead. To give it the tools, run once: " +
            `hunterkai mcp install --host cursor, then ${AGENTS.cursor.program} mcp enable ${SERVER_NAME}`,
        }),
  };
}

/** Start an agent in the scanned folder and give it the terminal until it ends. Rejects when it cannot be started. */
export async function startAgent(program: AgentProgram, session: AgentSession, root: string, run: RunInTerminal = runInTerminal): Promise<TerminalProgramEnd> {
  return run(program.file, session.args, { ...program.env, ...session.env }, root);
}

/** What to say when an agent is not started: how the person starts it. */
export function byHandLine(agent: McpHost, root: string, platform: NodeJS.Platform): string {
  return `To start ${agentLabel(agent)} yourself, run this in ${show(root)}:\n  ${commandByHand(agent, platform)}`;
}
