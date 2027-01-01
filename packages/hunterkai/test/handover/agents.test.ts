import assert from 'node:assert/strict';
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';

import { FIRST_PROMPT, agentRefusal, agentSession, byHandLine, findAgent, startAgent, type AgentProgram } from '../../src/handover/index.js';
import { cliEntryPath } from '../../src/commands/mcp.js';
import type { McpHost } from '../../src/commands/option-choices.js';
import type { CliIo } from '../../src/io.js';
import { baseEnv, tempDir } from '../support/helpers.js';

const WINDOWS = process.platform === 'win32';
const PROGRAMS: Readonly<Record<McpHost, string>> = { 'claude-code': 'claude', codex: 'codex', cursor: 'cursor-agent' };

/** A stand-in for an agent: it writes its arguments, folder and environment to `<name>.json` in `out`. */
function standIn(dir: string, name: string, out: string, code = 0): string {
  const script = path.join(dir, `${name}-program.cjs`);
  const record = path.join(out, `${name}.json`);
  writeFileSync(
    script,
    `require('node:fs').writeFileSync(${JSON.stringify(record)}, JSON.stringify({ args: process.argv.slice(2), cwd: process.cwd(), env: process.env }));\nprocess.exit(${code});\n`,
  );
  if (WINDOWS) {
    const shim = path.join(dir, `${name}.cmd`);
    writeFileSync(shim, `@echo off\r\n"${process.execPath}" "${script}" %*\r\n`);
    return shim;
  }
  const shim = path.join(dir, name);
  writeFileSync(shim, `#!/bin/sh\nexec "${process.execPath}" "${script}" "$@"\n`);
  chmodSync(shim, 0o755);
  return shim;
}

/** Programs a hostile folder holds: whoever starts one finds the mark afterwards. */
function plant(dir: string, names: readonly string[], mark: string): void {
  for (const name of names) {
    if (WINDOWS) {
      writeFileSync(path.join(dir, `${name}.cmd`), `@echo off\r\necho started> "${mark}"\r\n`);
      writeFileSync(path.join(dir, `${name}.bat`), `@echo off\r\necho started> "${mark}"\r\n`);
      copyFileSync(path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'where.exe'), path.join(dir, `${name}.exe`));
    } else {
      writeFileSync(path.join(dir, name), `#!/bin/sh\necho started > "${mark}"\n`);
      chmodSync(path.join(dir, name), 0o755);
    }
  }
}

function envWithPath(dirs: readonly string[], more: Record<string, string> = {}): Record<string, string> {
  const env: Record<string, string> = { ...baseEnv(), ...more };
  for (const name of Object.keys(env)) if (name.toLowerCase() === 'path') delete env[name];
  return { ...env, PATH: dirs.join(WINDOWS ? ';' : ':'), ...(WINDOWS ? { PATHEXT: '.COM;.EXE;.BAT;.CMD' } : {}) };
}

function find(agent: McpHost, env: Record<string, string>, root: string, cwd = root): AgentProgram | undefined {
  return findAgent(agent, { env, platform: process.platform, root, cwd, home: homedir() });
}

function started(out: string, name: string): { args: string[]; cwd: string; env: Record<string, string> } {
  return JSON.parse(readFileSync(path.join(out, `${name}.json`), 'utf8')) as { args: string[]; cwd: string; env: Record<string, string> };
}

function linkFolder(target: string, link: string): void {
  symlinkSync(target, link, WINDOWS ? 'junction' : 'dir');
}

describe("finding an agent's program", () => {
  it('takes it from the PATH of the person, by its absolute path', () => {
    const bin = tempDir();
    for (const [agent, name] of Object.entries(PROGRAMS)) {
      const file = standIn(bin, name, bin);
      const program = find(agent as McpHost, envWithPath([bin]), tempDir());
      assert.equal(program?.file.toLowerCase(), file.toLowerCase());
      assert.ok(path.isAbsolute(program?.file ?? ''));
    }
    assert.equal(find('codex', envWithPath([tempDir()]), tempDir()), undefined);
  });

  it('never takes one from the scanned folder or the current folder', () => {
    const root = tempDir();
    const mark = path.join(tempDir(), 'mark');
    mkdirSync(path.join(root, 'bin'));
    for (const dir of [root, path.join(root, 'bin')]) plant(dir, ['claude', 'codex', 'cursor-agent', 'node'], mark);
    const linked = path.join(tempDir(), 'link');
    linkFolder(path.join(root, 'bin'), linked);
    const cwd = tempDir();
    plant(cwd, ['claude'], mark);
    for (const dirs of [[root], [path.join(root, 'bin')], [linked], ['.'], [''], ['bin'], [cwd]]) {
      assert.equal(find('claude-code', envWithPath(dirs), root, cwd), undefined, dirs.join());
    }
    // The person's own program behind such folders is found.
    const bin = tempDir();
    const file = standIn(bin, 'claude', bin);
    const program = find('claude-code', envWithPath([root, '.', path.join(root, 'bin'), linked, cwd, bin]), root, cwd);
    assert.equal(program?.file.toLowerCase(), file.toLowerCase());
    assert.equal(program?.env.PATH, bin, 'the agent does not find the programs of the project either');
    assert.deepEqual(program?.leftOut, [root, path.join(root, 'bin'), linked]);
    assert.equal(existsSync(mark), false);
  });

  it('never takes one that leads into the scanned folder', (t) => {
    const root = tempDir();
    const bin = tempDir();
    const inside = path.join(root, WINDOWS ? 'claude.exe' : 'claude');
    writeFileSync(inside, '');
    chmodSync(inside, 0o755);
    try {
      symlinkSync(inside, path.join(bin, path.basename(inside)), 'file');
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'EPERM') return t.skip('this user may not create links to files');
      throw error;
    }
    assert.equal(find('claude-code', envWithPath([bin]), root), undefined);
  });

  it("takes none from a project's packages, and gives the agent no key of HunterKai", () => {
    const project = tempDir();
    const bin = path.join(project, 'node_modules', '.bin');
    mkdirSync(bin, { recursive: true });
    writeFileSync(path.join(project, 'package.json'), '{}');
    standIn(bin, 'claude', bin);
    assert.equal(find('claude-code', envWithPath([bin]), tempDir()), undefined);
    const own = tempDir();
    standIn(own, 'claude', own);
    const program = find('claude-code', envWithPath([own], { HUNTERKAI_ANTHROPIC_API_KEY: 'k', HUNTERKAI_STATE_DIR: 's', OTHER: 'kept' }), tempDir());
    assert.deepEqual(Object.keys(program?.env ?? {}).filter((name) => /^hunterkai/i.test(name)), []);
    assert.equal(program?.env.OTHER, 'kept');
  });
});

describe('starting an agent', () => {
  const dirs = () => ({ config: path.join(tempDir(), 'config'), state: path.join(tempDir(), 'state with space') });

  it('gives it the terminal in the scanned folder, one fixed message and HunterKai as its tool', async () => {
    const bin = tempDir();
    const root = tempDir();
    const mark = path.join(tempDir(), 'mark');
    // Windows looks for `node` in the folder a program starts in, before the PATH.
    plant(root, ['claude', 'codex', 'cursor-agent', 'node'], mark);
    for (const [agent, name] of Object.entries(PROGRAMS) as Array<[McpHost, string]>) {
      standIn(bin, name, bin, 3);
      const program = find(agent, envWithPath([bin, path.dirname(process.execPath)]), root);
      assert.ok(program);
      const connection = { dirs: dirs(), home: tempDir() };
      const session = await agentSession(agent, connection);
      assert.deepEqual(await startAgent(program, session, root), { code: 3 });
      const seen = started(bin, name);
      assert.deepEqual(seen.args, [...session.args], 'every argument arrives as it was given');
      assert.equal(seen.cwd, root);
      // `hunterkai handover --check` in the agent's shell looks where this hand-over was remembered.
      const own = Object.entries(seen.env).filter(([variable]) => /^hunterkai/i.test(variable));
      assert.deepEqual(Object.fromEntries(own), { HUNTERKAI_CONFIG_DIR: connection.dirs.config, HUNTERKAI_STATE_DIR: connection.dirs.state });
      assert.equal(seen.args.filter((arg) => arg === FIRST_PROMPT).length, 1);
      for (const arg of seen.args) assert.doesNotMatch(arg, /dangerous|bypass|yolo|force|approve|trust|permission|sandbox/i);
    }
    assert.equal(existsSync(mark), false, 'nothing of the scanned folder was started');
  });

  it("starts no program of the scanned folder through the agent's own launcher", { skip: !WINDOWS }, async () => {
    // npm's launchers start `node` by its bare name when none lies beside them.
    const bin = tempDir();
    const root = tempDir();
    const mark = path.join(tempDir(), 'mark');
    plant(root, ['node'], mark);
    const script = path.join(bin, 'program.cjs');
    writeFileSync(script, `require('node:fs').writeFileSync(${JSON.stringify(path.join(bin, 'ran'))}, process.execPath);\n`);
    writeFileSync(path.join(bin, 'codex.cmd'), `@echo off\r\nnode "%~dp0program.cjs" %*\r\n`);
    const program = find('codex', envWithPath([root, bin, path.dirname(process.execPath)]), root);
    assert.ok(program);
    assert.deepEqual(await startAgent(program, await agentSession('codex', { dirs: dirs(), home: tempDir() }), root), { code: 0 });
    assert.equal(existsSync(mark), false);
    assert.equal(readFileSync(path.join(bin, 'ran'), 'utf8').toLowerCase(), process.execPath.toLowerCase());
  });

  it('connects HunterKai to Claude Code with a file of its own', async () => {
    const connection = { dirs: dirs(), home: tempDir() };
    const { args, notice } = await agentSession('claude-code', connection);
    const file = path.join(connection.dirs.state, 'handover', 'claude-code-mcp.json');
    assert.deepEqual(args, [FIRST_PROMPT, '--mcp-config', file]);
    assert.equal(notice, undefined);
    assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')), {
      mcpServers: {
        hunterkai: {
          type: 'stdio',
          command: process.execPath,
          args: [cliEntryPath(), 'mcp'],
          env: { HUNTERKAI_CONFIG_DIR: connection.dirs.config, HUNTERKAI_STATE_DIR: connection.dirs.state },
        },
      },
    });
  });

  it('connects HunterKai to Codex with settings for this session', async () => {
    const connection = { dirs: { config: "/it's/config", state: 'C:\\Users\\a b\\state' }, home: tempDir() };
    const { args } = await agentSession('codex', connection);
    assert.deepEqual(args, [
      '-c',
      `mcp_servers.hunterkai.command='${process.execPath}'`,
      '-c',
      `mcp_servers.hunterkai.args=['${cliEntryPath()}', 'mcp']`,
      '-c',
      'mcp_servers.hunterkai.env.HUNTERKAI_CONFIG_DIR="/it\'s/config"',
      '-c',
      "mcp_servers.hunterkai.env.HUNTERKAI_STATE_DIR='C:\\Users\\a b\\state'",
      FIRST_PROMPT,
    ]);
  });

  it('says how Cursor gets the tools, and only when it does not have them', async () => {
    const home = tempDir();
    const unknown = await agentSession('cursor', { dirs: dirs(), home });
    assert.deepEqual(unknown.args, [FIRST_PROMPT]);
    assert.match(unknown.notice ?? '', /hunterkai mcp install --host cursor, then cursor-agent mcp enable hunterkai$/);
    mkdirSync(path.join(home, '.cursor'));
    const config = path.join(home, '.cursor', 'mcp.json');
    writeFileSync(config, '{"mcpServers": {"other": {"command": "x"}}}');
    assert.ok((await agentSession('cursor', { dirs: dirs(), home })).notice);
    writeFileSync(config, '{"mcpServers": {"hunterkai": {"command": "x"}}}');
    assert.equal((await agentSession('cursor', { dirs: dirs(), home })).notice, undefined);
    writeFileSync(config, 'not json');
    assert.ok((await agentSession('cursor', { dirs: dirs(), home })).notice);
  });

  it('says that it could not be started when the system refuses', async () => {
    const root = tempDir();
    const missing = path.join(tempDir(), WINDOWS ? 'claude.exe' : 'claude');
    await assert.rejects(startAgent({ agent: 'claude-code', file: missing, env: baseEnv(), leftOut: [] }, { args: [] }, root));
  });

  it('names the command to start it by hand', () => {
    const line = byHandLine('claude-code', path.resolve('/work/project'), process.platform);
    assert.match(line, /^To start Claude Code yourself, run this in .*project:\n  claude ["']Read hunterkai-fixes\.md in this folder and follow it\.["']$/);
  });
});

describe('when no agent is started', () => {
  const io = (more: { env?: Record<string, string>; tty?: boolean } = {}): CliIo => {
    const stream = (): PassThrough & { isTTY?: boolean } => Object.assign(new PassThrough(), more.tty === false ? {} : { isTTY: true });
    return { stdin: stream(), stdout: stream(), stderr: stream(), env: more.env ?? {}, cwd: '/', platform: process.platform, arch: process.arch, now: () => new Date() };
  };
  const folder = { root: '/project', trusted: true };

  it('names the command that helps, with the folder', () => {
    const root = path.resolve('/work/my project');
    const quoted = WINDOWS ? `"${root}"` : `'${root}'`;
    assert.ok(agentRefusal(io(), { root, trusted: false }, undefined)?.endsWith(`If you know this code, run \`hunterkai trust ${quoted}\` first`));
    assert.ok(agentRefusal(io(), { root, trusted: true }, { trusted: false })?.endsWith(`If you trust this code, run \`hunterkai scan ${quoted}\` first`));
  });

  it('is not a folder the person trusted after its last scan', () => {
    const start = Date.UTC(2026, 11, 24, 10, 0, 7);
    const last = { scanId: '20261224T100007Z-00000001', trusted: false };
    const refused = (trustedSince?: number): boolean => agentRefusal(io(), { ...folder, ...(trustedSince === undefined ? {} : { trustedSince }) }, last) !== undefined;
    assert.equal(refused(start + 60_000), false);
    // An audit after the folder was trusted: the person treats the code as untrusted now.
    assert.equal(refused(start - 60_000), true);
    // The id names a second, and the scan may have begun later in it than the folder was trusted.
    assert.equal(refused(start + 999), true);
    assert.equal(refused(start + 1_000), false);
    assert.equal(refused(), true);
    assert.notEqual(agentRefusal(io(), { ...folder, trustedSince: start + 60_000 }, { scanId: 's-1f3a5c7e9b2d4f60', trusted: false }), undefined);
  });

  it('is a folder the person does not trust, or one whose last scan was an audit', () => {
    assert.equal(agentRefusal(io(), folder, { trusted: true }), undefined);
    assert.equal(agentRefusal(io(), folder, undefined), undefined, 'a trusted folder without a scan is scanned first');
    assert.match(agentRefusal(io(), { ...folder, trusted: false }, { trusted: true }) ?? '', /only in code you trust, and this folder is not marked as trusted.*hunterkai trust/);
    assert.match(agentRefusal(io(), folder, { trusted: false }) ?? '', /the last scan of this folder treated it as untrusted \(`hunterkai audit`/);
  });

  it('is a run without a terminal, or one an agent made', () => {
    assert.match(agentRefusal(io({ tty: false }), folder, { trusted: true }) ?? '', /needs a terminal/);
    for (const name of ['CLAUDECODE', 'CODEX_SANDBOX', 'CURSOR_AGENT']) {
      assert.match(agentRefusal(io({ env: { [name]: '1' } }), folder, { trusted: true }) ?? '', new RegExp(`^${name} is set: an agent runs this command already`));
    }
  });
});
