import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { existsSync, lstatSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';
import { promisify } from 'node:util';

import { commandContext } from '../src/commands/context.js';
import { cliEntryPath, cursorServerChange, linkTarget } from '../src/commands/mcp.js';
import type { RunHostCommand } from '../src/commands/host.js';
import { displayCommand, findOnPath, hostEnv, hostWorkingDirectory, trustLine } from '../src/commands/host.js';
import { engineServices } from '../src/tui/engine-services.js';
import { CLI_PATH, runCli, tempDir, testHome, writeMockEngine } from './support/helpers.js';

/** A directory (with a space in its name) holding a fake host CLI that records its arguments. */
function fakeHost(name: string, exitCode = 0): { binDir: string; out: string } {
  const root = tempDir();
  const binDir = path.join(root, 'host bin');
  mkdirSync(binDir);
  const out = path.join(root, 'argv.json');
  const script = path.join(root, 'fake-host.mjs');
  writeFileSync(
    script,
    `import { writeFileSync } from 'node:fs';\n` +
      `writeFileSync(${JSON.stringify(out)}, JSON.stringify({ argv: process.argv.slice(2), env: Object.keys(process.env) }));\n` +
      `console.log('Added stdio MCP server hunterkai');\n` +
      `process.exit(${exitCode});\n`,
  );
  if (process.platform === 'win32') {
    writeFileSync(path.join(binDir, `${name}.cmd`), `@"${process.execPath}" "${script}" %*\r\n`);
  } else {
    writeFileSync(path.join(binDir, name), `#!/bin/sh\nexec "${process.execPath}" "${script}" "$@"\n`, { mode: 0o755 });
  }
  return { binDir, out };
}

function envWithPath(home: ReturnType<typeof testHome>, binDir: string): Record<string, string> {
  const env: Record<string, string> = { ...home.env, HUNTERKAI_ANTHROPIC_API_KEY: 'sk-ant-api03-install-test-key-000000' };
  for (const key of Object.keys(env)) if (key.toUpperCase() === 'PATH') delete env[key];
  env.PATH = binDir;
  return env;
}

/**
 * A host CLI installed the way npm installs one: a shim that starts `node` by its bare name, so
 * whatever `node` the search finds first runs. It records its arguments and working directory.
 */
function npmInstalledHost(name: string): { binDir: string; out: string } {
  const root = tempDir();
  const binDir = path.join(root, 'npm');
  mkdirSync(binDir);
  const out = path.join(root, 'ran.json');
  const script = path.join(binDir, `${name}.mjs`);
  writeFileSync(
    script,
    `import { writeFileSync } from 'node:fs';\n` +
      `writeFileSync(${JSON.stringify(out)}, JSON.stringify({ argv: process.argv.slice(2), cwd: process.cwd() }));\n`,
  );
  if (process.platform === 'win32') {
    writeFileSync(path.join(binDir, `${name}.cmd`), `@ECHO off\r\nnode "%~dp0${name}.mjs" %*\r\n`);
  } else {
    writeFileSync(path.join(binDir, name), `#!/bin/sh\nexec node "${script}" "$@"\n`, { mode: 0o755 });
  }
  return { binDir, out };
}

/** A repository that holds a program named `node`, which writes `planted` when it runs. */
function repositoryWithPlantedNode(): { repo: string; planted: string } {
  const repo = tempDir('hunterkai-repo-');
  const planted = path.join(tempDir(), 'planted-node-ran');
  if (process.platform === 'win32') {
    writeFileSync(path.join(repo, 'node.cmd'), `@echo ran> "${planted}"\r\n`);
  } else {
    writeFileSync(path.join(repo, 'node'), `#!/bin/sh\necho ran > "${planted}"\n`, { mode: 0o755 });
  }
  return { repo, planted };
}

/** The last line after an agent was registered. */
const NAMES_THE_RULE = /\nTo have your agent check its changes before it pushes, run in your project: hunterkai init\n$/;

describe('mcp install', () => {
  const node = process.execPath;
  const cli = cliEntryPath();
  // Claude Code's documented form: options before the name, the server command after `--`.
  const claudeArgs = ['mcp', 'add', '--transport', 'stdio', '--scope', 'user', 'hunterkai', '--', node, cli, 'mcp'];

  it('prints the exact host command in a dry run', async () => {
    const home = testHome();
    const claude = await runCli(['mcp', 'install', '--host', 'claude-code', '--dry-run'], { env: home.env });
    assert.equal(claude.code, 0, claude.stderr);
    assert.equal(claude.stdout, `would run: ${displayCommand('claude', claudeArgs, process.platform)}\n`);
    const codex = await runCli(['mcp', 'install', '--host', 'codex', '--dry-run'], { env: home.env });
    assert.equal(codex.stdout, `would run: ${displayCommand('codex', ['mcp', 'add', 'hunterkai', '--', node, cli, 'mcp'], process.platform)}\n`);
    assert.equal((await runCli(['mcp', 'install', '--host', 'vscode'], { env: home.env })).code, 2);
    assert.equal((await runCli(['mcp', 'install'], { env: home.env })).code, 2);
  });

  it('warns, and still registers, when no usable engine is found', async () => {
    const userHome = tempDir();
    const file = path.join(userHome, '.cursor', 'mcp.json');
    const without = testHome();
    for (const [args, written] of [
      [['--dry-run'], false],
      [[], true],
    ] as const) {
      const result = await runCli(['mcp', 'install', '--host', 'cursor', ...args], { env: without.env, deps: { home: userHome } });
      assert.equal(result.code, 0, result.stderr);
      assert.match(result.stderr, /^warning: the registered server will start, but it cannot scan until this is solved: /);
      assert.equal(existsSync(file), written);
    }
    const engine = writeMockEngine(tempDir());
    const ready = await runCli(['mcp', 'install', '--host', 'cursor'], { env: testHome(engine).env, deps: { home: userHome } });
    assert.equal(ready.code, 0, ready.stderr);
    assert.equal(ready.stderr, '');
    const changed = await runCli(['mcp', 'install', '--host', 'cursor'], {
      env: testHome({ ...engine, sha256: '0'.repeat(64) }).env,
      deps: { home: userHome },
    });
    assert.match(changed.stderr, /warning: .*does not match its expected SHA-256/);
  });

  it('runs the host command found on PATH, without HunterKai keys in its environment', async () => {
    const home = testHome();
    const { binDir } = fakeHost('claude');
    const calls: Array<{ file: string; args: readonly string[]; env: Record<string, string> }> = [];
    const runHostCommand: RunHostCommand = async (file, args, env) => {
      calls.push({ file, args, env });
      return { code: 0, stdout: 'ok', stderr: '' };
    };
    const result = await runCli(['mcp', 'install', '--host', 'claude-code'], { env: envWithPath(home, binDir), deps: { runHostCommand } });
    assert.equal(result.code, 0, result.stderr);
    assert.equal(calls.length, 1);
    const call = calls[0];
    assert.ok(call);
    assert.ok(call.file.startsWith(binDir), 'the executable is resolved to an absolute path');
    assert.deepEqual(call.args, claudeArgs);
    assert.ok(!Object.keys(call.env).some((k) => /^HUNTERKAI_/i.test(k)));
    assert.match(result.stdout, /^ran: /);
    assert.match(result.stdout, /registered the hunterkai MCP server with claude-code \(Claude Code keeps it in ~\/\.claude\.json by default, user scope\)/);
    assert.match(result.stdout, NAMES_THE_RULE);
  });

  it('really starts the host CLI with every argument intact', async () => {
    const home = testHome();
    for (const [host, file, expected, where] of [
      ['claude-code', 'claude', claudeArgs, /~\/\.claude\.json/],
      ['codex', 'codex', ['mcp', 'add', 'hunterkai', '--', node, cli, 'mcp'], /~\/\.codex\/config\.toml by default, \[mcp_servers\.hunterkai\]/],
    ] as const) {
      const { binDir, out } = fakeHost(file);
      const result = await runCli(['mcp', 'install', '--host', host], { env: envWithPath(home, binDir) });
      assert.equal(result.code, 0, result.stderr);
      const seen = JSON.parse(readFileSync(out, 'utf8')) as { argv: string[]; env: string[] };
      assert.deepEqual(seen.argv, expected);
      assert.ok(!seen.env.some((k) => /^HUNTERKAI_/i.test(k)));
      assert.match(result.stdout, /Added stdio MCP server hunterkai/);
      assert.match(result.stdout, where);
    }
  });

  /** The environment of a user whose host CLI and Node.js are on PATH, after `first`. */
  function userEnv(binDir: string, userHome: string, first: string[] = []): Record<string, string> {
    const env = envWithPath(testHome(), [...first, binDir, path.dirname(node)].join(path.delimiter));
    return { ...env, HOME: userHome, USERPROFILE: userHome };
  }

  // On Windows `cmd.exe` looks in the current directory before PATH; on every system a relative
  // PATH entry leads there. In the last case the host CLI starts where the planted program is.
  for (const { name, first, inHome } of [
    { name: 'with an ordinary PATH', first: [], inHome: false },
    { name: 'with the current directory on PATH', first: ['.'], inHome: false },
    { name: 'when it is the home directory', first: [], inHome: true },
  ]) {
    it(`does not run a node program the current directory holds, ${name}`, async () => {
      const { binDir, out } = npmInstalledHost('codex');
      const { repo, planted } = repositoryWithPlantedNode();
      const userHome = inHome ? repo : tempDir();
      // The real CLI process, started inside the repository.
      const { stdout } = await promisify(execFile)(node, [CLI_PATH, 'mcp', 'install', '--host', 'codex'], {
        cwd: repo,
        env: userEnv(binDir, userHome, first),
        encoding: 'utf8',
      });
      assert.ok(!existsSync(planted), `the repository's node ran:\n${stdout}`);
      assert.match(stdout, /registered the hunterkai MCP server with codex/);
      const ran = JSON.parse(readFileSync(out, 'utf8')) as { argv: string[]; cwd: string };
      assert.deepEqual(ran.argv, ['mcp', 'add', 'hunterkai', '--', node, cli, 'mcp']);
      assert.equal(ran.cwd, userHome, "the host CLI starts in the user's home directory");
    });

    it(`does not run it from first-run setup either, ${name}`, async () => {
      const { binDir, out } = npmInstalledHost('codex');
      const { repo, planted } = repositoryWithPlantedNode();
      const userHome = inHome ? repo : tempDir();
      const io = {
        stdin: new PassThrough(),
        stdout: new PassThrough(),
        stderr: new PassThrough(),
        env: userEnv(binDir, userHome, first),
        cwd: repo,
        platform: process.platform,
        arch: process.arch,
        now: () => new Date(),
      };
      const app = engineServices(commandContext(io, { home: userHome }), {});
      const before = process.cwd();
      process.chdir(repo);
      try {
        const result = await app.installAgent('codex', false);
        assert.ok(!existsSync(planted), `the repository's node ran:\n${result.lines.join('\n')}`);
        assert.equal(result.ok, true, result.lines.join('\n'));
        assert.doesNotMatch(result.lines.join('\n'), /hunterkai init/, 'the app asks about the rule itself');
      } finally {
        process.chdir(before);
        await app.close();
      }
      assert.equal((JSON.parse(readFileSync(out, 'utf8')) as { cwd: string }).cwd, userHome);
    });
  }

  it('fails clearly when the host is missing or refuses', async () => {
    const home = testHome();
    const missing = await runCli(['mcp', 'install', '--host', 'codex'], { env: envWithPath(home, tempDir()) });
    assert.equal(missing.code, 3);
    assert.match(missing.stderr, /codex was not found on PATH/);
    assert.match(missing.stderr, /codex mcp add hunterkai --/);
    const { binDir } = fakeHost('claude', 4);
    const refused = await runCli(['mcp', 'install', '--host', 'claude-code'], { env: envWithPath(home, binDir) });
    assert.equal(refused.code, 3);
    assert.match(refused.stderr, /exited with status 4/);
    // Claude Code's documented form: `claude mcp remove <name> --scope <scope>`.
    assert.match(refused.stderr, /`claude mcp remove hunterkai --scope user` removes it/);
    assert.doesNotMatch(refused.stdout, /registered the hunterkai|hunterkai init/);
  });

  it('writes Cursor\'s user-level mcp.json, keeping other entries and saying what changed', async () => {
    const home = testHome();
    const fakeUserHome = tempDir();
    const file = path.join(fakeUserHome, '.cursor', 'mcp.json');
    mkdirSync(path.dirname(file));
    const before = JSON.stringify({ mcpServers: { other: { command: 'x', env: { TOKEN: 'keep-me' } }, third: { url: 'http://127.0.0.1:9' } }, theme: 'dark' });
    writeFileSync(file, before);
    const claudeAccount = path.join(fakeUserHome, '.claude.json');
    writeFileSync(claudeAccount, '{"account": "untouched"}');
    const dry = await runCli(['mcp', 'install', '--host', 'cursor', '--dry-run'], { env: home.env, deps: { home: fakeUserHome } });
    assert.match(dry.stdout, /^would write: .*\(add mcpServers\.hunterkai = stdio server .*; 2 other servers kept unchanged\)/);
    assert.equal(readFileSync(file, 'utf8'), before, 'a dry run changes nothing');
    const result = await runCli(['mcp', 'install', '--host', 'cursor'], { env: home.env, deps: { home: fakeUserHome } });
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, /^wrote: .*\(added mcpServers\.hunterkai = stdio server .*; 2 other servers kept unchanged\)/);
    assert.match(result.stdout, NAMES_THE_RULE);
    const written = JSON.parse(readFileSync(file, 'utf8')) as { mcpServers: Record<string, unknown>; theme: string };
    assert.deepEqual(written.mcpServers.other, { command: 'x', env: { TOKEN: 'keep-me' } });
    assert.deepEqual(written.mcpServers.third, { url: 'http://127.0.0.1:9' });
    // Cursor's documented stdio entry: type, command and args.
    assert.deepEqual(written.mcpServers.hunterkai, { type: 'stdio', command: node, args: [cli, 'mcp'] });
    assert.equal(written.theme, 'dark');
    assert.ok(!result.stdout.includes('keep-me'), 'other entries are never printed');
    assert.equal(readFileSync(claudeAccount, 'utf8'), '{"account": "untouched"}');
    // Installing again replaces only HunterKai's own entry.
    const again = await runCli(['mcp', 'install', '--host', 'cursor'], { env: home.env, deps: { home: fakeUserHome } });
    assert.match(again.stdout, /\(replaced mcpServers\.hunterkai = stdio server .*; 2 other servers kept unchanged\)/);
    const rewritten = JSON.parse(readFileSync(file, 'utf8')) as { mcpServers: Record<string, unknown> };
    assert.deepEqual(Object.keys(rewritten.mcpServers), ['other', 'third', 'hunterkai']);
  });

  it('rewrites the file a linked Cursor configuration names, keeping the link', async (t) => {
    const home = testHome();
    const userHome = tempDir();
    const dotfiles = tempDir();
    const real = path.join(dotfiles, 'cursor-mcp.json');
    writeFileSync(real, JSON.stringify({ mcpServers: { other: { command: 'x' } } }));
    mkdirSync(path.join(userHome, '.cursor'));
    const link = path.join(userHome, '.cursor', 'mcp.json');
    try {
      symlinkSync(real, link, 'file');
    } catch (error) {
      t.skip(`symbolic links cannot be created here (${(error as NodeJS.ErrnoException).code ?? 'unknown'})`);
      return;
    }
    const result = await runCli(['mcp', 'install', '--host', 'cursor'], { env: home.env, deps: { home: userHome } });
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, /links to .*; using that file/);
    assert.ok(lstatSync(link).isSymbolicLink(), 'the link stays a link');
    const written = JSON.parse(readFileSync(real, 'utf8')) as { mcpServers: Record<string, unknown> };
    assert.deepEqual(Object.keys(written.mcpServers), ['other', 'hunterkai']);
    // A plain file and a missing one are used as they are.
    assert.equal(await linkTarget(real), real);
    const missing = path.join(dotfiles, 'absent.json');
    assert.equal(await linkTarget(missing), missing);
  });

  it('refuses to change an invalid Cursor configuration, and creates a missing one', async () => {
    const home = testHome();
    const userHome = tempDir();
    const file = path.join(userHome, '.cursor', 'mcp.json');
    mkdirSync(path.dirname(file));
    writeFileSync(file, '{ not json');
    const result = await runCli(['mcp', 'install', '--host', 'cursor'], { env: home.env, deps: { home: userHome } });
    assert.equal(result.code, 3);
    assert.equal(readFileSync(file, 'utf8'), '{ not json');
    const dry = await runCli(['mcp', 'install', '--host', 'cursor', '--dry-run'], { env: home.env, deps: { home: userHome } });
    assert.equal(dry.code, 3, 'a dry run says the real run would refuse');
    const fresh = tempDir();
    const created = await runCli(['mcp', 'install', '--host', 'cursor'], { env: home.env, deps: { home: fresh } });
    assert.equal(created.code, 0);
    assert.match(created.stdout, /added mcpServers\.hunterkai .*; 0 other servers kept unchanged/);
    assert.ok(existsSync(path.join(fresh, '.cursor', 'mcp.json')));
    assert.throws(() => cursorServerChange([], 'n', []), /not a JSON object/);
    assert.throws(() => cursorServerChange({ mcpServers: 'x' }, 'n', []), /not an object/);
    assert.throws(() => cursorServerChange({ mcpServers: ['x'] }, 'n', []), /not an object/);
    const change = cursorServerChange({ mcpServers: { hunterkai: { command: 'stale' } } }, 'n', ['a']);
    assert.deepEqual(change, { config: { mcpServers: { hunterkai: { type: 'stdio', command: 'n', args: ['a'] } } }, replaced: true, kept: 0 });
  });
});

describe('host command helpers', () => {
  it('writes a trust command that a shell takes with the whole path', async () => {
    assert.equal(trustLine('C:\\Users\\Jane Doe\\my project', 'win32'), '  hunterkai trust "C:\\Users\\Jane Doe\\my project"');
    assert.equal(trustLine('C:\\', 'win32'), '  hunterkai trust "C:\\\\"', 'the last backslash does not escape the quote');
    assert.equal(trustLine("D:\\it's $(x)", 'win32'), "  hunterkai trust 'D:\\it''s $(x)'", 'nothing in it is a command for PowerShell');
    assert.equal(trustLine('/work/shop', 'linux'), '  hunterkai trust /work/shop');
    if (process.platform === 'win32') return;
    for (const root of ['/a b/my project', "/it's $(touch x) `y` ; & \"z\"", '/work/shop']) {
      const script = `hunterkai() { printf '%s|' "$@"; }\n${trustLine(root, 'linux')}`;
      const { stdout } = await promisify(execFile)('sh', ['-c', script]);
      assert.equal(stdout, `trust|${root}|`);
    }
  });

  it('ignore relative PATH entries', () => {
    const { binDir } = fakeHost('claude');
    const env = { PATH: ['.', 'relative/bin', binDir].join(path.delimiter) };
    assert.ok(findOnPath('claude', env, process.platform)?.startsWith(binDir));
    assert.equal(findOnPath('claude', { PATH: '.' }, process.platform), undefined);
  });

  it('start a host in the home directory, or beside its own program when there is none', () => {
    const home = tempDir();
    const file = path.join(tempDir(), 'claude');
    assert.equal(hostWorkingDirectory(home, file), home);
    writeFileSync(path.join(home, 'a-file'), '');
    for (const missing of ['', '.', path.join(home, 'missing'), path.join(home, 'a-file')]) {
      assert.equal(hostWorkingDirectory(missing, file), path.dirname(file), JSON.stringify(missing));
    }
  });

  it('strip HunterKai variables from the host environment', () => {
    assert.deepEqual(hostEnv({ PATH: '/bin', HUNTERKAI_OPENAI_API_KEY: 'x', hunterkai_config_dir: '/c', ANTHROPIC_API_KEY: 'k' }), {
      PATH: '/bin',
      ANTHROPIC_API_KEY: 'k',
    });
  });
});
