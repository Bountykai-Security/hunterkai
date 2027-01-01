/**
 * Start-up of the command line: `--help` and `--version` only build the command line, so they
 * load no command module, and the MCP server's and the model judge's in particular are loaded
 * only by the commands that use them. Each case runs the real entry point in a process of its
 * own, with a module hook that writes down every module the process loads.
 */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { pathToFileURL } from 'node:url';

import { CLI_PATH, tempDir, testHome } from './support/helpers.js';

/** A module hook that appends the URL of every module loaded to the file `data.log`. */
const RECORDING_HOOKS = `
import { appendFileSync } from 'node:fs';
let log = '';
export async function initialize(data) {
  log = data.log;
}
export async function load(url, context, nextLoad) {
  appendFileSync(log, url + '\\n');
  return nextLoad(url, context);
}
`;

/** Run the CLI with `argv`; its exit status, output and the URLs of the modules it loaded. */
function runRecorded(argv: string[]): { status: number | null; stdout: string; stderr: string; loaded: string[] } {
  const dir = tempDir();
  const hooks = path.join(dir, 'recording-hooks.mjs');
  const log = path.join(dir, 'loaded.txt');
  const register = path.join(dir, 'register.mjs');
  writeFileSync(hooks, RECORDING_HOOKS);
  writeFileSync(log, '');
  writeFileSync(
    register,
    `import { register } from 'node:module';\n` +
      `register(${JSON.stringify(pathToFileURL(hooks).href)}, { data: { log: ${JSON.stringify(log)} } });\n`,
  );
  const result = spawnSync(process.execPath, ['--import', pathToFileURL(register).href, CLI_PATH, ...argv], {
    encoding: 'utf8',
    env: testHome().env,
  });
  const loaded = readFileSync(log, 'utf8')
    .split('\n')
    .filter((line) => line !== '');
  return { status: result.status, stdout: result.stdout, stderr: result.stderr, loaded };
}

/**
 * The loaded modules among the command modules (but the command context every run builds, and
 * the option choices), the MCP server and its SDK, and the model judge.
 */
function commandModules(loaded: string[]): string[] {
  return loaded.filter(
    (url) =>
      (/\/commands\/[^/]+\.js$/.test(url) && !/\/commands\/(context|host|option-choices)\.js$/.test(url)) ||
      url.includes('/@modelcontextprotocol/') ||
      url.endsWith('/mcp/server.js') ||
      url.endsWith('/byok/funnel.js'),
  );
}

describe('command-line start-up', () => {
  it('prints the help without loading any command module', () => {
    const result = runRecorded(['--help']);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /Usage: hunterkai/);
    assert.match(result.stdout, /mcp/);
    // The hook saw the entry point and the command-line parser load.
    assert.ok(result.loaded.some((url) => url.endsWith('/src/main.js')), result.loaded.join('\n'));
    assert.ok(result.loaded.some((url) => url.includes('/commander/')), result.loaded.join('\n'));
    assert.deepEqual(commandModules(result.loaded), []);
  });

  it('prints the version without loading any command module', () => {
    const result = runRecorded(['--version']);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /^\d+\.\d+\.\d+/);
    assert.deepEqual(commandModules(result.loaded), []);
  });

  it("prints a command's help, with its option choices, without loading the command", () => {
    const mcp = runRecorded(['mcp', 'install', '--help']);
    assert.equal(mcp.status, 0, mcp.stderr);
    assert.match(mcp.stdout, /claude-code/);
    assert.deepEqual(commandModules(mcp.loaded), []);
    const verify = runRecorded(['verify', '--help']);
    assert.equal(verify.status, 0, verify.stderr);
    assert.match(verify.stdout, /"json"/);
    assert.deepEqual(commandModules(verify.loaded), []);
    const scan = runRecorded(['scan', '--help']);
    assert.equal(scan.status, 0, scan.stderr);
    assert.match(scan.stdout, /--byok/);
    assert.deepEqual(commandModules(scan.loaded), []);
  });

  it('loads a command module when its command runs', () => {
    const result = runRecorded(['config', 'path']);
    assert.equal(result.status, 0, result.stderr);
    assert.ok(
      result.loaded.some((url) => url.endsWith('/commands/config.js')),
      'the hook records the command module a command loads',
    );
    assert.ok(!result.loaded.some((url) => url.endsWith('/commands/mcp.js')));
  });

  it('loads nothing that asks npm for newer versions unless a person is at a terminal', () => {
    for (const [command = '', ...rest] of [['scan', tempDir()], ['audit', tempDir()], ['explain', 'HK-0001'], ['mcp']]) {
      const { loaded, stderr } = runRecorded([command, ...rest]);
      assert.ok(loaded.some((url) => url.endsWith(`/commands/${command === 'audit' ? 'scan' : command}.js`)), stderr);
      assert.deepEqual(loaded.filter((url) => url.includes('/src/update/')), [], command);
    }
  });
});
