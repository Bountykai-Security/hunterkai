import assert from 'node:assert/strict';
import { once } from 'node:events';
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, rmdirSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import path from 'node:path';
import { describe, it } from 'node:test';

import { packageInfo } from '../src/package-info.js';
import { readRecord, runCli, sampleRepo, sha256, tempDir, testHome, withoutGit, writeMockEngine } from './support/helpers.js';
import type { MockOptions } from './support/mock-engine.js';

/** A home with a mock engine that records what it receives. */
function setup(options: MockOptions = {}) {
  const dir = tempDir();
  const record = path.join(dir, 'record.jsonl');
  const engine = writeMockEngine(dir, { ...options, recordFile: record });
  const home = testHome(engine);
  return { home, record, engine };
}

function requests(record: string, method: string) {
  return readRecord(record).filter((e) => e.type === 'request' && e.method === method);
}

describe('hunterkai scan', () => {
  it('runs an offline scan and prints the engine-rendered report', async () => {
    const { home, record } = setup();
    const repo = sampleRepo();
    const result = await runCli(['scan', repo], { env: home.env });
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, /^HunterKai mock report\n/);
    assert.match(result.stdout, /HK-0002 {2}candidate/);
    assert.ok(!result.stdout.includes('HK-0004'), 'plausible findings are counts only by default');
    assert.match(result.stderr, /scan s-mock-1: 1 misuse present, 2 candidate, not yet judged, 1 Plausible/);
    const [scan] = requests(record, 'scan');
    assert.deepEqual(withoutGit(scan?.params), { root: repo, config: { mode: 'offline', trusted: false } });
    assert.equal(requests(record, 'shutdown').length, 1, 'the engine is shut down cleanly');
    assert.equal(requests(record, 'submit_claims').length, 0);
  });

  it('scans the current directory by default', async () => {
    const { home, record } = setup();
    const repo = sampleRepo();
    const result = await runCli(['scan'], { env: home.env, cwd: repo });
    assert.equal(result.code, 0, result.stderr);
    assert.equal(requests(record, 'scan')[0]?.params?.root, repo);
  });

  it('prints JSON and SARIF reports as valid JSON', async () => {
    const { home } = setup();
    for (const format of ['json', 'sarif']) {
      const result = await runCli(['scan', sampleRepo(), '--format', format], { env: home.env });
      assert.equal(result.code, 0, result.stderr);
      assert.doesNotThrow(() => JSON.parse(result.stdout));
    }
  });

  it('lets the engine write --output, resolved against the working directory', async () => {
    const { home, record } = setup();
    const cwd = tempDir();
    const result = await runCli(['scan', sampleRepo(), '--format', 'sarif', '--output', 'out.sarif'], { env: home.env, cwd });
    assert.equal(result.code, 0, result.stderr);
    assert.equal(result.stdout, '');
    const expected = path.join(cwd, 'out.sarif');
    assert.equal(requests(record, 'report')[0]?.params?.output, expected);
    assert.ok(existsSync(expected));
    assert.match(result.stderr, /report written to/);
  });

  it('says beside the counts what nobody reads there: a report in a file, JSON or SARIF', async () => {
    const notice = 'Held for review: 1 finding of a rule (1 js.weak-hash). `hunterkai scan --show plausible` lists them (in SARIF: --sarif-include plausible).';
    const { home } = setup({ notices: [notice, 'two\u001b[2J lines\n'] });
    const cwd = tempDir();
    const said = async (...args: string[]): Promise<number> => {
      const result = await runCli(['scan', sampleRepo(), ...args], { env: home.env, cwd });
      assert.equal(result.code, 0, result.stderr);
      assert.ok(!result.stderr.includes('\u001b'), result.stderr);
      return result.stderr.split(notice).length - 1;
    };
    // A text or Markdown report on standard output says it itself.
    for (const args of [[], ['--format', 'md']]) assert.equal(await said(...args), 0, args.join(' '));
    if (process.platform !== 'win32') assert.equal(await said('--output', '/dev/stdout'), 0);
    for (const args of [['--format', 'json'], ['--format', 'sarif'], ['--output', 'report.txt']]) {
      assert.equal(await said(...args), 1, args.join(' '));
    }
  });

  it('refuses before the scan to write where nothing can be written', async () => {
    const { home, record } = setup();
    const folder = tempDir();
    const missing = path.join(folder, 'missing', 'report.json');
    for (const [flag, file, reason] of [
      ['--output', folder, /it is a folder; without --output the report goes to standard output/],
      ['--output', missing, /there is no folder .*missing; without --output/],
      ['--bundle', folder, /--bundle .* cannot be written: it is a folder$/m],
    ] as const) {
      const result = await runCli(['scan', sampleRepo(), flag, file], { env: home.env });
      assert.equal(result.code, 3, result.stderr);
      assert.match(result.stderr, reason);
    }
    assert.equal(existsSync(record) ? requests(record, 'scan').length : 0, 0, 'no scan ran');
  });

  it('refuses before the scan an open file that nothing can be written to', { skip: process.platform === 'win32' }, async () => {
    const { home, record } = setup();
    const folder = openSync(tempDir(), 'r');
    const socket = createServer().listen(0);
    await once(socket, 'listening');
    try {
      // Node does not name the descriptor of a socket in its types.
      const { fd } = (socket as unknown as { _handle: { fd: number } })._handle;
      for (const [file, reason] of [
        ['/dev/fd/987654', /--output \/dev\/fd\/987654 cannot be written: it is not open; without --output/],
        ['/dev/fd/0', /cannot be written: it is standard input;/],
        ['/dev/stdin', /cannot be written: it is standard input;/],
        [`/dev/fd/${folder}`, /cannot be written: it is a folder;/],
        [`/dev/fd/${fd}`, /cannot be written: it is no file, pipe or terminal;/],
      ] as const) {
        const result = await runCli(['scan', sampleRepo(), '--output', file], { env: home.env });
        assert.equal(result.code, 3, `${file}: ${result.stderr}`);
        assert.match(result.stderr, reason);
      }
    } finally {
      closeSync(folder);
      socket.close();
    }
    assert.equal(existsSync(record) ? requests(record, 'scan').length : 0, 0, 'no scan ran');
  });

  it('writes to its own open files itself', { skip: process.platform === 'win32' }, async () => {
    const { home, record } = setup();
    const named = await runCli(['scan', sampleRepo(), '--output', '/dev/stdout'], { env: home.env });
    assert.equal(named.code, 0, named.stderr);
    assert.match(named.stdout, /^HunterKai mock report\n/);
    assert.doesNotMatch(named.stderr, /report written to/);

    // What a shell passes for `--output >(...)`.
    const file = path.join(tempDir(), 'report.txt');
    const descriptor = openSync(file, 'w');
    try {
      const passed = await runCli(['scan', sampleRepo(), '--output', `/dev/fd/${descriptor}`], { env: home.env });
      assert.equal(passed.code, 0, passed.stderr);
      assert.equal(passed.stdout, '');
      assert.match(passed.stderr, /report written to \/dev\/fd\//);
    } finally {
      closeSync(descriptor);
    }
    assert.match(readFileSync(file, 'utf8'), /^HunterKai mock report\n/);
    for (const request of requests(record, 'report')) assert.equal(request.params?.output, undefined);

    const bundle = await runCli(['scan', sampleRepo(), '--bundle', '/dev/stdout'], { env: home.env });
    assert.equal(bundle.code, 3);
    assert.match(bundle.stderr, /the bundle needs the path of a file/);
  });

  it('passes --show and --sarif-include to the engine', async () => {
    const { home, record } = setup();
    const result = await runCli(['scan', sampleRepo(), '--show', 'plausible,candidate', '--sarif-include', 'all'], { env: home.env });
    assert.equal(result.code, 0, result.stderr);
    const params = requests(record, 'report')[0]?.params;
    assert.deepEqual(params?.show, ['candidate', 'plausible']);
    assert.ok(Array.isArray(params?.sarif_include) && !params.sarif_include.includes('confirmed'));
    assert.match(result.stdout, /HK-0004/);
    assert.equal(params?.routes, undefined);
    assert.equal((await runCli(['scan', sampleRepo(), '--routes'], { env: home.env })).code, 0);
    assert.equal(requests(record, 'report')[1]?.params?.routes, true);
  });

  it('exits with 1 only when --fail-on matches an open finding', async () => {
    const { home } = setup();
    const repo = sampleRepo();
    assert.equal((await runCli(['scan', repo, '--fail-on', 'candidate'], { env: home.env })).code, 1);
    assert.equal((await runCli(['scan', repo, '--fail-on', 'misuse-present,validated'], { env: home.env })).code, 1);
    assert.equal((await runCli(['scan', repo, '--fail-on', 'validated'], { env: home.env })).code, 0);
    assert.equal((await runCli(['scan', repo, '--fail-on', 'none'], { env: home.env })).code, 0);
    assert.equal((await runCli(['scan', repo], { env: home.env })).code, 0);
  });

  it('exits with 3 when a full scan with --fail-on finds no file it can check', async () => {
    const repo = tempDir();
    const empty = setup({ findings: [], sourceFiles: 0 }).home.env;
    const result = await runCli(['scan', repo, '--fail-on', 'candidate'], { env: empty });
    assert.equal(result.code, 3);
    assert.match(result.stderr, /no Python or JavaScript\/TypeScript files in /);
    assert.ok(result.stderr.includes(path.basename(repo)), 'the folder is named');
    assert.match(result.stdout, /^HunterKai mock report\n/, 'the report is still printed');

    // Nothing was asked to fail, or only a change was checked: status 0.
    assert.equal((await runCli(['scan', repo], { env: empty })).code, 0);
    assert.equal((await runCli(['scan', repo, '--fail-on', 'none'], { env: empty })).code, 0);
    assert.equal((await runCli(['scan', repo, '--diff', 'main'], { env: empty })).code, 0);
    assert.equal((await runCli(['scan', repo, '--diff', 'main', '--fail-on', 'candidate'], { env: empty })).code, 0);

    // A clean project, and an engine that does not count the files.
    const clean = setup({ findings: [], sourceFiles: 2 }).home.env;
    assert.equal((await runCli(['scan', repo, '--fail-on', 'candidate'], { env: clean })).code, 0);
    const earlier = setup({ findings: [] }).home.env;
    assert.equal((await runCli(['scan', repo, '--fail-on', 'candidate'], { env: earlier })).code, 0);
  });

  it('honours trust records, and audit always scans untrusted', async () => {
    const { home, record } = setup();
    const repo = sampleRepo();
    assert.equal((await runCli(['trust', repo], { env: home.env })).code, 0);
    await runCli(['scan', repo], { env: home.env });
    await runCli(['scan', repo, '--audit'], { env: home.env });
    await runCli(['audit', repo], { env: home.env });
    const trusted = requests(record, 'scan').map((r) => (r.params?.config as { trusted: boolean }).trusted);
    assert.deepEqual(trusted, [true, false, false]);
  });

  it('reports usage errors with exit code 2', async () => {
    const { home, record } = setup();
    const repo = sampleRepo();
    const file = path.join(repo, 'app', 'views.py');
    const cases: string[][] = [
      ['scan', path.join(repo, 'missing')],
      ['scan', file],
      ['scan', repo, '--budget', '-1'],
      ['scan', repo, '--budget', 'ten'],
      ['scan', repo, '--budget', '0'],
      ['scan', repo, '--format', 'html'],
      ['scan', repo, '--fail-on', 'confirmed'],
      ['scan', repo, '--no-such-option'],
      ['audit'],
      ['scan', repo, 'extra-argument'],
      ['no-such-command'],
    ];
    for (const argv of cases) {
      const result = await runCli(argv, { env: home.env });
      assert.equal(result.code, 2, `${argv.join(' ')}: ${result.stderr}`);
    }
    assert.equal(requests(record, 'scan').length, 0, 'no scan ran');
  });

  it('says how to scan a folder when one stands in place of a command', async () => {
    const { env } = testHome();
    const hint = 'To scan a folder: hunterkai scan <folder>, for example hunterkai scan .\n';
    for (const typed of ['.', './app', 'app.py']) {
      const result = await runCli([typed], { env });
      assert.equal(result.code, 2);
      assert.equal(result.stdout, '');
      assert.equal(result.stderr, `error: unknown command '${typed}'\n(run with --help for usage)\n${hint}`);
    }
    // A word that is like a command is answered with that command alone.
    const mistyped = await runCli(['scna'], { env });
    assert.equal(mistyped.code, 2);
    assert.equal(mistyped.stderr, "error: unknown command 'scna'\n(Did you mean scan?)\n(run with --help for usage)\n");
  });

  it('exits with 3 and explains when no engine is installed', async () => {
    const home = testHome();
    const result = await runCli(['scan', sampleRepo()], { env: home.env });
    assert.equal(result.code, 3);
    assert.match(result.stderr, /engine is not installed/);
    assert.match(result.stderr, /@hunterkai\/engine-/);
  });

  it('exits with 3 when the engine crashes during the scan', async () => {
    const counter = path.join(tempDir(), 'count');
    const { home } = setup({ crashOn: { method: 'scan', times: 99, counterFile: counter } });
    const result = await runCli(['scan', sampleRepo()], { env: home.env });
    assert.equal(result.code, 3);
    assert.match(result.stderr, /exited with status 70/);
    assert.equal(readFileSync(counter, 'utf8'), '1', 'a crashed scan is not retried');
  });

  it('refuses a tampered engine', async () => {
    const { home, engine } = setup();
    writeFileSync(engine.path, `${readFileSync(engine.path, 'utf8')}\n// changed\n`);
    const result = await runCli(['scan', sampleRepo()], { env: home.env });
    assert.equal(result.code, 3);
    assert.match(result.stderr, /does not match its expected SHA-256/);
  });

  it('keeps HunterKai state and configuration outside the scanned tree', async () => {
    const { home } = setup();
    const repo = sampleRepo();
    const stateInside = await runCli(['scan', repo], { env: { ...home.env, HUNTERKAI_STATE_DIR: path.join(repo, '.state') } });
    assert.equal(stateInside.code, 2);
    assert.match(stateInside.stderr, /state directory lies inside/);

    const configInside = path.join(repo, '.hunterkai-config');
    mkdirSync(configInside);
    writeFileSync(path.join(configInside, 'config.json'), readFileSync(path.join(home.configDir, 'config.json')));
    const audit = await runCli(['audit', repo], { env: { ...home.env, HUNTERKAI_CONFIG_DIR: configInside } });
    assert.equal(audit.code, 2);
    assert.match(audit.stderr, /configuration directory lies inside the audited tree/);
  });
});

describe('hunterkai explain', () => {
  it('prints the engine explanation for a scan or the latest scan of a path', async () => {
    const { home, record } = setup();
    const repo = sampleRepo();
    assert.equal((await runCli(['scan', repo], { env: home.env })).code, 0);
    const byScan = await runCli(['explain', 'HK-0002', '--scan', 's-mock-1'], { env: home.env });
    assert.equal(byScan.code, 0, byScan.stderr);
    assert.match(byScan.stdout, /HK-0002 {2}SQL injection/);
    const byPath = await runCli(['explain', 'hk1-000000000000000000000003'], { env: home.env, cwd: repo });
    assert.equal(byPath.code, 0, byPath.stderr);
    assert.equal(requests(record, 'explain')[1]?.params?.root, repo);
    assert.equal(requests(record, 'explain')[1]?.params?.full, undefined);
    assert.match(byPath.stderr, /--full shows the advice in full, --details/);
    const details = await runCli(['explain', 'HK-0002', '--details'], { env: home.env, cwd: repo });
    assert.equal(details.code, 0, details.stderr);
    assert.equal(requests(record, 'explain')[2]?.params?.details, true);
    const full = await runCli(['explain', 'HK-0002', '--full'], { env: home.env, cwd: repo });
    assert.equal(full.code, 0, full.stderr);
    assert.equal(requests(record, 'explain')[3]?.params?.full, true);
  });

  it('validates ids and reports unknown findings', async () => {
    const { home } = setup();
    assert.equal((await runCli(['explain', 'HK-0002;rm -rf /'], { env: home.env })).code, 2);
    assert.equal((await runCli(['explain', 'HK-0002', '--scan', '../x'], { env: home.env })).code, 2);
    assert.equal((await runCli(['explain', 'HK-0002', '--scan', 's-1', '--path', '.'], { env: home.env })).code, 2);
    const unknown = await runCli(['explain', 'HK-0002', '--scan', 's-mock-9'], { env: home.env });
    assert.equal(unknown.code, 3);
    assert.match(unknown.stderr, /no such scan/);
  });

  it('says how to name the scanned folder when this one has no scan, and so does dismiss', async () => {
    const { home, record } = setup();
    const here = tempDir();
    const explain = 'hunterkai explain HK-0001 --path <folder>';
    for (const [argv, command] of [
      [['explain', 'HK-0001'], explain],
      [['explain', 'HK-0001', '--path', here], explain],
      [['dismiss', 'HK-0002', '--reason', 'x', '--yes'], 'hunterkai dismiss HK-0002 --reason "<why>" --path <folder>'],
    ] as const) {
      const result = await runCli([...argv], { env: { ...home.env, CI: '1' }, cwd: here });
      assert.equal(result.code, 2, result.stderr);
      const said = `HunterKai has no scan of this folder: ${here}. If you scanned another one, name it: ${command}. Otherwise run hunterkai scan first`;
      assert.ok(result.stderr.startsWith(`hunterkai: ${said}\n`), result.stderr);
    }
    assert.equal(requests(record, 'dismiss').length, 0);
  });
});

describe('hunterkai trust', () => {
  it('adds, lists and removes trust records outside the tree', async () => {
    const home = testHome();
    const repo = sampleRepo();
    const add = await runCli(['trust', repo], { env: home.env });
    assert.equal(add.code, 0, add.stderr);
    assert.match(add.stdout, /^trusted: /);
    assert.ok(existsSync(path.join(home.configDir, 'trust.json')));
    assert.ok(!existsSync(path.join(repo, '.hunterkai')), 'nothing is written into the repository');
    assert.match((await runCli(['trust', repo], { env: home.env })).stdout, /already trusted/);
    assert.ok((await runCli(['trust', '--list'], { env: home.env })).stdout.includes(repo));
    assert.match((await runCli(['trust', repo, '--remove'], { env: home.env })).stdout, /no longer trusted/);
    assert.match((await runCli(['trust', '--list'], { env: home.env })).stdout, /no repository is trusted/);
    assert.equal((await runCli(['trust'], { env: home.env })).code, 2);
  });

  it('withdraws trust in a folder that is gone, and takes no mistyped path for one', async () => {
    const { env } = testHome();
    const parent = tempDir();
    for (const [name, argument] of [['by name', 'by name'], ['by path', path.join(parent, 'by path')]] as const) {
      const folder = path.join(parent, name);
      mkdirSync(folder);
      assert.equal((await runCli(['trust', folder], { env })).code, 0);
      rmdirSync(folder);
      const mistyped = await runCli(['trust', '--remove', `${argument}s`], { env, cwd: parent });
      assert.equal(mistyped.code, 2);
      assert.match(mistyped.stderr, /by (?:name|path)s does not exist/);
      const removed = await runCli(['trust', '--remove', argument], { env, cwd: parent });
      assert.equal(removed.stdout, `no longer trusted: ${folder}\n`, removed.stderr);
      assert.equal(removed.code, 0);
      assert.match((await runCli(['trust', '--list'], { env })).stdout, /no repository is trusted/);
    }
  });
});

describe('hunterkai config', () => {
  it('sets, shows and removes settings', async () => {
    const home = testHome();
    assert.equal((await runCli(['config', 'set', 'byok.model', 'claude-sonnet-5-5'], { env: home.env })).code, 0);
    const shown = await runCli(['config', 'get', 'byok.model'], { env: home.env });
    assert.equal(shown.stdout, 'byok.model = claude-sonnet-5-5\n');
    assert.match((await runCli(['config'], { env: home.env })).stdout, /byok\.provider = \(not set\)/);
    assert.equal((await runCli(['config', 'unset', 'byok.model'], { env: home.env })).code, 0);
    assert.match((await runCli(['config', 'get', 'byok.model'], { env: home.env })).stdout, /not set/);
    assert.equal((await runCli(['config', 'set', 'byok.colour', 'x'], { env: home.env })).code, 2);
    assert.match((await runCli(['config', 'path'], { env: home.env })).stdout, /configuration file: .*config\.json/);
  });

  it('reads keys from standard input only, and shows them masked', async () => {
    const home = testHome();
    const key = 'sk-ant-api03-config-test-key-not-real-0000';
    const onArgv = await runCli(['config', 'set', 'keys.anthropic', key], { env: home.env });
    assert.equal(onArgv.code, 2);
    assert.ok(!onArgv.stderr.includes(key) && !onArgv.stdout.includes(key));
    const fromStdin = await runCli(['config', 'set', 'keys.anthropic', '-'], { env: home.env, stdin: `${key}\n` });
    assert.equal(fromStdin.code, 0, fromStdin.stderr);
    assert.ok(!fromStdin.stdout.includes(key));
    const shown = await runCli(['config', 'get', 'keys.anthropic'], { env: home.env });
    assert.match(shown.stdout, /^keys\.anthropic = sk-a…\(42 chars, #[0-9a-f]{8}\)\n$/);
    const config = JSON.parse(readFileSync(path.join(home.configDir, 'config.json'), 'utf8')) as { keys: { anthropic: string } };
    assert.equal(config.keys.anthropic, key);
    assert.equal((await runCli(['config', 'set', 'keys.openai', '-'], { env: home.env, stdin: '' })).code, 2);
  });

  it('pins the hash of a development engine', async () => {
    const home = testHome();
    const engine = path.join(tempDir(), 'engine.mjs');
    writeFileSync(engine, 'process.exit(0)\n');
    const result = await runCli(['config', 'set', 'engine.path', engine], { env: home.env });
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, new RegExp(`pinned engine\\.sha256 = ${sha256(engine)}`));
    assert.equal((await runCli(['config', 'set', 'engine.path', path.join(tempDir(), 'missing')], { env: home.env })).code, 2);
    assert.equal((await runCli(['config', 'set', 'engine.path', 'relative.mjs'], { env: home.env })).code, 2);
  });
});

describe('review commands in the help', () => {
  it('describe what they write and how a person confirms it', async () => {
    const home = testHome();
    const list = await runCli(['--help'], { env: home.env });
    // The command list wraps long descriptions, so words may be split across lines.
    const flat = list.stdout.replace(/\s+/g, ' ');
    assert.match(flat, /dismiss \[options\] \[id\] dismiss a finding with a reason, after you confirm it/);
    assert.match(flat, /baseline \[options\] \[path\] scan and accept the current findings/);
    assert.match(flat, /verify \[options\] <bundle> scan a checkout again and compare it with a verify bundle/);
    assert.doesNotMatch(flat, /not available yet/);
    for (const name of ['dismiss', 'baseline']) {
      const help = (await runCli([name, '--help'], { env: home.env })).stdout.replace(/\s+/g, ' ');
      assert.match(help, /only y or yes goes on, and --yes does not skip the question/);
      assert.match(help, /unless --yes is given on a CI run \(the CI environment variable set\)/);
      assert.match(help, /a command an agent host runs \(CLAUDECODE, CODEX_SANDBOX, CODEX_SANDBOX_NETWORK_DISABLED or CURSOR_AGENT set\) is refused/);
      assert.match(help, /The MCP server and the chat's model have no tool for it/);
    }
  });
});

describe('hunterkai version and help', () => {
  it('prints versions and whether the engine verifies', async () => {
    const { home } = setup();
    const { version } = packageInfo();
    const result = await runCli(['version'], { env: home.env });
    assert.equal(result.code, 0);
    assert.ok(result.stdout.startsWith(`hunterkai ${version} (schema 0.1)\n`), result.stdout);
    assert.match(result.stdout, /\(file undamaged: its SHA-256 matches; from engine\.path in your configuration\)\nThis check finds a damaged engine\. It does not prove who built it\.\n$/);
    const missing = await runCli(['version'], { env: testHome().env });
    assert.match(missing.stdout, /engine not available/);
    assert.ok(!missing.stdout.includes('undamaged'), missing.stdout);
    assert.equal((await runCli(['--version'], { env: home.env })).stdout, `${version}\n`);
  });

  it('promises of explain --full only what it prints', async () => {
    const help = await runCli(['explain', '--help'], { env: testHome().env });
    assert.match(help.stdout.replace(/\s+/g, ' '), /--full show the advice in full, which can add code examples and, for some findings, when they do not apply/);
  });

  it('documents the exit codes in --help', async () => {
    const help = await runCli(['--help'], { env: testHome().env });
    assert.equal(help.code, 0);
    assert.match(help.stdout, /Exit codes:/);
    assert.match(help.stdout, /does not mean the code is secure/);
    const scanHelp = await runCli(['scan', '--help'], { env: testHome().env });
    assert.match(scanHelp.stdout, /--fail-on <tiers>/);
    assert.match(scanHelp.stdout, /default: 10/);
  });
});
