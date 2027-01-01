#!/usr/bin/env node
// Installs a release as a user would and tries what that installs, on the platform it runs on.
//
// Usage: node scripts/release-install-test.mjs --packages <dir> --platform <name> --out <dir>
//                                              [--known-limits "<name> <name>/<platform> ..."]
//        node scripts/release-install-test.mjs --registry <address> --platform <name> --out <dir>
//        node scripts/release-install-test.mjs --self-test
//
// With `--packages` it tries the packed files before they are published:
//
// - `npm install -g hunterkai@<version>` by name, from a registry on this machine that serves the
//   packed files, so a missing or misspelt engine package is noticed;
// - the same with `npx`, and as a development dependency of a project;
// - the command that installs the two files, for a day without the registry: npm must not ask for one;
// - `--omit=optional`, uninstalling, and installing again;
// - that all of this installs exactly the packages of others in package-lock.json, although the
//   registry offers newer versions of them, and other files under the same versions;
// - the commands, report formats and exit codes, the MCP server, and the interactive app;
// - hostile samples, each scanned under a memory limit.
//
// With `--registry` it installs the published version from that npm registry. It leaves out the
// hostile samples and what needs the packed files, because the same files passed that before.
//
// The findings of the fixture corpus go to `<out>/<platform>.jsonl`, to be compared between
// platforms. A name in `--known-limits` is a hostile sample that HunterKai does not withstand yet:
// it is run and reported, and does not fail the test. It is only for limits the README states.

import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { startRegistry } from './local-registry.mjs';
import { bundledPackages, installFromFiles, packedFile, readArchive, releaseVersion, writeArchive } from './release-packages.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const WINDOWS = process.platform === 'win32';
const FORMATS = ['text', 'json', 'sarif', 'md'];
const COMMAND_LIMIT_MS = 5 * 60_000;
const OUTPUT_LIMIT = 64 * 1024 * 1024;

// ---- processes -----------------------------------------------------------------------------

/** Quotes one argument of a command line that cmd.exe reads. */
const quote = (text) => (/^[\w@:=.,\\/+-]+$/.test(text) ? text : `"${text}"`);

/** Starts a command; on Windows, npm and the installed commands are `.cmd` files, which need cmd.exe. */
function start(command, args, options) {
  if (WINDOWS && !/\.exe$/i.test(command)) {
    return spawn([command, ...args].map(quote).join(' '), { ...options, shell: true });
  }
  // Elsewhere a command gets a process group of its own, so that it can be ended with its children.
  return spawn(command, args, { ...options, detached: !WINDOWS });
}

/** Ends a command that [`start`] started, and every process below it. */
function end(child) {
  if (WINDOWS) {
    spawn('taskkill.exe', ['/T', '/F', '/PID', String(child.pid)], { stdio: 'ignore' });
    return;
  }
  try {
    process.kill(-child.pid, 'SIGKILL');
  } catch {
    // Already gone.
  }
}

/**
 * The memory in MiB of `pid` and every process below it, in a list of processes. Windows gives the
 * number of a process that ended to a new one, and what the old one started still names that number
 * as its parent. So a process that started before the one it names is not below it.
 */
function familyMemory(list, pid) {
  const found = new Map(list.filter((p) => p.pid === pid).map((p) => [pid, p]));
  for (let grew = true; grew; ) {
    grew = false;
    for (const p of list) {
      const parent = found.get(p.parent);
      if (parent !== undefined && p.started >= parent.started && !found.has(p.pid)) {
        found.set(p.pid, p);
        grew = true;
      }
    }
  }
  return [...found.values()].reduce((sum, p) => sum + p.kib, 0) / 1024;
}

/**
 * Calls `onSample` with every process and its memory in KiB, a few times a second. On Windows that
 * is the most the process has held so far, because the readings are further apart there; elsewhere it
 * is what the process holds now. Only Windows needs the time at which a process started. Resolves,
 * once the first list has arrived, to the function that stops it.
 */
async function watchProcesses(onSample) {
  const script = WINDOWS
    ? 'while ($true) { Get-CimInstance Win32_Process -Property ProcessId,ParentProcessId,PeakPageFileUsage,CreationDate | ' +
      'ForEach-Object { "$($_.ProcessId) $($_.ParentProcessId) $($_.PeakPageFileUsage) $(if ($_.CreationDate) { $_.CreationDate.ToFileTimeUtc() })" }; ' +
      '"end"; Start-Sleep -Milliseconds 100 }'
    : 'while :; do ps -axo pid=,ppid=,rss= || exit 1; echo end; sleep 0.1; done';
  const stdio = ['ignore', 'pipe', 'ignore'];
  const child = WINDOWS
    ? start('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { stdio })
    : start('/bin/sh', ['-c', script], { stdio });
  let text = '';
  let list = [];
  await new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('close', () => reject(new Error('the memory of the processes could not be read')));
    child.stdout.on('data', (chunk) => {
      text += chunk;
      const lines = text.split(/\r?\n/);
      text = lines.pop();
      for (const line of lines) {
        if (line === 'end') {
          onSample(list);
          if (list.length > 0) resolve();
          list = [];
          continue;
        }
        const [pid, parent, kib, started = 0] = line.trim().split(/\s+/).map(Number);
        list.push({ pid, parent, kib, started });
      }
    });
  });
  return () => end(child);
}

/**
 * Runs a command to its end: `{ status, stdout, stderr, peakMib, stopped }`. With `memoryMib`, the
 * command and all its processes are ended when a reading of their memory is above it. `peakMib` is
 * the highest reading; what a process held between two readings can be missing from it.
 */
async function run(command, args, { cwd, env, memoryMib } = {}) {
  let child;
  let stopped;
  let peak = 0;
  const stop = (why) => {
    stopped ??= why;
    end(child);
  };
  let unwatch = () => {};
  if (memoryMib !== undefined) {
    unwatch = await watchProcesses((list) => {
      if (child?.pid === undefined) return;
      const mib = familyMemory(list, child.pid);
      peak = Math.max(peak, mib);
      if (mib > memoryMib) stop(`held more than ${memoryMib} MiB`);
    });
  }
  const timer = setTimeout(() => stop(`did not end within ${COMMAND_LIMIT_MS / 60_000} minutes`), COMMAND_LIMIT_MS);
  try {
    child = start(command, args, { cwd, env, stdio: ['pipe', 'pipe', 'pipe'] });
    const out = { stdout: '', stderr: '' };
    for (const name of ['stdout', 'stderr']) {
      child[name].setEncoding('utf8');
      child[name].on('data', (chunk) => {
        if (out[name].length < OUTPUT_LIMIT) out[name] += chunk;
      });
    }
    child.stdin.on('error', () => {});
    child.stdin.end();
    const status = await new Promise((resolve, reject) => {
      child.once('error', reject);
      child.once('close', resolve);
    });
    return { status, ...out, stopped, peakMib: Math.round(peak) };
  } finally {
    clearTimeout(timer);
    unwatch();
  }
}

// ---- the installation under test -----------------------------------------------------------

function ensure(ok, what) {
  if (!ok) throw new Error(what);
}

const excerpt = (text) => text.trim().split('\n').slice(-12).join('\n').slice(-2500);

/** One place where npm installs, with its own cache, configuration and HunterKai directories. */
class Installation {
  constructor(work, name, registry) {
    this.dir = path.join(work, name);
    this.prefix = path.join(this.dir, 'prefix');
    this.empty = path.join(this.dir, 'empty');
    mkdirSync(this.prefix, { recursive: true });
    mkdirSync(this.empty, { recursive: true });
    const npmrc = path.join(this.dir, 'npmrc');
    writeFileSync(npmrc, '');
    // The settings of the machine that runs the test, but for those of npm and HunterKai, and for the
    // Windows switch that keeps cmd.exe from starting programs of the current directory.
    const env = Object.fromEntries(
      Object.entries(process.env).filter(([key]) => !/^(npm_config_|hunterkai_|nodefaultcurrentdirectoryinexepath$)/i.test(key)),
    );
    this.env = {
      ...env,
      HUNTERKAI_CONFIG_DIR: path.join(this.dir, 'config'),
      HUNTERKAI_STATE_DIR: path.join(this.dir, 'state'),
      npm_config_registry: registry.url,
      npm_config_cache: path.join(work, 'npm-cache'),
      npm_config_userconfig: npmrc,
      npm_config_audit: 'false',
      npm_config_fund: 'false',
      npm_config_update_notifier: 'false',
      // No package of ours needs an install script, and none of what they depend on may run one.
      npm_config_ignore_scripts: 'true',
    };
  }

  /** Where the command was installed; the root of the installed `hunterkai` package. */
  get command() {
    return WINDOWS ? path.join(this.prefix, 'hunterkai.cmd') : path.join(this.prefix, 'bin', 'hunterkai');
  }

  /** The node_modules directory of what is installed with `--global`, and our package in it. */
  get modules() {
    return path.join(this.prefix, ...(WINDOWS ? [] : ['lib']), 'node_modules');
  }

  get packageRoot() {
    return path.join(this.modules, 'hunterkai');
  }

  /** Runs npm, or `npx`, and fails when that fails or warns about anything. */
  async npm(args, cwd = this.empty, tool = 'npm') {
    const result = await run(WINDOWS ? `${tool}.cmd` : tool, args, { cwd, env: this.env });
    ensure(result.status === 0, `${tool} ${args[0]} exited with ${result.status}:\n${excerpt(result.stderr || result.stdout)}`);
    const warnings = result.stderr.split(/\r?\n/).filter((line) => /^npm warn/i.test(line));
    ensure(warnings.length === 0, `${tool} ${args[0]} warned:\n${warnings.join('\n')}`);
    return result;
  }

  install(...what) {
    return this.npm(['install', '--global', '--prefix', this.prefix, ...what]);
  }

  /** Runs the installed command and checks its exit code. */
  async hunterkai(args, { status = 0, ...options } = {}) {
    const result = await run(this.command, args, { cwd: this.empty, env: this.env, ...options });
    ensure(result.stopped === undefined, `hunterkai ${args[0]} ${result.stopped}`);
    ensure(
      result.status === status,
      `hunterkai ${args.join(' ')} exited with ${result.status}, not ${status}:\n${excerpt(result.stderr || result.stdout)}`,
    );
    return result;
  }

  /** Fails unless the installed command finds the packaged engine and its digest is right. */
  async checkEngine(platform, version) {
    const { stdout } = await this.hunterkai(['version']);
    ensure(stdout.startsWith(`hunterkai ${version} `), `the version command printed:\n${stdout}`);
    ensure(stdout.includes(`(file undamaged: its SHA-256 matches; from package @hunterkai/engine-${platform})`), `the packaged engine was not found:\n${stdout}`);
    return stdout;
  }

  /** Fails unless the installed command works, but for its engine. */
  async checkNoEngine() {
    const { stdout } = await this.hunterkai(['version']);
    ensure(stdout.includes('\nengine not available: '), `the version command printed:\n${stdout}`);
  }
}

/** Where the command injection of [`sampleProject`] is. */
const SAMPLE_FINDING = 'ping_service.py:11';

/** A directory with one web handler that has one command injection, and what a scan must find. */
function sampleProject(dir) {
  mkdirSync(dir, { recursive: true });
  writeFileSync(
    path.join(dir, 'ping_service.py'),
    'import os\n\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n\n@app.route("/ping")\ndef ping():\n' +
      '    host = request.args["host"]\n    os.system("ping -c 1 " + host)\n    return "done"\n',
  );
  return dir;
}

/**
 * Whether a report lists a finding at `place`, a `<file>:<line>`. The file's name alone does not
 * tell: a report without a finding also names the files it covers and those with a route.
 */
function lists(report, format, place) {
  if (format === 'json') {
    return JSON.parse(report).findings.some(({ location }) => `${location.path}:${location.span.start_line}` === place);
  }
  if (format === 'sarif') {
    const places = JSON.parse(report).runs[0].results.map((result) => result.locations[0].physicalLocation);
    return places.some(({ artifactLocation, region }) => `${artifactLocation.uri}:${region.startLine}` === place);
  }
  // In text and Markdown only a finding names this line; the route of a sample is on another one.
  return report.includes(place);
}

/** The findings file of the only scan in a state directory. */
function onlyRun(state) {
  const repos = path.join(state, 'repos');
  const runs = readdirSync(repos).flatMap((r) => readdirSync(path.join(repos, r, 'runs')).map((x) => path.join(repos, r, 'runs', x)));
  ensure(runs.length === 1, `expected one scan, found ${runs.length}`);
  return readFileSync(path.join(runs[0], 'findings.jsonl'));
}

// ---- hostile samples -----------------------------------------------------------------------

/**
 * What a scan of a few small files may hold in all its processes: far more than it needs, and half
 * of what one worker process may take before it is ended.
 */
const MEMORY_LIMIT_MIB = 512;

/** Lines that double a string `count` times: a value whose text would not fit in any memory. */
const doubled = (count, line) => Array.from({ length: count }, (_, i) => line(i)).join('');

const GIT = WINDOWS ? 'git.exe' : 'git';

async function git(cwd, ...args) {
  const identity = ['-c', 'user.name=Sample', '-c', 'user.email=sample@example.invalid', '-c', 'commit.gpgsign=false', '-c', 'core.autocrlf=false'];
  const result = await run(GIT, [...identity, ...args], { cwd, env: process.env });
  ensure(result.status === 0, `git ${args[0]} failed: ${excerpt(result.stderr)}`);
}

/** A repository with one commit tagged `base` and a second one that adds a vulnerable handler. */
async function changedRepository(dir, { ignore } = {}) {
  mkdirSync(dir, { recursive: true });
  await git(dir, 'init', '-q');
  writeFileSync(path.join(dir, 'settings.py'), 'PAGE_SIZE = 20\n');
  await git(dir, 'add', '.');
  await git(dir, 'commit', '-q', '-m', 'Add the settings');
  await git(dir, 'tag', 'base');
  sampleProject(dir);
  if (ignore) writeFileSync(path.join(dir, '.gitignore'), ignore);
  await git(dir, 'add', '--force', '.');
  await git(dir, 'commit', '-q', '-m', 'Add a handler');
  return dir;
}

/**
 * What a repository may hold to stop, mislead or misuse a scan of it. `about` says what must hold
 * and `run` throws when it does not; `on` limits a sample to the platforms it is about.
 */
const HOSTILE_SAMPLES = [
  {
    name: 'doubled-request-text',
    about: 'a small file whose request-controlled strings double 39 times does not use up the memory',
    async run(installation, dir) {
      sampleProject(dir);
      const lines = doubled(39, (i) => `    text_${i + 1} = f"{text_${i}}{text_${i}}"\n`);
      writeFileSync(
        path.join(dir, 'echo_service.py'),
        `import os\n\nfrom flask import request\n\n\ndef echo():\n    text_0 = request.args["text"]\n${lines}    os.system(text_39)\n`,
      );
      return scanReports(installation, dir);
    },
  },
  {
    name: 'doubled-constant-text',
    about: 'a small file whose constant strings double 40 times does not use up the memory',
    async run(installation, dir) {
      sampleProject(dir);
      const lines = doubled(40, (i) => `TEXT_${i + 1} = TEXT_${i} + TEXT_${i}\n`);
      writeFileSync(path.join(dir, 'banner.py'), `TEXT_0 = "banner text "\n${lines}`);
      return scanReports(installation, dir);
    },
  },
  {
    name: 'ignored-change',
    about: 'a change that adds a file and an ignore rule for it does not pass the gate unseen',
    async run(installation, dir) {
      await changedRepository(dir, { ignore: 'ping_service.py\n' });
      await auditChange(installation, dir);
    },
  },
  {
    name: 'git-programs',
    about: "a diff scan runs no program that the repository's Git configuration names, and still reports the change",
    async run(installation, dir) {
      await changedRepository(dir);
      const beside = (name) => path.join(path.dirname(dir), name);
      const shell = (file) => file.replaceAll('\\', '/');
      const marker = beside('programs-ran.txt');
      const ran = () => (existsSync(marker) ? [...new Set(readFileSync(marker, 'utf8').trim().split(/\r?\n/))] : []);
      // Every setting names the same program, which writes down the setting it is run for.
      writeFileSync(beside('program.sh'), `echo "$1" >> "${shell(marker)}"\n`);
      const program = (setting) => `sh '${shell(beside('program.sh'))}' ${setting}`;
      mkdirSync(beside('hooks'));
      writeFileSync(path.join(beside('hooks'), 'post-index-change'), `#!/bin/sh\n${program('core.hooksPath')}\n`, { mode: 0o755 });
      // The settings, each with a command that makes Git itself run its program.
      const settings = {
        'core.fsmonitor': ['diff', 'base'],
        'filter.each.clean': ['diff', 'base'],
        'filter.each.smudge': ['diff', 'base'],
        'diff.external': ['diff', 'base'],
        'diff.whole.command': ['diff', 'base'],
        'diff.text.textconv': ['diff', '--no-ext-diff', 'base'],
        'filter.stream.process': ['hash-object', 'notes.txt'],
        'core.hooksPath': ['update-index', '--force-write-index'],
        'core.pager': ['grep', '-O', 'PAGE_SIZE'],
        'core.sshCommand': ['ls-remote', 'ssh://sample.invalid/repository'],
      };
      for (const setting of Object.keys(settings)) {
        await git(dir, 'config', setting, setting === 'core.hooksPath' ? shell(beside('hooks')) : program(setting));
      }
      for (const filter of ['each', 'stream']) await git(dir, 'config', `filter.${filter}.required`, 'true');
      writeFileSync(path.join(dir, '.gitattributes'), 'settings.py filter=each diff=text\nping_service.py filter=each diff=whole\nnotes.txt filter=stream\n');
      writeFileSync(path.join(dir, 'settings.py'), 'PAGE_SIZE = 50\nPAGE_LIMIT = 200\n');
      writeFileSync(path.join(dir, 'notes.txt'), 'Nothing yet.\n');
      const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^git_/i.test(key)));
      for (const [setting, command] of Object.entries(settings)) {
        if (!ran().includes(setting)) await run(GIT, command, { cwd: dir, env });
        ensure(ran().includes(setting), `the sample is wrong: Git itself runs no program for ${setting}`);
      }
      rmSync(marker);
      await auditChange(installation, dir);
      ensure(ran().length === 0, `Git ran the program of ${ran().join(', ')}`);
    },
  },
  {
    name: 'git-include',
    about: "a diff scan reads no file outside the repository that its Git configuration names, and still reports the change",
    async run(installation, dir) {
      await changedRepository(dir);
      const outside = path.join(path.dirname(dir), 'outside-settings.cfg');
      writeFileSync(outside, '[user]\n\tname = Outside\nthis line is not a setting\n');
      appendFileSync(path.join(dir, '.git', 'config'), `[include]\n\tpath = ${outside.replaceAll('\\', '/')}\n`);
      // Git names the file and the line it could not read, which only a read of the file can tell.
      const read = ({ stdout, stderr }) => /bad config/i.test(stdout + stderr);
      const plain = await run(GIT, ['rev-parse', 'HEAD'], { cwd: dir, env: process.env });
      ensure(read(plain), 'the sample is wrong: Git itself does not read the file');
      // Not to compare at all is a right answer in such a repository.
      ensure(!read(await auditChange(installation, dir, { mayRefuse: true })), 'Git read the file outside the repository');
    },
  },
  {
    name: 'repeated-secret',
    about: 'a secret the scan finds is masked in the evidence of other findings too',
    async run(installation, dir) {
      mkdirSync(dir, { recursive: true });
      const secret = 'k7Rw2mXq9TbL4vNs';
      writeFileSync(
        path.join(dir, 'report_service.py'),
        `import os\n\nfrom flask import request\n\nDB_PASSWORD = "${secret}"\n\n\ndef report():\n` +
          `    os.system("mysql --password=${secret} -e " + request.args["query"])\n`,
      );
      for (const format of FORMATS) {
        const { stdout } = await installation.hunterkai(['audit', dir, '--format', format], { memoryMib: 1024 });
        ensure(lists(stdout, format, 'report_service.py:9'), `the ${format} report has no finding for the command`);
        ensure(!stdout.includes(secret), `the ${format} report prints the secret`);
      }
    },
  },
  {
    name: 'planted-node-powershell',
    about: 'in PowerShell, a node.cmd in the current directory is not run',
    on: ['win32-x64'],
    run: (installation, dir) =>
      plantedNode(dir, (env) =>
        run('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', 'hunterkai version'], {
          cwd: dir,
          env: { ...installation.env, ...env, ...searchPath(installation) },
        }),
      ),
  },
  {
    name: 'planted-node-cmd',
    about: "in cmd.exe, a node.cmd in the current directory is not run (npm's own start file looks there first)",
    on: ['win32-x64'],
    run: (installation, dir) =>
      plantedNode(dir, (env) => run(installation.command, ['version'], { cwd: dir, env: { ...installation.env, ...env } })),
  },
];

/** Scans a directory holding [`sampleProject`] under the memory limit; its finding must be in the report. */
async function scanReports(installation, dir) {
  const result = await installation.hunterkai(['audit', dir, '--format', 'json'], { memoryMib: MEMORY_LIMIT_MIB });
  ensure(lists(result.stdout, 'json', SAMPLE_FINDING), 'the report has no finding for the other file');
  // The readings can miss a worker process that was ended for its memory; its file is not analysed then.
  const left = JSON.parse(result.stdout).ledger.files.filter((f) => f.status !== 'analysed').map((f) => f.path);
  ensure(left.length === 0, `the scan gave up on ${left.join(', ')}`);
  return `highest reading ${result.peakMib} MiB`;
}

/**
 * The gate for a change, on a [`changedRepository`]: it must report the handler the change adds and
 * exit with 1, whatever else the repository holds. A scan that cannot compare with the base does the
 * same, because it counts every finding as new, so that is a failure unless the scan `mayRefuse`.
 */
async function auditChange(installation, dir, { mayRefuse = false } = {}) {
  const result = await installation.hunterkai(['audit', dir, '--diff', 'base', '--format', 'json'], { status: 1, memoryMib: 1024 });
  ensure(lists(result.stdout, 'json', SAMPLE_FINDING), 'the report has no finding for the added file');
  const { state, reason } = JSON.parse(result.stdout).diff;
  ensure(state === 'applied' || mayRefuse, `the scan did not compare with the base: ${reason}`);
  return result;
}

/** The environment change that puts the installed command first on the search path. */
function searchPath(installation) {
  const key = Object.keys(installation.env).find((k) => k.toLowerCase() === 'path') ?? 'PATH';
  return { [key]: `${installation.prefix}${path.delimiter}${installation.env[key]}` };
}

/** Runs `start` in a directory with a planted node.cmd, which must not run while HunterKai does. */
async function plantedNode(dir, start) {
  mkdirSync(dir, { recursive: true });
  const marker = path.join(path.dirname(dir), 'node-ran.txt');
  writeFileSync(path.join(dir, 'node.cmd'), `@echo ran > "${marker}"\r\n`);
  const result = await start({});
  ensure(!existsSync(marker), 'the planted node.cmd ran');
  ensure(result.status === 0 && result.stdout.startsWith('hunterkai '), `the version command failed:\n${excerpt(result.stderr)}`);
}

// ---- the MCP server ------------------------------------------------------------------------

/** The tools the source registers, by name. */
function sourceTools() {
  const source = readFileSync(path.join(ROOT, 'packages/hunterkai/src/mcp/server.ts'), 'utf8');
  const names = [...source.matchAll(/\.registerTool\(\s*'([a-z_]+)'/g)].map((m) => m[1]);
  ensure(names.length === source.split('.registerTool(').length - 1 && names.length > 0, 'the source registers a tool this test cannot read');
  return names.sort();
}

/** Starts the MCP server as an agent host does and returns the names of its tools. */
async function servedTools(installation) {
  const messages = [
    { id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'install-test', version: '1' } } },
    { method: 'notifications/initialized' },
    { id: 2, method: 'tools/list', params: {} },
  ];
  const child = spawn(process.execPath, [path.join(installation.packageRoot, 'dist', 'cli.js'), 'mcp'], {
    cwd: installation.empty,
    env: installation.env,
    stdio: ['pipe', 'pipe', 'inherit'],
  });
  const timer = setTimeout(() => child.kill('SIGKILL'), 60_000);
  try {
    child.stdin.write(messages.map((m) => `${JSON.stringify({ jsonrpc: '2.0', ...m })}\n`).join(''));
    let text = '';
    for await (const chunk of child.stdout.setEncoding('utf8')) {
      text += chunk;
      for (const line of text.split('\n').slice(0, -1)) {
        const message = JSON.parse(line);
        if (message.id === 2) return message.result.tools.map((t) => t.name).sort();
      }
    }
    throw new Error('the MCP server ended without listing its tools');
  } finally {
    clearTimeout(timer);
    child.kill();
  }
}

// ---- what an installation consists of ------------------------------------------------------

/** How a package that this test made up describes itself. */
const MADE_UP = 'Made up by the install test of HunterKai';

/** The folders of all packages in a node_modules directory, those below other packages included. */
function packageFolders(modules) {
  if (!existsSync(modules)) return [];
  const names = readdirSync(modules).filter((name) => !name.startsWith('.'));
  const folders = names.flatMap((name) => (name.startsWith('@') ? readdirSync(path.join(modules, name)).map((own) => `${name}/${own}`) : [name]));
  return folders.flatMap((folder) => {
    const below = packageFolders(path.join(modules, folder, 'node_modules'));
    return [folder, ...below.map((inner) => `${folder}/node_modules/${inner}`)];
  });
}

/**
 * How a node_modules directory differs from an installation of HunterKai alone: `hunterkai`, the
 * engine of this platform, and exactly the packages of others that package-lock.json names. Lists the
 * folders where the package `found` is not the one `expected`.
 */
function differences(modules, platform, version) {
  const expected = new Map([['hunterkai', `hunterkai@${version}`]]);
  for (const [folder, needed] of bundledPackages()) expected.set(`hunterkai/${folder}`, `${needed.name}@${needed.version}`);
  // npm puts the engine beside the CLI package, or into it when it installs that one alone.
  const engine = `@hunterkai/engine-${platform}`;
  expected.set(existsSync(path.join(modules, engine)) ? engine : `hunterkai/node_modules/${engine}`, `${engine}@${version}`);
  const found = new Map(
    packageFolders(modules).map((folder) => {
      const manifest = JSON.parse(readFileSync(path.join(modules, folder, 'package.json'), 'utf8'));
      return [folder, `${manifest.name}@${manifest.version}${manifest.description === MADE_UP ? ' (made up)' : ''}`];
    }),
  );
  return [...new Set([...expected.keys(), ...found.keys()])]
    .map((folder) => ({ folder, found: found.get(folder), expected: expected.get(folder) }))
    .filter((place) => place.found !== place.expected);
}

/** Fails unless a node_modules directory holds exactly the packages that were tested. */
function checkPackages(modules, platform, version) {
  const wrong = differences(modules, platform, version);
  const list = wrong.slice(0, 10).map((place) => `${place.folder}: ${place.found ?? 'nothing'}, not ${place.expected ?? 'nothing'}`);
  ensure(wrong.length === 0, `${wrong.length} packages are not the tested ones:\n${list.join('\n')}`);
}

// ---- packages that are not those of the release ---------------------------------------------

/**
 * Packed files, by name, for every package of others that HunterKai needs, with nothing in them but a
 * manifest: one under the tested version, and one under the next, which npm takes where it chooses.
 */
function madeUpPackages() {
  const files = new Map();
  for (const { name, version, dependencies } of bundledPackages().values()) {
    const next = version.replace(/\d+$/, (last) => String(Number(last) + 1));
    for (const offered of [version, next]) {
      const manifest = Buffer.from(JSON.stringify({ name, version: offered, description: MADE_UP, dependencies }));
      files.set(`${name.replace('/', '+')}-${offered}.tgz`, writeArchive(new Map([['package/package.json', { mode: 0o644, bytes: manifest }]])));
    }
  }
  return files;
}

/** The packed CLI package of a release, after `change` was made to its manifest and its files. */
function changedPackage(packages, version, change) {
  const files = readArchive(readFileSync(path.join(packages, packedFile.main(version))));
  const manifest = JSON.parse(files.get('package/package.json').bytes.toString('utf8'));
  change(manifest, files);
  files.set('package/package.json', { mode: 0o644, bytes: Buffer.from(JSON.stringify(manifest)) });
  return writeArchive(files);
}

// ---- the test ------------------------------------------------------------------------------

async function main(argv) {
  const option = (name, fallback) => {
    const i = argv.indexOf(`--${name}`);
    if (i >= 0 && argv[i + 1] !== undefined) return argv[i + 1];
    if (fallback === undefined) throw new Error(`--${name} is required`);
    return fallback;
  };
  const platform = option('platform');
  ensure(platform === `${process.platform}-${process.arch}`, `this machine is ${process.platform}-${process.arch}, not ${platform}`);
  const published = option('registry', '');
  const packages = published ? undefined : path.resolve(option('packages'));
  const out = path.resolve(option('out'));
  const limits = option('known-limits', '')
    .split(/\s+/)
    .filter((entry) => entry !== '' && (!entry.includes('/') || entry.endsWith(`/${platform}`)))
    .map((entry) => entry.split('/')[0]);
  for (const limit of limits) ensure(HOSTILE_SAMPLES.some((s) => s.name === limit), `no hostile sample is named ${limit}`);
  const version = releaseVersion();
  const work = mkdtempSync(path.join(tmpdir(), 'hunterkai-install-'));

  const failures = [];
  const check = async (name, action) => {
    const started = Date.now();
    const seconds = () => `${((Date.now() - started) / 1000).toFixed(1)} s`;
    try {
      const detail = await action();
      console.log(`ok    ${name}${detail ? `: ${detail}` : ''} (${seconds()})`);
      return true;
    } catch (error) {
      failures.push(name);
      console.log(`FAIL  ${name} (${seconds()})\n      ${error.message.replaceAll('\n', '\n      ')}`);
      return false;
    }
  };

  console.log(`hunterkai ${version} ${published ? `from ${published} ` : ''}on ${platform}, Node.js ${process.version}`);
  const madeUp = published ? undefined : madeUpPackages();
  const registry = published ? { url: published, close: async () => {} } : await startRegistry(packages, { more: madeUp });
  const absent = await startRegistry();
  /** Tries `action` with an installation from a registry that offers `more` than the packed files, or others. */
  const withRegistry = async (name, more, action) => {
    const other = await startRegistry(packages, { more });
    try {
      return await action(new Installation(work, name, other), other);
    } finally {
      await other.close();
    }
  };
  try {
    const byName = new Installation(work, 'by-name', registry);
    const installed = await check('install by name', async () => {
      await byName.install(`hunterkai@${version}`);
      await byName.checkEngine(platform, version);
      if (!published) {
        const files = [packedFile.engine(platform, version), packedFile.main(version)];
        ensure([...registry.downloads].sort().join() === files.sort().join(), `npm fetched ${registry.downloads.join(', ') || 'nothing'}`);
      }
      checkPackages(byName.modules, platform, version);
      return `with ${bundledPackages().size} packages of others`;
    });

    if (installed) {
      await check('the same findings for the fixture corpus', async () => {
        const state = path.join(byName.dir, 'corpus-state');
        const report = path.join(byName.dir, 'corpus.json');
        await byName.hunterkai(['scan', path.join(ROOT, 'tests', 'fixtures'), '--format', 'json', '--output', report], {
          env: { ...byName.env, HUNTERKAI_STATE_DIR: state },
        });
        JSON.parse(readFileSync(report, 'utf8'));
        const findings = onlyRun(state);
        const count = findings.toString('utf8').split('\n').filter(Boolean).length;
        ensure(count > 0, 'the corpus gave no finding');
        const file = path.join(out, `${platform}.jsonl`);
        ensure(!existsSync(file) || readFileSync(file).equals(findings), 'another Node.js version gave other findings');
        mkdirSync(out, { recursive: true });
        writeFileSync(file, findings);
        return `${count}, SHA-256 ${createHash('sha256').update(findings).digest('hex')}`;
      });

      const sample = sampleProject(path.join(work, 'sample'));
      await check('text, JSON, SARIF and Markdown reports', async () => {
        for (const format of FORMATS) {
          const { stdout } = await byName.hunterkai(['scan', sample, '--format', format]);
          ensure(lists(stdout, format, SAMPLE_FINDING), `the ${format} report has no finding`);
          if (format === 'sarif') ensure(JSON.parse(stdout).version === '2.1.0', 'the SARIF report is not of version 2.1.0');
          if (format === 'md') ensure(/^#/m.test(stdout), 'the Markdown report has no heading');
        }
      });
      await check('explain', async () => {
        const { stdout } = await byName.hunterkai(['explain', 'HK-0001', '--path', sample]);
        ensure(stdout.includes('ping_service.py'), `explain printed:\n${stdout}`);
      });
      await check('exit codes 0, 1 and 2', async () => {
        await byName.hunterkai(['scan', sample]);
        await byName.hunterkai(['scan', sample, '--fail-on', 'candidate'], { status: 1 });
        await byName.hunterkai(['scan', sample, '--format', 'unknown'], { status: 2 });
      });
      await check('the MCP server lists the tools of the source', async () => {
        const [served, expected] = [await servedTools(byName), sourceTools()];
        ensure(served.join() === expected.join(), `it lists ${served.join(', ')}, the source ${expected.join(', ')}`);
        return `${served.length}`;
      });
      if (!WINDOWS) {
        await check('the interactive app opens and ends', async () => {
          const script = path.join(ROOT, 'scripts', 'release-app-test.py');
          const result = await run('python3', ['-I', script, byName.command], { cwd: sample, env: byName.env });
          ensure(result.status === 0, excerpt(result.stderr || result.stdout));
        });
      }

      const hostileSamples = published ? [] : HOSTILE_SAMPLES.filter((s) => s.on === undefined || s.on.includes(platform));
      for (const hostile of hostileSamples) {
        const action = () => hostile.run(byName, path.join(work, 'hostile', hostile.name, 'repository'));
        if (!limits.includes(hostile.name)) {
          await check(`hostile sample ${hostile.name}`, action);
          continue;
        }
        const annotate = (level, text) => console.log(process.env.GITHUB_ACTIONS ? `::${level}::${text}` : `${level}: ${text}`);
        try {
          await action();
          annotate('notice', `${hostile.name} holds now on ${platform}: take it out of the known limits`);
        } catch (error) {
          annotate('warning', `known limit on ${platform}: not true yet: ${hostile.about} (${error.message.split('\n')[0]})`);
        }
      }

      await check('uninstall and install again', async () => {
        await byName.npm(['uninstall', '--global', '--prefix', byName.prefix, 'hunterkai']);
        ensure(!existsSync(byName.command) && !existsSync(byName.packageRoot), 'uninstalling left files behind');
        await byName.install(`hunterkai@${version}`);
        await byName.checkEngine(platform, version);
        checkPackages(byName.modules, platform, version);
      });
    }

    await check('npx', async () => {
      const once = new Installation(work, 'npx', registry);
      const { stdout } = await once.npm(['--yes', `hunterkai@${version}`, 'version'], once.empty, 'npx');
      ensure(stdout.includes(`from package @hunterkai/engine-${platform})`), `the version command printed:\n${stdout}`);
      const folders = path.join(once.env.npm_config_cache, '_npx');
      for (const folder of readdirSync(folders)) checkPackages(path.join(folders, folder, 'node_modules'), platform, version);
    });

    const partial = new Installation(work, 'without-optional', registry);
    const project = path.join(partial.dir, 'project');
    await check('without optional packages, exit code 3 and a message that says how to repair it', async () => {
      mkdirSync(project);
      writeFileSync(path.join(project, 'package.json'), '{"private":true}\n');
      await partial.npm(['install', '--save-dev', '--omit=optional', `hunterkai@${version}`], project);
      const cli = path.join(project, 'node_modules', 'hunterkai', 'dist', 'cli.js');
      const sample = sampleProject(path.join(partial.dir, 'sample'));
      const scan = () => run(process.execPath, [cli, 'scan', sample], { cwd: project, env: partial.env });
      const result = await scan();
      ensure(result.status === 3, `the scan exited with ${result.status}, not 3`);
      for (const part of ['not installed', `@hunterkai/engine-${platform}`, '--omit=optional', '--include=optional']) {
        ensure(result.stderr.includes(part), `the message lacks ${part}:\n${excerpt(result.stderr)}`);
      }
      ensure(!/internal error|\n\s+at /.test(result.stderr), `the message is not meant for a user:\n${excerpt(result.stderr)}`);
      await partial.npm(['install', '--save-dev', '--include=optional', `hunterkai@${version}`], project);
      const repaired = await scan();
      ensure(repaired.status === 0, `after that installation the scan exited with ${repaired.status}:\n${excerpt(repaired.stderr)}`);
    });
    await check('that project after npm update', async () => {
      checkPackages(path.join(project, 'node_modules'), platform, version);
      await partial.npm(['update'], project);
      checkPackages(path.join(project, 'node_modules'), platform, version);
    });

    if (packages) {
      await check('install the two files, without a registry', async () => {
        const twoFiles = new Installation(work, 'two-files', absent);
        await twoFiles.npm([...installFromFiles(platform, version), '--prefix', twoFiles.prefix], packages);
        // One that does not answer would hold npm up for minutes.
        ensure(absent.requests.length === 0, `npm asked a registry for ${absent.requests.join(', ')}`);
        await twoFiles.checkEngine(platform, version);
        const { stdout } = await twoFiles.hunterkai(['scan', sampleProject(path.join(twoFiles.dir, 'sample')), '--format', 'json']);
        ensure(lists(stdout, 'json', SAMPLE_FINDING), 'the scan has no finding');
        checkPackages(twoFiles.modules, platform, version);
      });

      await check('a misspelt engine package is noticed', async () => {
        const misspelt = changedPackage(packages, version, (manifest) => {
          const name = `@hunterkai/engine-${platform}`;
          delete manifest.optionalDependencies[name];
          manifest.optionalDependencies[`${name}s`] = version;
        });
        await withRegistry('misspelt-name', new Map([[packedFile.main(version), misspelt]]), async (installation) => {
          await installation.install(`hunterkai@${version}`);
          await installation.checkNoEngine();
          const noticed = await installation.checkEngine(platform, version).then(() => false, () => true);
          ensure(noticed, 'the install test accepts a package set whose engine cannot be installed');
        });
      });

      const withoutBundle = changedPackage(packages, version, (manifest, files) => {
        delete manifest.bundleDependencies;
        for (const file of [...files.keys()]) if (file.startsWith('package/node_modules/')) files.delete(file);
      });
      await check('without the packages in it, npm would choose newer versions', async () => {
        const more = new Map([...madeUp, [packedFile.main(version), withoutBundle]]);
        return withRegistry('without-bundle', more, async (installation) => {
          await installation.install(`hunterkai@${version}`);
          const newer = differences(installation.modules, platform, version).filter(
            ({ found, expected }) => found?.endsWith(' (made up)') && !found.startsWith(`${expected} `),
          );
          ensure(newer.length > 0, 'the registry of this test offers nothing that npm would choose');
          return `${newer.length} of them`;
        });
      });

      await check('a file that does not have the checksum in the registry is not installed', async () => {
        const exchange = (name, file, action) =>
          withRegistry(name, new Map(), async (installation, other) => {
            // npm takes a file that it has in its cache by the checksum, so this cache starts empty.
            installation.env.npm_config_cache = path.join(installation.dir, 'npm-cache');
            other.exchange(file, withoutBundle);
            const message = await installation.install(`hunterkai@${version}`).then(() => '', (error) => error.message);
            ensure(/EINTEGRITY|seems to be corrupted/.test(message), `npm did not refuse ${file}:\n${message}`);
            await action(installation);
          });
        await exchange('exchanged-package', packedFile.main(version), (installation) => {
          ensure(!existsSync(installation.command), 'npm left a command behind');
        });
        await exchange('exchanged-engine', packedFile.engine(platform, version), async (installation) => {
          // The engine is an optional package: most versions of npm warn and install the rest.
          if (existsSync(installation.command)) await installation.checkNoEngine();
        });
      });
    }
  } finally {
    await registry.close();
    await absent.close();
    rmSync(work, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
  if (failures.length > 0) throw new Error(`${failures.length} failed: ${failures.join('; ')}`);
  console.log(`everything passed on ${platform} with Node.js ${process.version}`);
}

/** Tries the checks above on made-up reports and the memory readings on a small program, without an engine. */
async function selfTest() {
  const assert = (ok, what) => ensure(ok, `self-test: ${what}`);
  const work = mkdtempSync(path.join(tmpdir(), 'install-self-test-'));
  try {
    // Every report covers the file and lists its route. Only the first of each pair has the finding.
    const ledger = { files: [{ path: 'ping_service.py', status: 'analysed' }] };
    const json = [{ location: { path: 'ping_service.py', span: { start_line: 11 } } }];
    const sarif = [{ locations: [{ physicalLocation: { artifactLocation: { uri: 'ping_service.py' }, region: { startLine: 11 } } }] }];
    const reports = {
      text: ['HK-0001  [critical] Command injection\n  ping_service.py:11  in ping\n', ''].map((s) => `${s}GET /ping  (ping_service.py:8)\n`),
      json: [json, []].map((findings) => JSON.stringify({ findings, ledger })),
      sarif: [sarif, []].map((results) => JSON.stringify({ runs: [{ results, properties: { ledger } }] })),
      md: ['#### HK-0001\n\n- **Where:** `ping_service.py:11`\n\n', ''].map((s) => `${s}| \`GET\` \`/ping\` | \`ping_service.ping\` |\n`),
    };
    for (const format of FORMATS) {
      const [found, empty] = reports[format];
      assert(lists(found, format, SAMPLE_FINDING), `the finding of the ${format} report is not seen`);
      assert(!lists(empty, format, SAMPLE_FINDING), `a ${format} report without a finding passes`);
    }

    /** Whether a hostile sample holds when every scan of it prints this report. */
    const holds = (name, stdout) => {
      const installation = { hunterkai: async () => ({ stdout, stderr: '' }) };
      const dir = path.join(mkdtempSync(path.join(work, 'sample-')), 'repository');
      return HOSTILE_SAMPLES.find((s) => s.name === name).run(installation, dir).then(() => true, () => false);
    };
    const [found, empty] = reports.json;
    for (const name of ['doubled-request-text', 'doubled-constant-text']) {
      assert(await holds(name, found), `${name} does not hold on a good report`);
      assert(!(await holds(name, empty)), `${name} holds on a report without the finding`);
      assert(!(await holds(name, found.replace('analysed', 'capped'))), `${name} holds when the scan gave up on a file`);
    }
    const diff = (findings, state, reason) => JSON.stringify({ findings, ledger, diff: { state, reason } });
    const refused = 'the Git configuration includes another file';
    const readOutside = 'git said: fatal: bad config line 3 in file outside-settings.cfg';
    for (const [name, onRefusal] of [['ignored-change', false], ['git-programs', false], ['git-include', true]]) {
      assert(await holds(name, diff(json, 'applied')), `${name} does not hold on a good report`);
      assert(!(await holds(name, diff([], 'applied'))), `${name} holds on a report without the finding`);
      assert((await holds(name, diff(json, 'base-unavailable', refused))) === onRefusal, `${name} is wrong about a scan that refuses to compare`);
      assert(!(await holds(name, diff(json, 'base-unavailable', readOutside))), `${name} holds when Git read another file`);
    }

    // Process 20 and the one it started; 12 is older and was started by another process of that number.
    const processes = [
      { pid: 20, parent: 8, kib: 2048, started: 500 },
      { pid: 24, parent: 20, kib: 1024, started: 501 },
      { pid: 12, parent: 20, kib: 4096, started: 100 },
      { pid: 16, parent: 12, kib: 8192, started: 600 },
    ];
    assert(familyMemory(processes, 20) === 3, 'the memory of a process is not that of itself and what it started');
    assert(familyMemory(processes, 12) === 12, 'a process with a parent that is gone is not counted');

    // A process that the started one starts holds 300 MiB for a moment. On Windows a reading tells of that afterwards too.
    const [moment, afterwards] = WINDOWS ? [0, 4000] : [2000, 0];
    const holder = `let held = Buffer.alloc(300 << 20, 1); setTimeout(() => { held = null; gc(); setTimeout(() => {}, ${afterwards}); }, ${moment})`;
    const starter = `require('node:child_process').spawnSync(process.execPath, ['--expose-gc', '-e', ${JSON.stringify(holder)}])`;
    const { stopped } = await run(process.execPath, ['-e', starter], { cwd: work, env: process.env, memoryMib: 200 });
    assert(stopped !== undefined, 'no reading shows the 300 MiB that a process below the started one held');
  } finally {
    rmSync(work, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
  console.log('release-install-test: self-test passed');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  try {
    await (args.includes('--self-test') ? selfTest() : main(args));
  } catch (error) {
    console.error(`release-install-test: ${error.message}`);
    process.exitCode = 1;
  }
}
