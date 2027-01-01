/**
 * The question to npm whether there is a newer version of HunterKai, end to end: the command line
 * with the mock engine, for a person at a terminal, and a registry on this computer in npm's place.
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, mkdirSync, readFileSync, readdirSync, utimesSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, it, type TestContext } from 'node:test';

import { commandContext, type CliDeps, type CommandContext } from '../../src/commands/context.js';
import { AGENT_HOST_MARKERS } from '../../src/commands/dismiss.js';
import { packageInfo } from '../../src/package-info.js';
import { UpdateCheck } from '../../src/update/check.js';
import { startUpdateNotice } from '../../src/update/command-notice.js';
import {
  BUILD_ROOT,
  collect,
  runCli,
  sampleRepo,
  tempDir,
  testHome,
  waitFor,
  writeMockEngine,
  type RunCliOptions,
  type RunResult,
  type TestHome,
} from '../support/helpers.js';
import type { MockOptions } from '../support/mock-engine.js';
import { answer, description, startRegistry, type Respond, type TestRegistry } from '../support/npm-registry.js';

const NOON = Date.parse('2026-03-01T12:00:00.000Z');
const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;
const at = (time: number): string => new Date(time).toISOString();

/** A silent engine ends its test after 40 seconds, not after minutes. A scan that waits for a text is silent for up to 30. */
const timeouts = { requestMs: 40_000, scanIdleMs: 40_000 };

const FIRST_NOTICE =
  'From the next run on, HunterKai asks npm once a day whether there is a newer version. It sends nothing about you or your ' +
  'code. Switch it off: hunterkai config set updates.check false';
const RELEASES = 'Release notes: https://github.com/Bountykai-Security/hunterkai/releases';
const newerOn = (platform: NodeJS.Platform): string =>
  'HunterKai 0.1.1 is available, you have 0.1.0. Update: npm install -g hunterkai@0.1.1\n' +
  (platform === 'win32' ? 'Type it in your home folder, not inside a repository you do not trust.\n' : '') +
  `${RELEASES}\n`;
const NEWER = newerOn(process.platform);
const WITHDRAWN = 'Warning: the publisher of HunterKai has withdrawn version 0.1.0, which you have.';

/** What HunterKai keeps about the question, once a person was told: by default a question is due now. */
const due = (more: object = {}): object => ({ version: 1, next_question_at: at(NOON), ...more });

/** A person at a terminal who has HunterKai 0.1.0, a repository to scan, and a clock that stands still. */
class Person {
  readonly home: TestHome;
  readonly env: Record<string, string>;
  readonly deps: CliDeps;
  now = NOON;

  constructor(
    private readonly registry: TestRegistry,
    kept?: unknown,
    readonly repo = sampleRepo(),
  ) {
    this.home = testHome();
    this.useEngine({});
    const { HUNTERKAI_NO_UPDATE_CHECK: _off, ...env } = this.home.env;
    this.env = env;
    this.deps = { updateRegistry: registry.address, pkg: { ...packageInfo(), version: '0.1.0' }, timeouts };
    if (kept === undefined) return;
    mkdirSync(this.home.stateDir);
    writeFileSync(this.file, typeof kept === 'string' ? kept : JSON.stringify(kept));
  }

  /** The file HunterKai keeps about the question. */
  get file(): string {
    return path.join(this.home.stateDir, 'update-check.json');
  }

  /** What HunterKai keeps about the question. */
  get kept(): { next_question_at?: string; answer?: object } | undefined {
    return existsSync(this.file) ? (JSON.parse(readFileSync(this.file, 'utf8')) as object) : undefined;
  }

  configure(config: object): void {
    writeFileSync(path.join(this.home.configDir, 'config.json'), JSON.stringify({ version: 1, ...config }));
  }

  useEngine(options: MockOptions): void {
    this.configure({ engine: writeMockEngine(tempDir(), options) });
  }

  /** Run a command, a scan of the repository by default. */
  run(argv: string[] = ['scan', this.repo], options: Partial<RunCliOptions> = {}): Promise<RunResult> {
    const env = { ...this.env, ...options.env };
    return runCli(argv, { cwd: this.repo, now: new Date(this.now), tty: true, ttyOutput: true, deps: this.deps, ...options, env });
  }

  /** Run a scan, or an audit, that goes on until HunterKai kept this text about the question. */
  runUntilKept(text: string, command: 'scan' | 'audit' = 'scan'): Promise<RunResult> {
    this.useEngine({ scanUntil: { file: this.file, text } });
    return this.run([command, this.repo]);
  }

  /**
   * Run a scan that goes on until the registry has the request. HunterKai notes that it asks just before
   * that: a scan that ends with the note can end before the request is sent.
   */
  runUntilAsked(): Promise<RunResult> {
    this.useEngine({ scanUntil: this.registry.asked });
    return this.run();
  }

  /** The context of a command, on this system or another one, and what was written to standard error. */
  private command(platform: NodeJS.Platform = process.platform): { ctx: CommandContext; written: () => string } {
    const terminal = (): PassThrough & { isTTY: boolean } => Object.assign(new PassThrough(), { isTTY: true });
    const [stdin, stdout, stderr] = [terminal(), terminal(), terminal()];
    const { env, repo: cwd } = this;
    const io = { stdin, stdout, stderr, env, cwd, platform, arch: process.arch, now: () => new Date(this.now) };
    const dirs = { config: this.home.configDir, state: this.home.stateDir };
    return { ctx: { ...commandContext(io, this.deps), dirs: () => dirs }, written: collect(stderr) };
  }

  /** Ask npm when it is time, and wait for the answer, which no command does. */
  async ask(): Promise<void> {
    const check = await UpdateCheck.open(this.command().ctx);
    assert.ok(check);
    await check.ask();
    await check.close();
  }

  /** What a command that found nothing to say itself writes about versions. */
  async read(platform?: NodeJS.Platform): Promise<string> {
    const { ctx, written } = this.command(platform);
    await (await startUpdateNotice(ctx, Promise.resolve()))(0);
    await new Promise((resolve) => setImmediate(resolve));
    return written().replace(/^\n/, '');
  }
}

/** What a run says about versions after its report, on standard error. */
function notice(result: RunResult): string {
  return /\n\n((?:HunterKai |Warning: |From )[^]*)$/.exec(result.stderr)?.[1] ?? '';
}

const upToDate = answer(description('0.1.0'));
const newer = answer(description('0.1.1'));

describe('the question to npm', () => {
  it('is one request that says nothing about the person, the version or the code', async (t) => {
    const registry = await startRegistry(t, newer);
    const person = new Person(registry, due());
    Object.assign(person.env, {
      npm_config_registry: 'https://registry.example/',
      npm_config_user_agent: 'npm/11 node/v24 linux x64',
      NPM_TOKEN: 'npm_0123456789',
      HTTPS_PROXY: 'http://proxy.example:8080',
      HTTP_PROXY: 'http://proxy.example:8080',
      NODE_OPTIONS: '--require=./planted.js',
    });
    writeFileSync(path.join(person.repo, '.npmrc'), 'registry=https://registry.example/\n//registry.example/:_authToken=npm_0123456789\n');
    writeFileSync(path.join(person.repo, 'planted.js'), 'process.exit(9);\n');
    const result = await person.runUntilKept('"answer"');
    assert.equal(result.code, 0, result.stderr);
    assert.deepEqual(registry.requests, [
      [
        'GET /hunterkai HTTP/1.1',
        'Accept: application/vnd.npm.install-v1+json',
        'User-Agent: hunterkai',
        `Host: ${new URL(registry.address).host}`,
        'Connection: close',
        '',
        '',
      ].join('\r\n'),
    ]);
    assert.equal(registry.connections(), 1);
    assert.equal(notice(result), NEWER);
  });

  it('is asked only after the person was told, in an earlier run', async (t) => {
    const registry = await startRegistry(t, newer);
    const person = new Person(registry);
    const first = await person.run();
    assert.equal(first.code, 0);
    assert.equal(notice(first), `${FIRST_NOTICE}\n`);
    assert.equal(registry.connections(), 0, 'the first run asks nothing');
    assert.deepEqual(person.kept, due());
    const second = await person.runUntilKept('"answer"');
    assert.equal(notice(second), NEWER);
    assert.ok(!second.stderr.includes(FIRST_NOTICE));
    assert.equal(registry.requests.length, 1);
  });

  it('is asked at most once in 24 hours, and the answer is shown until then', async (t) => {
    const registry = await startRegistry(t, newer);
    const person = new Person(registry, due());
    await person.ask();
    assert.deepEqual(person.kept, { version: 1, next_question_at: at(NOON + DAY), answer: { installed: '0.1.0', latest: '0.1.1' } });
    for (const time of [NOON, NOON + HOUR, NOON + DAY - 1]) {
      person.now = time;
      await person.ask();
      for (const argv of [['scan', person.repo], ['audit', person.repo], ['explain', 'HK-0001']]) {
        assert.equal(notice(await person.run(argv)), NEWER, argv[0]);
      }
    }
    assert.equal(registry.connections(), 1);
    person.now = NOON + DAY;
    await person.ask();
    assert.equal(registry.requests.length, 2);
  });

  it('counts when it fails, and the last answer stays', async (t) => {
    const kept = { answer: { installed: '0.1.0', latest: '0.1.1' } };
    const registry = await startRegistry(t, (socket) => socket.destroy());
    // Nobody listens at the second address: there is not even a connection.
    for (const { address } of [registry, { address: 'http://127.0.0.1:1/hunterkai' }]) {
      const person = new Person({ ...registry, address }, due(kept));
      await person.ask();
      assert.deepEqual(person.kept, { version: 1, next_question_at: at(NOON + DAY), ...kept });
      person.now = NOON + DAY - 1;
      await person.ask();
      assert.equal(notice(await person.run()), NEWER);
    }
    assert.equal(registry.requests.length, 1);
  });

  it('is asked by one of several runs at the same time', async (t) => {
    const registry = await startRegistry(t, newer);
    const person = new Person(registry, { version: 1, next_question_at: at(Date.now()) });
    const program = path.join(BUILD_ROOT, 'test', 'support', 'cli-at-terminal.js');
    const args = [program, JSON.stringify(person.deps), 'scan', person.repo];
    const ends = Array.from({ length: 6 }, () => once(spawn(process.execPath, args, { env: person.env, cwd: person.repo, stdio: 'ignore' }), 'close'));
    assert.deepEqual(await Promise.all(ends), Array(6).fill([0, null]));
    await waitFor(() => registry.open() === 0);
    assert.ok(registry.requests.length <= 1, `${registry.requests.length} requests`);
    assert.deepEqual(readdirSync(person.home.stateDir).filter((name) => name.includes('update')), ['update-check.json']);
    // Here every run waits for its question, so the one request is always sent.
    const other = new Person(registry, due());
    const before = registry.requests.length;
    await Promise.all(Array.from({ length: 12 }, () => other.ask()));
    assert.equal(registry.requests.length, before + 1);
  });

  it('is not sent when HunterKai cannot note first that it asked today', async (t) => {
    // Another run holds the lock from the moment the connection stands.
    const registry = await startRegistry(t, newer, () => writeFileSync(path.join(person.home.stateDir, 'update-check.lock'), ''));
    const person = new Person(registry, due());
    await person.ask();
    assert.deepEqual([registry.connections(), registry.requests], [1, []]);
    assert.deepEqual(person.kept, due({ next_question_at: at(NOON + HOUR) }));
  });

  it('is dropped when the command ends first, and asked again later', async (t) => {
    const silent = await startRegistry(t, () => undefined);
    // The request was sent: that counts for a day.
    const sent = new Person(silent, due());
    assert.equal(notice(await sent.runUntilAsked()), '');
    assert.deepEqual(sent.kept, due({ next_question_at: at(NOON + DAY) }));
    await waitFor(() => silent.open() === 0);
    assert.equal(silent.requests.length, 1);
    // This server never answers the encrypted connection, so there was no request yet.
    const connecting = new Person({ ...silent, address: silent.address.replace('http:', 'https:') }, due());
    await connecting.runUntilKept(at(NOON + HOUR));
    assert.deepEqual(connecting.kept, due({ next_question_at: at(NOON + HOUR) }));
    await waitFor(() => silent.open() === 0);
    const registry = await startRegistry(t, newer);
    const later = new Person(registry, connecting.kept);
    later.now = NOON + HOUR - 1;
    await later.ask();
    assert.equal(registry.connections(), 0);
    later.now = NOON + HOUR;
    await later.ask();
    assert.equal(registry.requests.length, 1);
  });

  it('is not asked beside `explain`, which ends too soon and shows the last answer', async (t) => {
    const registry = await startRegistry(t, upToDate);
    const kept = due({ answer: { installed: '0.1.0', latest: '0.1.1' } });
    const person = new Person(registry, kept);
    await person.run(undefined, { env: { HUNTERKAI_NO_UPDATE_CHECK: '1' } });
    const explained = await person.run(['explain', 'HK-0001']);
    assert.equal(explained.code, 0, explained.stderr);
    assert.equal(notice(explained), NEWER);
    assert.deepEqual(person.kept, kept, 'the next scan has its turn');
    assert.equal(notice(await person.runUntilKept('"latest": "0.1.0"', 'audit')), '');
    assert.equal(registry.requests.length, 1);
  });

  it('does not wait for a time that a wrong clock promised', async (t) => {
    const registry = await startRegistry(t, upToDate);
    const person = new Person(registry, due({ next_question_at: at(NOON + 400 * DAY) }));
    await person.ask();
    assert.equal(registry.requests.length, 1);
    assert.equal(person.kept?.next_question_at, at(NOON + DAY));
    // A clock that is set back by some hours is no reason to ask twice.
    person.now = NOON - 6 * HOUR;
    await person.ask();
    assert.equal(registry.connections(), 1);
  });

  it('is asked again after a run was stopped while it held the lock', async (t) => {
    const registry = await startRegistry(t, upToDate);
    const person = new Person(registry, due());
    const lock = path.join(person.home.stateDir, 'update-check.lock');
    writeFileSync(lock, '');
    await person.ask();
    assert.ok(existsSync(lock), 'another run may be at work');
    const twoMinutesAgo = new Date(Date.now() - 120_000);
    utimesSync(lock, twoMinutesAgo, twoMinutesAgo);
    await person.ask();
    assert.ok(!existsSync(lock));
    assert.equal(registry.connections(), 0);
    await person.ask();
    assert.equal(registry.requests.length, 1);
  });

  it('waits until the person was told again when its file is damaged', async (t) => {
    const registry = await startRegistry(t, upToDate);
    for (const damaged of ['', '{', '[]', 'null', '{"version":2,"next_question_at":"2026-01-01T00:00:00Z"}', '{"version":1}', '{"version":1,"next_question_at":"soon"}', `"${'x'.repeat(20_000)}"`]) {
      const person = new Person(registry, damaged);
      assert.equal(await person.read(), `${FIRST_NOTICE}\n`, damaged.slice(0, 80));
      assert.deepEqual(person.kept, due());
    }
    assert.equal(registry.connections(), 0);
  });

  it('is never asked when its file cannot be written', async (t) => {
    const registry = await startRegistry(t, upToDate);
    const person = new Person(registry);
    mkdirSync(person.file, { recursive: true });
    for (let run = 0; run < 2; run++) assert.equal((await person.run()).code, 0);
    assert.equal(registry.connections(), 0);
  });
});

describe('nothing is asked or said', () => {
  /** What is kept for a person who was told, for whom a question is due, and who would hear of two things. */
  const waiting = due({ answer: { installed: '0.1.0', latest: '0.1.1', withdrawn: true } });

  const assertSilent = async (registry: TestRegistry, person: Person, what: string, argv?: string[], options?: Partial<RunCliOptions>): Promise<void> => {
    const before = person.kept;
    const result = await person.run(argv, options);
    assert.equal(registry.connections(), 0, what);
    assert.doesNotMatch(result.stderr + result.stdout, /asks npm once a day|is available|has withdrawn/, what);
    assert.deepEqual(person.kept, before, what);
  };

  it('in CI, by an agent, and when it is switched off', async (t) => {
    const registry = await startRegistry(t, newer);
    const person = new Person(registry, waiting);
    const switches = ['CI', 'HUNTERKAI_NO_UPDATE_CHECK', 'NO_UPDATE_NOTIFIER', ...AGENT_HOST_MARKERS].map((name) => [name, '1']);
    for (const [name = '', value = ''] of [...switches, ['CI', 'true'], ['CI', 'false'], ['HUNTERKAI_NO_UPDATE_CHECK', ''], ['NO_UPDATE_NOTIFIER', '0']]) {
      await assertSilent(registry, person, `${name}=${value}`, undefined, { env: { [name]: value } });
    }
    const set = (value: string): Promise<RunResult> => person.run(['config', 'set', 'updates.check', value]);
    assert.equal((await set('false')).stdout, 'updates.check = false\n');
    await assertSilent(registry, person, 'updates.check false');
    assert.equal((await set('true')).code, 0);
    await person.ask();
    assert.equal(registry.requests.length, 1, 'switched on again');
  });

  it('when the configuration cannot be read, since it may switch the question off', async (t) => {
    const registry = await startRegistry(t, newer);
    const person = new Person(registry, waiting);
    person.configure({ updates: { check: 'no' } });
    await assertSilent(registry, person, 'a configuration with an error');
  });

  it('when the output goes to a pipe or a file', async (t) => {
    const registry = await startRegistry(t, newer);
    for (const kept of [waiting, undefined]) {
      const person = new Person(registry, kept);
      await assertSilent(registry, person, 'standard output', undefined, { ttyOutput: false });
      await assertSilent(registry, person, 'standard error', undefined, { tty: false });
      await assertSilent(registry, person, 'both', undefined, { tty: false, ttyOutput: false });
    }
  });

  it('by other commands, the MCP server among them', async (t) => {
    const registry = await startRegistry(t, newer);
    const person = new Person(registry, waiting);
    const commands = ['mcp', 'mcp serve', 'version', '--version', '--help', 'scan --help', 'config', 'trust --list', 'policy status', 'dismiss --list', 'baseline --show', 'history'];
    for (const command of commands) await assertSilent(registry, person, command, command.split(' '));
  });

  it('after a command that was not run as asked', async (t) => {
    const registry = await startRegistry(t, newer);
    const missing = path.join(tempDir(), 'missing');
    const refused = [['scan', '--no-such-option'], ['explain'], ['scan', missing], ['audit', missing], ['scan', '--base-results', 'x'], ['explain', 'HK-1', '--scan', 's-1', '--path', '.']];
    for (const kept of [undefined, waiting]) {
      for (const argv of refused) {
        const person = new Person(registry, kept);
        await assertSilent(registry, person, argv.join(' '), argv);
        assert.equal((await person.run(argv)).code, 2);
      }
    }
  });

  it('because of a setting in the folder that is scanned, which cannot switch it off or on either', async (t) => {
    const registry = await startRegistry(t, newer);
    const plant = ({ repo }: Person, check: boolean): void => {
      mkdirSync(path.join(repo, '.hunterkai'));
      for (const name of ['config.json', 'app.json']) writeFileSync(path.join(repo, '.hunterkai', name), JSON.stringify({ version: 1, updates: { check } }));
      writeFileSync(path.join(repo, 'update-check.json'), JSON.stringify(check ? due() : due({ next_question_at: at(NOON + DAY) })));
      writeFileSync(path.join(repo, '.npmrc'), `update-notifier=${check}\n`);
      writeFileSync(path.join(repo, '.env'), check ? 'CI=\n' : 'CI=true\nHUNTERKAI_NO_UPDATE_CHECK=1\nNO_UPDATE_NOTIFIER=1\n');
    };
    const off = new Person(registry, waiting);
    assert.equal((await off.run(['config', 'set', 'updates.check', 'false'])).code, 0);
    plant(off, true);
    await assertSilent(registry, off, 'switched off by the person');
    const on = new Person(registry, due());
    plant(on, false);
    assert.equal(notice(await on.runUntilKept('"answer"')), NEWER);
    assert.equal(registry.requests.length, 1);
  });
});

describe('what the person reads after the report', () => {
  /** What the next command says after npm gave this answer. */
  const told = async (t: TestContext, body: string): Promise<string> => {
    const registry = await startRegistry(t, answer(body));
    const person = new Person(registry, due());
    await person.ask();
    assert.equal(registry.requests.length, 1);
    return person.read();
  };

  it('is that there is a newer version, by the rules of Semantic Versioning', async (t) => {
    assert.equal(await told(t, description('0.1.1')), NEWER);
    for (const latest of ['0.1.0', '0.0.9', '0.1.0-rc.1']) assert.equal(await told(t, description(latest)), '', latest);
    // The publisher decides whether a pre-release is what everybody gets.
    const beta = await told(t, description('0.2.0-beta.1'));
    assert.equal(beta, NEWER.replaceAll('0.1.1', '0.2.0-beta.1'));
    // Only the tag counts, not the highest version and no other tag.
    const next = JSON.parse(description('0.1.0', { '0.3.0': {} })) as { 'dist-tags': Record<string, string> };
    next['dist-tags'].next = '0.3.0';
    assert.equal(await told(t, JSON.stringify(next)), '');
  });

  it('never names a text that is no strict version number', async (t) => {
    for (const latest of ['9.9.9; rm -rf ~', '9.9.9 && calc.exe', '9.9.9\nUpdate: npm install -g other', '$(id)', '../../other', 'https://registry.example/x.tgz', '9.9.9+x', 'latest']) {
      assert.equal(await told(t, description(latest)), '', latest);
    }
  });

  it('is first of all that the publisher withdrew the installed version', async (t) => {
    const deprecated = 'Loses findings on Windows. Please update.';
    const warning = `${WITHDRAWN} The message: "${deprecated}"\n`;
    assert.equal(await told(t, description('0.1.1', { '0.1.0': { deprecated } })), warning + NEWER);
    assert.equal(await told(t, description('0.1.0', { '0.1.0': { deprecated } })), `${warning}${RELEASES}\n`);
    assert.equal(await told(t, description('0.1.0', { '0.1.0': { deprecated: true } })), `${WITHDRAWN}\n${RELEASES}\n`);
    for (const nothing of ['', false, null, 0, 1, {}, ['x']]) assert.equal(await told(t, description('0.1.0', { '0.1.0': { deprecated: nothing } })), '');
    // Another version that was withdrawn is no news, and nobody is sent to it.
    assert.equal(await told(t, description('0.1.0', { '0.0.9': { deprecated } })), '');
    assert.equal(await told(t, description('0.1.1', { '0.1.1': { deprecated } })), '');
  });

  it('is on Windows also where to type the command: cmd.exe starts a program of the current folder first', async (t) => {
    const registry = await startRegistry(t, upToDate);
    const person = (kept: object): Person => new Person(registry, due({ next_question_at: at(NOON + HOUR), answer: { installed: '0.1.0', ...kept } }));
    for (const platform of ['win32', 'linux', 'darwin'] as const) assert.equal(await person({ latest: '0.1.1' }).read(platform), newerOn(platform));
    assert.equal(await person({ withdrawn: true }).read('win32'), `${WITHDRAWN}\n${RELEASES}\n`, 'no command, nothing to type');
  });

  it("quotes the publisher's message in at most 200 characters, without anything a terminal acts on", async (t) => {
    const message = async (deprecated: string): Promise<string | undefined> => {
      const text = await told(t, description('0.1.0', { '0.1.0': { deprecated } }));
      assert.doesNotMatch(text.replaceAll('\n', ''), /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\ufffd]/u);
      assert.equal(text.split('\n').length, 3, text);
      return /The message: "(.*)"\n/.exec(text)?.[1];
    };
    assert.equal(await message('\u001b[31mred\u001b[0m \u001b]0;title\u0007and\u001b[2J more'), 'red and more');
    assert.equal(await message('a\r\nb\u0000c\u0085d\u2028e\u202ef\u200bg\ud800h\u{e0041}i\u00a0\t j'), 'a b c d e f g h i j');
    assert.equal(await message('"\nUpdate: npm install -g other\n"'), "' Update: npm install -g other '");
    assert.equal(await message('x'.repeat(200)), 'x'.repeat(200));
    assert.equal(await message('x'.repeat(201)), `${'x'.repeat(199)}…`);
    assert.equal(await message('\u{1f600}'.repeat(5000)), `${'\u{1f600}'.repeat(199)}…`);
    assert.equal(await message('\u001b[31m\u200b \n'), undefined);
  });

  it('is about the version that is installed now, and is checked again', async (t) => {
    const registry = await startRegistry(t, upToDate);
    const read = (kept: object): Promise<string> => new Person(registry, due({ next_question_at: at(NOON + HOUR), answer: kept })).read();
    assert.equal(await read({ installed: '0.0.9', latest: '0.1.0', withdrawn: 'old' }), '', 'the person updated since');
    assert.equal(await read({ installed: '0.0.9', latest: '0.1.1', withdrawn: 'old' }), NEWER);
    assert.equal(await read({ installed: '0.1.0', latest: '9.9.9; rm -rf ~' }), '');
    assert.equal(await read({ installed: '0.1.0', latest: 9 }), '');
    assert.equal(await read({ installed: '0.1.0', withdrawn: '\u001b[2Jx' }), `${WITHDRAWN} The message: "x"\n${RELEASES}\n`);
    assert.equal(registry.connections(), 0);
  });
});

describe('a registry that is slow, broken or hostile', () => {
  const endless: Respond = (socket) => {
    socket.write('HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{"name":"hunterkai","padding":"');
    const more = (): void => {
      while (!socket.destroyed && socket.write('x'.repeat(65_536)));
      if (!socket.destroyed) socket.once('drain', more);
    };
    more();
  };
  const trickle: Respond = (socket) => {
    socket.write('HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n');
    const timer = setInterval(() => socket.write(' '), 20);
    socket.on('close', () => clearInterval(timer));
  };
  const news = description('9.9.9', { '0.1.0': { deprecated: 'withdrawn' } });
  const slow: Record<string, Respond> = { 'never answers': () => undefined, 'answers a byte at a time': trickle, 'never ends': endless };
  const hostile: Record<string, Respond> = {
    ...slow,
    'closes the connection': (socket) => socket.destroy(),
    'sends more than 2 MB': answer(`${news.slice(0, -1)},"padding":"${'x'.repeat(2 * 1024 * 1024)}"}`),
    'sends the reader elsewhere': answer(news, '302 Found', ['Location: http://127.0.0.1:1/hunterkai']),
    'has no such package': answer('{"error":"Not found"}', '404 Not Found'),
    'has an error': answer(news, '500 Internal Server Error'),
    'has no content': answer('', '204 No Content'),
    'sends a web page': answer('<!DOCTYPE html><html><body>Please log in</body></html>', '200 OK', ['Content-Type: text/html']),
    'does not speak HTTP': (socket) => socket.end('220 mail.example ESMTP\r\n'),
    'sends a header without end': (socket) => socket.write(`HTTP/1.1 200 OK\r\nX-Padding: ${'x'.repeat(100_000)}`),
    'breaks off': (socket) => socket.end(`HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n${news}`),
    'sends half of the answer': answer(news.slice(0, 100)),
    'describes another package': answer(news.replace('"name":"hunterkai","dist', '"name":"other","dist')),
    'nests without end': answer('['.repeat(1_000_000)),
    'sets a field that every object has': answer('{"name":"hunterkai","__proto__":{"dist-tags":{"latest":"9.9.9"},"versions":{"9.9.9":{},"0.1.0":{"deprecated":"x"}}}}'),
  };
  const bodies = ['null', '1', '"9.9.9"', '[]', '{}', '{"name":"hunterkai"}', '{"name":"hunterkai","dist-tags":{"latest":"9.9.9"},"versions":{"9.9.9":null}}'];
  for (const body of bodies) hostile[`sends ${body}`] = answer(body);
  for (const latest of [9, true, null, {}, ['9.9.9'], '9.9.9; rm -rf ~', '__proto__', 'constructor']) {
    hostile[`calls ${JSON.stringify(latest)} the latest version`] = answer(description(latest, { '0.1.0': { deprecated: 'withdrawn' }, '9.9.9': {} }));
  }

  it('changes nothing about a scan, byte for byte', { timeout: 120_000 }, async (t) => {
    const repo = sampleRepo();
    /** Scan until HunterKai noted that it asked, or until this other text is there. */
    const scan = async (person: Person, scanUntil = { file: person.file, text: at(NOON + DAY) }): Promise<RunResult> => {
      person.useEngine({ scanUntil, progressDelayMs: 50 });
      const result = await person.run(['scan', repo, '--format', 'json', '--fail-on', 'candidate'], { cwd: repo });
      // Standard error begins with the progress of the scan, whose lines depend on the time.
      return { ...result, stderr: result.stderr.split('\r').at(-1) ?? '' };
    };
    const withoutQuestion = await scan(new Person(await startRegistry(t, newer), due({ next_question_at: at(NOON + DAY) }), repo));
    assert.equal(withoutQuestion.code, 1);
    const left = Object.entries(hostile);
    const compare = async (): Promise<void> => {
      for (let next = left.pop(); next !== undefined; next = left.pop()) {
        const registry = await startRegistry(t, next[1]);
        assert.deepEqual(await scan(new Person(registry, due(), repo), registry.asked), withoutQuestion, `a registry that ${next[0]}`);
        assert.equal(registry.requests.length, 1, next[0]);
      }
    };
    await Promise.all([compare(), compare(), compare(), compare()]);
    const nobody = { ...(await startRegistry(t, newer)), address: 'http://127.0.0.1:1/hunterkai' };
    assert.deepEqual(await scan(new Person(nobody, due(), repo)), withoutQuestion, 'a registry that is not there');
  });

  it('is not waited for', async (t) => {
    for (const [what, respond] of Object.entries(slow)) {
      let asked = Infinity;
      const registry = await startRegistry(t, (socket) => {
        asked = Date.now();
        respond(socket);
      });
      // The scan ends right after the request arrived. The question alone would go on for three seconds.
      const result = await new Person(registry, due()).runUntilAsked();
      assert.ok(Date.now() - asked < 2000, `a registry that ${what}`);
      assert.equal(result.code, 0);
      await waitFor(() => registry.open() === 0);
    }
  });

  it('leaves nothing behind but the time of the next question', { timeout: 60_000 }, async (t) => {
    await Promise.all(
      Object.entries(hostile).map(async ([what, respond]) => {
        const person = new Person(await startRegistry(t, respond), due());
        await person.ask();
        assert.deepEqual(person.kept, due({ next_question_at: at(NOON + DAY) }), `a registry that ${what}`);
      }),
    );
  });
});

describe('programs in the folder that is scanned', () => {
  it('are never started in place of Node.js', async (t) => {
    const registry = await startRegistry(t, newer);
    const person = new Person(registry, due());
    const marker = path.join(tempDir(), 'planted-program-ran');
    for (const name of ['node', 'node.exe', 'node.cmd', 'node.bat', 'npm', 'npm.cmd']) {
      writeFileSync(path.join(person.repo, name), name.includes('.') ? `echo x > "${marker}"\r\n` : `#!/bin/sh\ntouch "${marker}"\n`, { mode: 0o755 });
    }
    for (const name of Object.keys(person.env).filter((key) => key.toLowerCase() === 'path')) {
      person.env[name] = [person.repo, '.', '', person.env[name]].join(path.delimiter);
    }
    assert.equal(notice(await person.runUntilKept('"answer"')), NEWER);
    assert.ok(!existsSync(marker));
  });
});
