import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { pathToFileURL } from 'node:url';

import { emptyConfig, type UserConfig } from '../src/config.js';
import { isCredentialName, minimalEngineEnv } from '../src/engine/env.js';
import { EngineIntegrityError, EngineNotFoundError } from '../src/engine/errors.js';
import {
  OLDEST_NODE,
  SUPPORTED_PLATFORMS,
  launchSpec,
  locateEngine,
  platformPackageDirs,
  platformPackageName,
  resolveEngine,
  verifyEngine,
} from '../src/engine/locate.js';
import { packageInfo } from '../src/package-info.js';
import { runCli, sha256, tempDir, testHome } from './support/helpers.js';

const PLATFORM = process.platform;
const ARCH = process.arch;
const PACKAGE = platformPackageName(PLATFORM, ARCH);
const BINARY = PLATFORM === 'win32' ? 'bin/hunterkai-engine.exe' : 'bin/hunterkai-engine';

/** Write a platform package into `dir`; returns the engine file path. */
function writeEnginePackage(dir: string, overrides: Record<string, unknown> = {}, hunterkai: Record<string, unknown> = {}): string {
  mkdirSync(path.join(dir, 'bin'), { recursive: true });
  const engine = path.join(dir, ...BINARY.split('/'));
  writeFileSync(engine, 'not really an engine, just bytes to hash');
  writeFileSync(
    path.join(dir, 'package.json'),
    JSON.stringify({
      name: PACKAGE,
      version: '0.1.0',
      hunterkai: { engine: BINARY, sha256: sha256(engine), ...hunterkai },
      ...overrides,
    }),
  );
  return engine;
}

/** A fake global install: <root>/node_modules/hunterkai (returns its path). */
function fakeInstall(root: string): string {
  const pkg = path.join(root, 'node_modules', 'hunterkai');
  mkdirSync(pkg, { recursive: true });
  writeFileSync(path.join(pkg, 'package.json'), JSON.stringify({ name: 'hunterkai', version: '0.1.0' }));
  return pkg;
}

function options(packageRoot: string, config: UserConfig = emptyConfig()) {
  return { packageRoot, packageVersion: '0.1.0', config, platform: PLATFORM, arch: ARCH };
}

describe('minimal engine environment', () => {
  it('keeps only the allowlist and a fixed PATH on POSIX', () => {
    const env = minimalEngineEnv(
      {
        PATH: '/home/u/bin:/usr/bin',
        HOME: '/home/u',
        TMPDIR: '/tmp/x',
        HUNTERKAI_ANTHROPIC_API_KEY: 'sk-ant-secret-value',
        ANTHROPIC_API_KEY: 'sk-ant-other',
        GITHUB_TOKEN: 'ghp_x',
        AWS_SECRET_ACCESS_KEY: 'x',
        NODE_OPTIONS: '--require /tmp/evil.js',
        LD_PRELOAD: '/tmp/evil.so',
      },
      'linux',
    );
    assert.deepEqual(env, { TMPDIR: '/tmp/x', PATH: '/usr/bin:/bin' });
  });

  it('keeps what Windows needs and builds PATH from SystemRoot', () => {
    const env = minimalEngineEnv(
      {
        SYSTEMROOT: 'C:\\Windows',
        SystemDrive: 'C:',
        windir: 'C:\\Windows',
        TEMP: 'C:\\Users\\u\\AppData\\Local\\Temp',
        TMP: 'C:\\Users\\u\\AppData\\Local\\Temp',
        Path: 'C:\\evil;C:\\Windows\\System32',
        USERPROFILE: 'C:\\Users\\u',
        HUNTERKAI_OPENAI_API_KEY: 'sk-proj-x',
        OPENAI_API_KEY: 'sk-x',
      },
      'win32',
    );
    assert.deepEqual(env, {
      SystemRoot: 'C:\\Windows',
      SystemDrive: 'C:',
      windir: 'C:\\Windows',
      TEMP: 'C:\\Users\\u\\AppData\\Local\\Temp',
      TMP: 'C:\\Users\\u\\AppData\\Local\\Temp',
      PATH: 'C:\\Windows\\System32;C:\\Windows',
      // Passed empty so that Node's spawner does not copy the user's own values in.
      HOMEDRIVE: '',
      HOMEPATH: '',
      LOGONSERVER: '',
      USERDOMAIN: '',
      USERNAME: '',
      USERPROFILE: '',
    });
  });

  it('drops values with control characters and recognises credential names', () => {
    assert.deepEqual(minimalEngineEnv({ TMPDIR: '/tmp\nx' }, 'linux'), { PATH: '/usr/bin:/bin' });
    for (const name of ['OPENAI_API_KEY', 'MY_TOKEN', 'X_SECRET', 'DB_PASSWORD', 'HUNTERKAI_ANYTHING', 'APIKEY', 'GOOGLE_APPLICATION_CREDENTIALS']) {
      assert.ok(isCredentialName(name), name);
    }
    for (const name of ['PATH', 'TEMP', 'TMPDIR', 'SystemRoot', 'windir']) assert.ok(!isCredentialName(name), name);
  });
});

describe('locating the engine', () => {
  it('looks only next to the package', () => {
    const root = path.join('/x', 'lib', 'node_modules', 'hunterkai');
    assert.deepEqual(platformPackageDirs(root, '@hunterkai/engine-linux-x64'), [
      path.join(root, 'node_modules', '@hunterkai', 'engine-linux-x64'),
      path.join('/x', 'lib', 'node_modules', '@hunterkai', 'engine-linux-x64'),
    ]);
    assert.deepEqual(platformPackageDirs(path.join('/src', 'packages', 'hunterkai'), 'p'), [
      path.join('/src', 'packages', 'hunterkai', 'node_modules', 'p'),
    ]);
  });

  it('finds and verifies a sibling platform package', async () => {
    const root = tempDir();
    const pkg = fakeInstall(root);
    const engine = writeEnginePackage(path.join(root, 'node_modules', ...PACKAGE.split('/')));
    const location = await locateEngine(options(pkg));
    assert.equal(location.source, 'package');
    assert.equal(location.path, engine);
    const verified = await verifyEngine(location, { platform: PLATFORM });
    assert.equal(launchSpec(verified).command, verified.realPath);
    assert.deepEqual(launchSpec(verified).args, ['serve']);
  });

  it('finds a nested platform package', async () => {
    const root = tempDir();
    const pkg = fakeInstall(root);
    writeEnginePackage(path.join(pkg, 'node_modules', ...PACKAGE.split('/')));
    assert.equal((await locateEngine(options(pkg))).source, 'package');
  });

  it('says why there is no engine and what to do, on supported platforms and on others', async () => {
    const script = path.join(packageInfo().root, '..', '..', 'scripts', 'release-packages.mjs');
    const release = (await import(pathToFileURL(script).href)) as { PLATFORMS: Record<string, unknown>; GLIBC_VERSION: string };
    assert.deepEqual([...SUPPORTED_PLATFORMS.keys()], Object.keys(release.PLATFORMS), 'the platforms a release is built for');

    const pkg = fakeInstall(tempDir());
    const messageOn = async (platform: string, arch: string): Promise<string> => {
      const error = await locateEngine({ ...options(pkg), platform: platform as NodeJS.Platform, arch }).catch((e: unknown) => e);
      assert.ok(error instanceof EngineNotFoundError, `${platform}-${arch}`);
      return error.message;
    };
    for (const name of SUPPORTED_PLATFORMS.keys()) {
      const [platform = '', arch = ''] = name.split('-');
      const message = await messageOn(platform, arch);
      for (const part of ['not installed', `@hunterkai/engine-${name} `, '--omit=optional', '--include=optional']) {
        assert.ok(message.includes(part), `${name}: ${message}`);
      }
      assert.equal(message.includes('Alpine'), platform === 'linux', message);
    }
    for (const [platform, arch] of [['freebsd', 'x64'], ['win32', 'arm64'], ['linux', 'riscv64']] as const) {
      const message = await messageOn(platform, arch);
      for (const part of [`${platform}-${arch}`, ...SUPPORTED_PLATFORMS.values(), `glibc ${release.GLIBC_VERSION} `, 'engine.path']) {
        assert.ok(message.includes(part), message);
      }
      assert.ok(!message.includes('@hunterkai/'), `names a package that does not exist: ${message}`);
    }
  });

  it('names an old Node.js as the reason, for every command that needs the engine', async () => {
    const root = packageInfo().root;
    const { engines } = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8')) as { engines: { node: string } };
    assert.equal(engines.node, `>=${OLDEST_NODE}`);

    const pkg = fakeInstall(tempDir());
    const messageOn = async (nodeVersion: string, platform = PLATFORM): Promise<string> =>
      locateEngine({ ...options(pkg), nodeVersion, platform }).then(() => 'found', (error: unknown) => (error as Error).message);
    for (const version of ['18.19.1', '20.20.2', '21.7.3']) {
      const message = await messageOn(version);
      assert.equal(
        message,
        `HunterKai needs Node.js 22 or newer, and this is ${version}. npm leaves the engine out on an older one, with a warning only. ` +
          'Update Node.js, then install hunterkai again',
      );
    }
    for (const version of ['22.0.0', '24.1.0']) assert.match(await messageOn(version), /its package @hunterkai\/engine-\S+ is missing.*--include=optional/);
    // A newer Node.js brings no engine to a system that has none.
    assert.match(await messageOn('20.20.2', 'freebsd'), /^HunterKai has no engine for freebsd-/);

    const versions = Object.getOwnPropertyDescriptor(process, 'versions') as PropertyDescriptor;
    Object.defineProperty(process, 'versions', { ...versions, value: { ...process.versions, node: '20.20.2' } });
    try {
      const { env } = testHome();
      const install = ['mcp', 'install', '--host', 'cursor', '--dry-run'];
      for (const argv of [['scan', '.'], ['audit', '.'], ['explain', 'HK-0001'], ['baseline', '--show'], ['policy', 'init'], ['handover', '--yes'], install]) {
        const result = await runCli(argv, { env, cwd: tempDir() });
        assert.equal(result.code, argv === install ? 0 : 3, `${argv.join(' ')}: ${result.stderr}`);
        assert.match(result.stderr, /HunterKai needs Node\.js 22 or newer, and this is 20\.20\.2\./, argv.join(' '));
      }
      assert.match((await runCli(['version'], { env })).stdout, /engine not available: HunterKai needs Node\.js 22 or newer/);
    } finally {
      Object.defineProperty(process, 'versions', versions);
    }
  });

  it('never finds an engine planted in the scanned tree or the current directory', async () => {
    const install = fakeInstall(tempDir());
    const repo = tempDir('hunterkai-planted-');
    writeEnginePackage(path.join(repo, 'node_modules', ...PACKAGE.split('/')));
    writeEnginePackage(path.join(repo, ...PACKAGE.split('/')));
    const previous = process.cwd();
    process.chdir(repo);
    try {
      await assert.rejects(
        resolveEngine({ ...options(install), scanRoot: repo, untrusted: false }),
        (error: Error) => error instanceof EngineNotFoundError && !error.message.includes(repo),
      );
    } finally {
      process.chdir(previous);
    }
  });

  it('refuses a binary whose hash does not match', async () => {
    const root = tempDir();
    const pkg = fakeInstall(root);
    const engine = writeEnginePackage(path.join(root, 'node_modules', ...PACKAGE.split('/')));
    writeFileSync(engine, 'tampered bytes');
    const location = await locateEngine(options(pkg));
    await assert.rejects(verifyEngine(location, { platform: PLATFORM }), /does not match its expected SHA-256/);
  });

  it('refuses bad package metadata', async () => {
    const cases: Array<[Record<string, unknown>, Record<string, unknown>, RegExp]> = [
      [{ version: '9.9.9' }, {}, /version 9\.9\.9/],
      [{ name: '@someone/else' }, {}, /names package/],
      [{}, { engine: '../outside' }, /outside the package/],
      [{}, { engine: '/abs/engine' }, /outside the package/],
      [{}, { engine: 'bin/run.js' }, /native executable/],
      [{}, { sha256: 'nothex' }, /not a valid HunterKai engine package/],
    ];
    for (const [overrides, hunterkai, pattern] of cases) {
      const root = tempDir();
      const pkg = fakeInstall(root);
      writeEnginePackage(path.join(root, 'node_modules', ...PACKAGE.split('/')), overrides, hunterkai);
      await assert.rejects(locateEngine(options(pkg)), (error: Error) => error instanceof EngineIntegrityError && pattern.test(error.message));
    }
  });

  it('refuses a packaged engine that is a symbolic link out of its package', async (t) => {
    const root = tempDir();
    const pkg = fakeInstall(root);
    const dir = path.join(root, 'node_modules', ...PACKAGE.split('/'));
    const engine = writeEnginePackage(dir);
    const outside = path.join(root, 'outside-engine');
    writeFileSync(outside, 'not really an engine, just bytes to hash');
    rmSync(engine);
    try {
      symlinkSync(outside, engine);
    } catch {
      t.skip('symbolic links are not available here');
      return;
    }
    const location = await locateEngine(options(pkg));
    await assert.rejects(verifyEngine(location, { platform: PLATFORM }), /symbolic link/);
  });

  it('uses a pinned development engine from the configuration first', async () => {
    const root = tempDir();
    const pkg = fakeInstall(root);
    writeEnginePackage(path.join(root, 'node_modules', ...PACKAGE.split('/')));
    const dev = path.join(tempDir(), 'dev-engine.mjs');
    writeFileSync(dev, 'process.exit(0);\n');
    const config: UserConfig = { version: 1, engine: { path: dev, sha256: sha256(dev) } };
    const spec = await resolveEngine(options(pkg, config));
    assert.equal(spec.engine.source, 'config');
    assert.equal(spec.command, process.execPath, 'a JavaScript development engine runs with this Node.js');
    assert.deepEqual(spec.args, [spec.engine.realPath, 'serve']);
  });

  it('requires a pinned hash and an absolute path for a development engine', async () => {
    const pkg = fakeInstall(tempDir());
    const dev = path.join(tempDir(), 'dev-engine.mjs');
    writeFileSync(dev, '');
    await assert.rejects(locateEngine(options(pkg, { version: 1, engine: { path: dev } })), /not pinned/);
    await assert.rejects(locateEngine(options(pkg, { version: 1, engine: { path: 'rel/engine', sha256: 'a'.repeat(64) } })), /absolute/);
    const script = path.join(tempDir(), 'engine.cmd');
    writeFileSync(script, '@echo off');
    await assert.rejects(
      resolveEngine(options(pkg, { version: 1, engine: { path: script, sha256: sha256(script) } })),
      /executable or a JavaScript file/,
    );
  });

  it('refuses, in untrusted mode, an engine inside the audited tree', async () => {
    const repo = tempDir();
    const dev = path.join(repo, 'tools', 'engine.mjs');
    mkdirSync(path.dirname(dev), { recursive: true });
    writeFileSync(dev, '');
    const config: UserConfig = { version: 1, engine: { path: dev, sha256: sha256(dev) } };
    const pkg = fakeInstall(tempDir());
    await assert.rejects(resolveEngine({ ...options(pkg, config), scanRoot: repo, untrusted: true }), /inside the audited tree/);
    const trusted = await resolveEngine({ ...options(pkg, config), scanRoot: repo, untrusted: false });
    assert.equal(trusted.engine.source, 'config');
  });

  it('reports a missing engine file clearly', async () => {
    const pkg = fakeInstall(tempDir());
    const missing = path.join(tempDir(), 'gone.mjs');
    const config: UserConfig = { version: 1, engine: { path: missing, sha256: 'a'.repeat(64) } };
    await assert.rejects(resolveEngine(options(pkg, config)), (error: Error) => error instanceof EngineNotFoundError);

    // What is left when a virus scanner removes the engine of an installed package.
    const root = tempDir();
    rmSync(writeEnginePackage(path.join(root, 'node_modules', ...PACKAGE.split('/'))));
    await assert.rejects(resolveEngine(options(fakeInstall(root))), /does not exist.*virus scanner.*install it again/);
  });
});
