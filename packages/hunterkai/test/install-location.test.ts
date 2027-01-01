import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, readdirSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { findOnPath, withoutProjectPrograms } from '../src/commands/host.js';
import { passingCopy } from '../src/install-location.js';
import { BUILD_ROOT, tempDir, testHome } from './support/helpers.js';

describe('passingCopy', () => {
  const manifests = (...files: string[]) => (file: string) => files.includes(file);

  it('recognises an npx cache and the node_modules of a project', () => {
    const linux = '/home/me/.npm/_npx/ab12cd34/node_modules/hunterkai/dist/cli.js';
    assert.deepEqual(passingCopy(linux, 'linux', manifests()), { kind: 'npx-cache', holder: '/home/me/.npm/_npx/ab12cd34' });
    const windows = 'C:\\Users\\me\\AppData\\Local\\npm-cache\\_npx\\ab12\\node_modules\\hunterkai\\dist\\cli.js';
    assert.equal(passingCopy(windows, 'win32', manifests())?.kind, 'npx-cache');

    const project = manifests('/work/shop/package.json');
    for (const file of [
      '/work/shop/node_modules/hunterkai/dist/cli.js',
      '/work/shop/node_modules/.pnpm/hunterkai@0.1.0/node_modules/hunterkai/dist/cli.js',
      '/work/shop/node_modules/.bin',
    ]) {
      assert.deepEqual(passingCopy(file, 'linux', project), { kind: 'project', holder: '/work/shop' }, file);
    }
    assert.deepEqual(passingCopy('C:/work/shop/node_modules/.bin', 'win32', manifests('C:\\work\\shop\\package.json')), {
      kind: 'project',
      holder: 'C:\\work\\shop',
    });
  });

  it('accepts global installations and source checkouts', () => {
    const everywhere = () => true;
    for (const [file, exists] of [
      ['/usr/local/lib/node_modules/hunterkai/dist/cli.js', manifests()],
      ['/home/me/.nvm/versions/node/v22.1.0/lib/node_modules/hunterkai/dist/cli.js', manifests()],
      // The global stores of yarn, bun and pnpm hold a package.json of their own.
      ['/home/me/.config/yarn/global/node_modules/hunterkai/dist/cli.js', everywhere],
      ['/home/me/.bun/install/global/node_modules/hunterkai/dist/cli.js', everywhere],
      ['/home/me/.local/share/pnpm/global/5/node_modules/hunterkai/dist/cli.js', everywhere],
      ['/home/me/.local/share/pnpm/global/v11/5f2c9a/node_modules/.pnpm/hunterkai@0.1.0/node_modules/hunterkai/dist/cli.js', everywhere],
      ['/home/me/tools/global/5/node_modules/.bin', everywhere],
      ['/home/me/src/hunterkai/packages/hunterkai/dist/cli.js', everywhere],
      ['/usr/bin/node', everywhere],
    ] as const) {
      assert.equal(passingCopy(file, 'linux', exists), undefined, file);
    }
    assert.equal(passingCopy('C:\\Users\\me\\AppData\\Roaming\\npm\\node_modules\\hunterkai\\dist\\cli.js', 'win32', manifests()), undefined);
    for (const store of ['Yarn\\Data\\global', 'pnpm\\global\\5']) {
      assert.equal(passingCopy(`C:\\Users\\me\\AppData\\Local\\${store}\\node_modules\\hunterkai\\dist\\cli.js`, 'win32', everywhere), undefined, store);
    }
  });

  it('takes no project for a global installation because of a folder named global', () => {
    for (const holder of ['/work/global/shop', '/work/global', '/work/data/global', '/work/global/v2', '/work/global/v2/shop', '/work/install/shop', '/work/yarn/global/shop']) {
      assert.deepEqual(
        passingCopy(`${holder}/node_modules/hunterkai/dist/cli.js`, 'linux', manifests(`${holder}/package.json`)),
        { kind: 'project', holder },
        holder,
      );
    }
  });
});

/**
 * This build of the CLI, copied to `<holder>/node_modules/hunterkai` as npm would install it, with
 * its dependencies linked beside it. Returns the entry file.
 */
function installedCopy(holder: string): string {
  const modules = path.join(holder, 'node_modules');
  const own = path.join(modules, 'hunterkai');
  mkdirSync(own, { recursive: true });
  cpSync(path.join(BUILD_ROOT, 'src'), path.join(own, 'dist'), { recursive: true });
  for (const file of ['package.json', 'prices.json']) cpSync(path.join(BUILD_ROOT, '..', file), path.join(own, file));
  const installed = [path.join(BUILD_ROOT, '..', 'node_modules'), path.join(BUILD_ROOT, '..', '..', '..', 'node_modules')];
  for (const from of installed) {
    if (!existsSync(from)) continue;
    for (const name of readdirSync(from)) {
      if (name.startsWith('.') || name === 'hunterkai' || existsSync(path.join(modules, name))) continue;
      symlinkSync(path.join(from, name), path.join(modules, name), 'junction');
    }
  }
  return path.join(own, 'dist', 'cli.js');
}

interface Finished {
  code: number;
  stdout: string;
  stderr: string;
}

function runNode(args: string[], env: Record<string, string>, cwd: string): Promise<Finished> {
  return new Promise((resolve) => {
    execFile(process.execPath, args, { env, cwd, encoding: 'utf8' }, (error, stdout, stderr) => {
      resolve({ code: error === null ? 0 : typeof error.code === 'number' ? error.code : -1, stdout, stderr });
    });
  });
}

describe('mcp install from a copy that does not stay', () => {
  it('registers nothing from an npx cache or a project, and says how to install', async () => {
    const home = testHome();
    const userHome = tempDir();
    const cache = path.join(tempDir(), '_npx', 'ab12cd34');
    const project = tempDir();
    writeFileSync(path.join(project, 'package.json'), '{"name": "shop"}');
    for (const [holder, why] of [
      [cache, /lies in the cache of npx, which npm may clear at any time/],
      [project, /belongs to the project in .*, which can change it/],
    ] as const) {
      const cli = installedCopy(holder);
      const env = { ...home.env, HOME: userHome, USERPROFILE: userHome };
      for (const extra of [[], ['--dry-run']]) {
        const result = await runNode([cli, 'mcp', 'install', '--host', 'cursor', ...extra], env, userHome);
        assert.equal(result.code, 3, result.stdout + result.stderr);
        assert.match(result.stderr, why);
        assert.match(result.stderr, /Nothing was registered/);
        assert.match(result.stderr, /npm install -g hunterkai\n +hunterkai mcp install --host cursor/);
        assert.equal(result.stdout, '');
      }
      assert.ok(!existsSync(path.join(userHome, '.cursor')), 'nothing was written');
      assert.equal((await runNode([cli, '--version'], env, userHome)).code, 0, 'the copy itself works');
    }
  });
});

describe('host programs on PATH', () => {
  it('are not looked for in the programs of a project or of npx', () => {
    const file = process.platform === 'win32' ? 'claude.cmd' : 'claude';
    const program = (dir: string): string => {
      mkdirSync(dir, { recursive: true });
      writeFileSync(path.join(dir, file), '', { mode: 0o755 });
      return dir;
    };
    const project = tempDir();
    writeFileSync(path.join(project, 'package.json'), '{}');
    const inProject = program(path.join(project, 'node_modules', '.bin'));
    const withoutManifest = program(path.join(tempDir(), 'node_modules', '.bin'));
    const inCache = program(path.join(tempDir(), '_npx', 'ab12', 'node_modules', '.bin'));
    const repository = tempDir();
    mkdirSync(path.join(repository, '.git'));
    const inRepository = program(path.join(repository, 'tools'));
    const cwd = path.join(repository, 'packages', 'api');
    mkdirSync(cwd, { recursive: true });
    const home = tempDir();
    const own = program(path.join(home, 'bin'));
    const search = [inProject, withoutManifest, inCache, inRepository, own].join(path.delimiter);
    const name = process.platform === 'win32' ? 'Path' : 'PATH';
    const env = withoutProjectPrograms({ [name]: search, OTHER: inProject }, process.platform, cwd, home);
    assert.deepEqual(env, { [name]: own, OTHER: inProject });
    assert.ok(findOnPath('claude', { [name]: search }, process.platform)?.startsWith(inProject));
    assert.ok(findOnPath('claude', env, process.platform)?.startsWith(own));

    // Yarn's folders of starters, of a run inside another one, and an active Python virtual environment.
    const temporary = tempDir();
    const starters = ['xfs-0a1b2c3d', 'xfs-4e5f6a7b'].map((folder) => program(path.join(temporary, folder)));
    const environment = tempDir();
    const active = program(path.join(environment, 'bin'));
    writeFileSync(path.join(environment, 'pyvenv.cfg'), '');
    const variable = { BERRY_BIN_FOLDER: starters[1] };
    assert.deepEqual(
      withoutProjectPrograms({ ...variable, [name]: [...starters, active, own].join(path.delimiter) }, process.platform, cwd, home),
      { ...variable, [name]: own },
    );

    // A home directory kept in Git is not a project: its programs are the user's.
    mkdirSync(path.join(home, '.git'));
    assert.deepEqual(withoutProjectPrograms({ [name]: search }, process.platform, home, home), {
      [name]: [inRepository, own].join(path.delimiter),
    });
  });
});
