import assert from 'node:assert/strict';
import { mkdirSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { DEFAULT_DIFF_FAIL_ON, checkRevision, locateGit } from '../src/commands/scan.js';
import { UsageError } from '../src/errors.js';
import { canonicalPath } from '../src/paths.js';
import { daysAfterShippedPrices, readRecord, runCli, sampleRepo, tempDir, testHome, writeMockEngine } from './support/helpers.js';
import { scriptedAnthropic } from './support/scripted-provider.js';
import type { MockOptions } from './support/mock-engine.js';

/** A home with a mock engine that records what it receives. */
function setup(options: MockOptions = {}) {
  const dir = tempDir();
  const record = path.join(dir, 'record.jsonl');
  const engine = writeMockEngine(dir, { ...options, recordFile: record });
  const home = testHome(engine);
  return { home, record };
}

function requests(record: string, method: string) {
  return readRecord(record).filter((e) => e.type === 'request' && e.method === method);
}

const OCCURRENCE = (n: number): string => `hk1-${n.toString(16).padStart(24, '0')}`;

describe('hunterkai scan --diff', () => {
  it('sends a diff scan, prints what it selected and fails on new candidates by default', async () => {
    const { home, record } = setup();
    const repo = sampleRepo();
    const result = await runCli(['scan', repo, '--diff', 'origin/main'], { env: home.env });
    assert.equal(result.code, 1, result.stderr);
    const [scan] = requests(record, 'scan');
    const diff = scan?.params?.diff as { base: string; git?: string };
    assert.equal(diff.base, 'origin/main');
    if (diff.git !== undefined) assert.ok(path.isAbsolute(diff.git), 'the Git program is passed by absolute path');
    assert.match(
      result.stderr,
      /diff against origin\/main \(merge base aaaaaaaaaaaa\): 1 changed file; 1 finding\(s\) selected, 1 new/,
    );
    assert.match(result.stderr, /--fail-on: 1 new open finding\(s\) in validated, validated-policy, misuse-present, candidate/);
    const [gate] = requests(record, 'findings');
    assert.deepEqual(gate?.params?.tiers, [...DEFAULT_DIFF_FAIL_ON]);
    assert.equal(gate?.params?.scope, 'new');
    assert.deepEqual(gate?.params?.dispositions, ['open']);
  });

  it('counts only new findings of the --fail-on tiers, and --fail-on none passes', async () => {
    const { home } = setup({ diff: { selected: [OCCURRENCE(4)] } });
    const repo = sampleRepo();
    const run = async (...extra: string[]) => (await runCli(['scan', repo, '--diff', 'main', ...extra], { env: home.env })).code;
    assert.equal(await run(), 0, 'the selected finding is Plausible, below the default tiers');
    assert.equal(await run('--fail-on', 'candidate'), 0, 'the candidates lie outside the change');
    assert.equal(await run('--fail-on', 'plausible'), 1);
    assert.equal(await run('--fail-on', 'none'), 0);
  });

  it('passes a change whose only finding the base results hold', async () => {
    const { home, record } = setup({ diff: { selected: [OCCURRENCE(2)], inBase: [OCCURRENCE(2)] } });
    const repo = sampleRepo();
    const dir = tempDir();
    const base = path.join(dir, 'base.json');
    writeFileSync(base, '{"kind":"hunterkai-report","findings":[]}');
    const result = await runCli(['scan', repo, '--diff', 'main', '--base-results', 'base.json'], { env: home.env, cwd: dir });
    assert.equal(result.code, 0, result.stderr);
    const diff = requests(record, 'scan')[0]?.params?.diff as { base_results?: string };
    assert.equal(diff.base_results, base);
    assert.match(result.stderr, /1 finding\(s\) selected, 0 new/);
  });

  it('says when the base could not be read and fails on every finding', async () => {
    const all = [1, 2, 3, 4].map(OCCURRENCE);
    const { home } = setup({
      diff: { selected: all, state: 'base-unavailable', reason: 'git was not found on the search path' },
    });
    const repo = sampleRepo();
    const result = await runCli(['scan', repo, '--diff', 'main'], { env: home.env });
    assert.equal(result.code, 1);
    assert.match(
      result.stderr,
      /diff against main: the change set could not be read \(git was not found on the search path\); every finding is reported and counts as new/,
    );
    assert.match(result.stderr, /--fail-on: 3 new open finding\(s\)/);
    assert.ok(!/no new|unchanged/i.test(result.stderr));
  });

  it('fails on a changed source file that an ignore rule hides, and names it', async () => {
    const skippedChanges = {
      files: 4,
      ignored: 1,
      named: [
        { path: 'app/\u001b[31mquiet.py', status: 'skipped', rule: 'git-ignored' },
        { path: 'node_modules', status: 'skipped', rule: 'vendored', files: 2 },
        { path: 'web/app.min.js', status: 'skipped', rule: 'minified' },
      ],
    };
    const { home } = setup({ diff: { selected: [], skippedChanges } });
    const repo = sampleRepo();
    const run = (...extra: string[]) => runCli(['scan', repo, '--diff', 'main', ...extra], { env: home.env });
    const result = await run();
    assert.equal(result.code, 1, result.stderr);
    const name = String.raw`app/\\u\{1b\}\[31mquiet\.py \(git-ignored\)`;
    assert.match(
      result.stderr,
      new RegExp(
        `0 new; 4 changed source files were not analysed: ${name}, ` +
          'node_modules \\(2 files, vendored\\), web/app\\.min\\.js \\(minified\\)\\n',
      ),
    );
    assert.match(
      result.stderr,
      new RegExp(
        '--fail-on: 1 changed source file was not analysed because an ignore rule of the ' +
          `repository matches it: ${name}\\n`,
      ),
    );
    assert.equal((await run('--fail-on', 'none')).code, 0, 'without tiers to fail on it is only said');
  });

  it('names changed bundles and dependencies, and passes', async () => {
    const named = [3, 4, 5, 6, 7, 8].map((n) => ({ path: `web/${n}.min.js`, status: 'skipped', rule: 'minified' }));
    const { home } = setup({ diff: { selected: [], skippedChanges: { files: 9, ignored: 0, named } } });
    const result = await runCli(['scan', sampleRepo(), '--diff', 'main'], { env: home.env });
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stderr, /9 changed source files were not analysed: .*web\/7\.min\.js \(minified\), and 4 more\n/);
  });

  it('sends a changed-file list by absolute path', async () => {
    const { home, record } = setup();
    const repo = sampleRepo();
    const dir = tempDir();
    writeFileSync(path.join(dir, 'changed.txt'), 'app/views.py\n');
    const result = await runCli(['scan', repo, '--changed-files', 'changed.txt', '--fail-on', 'none'], {
      env: home.env,
      cwd: dir,
    });
    assert.equal(result.code, 0, result.stderr);
    const diff = requests(record, 'scan')[0]?.params?.diff as { changed_files: string };
    assert.deepEqual(diff, { changed_files: path.join(dir, 'changed.txt') });
    assert.match(result.stderr, /diff against the changed-file list: 1 changed file/);
  });

  it('refuses inconsistent diff options before the engine starts', async () => {
    const { home, record } = setup();
    const repo = sampleRepo();
    const dir = tempDir();
    writeFileSync(path.join(dir, 'list.txt'), 'a.py\n');
    for (const argv of [
      ['scan', repo, '--diff', 'main', '--changed-files', 'list.txt'],
      ['scan', repo, '--base-results', 'list.txt'],
      ['scan', repo, '--diff=-c'],
      ['scan', repo, '--diff', 'main branch'],
      ['scan', repo, '--diff', ''],
      ['scan', repo, '--changed-files', 'missing.txt'],
      ['scan', repo, '--changed-files', '.'],
      ['scan', repo, '--diff', 'main', '--base-results', 'missing.json'],
      ['audit', repo, '--diff', '--upload-pack=x'],
    ]) {
      const result = await runCli(argv, { env: home.env, cwd: dir });
      assert.equal(result.code, 2, `${argv.join(' ')}: ${result.stderr}`);
    }
    assert.equal(requests(record, 'scan').length, 0, 'no scan ran');
  });

  it('keeps full scans as they were', async () => {
    const { home, record } = setup();
    const repo = sampleRepo();
    assert.equal((await runCli(['scan', repo, '--fail-on', 'candidate'], { env: home.env })).code, 1);
    const [gate] = requests(record, 'findings');
    assert.equal(gate?.params?.scope, undefined, 'a full scan counts every finding');
    assert.equal(requests(record, 'scan')[0]?.params?.diff, undefined);
    assert.ok(!/diff against/.test((await runCli(['scan', repo], { env: home.env })).stderr));
  });

  it('judges only the selected candidates with BYOK', async () => {
    const { home, record } = setup();
    const env = { ...home.env, HUNTERKAI_ANTHROPIC_API_KEY: 'sk-ant-api03-DIFF-TEST-KEY-hunterkai-0000000000' };
    const { fetch, calls } = scriptedAnthropic();
    const result = await runCli(['scan', sampleRepo(), '--byok', '--budget', '1', '--diff', 'main', '--fail-on', 'none'], {
      env,
      deps: { fetch },
      now: daysAfterShippedPrices(8),
    });
    assert.equal(result.code, 0, result.stderr);
    assert.deepEqual(
      calls.map((c) => [c.turn, c.candidate]),
      [['hunter', 'HK-0002']],
      'the one selected candidate only, not two (and no skeptic pass unless asked for)',
    );
    const eligible = requests(record, 'findings').find((r) => Array.isArray(r.params?.tiers) && r.params.tiers[0] === 'candidate');
    assert.equal(eligible?.params?.scope, 'selected');
  });
});

describe('diff helpers', () => {
  it('checks base revisions as the engine does', () => {
    for (const ok of ['origin/main', 'HEAD~3', 'v1.2.0', 'refs/heads/feature/x', 'a'.repeat(256)]) {
      assert.doesNotThrow(() => checkRevision(ok), ok);
    }
    for (const bad of ['', '-x', '--upload-pack=evil', 'main branch', 'a\tb', 'a\u0007', 'x'.repeat(257)]) {
      assert.throws(() => checkRevision(bad), UsageError, JSON.stringify(bad));
    }
  });

  it('finds Git only in absolute directories outside the scanned tree', async () => {
    const platform = process.platform;
    const name = platform === 'win32' ? 'git.exe' : 'git';
    const root = tempDir('hunterkai-root-');
    const inside = path.join(root, 'bin');
    const outside = tempDir('hunterkai-tools-');
    const notAFile = tempDir('hunterkai-dir-');
    mkdirSync(inside, { recursive: true });
    mkdirSync(path.join(notAFile, name));
    writeFileSync(path.join(inside, name), 'planted');
    writeFileSync(path.join(outside, name), 'tool');
    const sep = platform === 'win32' ? ';' : ':';
    const search = ['relative-dir', inside, notAFile, outside].join(sep);
    const found = await locateGit({ PATH: search }, platform, root);
    assert.ok(found !== undefined);
    assert.equal(path.basename(path.dirname(found)), path.basename(outside));
    assert.equal(await locateGit({ PATH: [inside, 'relative-dir'].join(sep) }, platform, root), undefined);
    assert.equal(await locateGit({}, platform, root), undefined);
  });

  it('never takes Git from the repository around the target or from a node_modules folder', async () => {
    const platform = process.platform;
    const name = platform === 'win32' ? 'git.exe' : 'git';
    const tool = (dir: string): string => {
      mkdirSync(dir, { recursive: true });
      writeFileSync(path.join(dir, name), 'a program');
      return dir;
    };
    const repository = tempDir('hunterkai-repo-');
    const target = path.join(repository, 'packages', 'api');
    mkdirSync(target, { recursive: true });
    const beside = tool(path.join(repository, 'tools'));
    const own = tool(tempDir('hunterkai-tools-'));
    const modules = [path.join(repository, 'node_modules', '.bin'), path.join(tempDir('hunterkai-cache-'), '_npx', 'ab12', 'node_modules', '.bin')].map(tool);
    // Links that lead into the repository, and out of it.
    const links = tempDir('hunterkai-links-');
    symlinkSync(beside, path.join(links, 'in'), 'junction');
    symlinkSync(own, path.join(repository, 'out'), 'junction');
    const linked = [path.join(links, 'in'), path.join(repository, 'out')];
    const first = async (...dirs: string[]): Promise<string | undefined> => {
      const found = await locateGit({ PATH: dirs.join(path.delimiter) }, platform, target);
      return found === undefined ? undefined : path.basename(path.dirname(found));
    };
    assert.equal(await first(...modules, beside, own), path.basename(beside), 'without .git above it, the target alone is the project');
    // The .git of a submodule or of another working tree is a file.
    writeFileSync(path.join(repository, '.git'), 'gitdir: elsewhere');
    assert.equal(await first(...modules, beside, ...linked, own), path.basename(own));
    assert.equal(await first(...modules, beside, ...linked), undefined);
  });

  it('never takes Git from the folders of a Yarn run or of a Python virtual environment', async () => {
    const platform = process.platform;
    const name = platform === 'win32' ? 'git.exe' : 'git';
    const tool = (dir: string): string => {
      mkdirSync(dir, { recursive: true });
      writeFileSync(path.join(dir, name), 'a program');
      return dir;
    };
    const target = tempDir('hunterkai-root-');
    const links = tempDir('hunterkai-links-');
    const own = tool(path.join(tempDir('hunterkai-tools-'), 'bin'));
    const first = async (env: Record<string, string>, ...dirs: string[]): Promise<string | undefined> => {
      const found = await locateGit({ ...env, PATH: dirs.join(path.delimiter) }, platform, target);
      return found === undefined ? undefined : path.dirname(found);
    };
    const place = canonicalPath(own);

    // A run inside another run: both folders are on the search path, the variable names the last one.
    const temporary = tempDir('hunterkai-temporary-');
    const outer = tool(path.join(temporary, 'xfs-0a1b2c3d'));
    const inner = tool(path.join(temporary, 'xfs-4e5f6a7b'));
    symlinkSync(temporary, path.join(links, 'temporary'), 'junction');
    assert.equal(await first({}, inner, outer, own), canonicalPath(inner), 'without a Yarn run it is a folder like any other');
    for (const named of [inner, path.join(links, 'temporary', 'xfs-4e5f6a7b')]) {
      assert.equal(await first({ BERRY_BIN_FOLDER: named }, inner, outer, own), place);
      assert.equal(await first({ BERRY_BIN_FOLDER: named }, inner, outer), undefined);
    }
    assert.equal(await first({ BERRY_BIN_FOLDER: 'xfs-4e5f6a7b' }, own), place);

    const environment = tempDir('hunterkai-environment-');
    const programs = tool(path.join(environment, platform === 'win32' ? 'Scripts' : 'bin'));
    symlinkSync(programs, path.join(links, 'active'), 'junction');
    assert.equal(await first({}, programs, own), canonicalPath(programs));
    writeFileSync(path.join(environment, 'pyvenv.cfg'), 'home = /usr/bin');
    assert.equal(await first({}, programs, path.join(links, 'active'), own), place);
    assert.equal(await first({}, programs, path.join(links, 'active')), undefined);
  });
});
