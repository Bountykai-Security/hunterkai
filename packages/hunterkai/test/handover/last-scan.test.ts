import assert from 'node:assert/strict';
import { mkdirSync, renameSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { EngineCrashedError } from '../../src/engine/errors.js';
import { FIXES_FILE_NAME } from '../../src/handover/fixes-file.js';
import { lastScan, scanForHandover, scanStart, type HandoverFolder } from '../../src/handover/last-scan.js';
import type { FileRow } from '../../src/types.js';
import { tempDir, waitFor } from '../support/helpers.js';
import { FakeEngine, analysed, ledger, type FakeScan } from './support/handover-fakes.js';

/** A scan id that began at `ms`. */
function scanId(ms: number, n = 1): string {
  return `${new Date(ms).toISOString().replace(/[-:]/g, '').replace(/\.\d+/, '')}-${String(n).padStart(8, '0')}`;
}

/** A second that has not begun yet: every file written before it is older. */
function soon(): number {
  return (Math.floor(Date.now() / 1000) + 5) * 1000;
}

/** Write a file as if a minute had passed. */
function writeLater(file: string, text: string): void {
  writeFileSync(file, text);
  const later = new Date(Date.now() + 60_000);
  utimesSync(file, later, later);
}

/** A project of two files, and the scan that found them (it began at `start`). */
function project(more: { rows?: FileRow[]; trusted?: boolean; start?: number } = {}): { root: string; scan: FakeScan } {
  const root = tempDir();
  mkdirSync(path.join(root, 'app'));
  writeFileSync(path.join(root, 'app', 'main.py'), 'print(1)\n');
  writeFileSync(path.join(root, 'setup.py'), 'x = 1\n');
  const rows = [analysed('app/main.py', 9), analysed('setup.py', 6), ...(more.rows ?? [])];
  return {
    root,
    scan: {
      scanId: scanId(more.start ?? soon()),
      findings: [],
      ledger: ledger(rows, { skipped_dirs: [{ path: 'node_modules', rule: 'vendored', files: 0, uncounted: true }] }),
      trusted: more.trusted ?? false,
    },
  };
}

/** Which scan a hand-over of `root` uses, given the last one. */
async function choose(root: string, last: FakeScan | undefined, folder: Partial<HandoverFolder> = {}): Promise<{ made: boolean; why: string }> {
  const engine = new FakeEngine(last === undefined ? [] : [last], [{ scanId: 'made', findings: [], ledger: ledger() }]);
  const told: string[] = [];
  const scan = await scanForHandover({ engine, version: '0.1.0' }, { root, trusted: false, ...folder }, (why) => told.push(why));
  assert.equal(scan.scanId, scan.made ? 'made' : last?.scanId);
  assert.deepEqual(told, scan.made ? [scan.why] : [], 'the reason is told before the scan begins');
  assert.equal(engine.scanned.length, scan.made ? 1 : 0);
  return { made: scan.made, why: scan.why };
}

describe('the scan of a hand-over', () => {
  it('reads when a scan began from its id', () => {
    assert.equal(scanStart('20261224T100203Z-00000001'), Date.UTC(2026, 11, 24, 10, 2, 3));
    assert.equal(scanStart('s-1f3a5c7e9b2d4f60'), undefined);
  });

  it('is the last one while no file changed', async () => {
    const { root, scan } = project();
    assert.deepEqual(await choose(root, scan), { made: false, why: 'no file changed since' });
    // What HunterKai wrote itself, and what the scan left out, does not count.
    writeFileSync(path.join(root, FIXES_FILE_NAME), 'the last hand-over\n');
    mkdirSync(path.join(root, 'node_modules'));
    writeFileSync(path.join(root, 'node_modules', 'index.js'), '1\n');
    mkdirSync(path.join(root, '.git'));
    writeFileSync(path.join(root, '.git', 'index'), '1\n');
    assert.equal((await choose(root, scan)).made, false);
  });

  it('is a new one when there is none, or when the last one does not say when it began', async () => {
    const { root, scan } = project();
    assert.deepEqual(await choose(root, undefined), { made: true, why: 'this folder has no scan yet' });
    assert.deepEqual(await choose(root, { ...scan, scanId: 's-1f3a5c7e9b2d4f60' }), { made: true, why: 'the last scan does not say when it began' });
  });

  it('is a new one when another version of HunterKai made the last one, whose rules can differ', async () => {
    const { root, scan } = project();
    assert.deepEqual(await choose(root, { ...scan, version: '0.0.9' }), { made: true, why: 'HunterKai 0.0.9 made the last scan of this folder and this is 0.1.0' });
    assert.deepEqual(await choose(root, { ...scan, version: null }), { made: true, why: 'the last scan does not say which version of HunterKai made it' });
    assert.match((await choose(root, { ...scan, version: `0.\u001b[2J${'9'.repeat(500)}` })).why, /^HunterKai 0\.\\u\{1b\}\[2J9+.{0,40} made the last scan/);
  });

  it('is a new one when the last one is damaged, which no agent is started on either', async () => {
    const { root, scan } = project();
    for (const damaged of ['list', 'ledger'] as const) {
      assert.deepEqual(await choose(root, { ...scan, damaged }), { made: true, why: 'the last scan of this folder cannot be read' });
    }
    assert.equal(await lastScan(new FakeEngine([{ ...scan, damaged: 'list' }]), root), undefined);
    // An engine that breaks down says nothing about the scan.
    const broken = new FakeEngine([scan]);
    broken.readBaseline = async () => Promise.reject(new EngineCrashedError('the engine ended'));
    await assert.rejects(scanForHandover({ engine: broken, version: '0.1.0' }, { root, trusted: false }), /the engine ended/);
    assert.equal(broken.scanned.length, 0);
  });

  it('is a new one when a file was changed, added or removed', async () => {
    const changed = project();
    writeLater(path.join(changed.root, 'setup.py'), 'x = 2\n');
    assert.deepEqual(await choose(changed.root, changed.scan), { made: true, why: '1 file changed since the last scan (setup.py)' });

    const added = project();
    writeFileSync(path.join(added.root, 'app', 'more.py'), 'x = 2\n');
    rmSync(path.join(added.root, 'setup.py'));
    assert.deepEqual(await choose(added.root, added.scan), { made: true, why: '2 files changed since the last scan (app/more.py, setup.py)' });
  });

  it('is a new one when a finding was dismissed, and does not name the file that says so', async () => {
    const { root, scan } = project();
    mkdirSync(path.join(root, '.hunterkai', 'dismissals'), { recursive: true });
    writeFileSync(path.join(root, '.hunterkai', 'dismissals', 'hk1-0123456789abcdef01234567.json'), '{}\n');
    assert.deepEqual(await choose(root, scan), { made: true, why: 'the settings for HunterKai in .hunterkai, such as dismissals, changed since the last scan' });
    writeLater(path.join(root, 'setup.py'), 'x = 2\n');
    assert.deepEqual(await choose(root, scan), {
      made: true,
      why: '1 file changed since the last scan (setup.py), and so did the settings for HunterKai in .hunterkai, such as dismissals',
    });
  });

  it('sees a change that keeps the time of the file', async () => {
    const start = (Math.floor(Date.now() / 1000) + 1) * 1000;
    const { root, scan } = project({ start });
    await waitFor(() => Date.now() >= start + 5);
    const file = path.join(root, 'setup.py');
    const { atime, mtime } = statSync(file);
    writeFileSync(file, 'x = 3\n');
    utimesSync(file, atime, mtime);
    assert.equal((await choose(root, scan)).made, true);
  });

  it('sees files that were moved in with their old times, and a size that differs', async () => {
    const elsewhere = tempDir();
    mkdirSync(path.join(elsewhere, 'moved'));
    writeFileSync(path.join(elsewhere, 'moved', 'old.py'), 'x = 1\n');
    const { root, scan } = project();
    renameSync(path.join(elsewhere, 'moved'), path.join(root, 'moved'));
    assert.deepEqual(await choose(root, scan), { made: true, why: '1 file changed since the last scan (moved/old.py)' });
    const other = project();
    assert.equal((await choose(other.root, { ...other.scan, ledger: ledger([analysed('app/main.py', 9), analysed('setup.py', 7)]) })).made, true);
  });

  it('is a new one when the folder was trusted or no longer trusted since', async () => {
    const { root, scan } = project();
    assert.match((await choose(root, scan, { trusted: true })).why, /did not use the settings of this folder, which you trust$/);
    assert.match((await choose(root, { ...scan, trusted: true })).why, /used the settings of this folder, which is not trusted any more$/);
    assert.equal((await choose(root, { ...scan, trusted: true }, { trusted: true })).made, false);
  });

  it("looks at the folder's own settings even where the scan left them out, and at the policy kept outside", async () => {
    const { root, scan } = project();
    mkdirSync(path.join(root, '.hunterkai'));
    const baseline = path.join(root, '.hunterkai', 'baseline.json');
    writeLater(baseline, '{}');
    const ignoring = { ...scan, ledger: { ...scan.ledger, skipped_dirs: [{ path: '.hunterkai', rule: 'git-ignored' as const, files: 0 }] } };
    assert.match((await choose(root, ignoring)).why, /^the settings for HunterKai in \.hunterkai, such as dismissals, changed/);
    writeFileSync(baseline, '{}');
    assert.equal((await choose(root, ignoring)).made, false);

    const other = project();
    const policyFile = path.join(tempDir(), 'policy.yaml');
    writeLater(policyFile, 'version: 1\n');
    assert.match((await choose(other.root, other.scan, { policyFile })).why, /your route policy for this folder changed/);
  });

  it('escapes and shortens the names it tells', async () => {
    const { root, scan } = project({ rows: [analysed(`gone\u001b[2J${'x'.repeat(500)}.py`), analysed('a.py'), analysed('b.py'), analysed('c.py')] });
    const { why } = await choose(root, scan);
    assert.match(why, /^4 files changed since the last scan \(a\.py, b\.py, c\.py and 1 more\)$/);
    const only = await choose(root, { ...scan, ledger: ledger([...scan.ledger.files.filter((row) => !/^[abc]\.py$/.test(row.path))]) });
    assert.match(only.why, /gone\\u\{1b\}\[2J/);
    assert.ok(only.why.length < 400);
  });

  it("makes a new scan with the folder's own trust and policy", async () => {
    const root = tempDir();
    const engine = new FakeEngine([], [{ scanId: 'made', findings: [], ledger: ledger() }]);
    await scanForHandover({ engine, version: '0.1.0' }, { root, trusted: true, policyFile: '/home/user/policy.yaml' });
    assert.deepEqual(engine.scanned, [{ root, config: { mode: 'offline', trusted: true, policy_file: '/home/user/policy.yaml' } }]);
  });
});
