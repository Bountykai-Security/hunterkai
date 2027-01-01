import assert from 'node:assert/strict';
import { existsSync, linkSync, lstatSync, mkdirSync, readFileSync, readdirSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { FIXES_FILE_MARK } from '../../src/handover/document.js';
import { FIXES_FILE_NAME, fixesTarget, writeFixesFile, type ChosenPlace } from '../../src/handover/fixes-file.js';
import { tempDir } from '../support/helpers.js';

const OURS = `${FIXES_FILE_MARK} Older text. -->\n`;
const NEW = `${FIXES_FILE_MARK} New text. -->\n`;

/** Find the place for a hand-over of `root` and write it there. */
async function write(root: string, chosen?: ChosenPlace): Promise<string> {
  const target = await fixesTarget(root, process.platform, chosen);
  await writeFixesFile(target, NEW, process.platform);
  return target.file;
}

/** Make a link to a folder that needs no special right on Windows (a junction there). */
function linkFolder(target: string, link: string): void {
  symlinkSync(target, link, process.platform === 'win32' ? 'junction' : 'dir');
}

/** Make a link to a file, or say that this user may not. */
function linkFile(target: string, link: string): boolean {
  try {
    symlinkSync(target, link, 'file');
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'EPERM') return false;
    throw error;
  }
}

describe('writing the file of a hand-over', () => {
  it('creates it at the top of the scanned folder, for its owner only', async () => {
    const root = tempDir();
    const file = await write(root);
    assert.equal(file, path.join(root, FIXES_FILE_NAME));
    assert.equal(readFileSync(file, 'utf8'), NEW);
    if (process.platform !== 'win32') assert.equal(statSync(file).mode & 0o777, 0o600);
    assert.deepEqual(readdirSync(root), [FIXES_FILE_NAME], 'nothing else is left behind');
  });

  it('replaces a file HunterKai wrote, and only the name it has here', async () => {
    const root = tempDir();
    const file = path.join(root, FIXES_FILE_NAME);
    writeFileSync(file, OURS);
    const copy = path.join(tempDir(), 'copy.md');
    linkSync(file, copy);
    const target = await fixesTarget(root, process.platform);
    assert.equal(target.replaces, true);
    await writeFixesFile(target, NEW, process.platform);
    assert.equal(readFileSync(file, 'utf8'), NEW);
    assert.equal(readFileSync(copy, 'utf8'), OURS, 'another name of the old file keeps its text');
    assert.deepEqual(readdirSync(root), [FIXES_FILE_NAME]);
  });

  it('never touches a file the person wrote', async () => {
    for (const text of ['my own notes\n', '', ` ${OURS}`, OURS.slice(0, 20), '<!-- hunterkai-fixes: mine -->\n']) {
      const root = tempDir();
      const file = path.join(root, FIXES_FILE_NAME);
      writeFileSync(file, text);
      await assert.rejects(fixesTarget(root, process.platform), /already exists and HunterKai did not write it, so HunterKai does not touch it; choose another place with --output/);
      assert.equal(readFileSync(file, 'utf8'), text);
    }
  });

  it('looks again before it writes', async () => {
    const root = tempDir();
    const target = await fixesTarget(root, process.platform);
    writeFileSync(target.file, 'my own notes\n');
    await assert.rejects(writeFixesFile(target, NEW, process.platform), /HunterKai did not write it/);
    assert.equal(readFileSync(target.file, 'utf8'), 'my own notes\n');
  });

  it('refuses a folder in the place of the file', async () => {
    const root = tempDir();
    mkdirSync(path.join(root, FIXES_FILE_NAME));
    await assert.rejects(fixesTarget(root, process.platform), /is a link or no regular file/);
  });

  it('follows no link in the place of the file', async (t) => {
    const root = tempDir();
    const outside = path.join(tempDir(), 'target.md');
    writeFileSync(outside, OURS);
    if (!linkFile(outside, path.join(root, FIXES_FILE_NAME))) return t.skip('this user may not create links to files');
    await assert.rejects(fixesTarget(root, process.platform), /is a link or no regular file/);
    // A link that leads nowhere is a link too.
    const other = tempDir();
    linkFile(path.join(other, 'missing.md'), path.join(other, FIXES_FILE_NAME));
    await assert.rejects(fixesTarget(other, process.platform), /is a link or no regular file/);
    assert.equal(readFileSync(outside, 'utf8'), OURS);
    assert.equal(existsSync(path.join(other, 'missing.md')), false);
  });

  it('follows no linked folder in the place of the file', async () => {
    const root = tempDir();
    linkFolder(tempDir(), path.join(root, FIXES_FILE_NAME));
    await assert.rejects(fixesTarget(root, process.platform), /is a link or no regular file/);
    assert.ok(lstatSync(path.join(root, FIXES_FILE_NAME)).isSymbolicLink(), 'the link is still there');
  });
});

describe('another place for the file', () => {
  it('starts a relative place at the current folder', async () => {
    const root = tempDir();
    const cwd = tempDir();
    assert.equal(await write(root, { output: 'fixes.md', cwd }), path.join(cwd, 'fixes.md'));
    mkdirSync(path.join(root, 'docs'));
    assert.equal(await write(root, { output: 'docs/fixes.md', cwd: root }), path.join(root, 'docs', 'fixes.md'));
    assert.deepEqual(readdirSync(root), ['docs']);
  });

  it('keeps a file the person wrote there as well', async () => {
    const cwd = tempDir();
    writeFileSync(path.join(cwd, 'notes.md'), 'mine\n');
    await assert.rejects(fixesTarget(tempDir(), process.platform, { output: 'notes.md', cwd }), /HunterKai did not write it/);
  });

  it('writes through no link that lies in the scanned folder', async () => {
    const root = tempDir();
    const outside = tempDir();
    mkdirSync(path.join(outside, 'deep'));
    linkFolder(outside, path.join(root, 'docs'));
    for (const output of ['docs/fixes.md', path.join(root, 'docs', 'fixes.md'), 'docs/deep/fixes.md']) {
      await assert.rejects(fixesTarget(root, process.platform, { output, cwd: root }), /is a link inside the scanned folder, and HunterKai writes nothing through one/);
    }
    assert.deepEqual(readdirSync(outside), ['deep']);
  });

  it("follows the person's own links outside the scanned folder", async () => {
    const target = tempDir();
    const home = tempDir();
    linkFolder(target, path.join(home, 'link'));
    assert.equal(await write(tempDir(), { output: path.join(home, 'link', 'fixes.md'), cwd: home }), path.join(target, 'fixes.md'));
  });

  it('creates no folder', async () => {
    const root = tempDir();
    await assert.rejects(fixesTarget(root, process.platform, { output: 'missing/fixes.md', cwd: root }), /the folder .*missing does not exist/);
    assert.deepEqual(readdirSync(root), []);
  });

  it('refuses names that do not name a file on Windows', { skip: process.platform !== 'win32' }, async () => {
    const root = tempDir();
    for (const output of ['fixes.md:hidden', 'what?.md']) {
      await assert.rejects(fixesTarget(root, process.platform, { output, cwd: root }), /does not name a file/);
    }
  });
});
