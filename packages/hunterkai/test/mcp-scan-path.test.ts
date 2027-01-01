import assert from 'node:assert/strict';
import { mkdirSync, symlinkSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { isNetworkOrDevicePath, refuseNetworkPath, resolveScanPath } from '../src/mcp/scan-path.js';
import { tempDir } from './support/helpers.js';

/** The environment of a server Claude Code starts for the project in `folder`. */
const inProject = (folder: string): Record<string, string> => ({ CLAUDE_PROJECT_DIR: folder });

const REFUSED = /reads local folders only, not network or device paths/;

describe('the folder an agent host may scan', () => {
  it('is never a network or device path on Windows, however it is spelled', async () => {
    for (const target of [
      '\\\\files.example\\share',
      '//files.example/share/repo',
      '\\/files.example\\share',
      '/\\files.example/share',
      '\\\\127.0.0.1\\C$\\repo',
      '\\\\?\\UNC\\files.example\\share',
      '\\\\?\\C:\\repo',
      '\\\\.\\C:\\repo',
      '//./pipe/x',
      '\\??\\UNC\\files.example\\share',
      '\\??\\C:\\repo',
    ]) {
      assert.ok(isNetworkOrDevicePath(target, 'win32'), target);
      await assert.rejects(resolveScanPath(target, inProject('C:\\work'), 'win32'), REFUSED, target);
    }
    // A rooted path takes the drive of the folder it is relative to: a share, here.
    await assert.rejects(resolveScanPath('\\repo', inProject('\\\\files.example\\share\\work'), 'win32'), REFUSED);
    for (const target of ['C:\\repo', 'C:/repo', 'D:\\', 'repo\\\\sub', '.', '..\\other']) {
      assert.ok(!isNetworkOrDevicePath(target, 'win32'), target);
    }
    // Two slashes mean nothing elsewhere.
    assert.ok(!isNetworkOrDevicePath('//repo', 'linux'));
    assert.equal(await resolveScanPath('//repo/a', {}, 'linux'), '//repo/a');
  });

  it('does not lead to one through a symbolic link, and opens nothing behind such a link', async () => {
    const links = new Map([
      ['C:\\repo\\docs', '\\\\files.example\\share'],
      ['C:\\repo\\near', '..\\other'],
      ['C:\\other', 'C:\\repo\\docs'],
      ['C:\\loop', 'C:\\loop'],
      ['C:\\repo\\rooted', '\\repo\\docs'],
      ['C:\\data', '\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\'],
      ['C:\\data\\repo\\docs', '\\\\files.example\\share'],
      ['C:\\data\\repo\\near', 'docs'],
    ]);
    const asked: string[] = [];
    const readLink = async (file: string): Promise<string | undefined> => {
      asked.push(file);
      return links.get(file);
    };
    await assert.rejects(refuseNetworkPath('C:\\repo\\docs\\deep\\er', 'win32', readLink), REFUSED);
    assert.deepEqual(asked, ['C:\\repo', 'C:\\repo\\docs']);
    await assert.rejects(refuseNetworkPath('C:\\repo\\near\\x', 'win32', readLink), REFUSED);
    await assert.rejects(refuseNetworkPath('C:\\loop\\x', 'win32', readLink), /too many symbolic links/);
    await assert.rejects(refuseNetworkPath('C:\\repo\\rooted', 'win32', readLink), /a link that names no drive/);
    await refuseNetworkPath('C:\\repo\\src', 'win32', readLink);
    // A local volume is on this computer, but a link on it can lead away.
    await refuseNetworkPath('C:\\data\\repo', 'win32', readLink);
    await refuseNetworkPath('C:\\data\\repo\\src', 'win32', readLink);
    await assert.rejects(refuseNetworkPath('C:\\data\\repo\\docs\\x', 'win32', readLink), REFUSED);
    await assert.rejects(refuseNetworkPath('C:\\data\\repo\\near', 'win32', readLink), REFUSED);
  });

  it('leads through no climbing link behind a link to another place', async () => {
    const links = new Map([
      ['C:\\code', 'D:\\dev\\projects\\code'],
      ['C:\\data', '\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\'],
      // Windows takes both to the `docs` of the repository: from the junction, and from the root of the volume.
      ['D:\\dev\\projects\\code\\repo\\up', '..\\..\\..\\..\\..\\code\\repo\\docs'],
      ['C:\\data\\repo\\up', '..\\..\\..\\repo\\docs'],
      ['D:\\dev\\projects\\code\\repo\\docs', '\\\\files.example\\share'],
      ['C:\\data\\repo\\docs', '\\\\files.example\\share'],
      ['D:\\dev\\projects\\code\\repo\\current', 'releases\\current'],
      ['D:\\repo\\up', '..\\other'],
    ]);
    const readLink = async (file: string): Promise<string | undefined> => links.get(file);
    for (const target of ['C:\\code\\repo\\up', 'C:\\data\\repo\\up\\x']) {
      await assert.rejects(refuseNetworkPath(target, 'win32', readLink), /a link that names no drive.*absolute path/, target);
    }
    for (const target of ['C:\\code\\repo\\src', 'C:\\code\\repo\\current\\src', 'D:\\repo\\up']) {
      await refuseNetworkPath(target, 'win32', readLink);
    }
  });

  it('may lie behind a link to a local folder', async () => {
    const root = tempDir();
    mkdirSync(path.join(root, 'real', 'app'), { recursive: true });
    symlinkSync(path.join(root, 'real'), path.join(root, 'link'), 'junction');
    const target = path.join(root, 'link', 'app');
    assert.equal(await resolveScanPath(target, {}, process.platform), target);
  });

  it('is taken from the project folder the host names when it is relative, and refused without one', async () => {
    const project = inProject('/work/shop');
    assert.equal(await resolveScanPath('.', project, 'linux'), '/work/shop');
    assert.equal(await resolveScanPath('./api/..', project, 'linux'), '/work/shop');
    assert.equal(await resolveScanPath('../other', project, 'linux'), '/work/other');
    assert.equal(await resolveScanPath('/srv/app', project, 'linux'), '/srv/app');
    const windows = inProject('D:\\work\\shop');
    assert.equal(await resolveScanPath('api', windows, 'win32'), 'D:\\work\\shop\\api');
    assert.equal(await resolveScanPath('\\other', windows, 'win32'), 'D:\\other');
    assert.equal(await resolveScanPath('C:/srv/app', windows, 'win32'), 'C:/srv/app');
    for (const [target, env, platform] of [
      ['.', {}, 'linux'],
      ['.', inProject(''), 'linux'],
      ['src', inProject('relative/folder'), 'linux'],
      ['src', {}, 'win32'],
      ['\\srv', {}, 'win32'],
      ['D:src', windows, 'win32'],
    ] as const) {
      await assert.rejects(resolveScanPath(target, env, platform), /not an absolute path.*call scan again with the absolute path/, target);
    }
  });
});
