import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { UsageError } from '../src/errors.js';
import { canonicalPath, getEnv, hunterkaiDirs, isPathInside } from '../src/paths.js';
import { SELECTABLE_TIERS, TIERS_HELP, parseTierList } from '../src/tiers.js';
import { tempDir } from './support/helpers.js';

describe('hunterkaiDirs', () => {
  it('uses XDG directories or home defaults on POSIX', () => {
    assert.deepEqual(hunterkaiDirs({ env: {}, platform: 'linux', home: '/home/u' }), {
      config: '/home/u/.config/hunterkai',
      state: '/home/u/.local/state/hunterkai',
    });
    assert.deepEqual(
      hunterkaiDirs({ env: { XDG_CONFIG_HOME: '/x/c', XDG_STATE_HOME: '/x/s' }, platform: 'darwin', home: '/Users/u' }),
      { config: '/x/c/hunterkai', state: '/x/s/hunterkai' },
    );
  });

  it('ignores relative XDG directories', () => {
    assert.equal(hunterkaiDirs({ env: { XDG_CONFIG_HOME: 'rel' }, platform: 'linux', home: '/h' }).config, '/h/.config/hunterkai');
  });

  it('uses LOCALAPPDATA on Windows, case-insensitively', () => {
    const dirs = hunterkaiDirs({ env: { localappdata: 'C:\\Users\\u\\AppData\\Local' }, platform: 'win32', home: 'C:\\Users\\u' });
    assert.deepEqual(dirs, {
      config: 'C:\\Users\\u\\AppData\\Local\\hunterkai\\config',
      state: 'C:\\Users\\u\\AppData\\Local\\hunterkai\\state',
    });
    assert.equal(getEnv({ Path: 'x' }, 'PATH', 'win32'), 'x');
    assert.equal(getEnv({ Path: 'x' }, 'PATH', 'linux'), undefined);
  });

  it('honours absolute overrides and rejects relative ones', () => {
    const dirs = hunterkaiDirs({ env: { HUNTERKAI_CONFIG_DIR: '/c', HUNTERKAI_STATE_DIR: '/s' }, platform: 'linux', home: '/h' });
    assert.deepEqual(dirs, { config: '/c', state: '/s' });
    assert.throws(() => hunterkaiDirs({ env: { HUNTERKAI_STATE_DIR: 'relative' }, platform: 'linux', home: '/h' }), UsageError);
  });
});

describe('isPathInside', () => {
  it('handles equality, children and look-alike prefixes', () => {
    assert.ok(isPathInside('/a/b', '/a/b', 'linux'));
    assert.ok(isPathInside('/a/b/c/d', '/a/b', 'linux'));
    assert.ok(!isPathInside('/a/bc', '/a/b', 'linux'));
    assert.ok(!isPathInside('/a', '/a/b', 'linux'));
    assert.ok(!isPathInside('/a/b/../c', '/a/b', 'linux'));
  });

  it('folds case on Windows and macOS, and separates drives', () => {
    assert.ok(isPathInside('C:\\Repo\\Sub', 'c:\\repo', 'win32'));
    assert.ok(!isPathInside('D:\\repo\\x', 'C:\\repo', 'win32'));
    assert.ok(isPathInside('/Users/U/Repo/x', '/users/u/repo', 'darwin'));
    assert.ok(!isPathInside('/Users/U/Repo/x', '/users/u/repo', 'linux'));
  });
});

describe('canonicalPath', () => {
  it('resolves an existing path and keeps a missing tail', () => {
    const dir = tempDir();
    mkdirSync(path.join(dir, 'a'));
    assert.equal(canonicalPath(path.join(dir, 'a', '..', 'a')), path.join(dir, 'a'));
    assert.equal(canonicalPath(path.join(dir, 'missing', 'x')), path.join(dir, 'missing', 'x'));
  });
});

describe('parseTierList', () => {
  it('explains every tier in the help text', () => {
    for (const tier of SELECTABLE_TIERS) assert.match(TIERS_HELP, new RegExp(`^  ${tier} +\\S`, 'm'));
    assert.doesNotMatch(TIERS_HELP, /confirmed/i);
    // No finding has this tier yet, so a gate that names it alone never fails.
    assert.match(TIERS_HELP.replace(/\s+/g, ' '), /validated-policy not given in this version: a route that breaks a policy you accepted is plausible, so name that tier/);
  });

  it('parses names, all and none, in rank order without duplicates', () => {
    assert.deepEqual(parseTierList('candidate, misuse-present,candidate', '--show'), ['misuse-present', 'candidate']);
    assert.deepEqual(parseTierList('none', '--fail-on'), []);
    assert.deepEqual(parseTierList('all', '--show'), [...SELECTABLE_TIERS]);
    assert.ok(!SELECTABLE_TIERS.includes('confirmed'));
  });

  it('refuses confirmed, unknown names and empty lists', () => {
    assert.throws(() => parseTierList('confirmed', '--show'), /Confirmed tier does not exist/);
    assert.throws(() => parseTierList('validated,bogus', '--show'), /unknown tier "bogus"/);
    assert.throws(() => parseTierList(' , ', '--show'), /at least one tier/);
    for (const severity of ['high', 'Critical', 'candidate,low']) {
      assert.throws(
        () => parseTierList(severity, '--fail-on'),
        /not severities such as "(high|critical|low)".*: --fail-on candidate,misuse-present$/,
      );
    }
    assert.throws(() => parseTierList('x'.repeat(500), '--show'), (error: Error) => error.message.length < 400);
  });
});
