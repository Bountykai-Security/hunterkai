/**
 * Packaging rules: no install scripts anywhere, permissive licences only, the bin entry and the
 * files the published package needs.
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { packageInfo } from '../src/package-info.js';

const root = packageInfo().root;
const manifest = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8')) as {
  name: string;
  license: string;
  type: string;
  bin: Record<string, string>;
  engines: Record<string, string>;
  files: string[];
  scripts: Record<string, string>;
  dependencies: Record<string, string>;
  devDependencies: Record<string, string>;
};

/** npm lifecycle scripts that run on install, pack or publish. */
const LIFECYCLE = [
  'preinstall',
  'install',
  'postinstall',
  'prepare',
  'preprepare',
  'postprepare',
  'prepack',
  'postpack',
  'prepublish',
  'prepublishOnly',
  'publish',
  'postpublish',
  'preuninstall',
  'uninstall',
  'postuninstall',
  'dependencies',
];

const PERMISSIVE = new Set(['MIT', 'ISC', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', '0BSD', 'BlueOak-1.0.0', 'AGPL-3.0-only']);

/** True for a permissive licence, or an SPDX "A OR B" choice that offers a permissive one. */
function isPermissive(license: string | undefined): boolean {
  if (license === undefined) return false;
  if (PERMISSIVE.has(license)) return true;
  const choice = /^\(([^()]+)\)$/.exec(license.trim());
  if (!choice?.[1] || /\bAND\b|\bWITH\b/.test(choice[1])) return false;
  return choice[1].split(/\s+OR\s+/).some((alternative) => PERMISSIVE.has(alternative.trim()));
}

describe('package', () => {
  it('declares its name, licence, command, Node.js version and files', () => {
    assert.equal(manifest.name, 'hunterkai');
    assert.equal(manifest.license, 'AGPL-3.0-only');
    assert.equal(manifest.type, 'module');
    assert.deepEqual(manifest.bin, { hunterkai: 'dist/cli.js' });
    assert.equal(manifest.engines.node, '>=22');
    for (const file of ['dist/', 'prices.json', 'README.md', 'LICENSE']) assert.ok(manifest.files.includes(file), file);
    assert.ok(readFileSync(path.join(root, 'src', 'cli.ts'), 'utf8').startsWith('#!/usr/bin/env node\n'));
  });

  it('has no install, pack or publish scripts', () => {
    for (const name of LIFECYCLE) assert.equal(manifest.scripts[name], undefined, name);
    const workspace = JSON.parse(readFileSync(path.join(root, '..', '..', 'package.json'), 'utf8')) as { scripts?: Record<string, string> };
    for (const name of LIFECYCLE) assert.equal(workspace.scripts?.[name], undefined, `workspace ${name}`);
  });

  it('keeps runtime dependencies minimal and pinned', () => {
    assert.deepEqual(Object.keys(manifest.dependencies).sort(), ['@modelcontextprotocol/sdk', 'commander', 'ink', 'react', 'zod']);
    for (const version of [...Object.values(manifest.dependencies), ...Object.values(manifest.devDependencies)]) {
      assert.match(version, /^\d+\.\d+\.\d+$/, 'exact versions');
    }
  });

  it('locks a dependency tree with no install scripts and permissive licences', () => {
    const lock = JSON.parse(readFileSync(path.join(root, '..', '..', 'package-lock.json'), 'utf8')) as {
      packages: Record<string, { license?: string; hasInstallScript?: boolean; link?: boolean }>;
    };
    for (const [name, entry] of Object.entries(lock.packages)) {
      if (name === '' || entry.link) continue;
      assert.notEqual(entry.hasInstallScript, true, `${name} has an install script`);
      assert.ok(isPermissive(entry.license), `${name} has licence ${entry.license ?? '(none)'}`);
    }
  });
});
