/**
 * Finding and checking the engine binary.
 *
 * The engine is located only from:
 *
 * 1. `engine.path` in the user's configuration file (outside every scanned tree), for development,
 *    with the SHA-256 pinned next to it; or
 * 2. the platform package `@hunterkai/engine-<platform>-<arch>` installed next to this package: in
 *    this package's own `node_modules`, or beside it in the same `node_modules` directory.
 *
 * Never from the current directory, the scanned repository or `PATH`. Before it is started, its
 * SHA-256 must equal the expected hash, and in untrusted mode it must not lie inside the audited
 * tree. The expected hash of a packaged engine stands in the same package, so the check finds a
 * damaged file; it does not prove who built the engine.
 *
 * @module
 */

import { lstat, realpath } from 'node:fs/promises';
import path from 'node:path';

import { z } from 'zod';

import type { UserConfig } from '../config.js';
import { errorCode, errorMessage } from '../errors.js';
import { readJsonFileBounded } from '../file-system.js';
import { isPathInside } from '../paths.js';
import { EngineIntegrityError, EngineNotFoundError } from './errors.js';
import { sameDigest, sha256File } from './hash.js';

/** Where an engine was found, before it is checked. */
export interface EngineLocation {
  /** Absolute path of the engine file. */
  path: string;
  /** Expected SHA-256 (64 lowercase hex characters): the package of the engine states it, or setting `engine.path` pinned it. */
  sha256: string;
  /** `config` for `engine.path`, `package` for a platform package. */
  source: 'config' | 'package';
  /** The platform package's name, for `package`. */
  packageName?: string;
  /** The platform package's directory, for `package`. */
  packageDir?: string;
}

/** An engine whose hash matched. */
export interface VerifiedEngine extends EngineLocation {
  /** Canonical path of the file that was hashed and will be started. */
  realPath: string;
}

/** How to start a verified engine: `command` with `args` (always ending in `serve`). */
export interface LaunchSpec {
  command: string;
  args: string[];
  engine: VerifiedEngine;
}

/** Options for [`locateEngine`]. */
export interface LocateOptions {
  /** This package's root directory (see `package-info.ts`). */
  packageRoot: string;
  /** This package's version; the platform package must have the same one. */
  packageVersion: string;
  config: UserConfig;
  platform: NodeJS.Platform;
  arch: string;
  /** The version of Node.js that runs HunterKai (default: the one of this process). */
  nodeVersion?: string;
}

/** The oldest major version of Node.js that HunterKai runs on (`engines` of its packages). */
export const OLDEST_NODE = 22;

/**
 * The platforms with a published engine, as Node.js names them, with their names for messages. A
 * release builds an engine for exactly these (`PLATFORMS` in scripts/release-packages.mjs).
 */
export const SUPPORTED_PLATFORMS: ReadonlyMap<string, string> = new Map([
  ['linux-x64', 'Linux x64'],
  ['linux-arm64', 'Linux arm64'],
  ['darwin-arm64', 'macOS arm64'],
  ['darwin-x64', 'macOS x64'],
  ['win32-x64', 'Windows x64'],
]);

const OWN_BUILD = 'build the engine from source and set it with `hunterkai config set engine.path <absolute path>`';

/** Where the published engines run and what to do elsewhere, for the messages about one that does not. */
export const PLATFORM_ADVICE =
  `The supported platforms are ${[...SUPPORTED_PLATFORMS.values()].join(', ')}; Linux needs glibc 2.35 or newer. ` +
  `Elsewhere you can try to ${OWN_BUILD}`;

const MAX_MANIFEST_BYTES = 64 * 1024;

const PlatformManifestSchema = z.object({
  name: z.string(),
  version: z.string(),
  hunterkai: z.object({
    engine: z.string().min(1).max(256),
    sha256: z.string().regex(/^[0-9a-f]{64}$/),
  }),
});

/** Extensions of scripts, which are never accepted as a packaged engine. */
const SCRIPT_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.cmd', '.bat', '.ps1', '.sh', '.vbs']);

/** JavaScript files a development `engine.path` may name; they run with this same Node.js. */
const DEV_SCRIPT_EXTENSIONS = new Set(['.js', '.mjs', '.cjs']);

/** The platform package for a platform and architecture, e.g. `@hunterkai/engine-linux-x64`. */
export function platformPackageName(platform: NodeJS.Platform, arch: string): string {
  return `@hunterkai/engine-${platform}-${arch}`;
}

/**
 * The directories where the platform package may be installed, relative to this package only:
 * `<root>/node_modules/<name>` and, when this package itself sits in a `node_modules` directory,
 * the sibling `<that node_modules>/<name>`.
 */
export function platformPackageDirs(packageRoot: string, packageName: string): string[] {
  const segments = packageName.split('/');
  const dirs = [path.join(packageRoot, 'node_modules', ...segments)];
  const parent = path.dirname(packageRoot);
  if (path.basename(parent) === 'node_modules') dirs.push(path.join(parent, ...segments));
  return dirs;
}

function packagedEnginePath(dir: string, relative: string, platform: NodeJS.Platform): string {
  if (relative.includes('\0') || relative.includes('\\')) {
    throw new EngineIntegrityError('the engine package names an invalid engine path');
  }
  const normal = path.posix.normalize(relative);
  if (
    path.posix.isAbsolute(normal) ||
    path.win32.isAbsolute(normal) ||
    normal === '..' ||
    normal.startsWith('../')
  ) {
    throw new EngineIntegrityError('the engine package names an engine outside the package');
  }
  const ext = path.posix.extname(normal).toLowerCase();
  if (SCRIPT_EXTENSIONS.has(ext) || (platform === 'win32' && ext !== '.exe')) {
    throw new EngineIntegrityError('the engine package does not name a native executable');
  }
  return path.join(dir, ...normal.split('/'));
}

async function readPlatformPackage(
  dir: string,
  expectedName: string,
  expectedVersion: string,
  platform: NodeJS.Platform,
): Promise<EngineLocation | undefined> {
  const manifestPath = path.join(dir, 'package.json');
  const raw = await readJsonFileBounded(manifestPath, MAX_MANIFEST_BYTES);
  if (raw === undefined) return undefined;
  const parsed = PlatformManifestSchema.safeParse(raw);
  if (!parsed.success) {
    throw new EngineIntegrityError(
      `${manifestPath} is not a valid HunterKai engine package (missing hunterkai.engine or hunterkai.sha256)`,
    );
  }
  const manifest = parsed.data;
  if (manifest.name !== expectedName) {
    throw new EngineIntegrityError(`${manifestPath} names package ${manifest.name}, not ${expectedName}`);
  }
  if (manifest.version !== expectedVersion) {
    throw new EngineIntegrityError(
      `engine package ${expectedName} is version ${manifest.version} but hunterkai is ${expectedVersion}; ` +
        'reinstall hunterkai so both match',
    );
  }
  return {
    path: packagedEnginePath(dir, manifest.hunterkai.engine, platform),
    sha256: manifest.hunterkai.sha256,
    source: 'package',
    packageName: expectedName,
    packageDir: dir,
  };
}

/** Why there is no engine, and what to do about it. */
function describeMissingEngine(platform: NodeJS.Platform, arch: string, nodeVersion: string): string {
  if (!SUPPORTED_PLATFORMS.has(`${platform}-${arch}`)) {
    return `HunterKai has no engine for ${platform}-${arch}. ${PLATFORM_ADVICE}`;
  }
  // The other reasons would send the user the wrong way: npm leaves the engine out again.
  if (Number.parseInt(nodeVersion, 10) < OLDEST_NODE) {
    return (
      `HunterKai needs Node.js ${OLDEST_NODE} or newer, and this is ${nodeVersion}. npm leaves the engine out on an older one, ` +
      'with a warning only. Update Node.js, then install hunterkai again'
    );
  }
  const withoutGlibc = platform === 'linux' ? ', and on systems without glibc, such as Alpine Linux' : '';
  return (
    `the HunterKai engine is not installed: its package ${platformPackageName(platform, arch)} is missing. npm leaves ` +
    `it out without an error when it cannot download it or runs with --omit=optional${withoutGlibc}. Install ` +
    `hunterkai again with --include=optional, or ${OWN_BUILD}`
  );
}

/** Find the engine. Throws [`EngineNotFoundError`] when there is none. */
export async function locateEngine(options: LocateOptions): Promise<EngineLocation> {
  const configured = options.config.engine;
  if (configured?.path !== undefined) {
    if (!path.isAbsolute(configured.path)) {
      throw new EngineIntegrityError('engine.path in the HunterKai configuration must be absolute');
    }
    if (configured.sha256 === undefined) {
      throw new EngineIntegrityError(
        'engine.path is set but its SHA-256 is not pinned; run `hunterkai config set engine.path <path>` again',
      );
    }
    return { path: path.normalize(configured.path), sha256: configured.sha256, source: 'config' };
  }
  const name = platformPackageName(options.platform, options.arch);
  for (const dir of platformPackageDirs(options.packageRoot, name)) {
    const found = await readPlatformPackage(dir, name, options.packageVersion, options.platform);
    if (found) return found;
  }
  throw new EngineNotFoundError(describeMissingEngine(options.platform, options.arch, options.nodeVersion ?? process.versions.node));
}

/** Options for [`verifyEngine`]. */
export interface VerifyOptions {
  platform: NodeJS.Platform;
  /** The canonical scan root, when a scan is about to run. */
  scanRoot?: string;
  /** Untrusted mode: refuse an engine inside `scanRoot`. */
  untrusted?: boolean;
}

/** Check a located engine: a regular file, in place, undamaged (it has the expected SHA-256). */
export async function verifyEngine(
  location: EngineLocation,
  options: VerifyOptions,
): Promise<VerifiedEngine> {
  let info;
  try {
    info = await lstat(location.path);
  } catch (error) {
    if (errorCode(error) === 'ENOENT') {
      const advice =
        location.source === 'package'
          ? '. A virus scanner may have removed it: allow it there, uninstall hunterkai and install it again'
          : '';
      throw new EngineNotFoundError(`the engine file ${location.path} does not exist${advice}`);
    }
    throw new EngineIntegrityError(`cannot inspect ${location.path}: ${errorMessage(error)}`);
  }
  if (location.source === 'package' && info.isSymbolicLink()) {
    throw new EngineIntegrityError(`${location.path} is a symbolic link; a packaged engine must be a file`);
  }
  let real: string;
  try {
    real = await realpath(location.path);
  } catch (error) {
    throw new EngineIntegrityError(`cannot resolve ${location.path}: ${errorMessage(error)}`);
  }
  const target = await lstat(real);
  if (!target.isFile()) {
    throw new EngineIntegrityError(`${location.path} is not a regular file`);
  }
  if (location.source === 'package' && location.packageDir !== undefined) {
    const packageReal = await realpath(location.packageDir);
    if (!isPathInside(real, packageReal, options.platform)) {
      throw new EngineIntegrityError(`${location.path} lies outside its package`);
    }
  }
  if (options.untrusted && options.scanRoot !== undefined && isPathInside(real, options.scanRoot, options.platform)) {
    throw new EngineIntegrityError(
      'refusing to start an engine that lies inside the audited tree; install hunterkai outside it',
    );
  }
  if (location.source === 'config') {
    const ext = path.extname(real).toLowerCase();
    if (SCRIPT_EXTENSIONS.has(ext) && !DEV_SCRIPT_EXTENSIONS.has(ext)) {
      throw new EngineIntegrityError('engine.path must name an executable or a JavaScript file');
    }
  }
  const actual = await sha256File(real);
  if (!sameDigest(actual, location.sha256)) {
    throw new EngineIntegrityError(
      `the engine at ${location.path} does not match its expected SHA-256 ` +
        `(expected ${location.sha256}, found ${actual}); refusing to start it`,
    );
  }
  return { ...location, realPath: real };
}

/** The command line that starts a verified engine in `serve` mode. */
export function launchSpec(engine: VerifiedEngine): LaunchSpec {
  const ext = path.extname(engine.realPath).toLowerCase();
  if (engine.source === 'config' && DEV_SCRIPT_EXTENSIONS.has(ext)) {
    // A development engine written in JavaScript runs with this same Node.js binary.
    return { command: process.execPath, args: [engine.realPath, 'serve'], engine };
  }
  return { command: engine.realPath, args: ['serve'], engine };
}

/** Locate, verify and prepare the engine in one step. */
export async function resolveEngine(
  options: LocateOptions & Omit<VerifyOptions, 'platform'>,
): Promise<LaunchSpec> {
  const location = await locateEngine(options);
  const verifyOptions: VerifyOptions = { platform: options.platform };
  if (options.scanRoot !== undefined) verifyOptions.scanRoot = options.scanRoot;
  if (options.untrusted !== undefined) verifyOptions.untrusted = options.untrusted;
  const verified = await verifyEngine(location, verifyOptions);
  return launchSpec(verified);
}
