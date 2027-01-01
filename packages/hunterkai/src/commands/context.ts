/**
 * What every command shares: the process view, injectable dependencies, this package, the user's
 * directories, and helpers to prepare a scan target and start the engine.
 *
 * @module
 */

import { stat } from 'node:fs/promises';
import path from 'node:path';

import type { FetchFn } from '../byok/provider.js';
import { registerKnownKeys } from '../byok/keys.js';
import { loadConfig, type UserConfig } from '../config.js';
import { DEFAULT_TIMEOUTS, EngineClient, type EngineTimeouts } from '../engine/client.js';
import { EngineRpcError } from '../engine/errors.js';
import { resolveEngine, type LaunchSpec } from '../engine/locate.js';
import type { BaselineList, DismissalList } from '../engine/review-schema.js';
import { EngineSupervisor } from '../engine/supervisor.js';
import { HunterkaiError, UsageError, errorCode, errorMessage } from '../errors.js';
import { Printer, show, type CliIo } from '../io.js';
import { packageInfo, type PackageInfo } from '../package-info.js';
import { canonicalPath, hunterkaiDirs, isPathInside, type HunterkaiDirs } from '../paths.js';
import { existingOutsidePolicy } from '../policy.js';
import { TrustStore } from '../trust.js';
import type { ProgressParams, ScanSummary } from '../types.js';
import type { RunHostCommand, RunInTerminal } from './host.js';

/** Dependencies tests replace. */
export interface CliDeps {
  /** `fetch` for BYOK providers. */
  fetch?: FetchFn;
  /** This package's root and version (tests point at a fake installed layout). */
  pkg?: PackageInfo;
  /** The user's home directory (for host configuration files). */
  home?: string;
  /** The address of a registry on this computer that takes npm's place when HunterKai asks for newer versions. */
  updateRegistry?: string;
  /** Engine time limits. */
  timeouts?: EngineTimeouts;
  /** How long the MCP `scan` tool waits before it answers "running". */
  mcpScanWaitMs?: number;
  /** Runs a host program for `mcp install`. */
  runHostCommand?: RunHostCommand;
  /** Gives the terminal to a coding agent (`handover --to`). */
  runInTerminal?: RunInTerminal;
}

/** The shared context of a command. */
export interface CommandContext {
  io: CliIo;
  deps: CliDeps;
  pkg: PackageInfo;
  print: Printer;
  /** Resolved lazily: an invalid `HUNTERKAI_CONFIG_DIR` is a usage error of the commands that need it. */
  dirs(): HunterkaiDirs;
  /** Called by `scan` and `audit` when nothing is wrong with what the person asked for, and the scan begins. */
  onScanStart?: () => void;
}

/** Build the context for one CLI invocation. */
export function commandContext(io: CliIo, deps: CliDeps): CommandContext {
  let dirs: HunterkaiDirs | undefined;
  return {
    io,
    deps,
    pkg: deps.pkg ?? packageInfo(),
    print: new Printer(io),
    dirs: () => (dirs ??= hunterkaiDirs({ env: io.env, platform: io.platform, ...(deps.home ? { home: deps.home } : {}) })),
  };
}

/** Load the user's configuration and register every HunterKai key it or the environment holds. */
export async function loadUserConfig(ctx: CommandContext): Promise<UserConfig> {
  const config = await loadConfig(ctx.dirs().config);
  registerKnownKeys(ctx.io.env, ctx.io.platform, config);
  return config;
}

/**
 * What failed in a scan, one sentence for each stage, for a person to read. Findings may be missing
 * from such a scan, so a command that ran it never ends like one that ran a clean scan.
 */
export function scanFailures(summary: Pick<ScanSummary, 'failures'>): string[] {
  return (summary.failures ?? []).map(show);
}

/**
 * What a list of accepted findings begins with when a stage of the scan it compares with failed: a
 * finding that is not in such a scan may still be in the code. Nothing for a complete scan.
 */
export function incompleteComparison(list: BaselineList | DismissalList): string[] {
  const failures = scanFailures(list);
  if (failures.length === 0) return [];
  const scan = show(list.scan_id ?? '');
  return [`scan ${scan} is not complete, so a finding can be missing from it and still be in the code. ${failures.join(' ')}`];
}

/** Refuse to take a record from a scan in which a stage failed; `outcome` says what was not done. */
export function requireCompleteScan(scanId: string, summary: ScanSummary, outcome: string): void {
  const failures = scanFailures(summary);
  if (failures.length > 0) {
    throw new HunterkaiError(`${outcome}, because scan ${show(scanId)} is not complete. ${failures.join(' ')}`);
  }
}

/** Resolve a directory argument to its canonical path, or throw a usage error. */
export async function resolveDirectory(arg: string, ctx: CommandContext): Promise<string> {
  const absolute = path.resolve(ctx.io.cwd, arg);
  let info;
  try {
    info = await stat(absolute);
  } catch (error) {
    if (errorCode(error) === 'ENOENT') throw new UsageError(`${show(arg)} does not exist`);
    throw new UsageError(`cannot read ${show(arg)}: ${errorMessage(error)}`);
  }
  if (!info.isDirectory()) throw new UsageError(`${show(arg)} is not a directory`);
  return canonicalPath(absolute);
}

/**
 * What went wrong when the engine was asked about the latest scan of `root`: when it has none, how to
 * name the folder that was scanned. `command` is the command line that the `--path` belongs to.
 */
export function withoutScan(error: unknown, root: string, command: string): unknown {
  if (!(error instanceof EngineRpcError) || error.kind !== 'unknown_scan') return error;
  return new UsageError(
    `HunterKai has no scan of this folder: ${show(root)}. If you scanned another one, name it: ${command} --path <folder>. ` +
      'Otherwise run hunterkai scan first',
    { cause: error },
  );
}

/** A scan target and how to treat it. */
export interface ScanTarget {
  root: string;
  trusted: boolean;
  /** When the person marked it trusted (milliseconds since 1970), for a trusted one whose record says so. */
  trustedSince?: number;
  /** Untrusted mode was asked for explicitly (`audit`, `--audit`). */
  audit: boolean;
  config: UserConfig;
  /**
   * The repository's route policy kept in the user's configuration, outside the tree, when there
   * is one (`hunterkai policy init --outside`): every scan reads it, untrusted ones included.
   */
  policyFile?: string;
}

/** True when HunterKai's own state lies inside `root`, as it does in a home directory: a scan of it is refused. */
export function holdsState(ctx: CommandContext, root: string): boolean {
  return isPathInside(canonicalPath(ctx.dirs().state), root, ctx.io.platform);
}

/**
 * Prepare a scan target: canonical root, trust, and the checks that keep HunterKai's own files
 * outside the scanned tree.
 */
export async function prepareScanTarget(ctx: CommandContext, pathArg: string, audit: boolean): Promise<ScanTarget> {
  const root = await resolveDirectory(pathArg, ctx);
  const dirs = ctx.dirs();
  const platform = ctx.io.platform;
  if (holdsState(ctx, root)) {
    throw new UsageError(
      'the HunterKai state directory lies inside the directory to scan, and state must live outside ' +
        'the scanned tree; set HUNTERKAI_STATE_DIR to a directory outside it',
    );
  }
  const configInside = isPathInside(canonicalPath(dirs.config), root, platform);
  if (configInside && audit) {
    throw new UsageError(
      'the HunterKai configuration directory lies inside the audited tree, so the tree could change ' +
        'it; set HUNTERKAI_CONFIG_DIR to a directory outside it',
    );
  }
  const config = await loadUserConfig(ctx);
  let trusted = false;
  let trustedSince: number | undefined;
  if (!audit && !configInside) {
    const store = await TrustStore.load(dirs.config, platform);
    trusted = store.isTrusted(root);
    trustedSince = store.trustedSince(root);
  }
  const policyFile = configInside ? undefined : await existingOutsidePolicy(dirs.config, root, platform);
  return { root, trusted, ...(trustedSince !== undefined ? { trustedSince } : {}), audit, config, ...(policyFile !== undefined ? { policyFile } : {}) };
}

/**
 * The route policy kept in the user's configuration for a canonical root, as a scan of it reads
 * it (`ScanTarget.policyFile`), for `verify`: a verify bundle records that its scan read one but
 * never the user's own path.
 */
export async function outsidePolicyFor(ctx: CommandContext, root: string): Promise<string | undefined> {
  const dirs = ctx.dirs();
  if (isPathInside(canonicalPath(dirs.config), root, ctx.io.platform)) return undefined;
  return existingOutsidePolicy(dirs.config, root, ctx.io.platform);
}

/** Options for [`startEngine`]. */
export interface StartEngineOptions {
  config: UserConfig;
  scanRoot?: string;
  untrusted?: boolean;
  onProgress?: (progress: ProgressParams) => void;
}

/** A running engine session. */
export interface EngineSession {
  launch: LaunchSpec;
  supervisor: EngineSupervisor;
  client: EngineClient;
}

/** Locate and verify the engine, and prepare a supervised session (the process starts lazily). */
export async function startEngine(ctx: CommandContext, options: StartEngineOptions): Promise<EngineSession> {
  const launch = await resolveEngine({
    packageRoot: ctx.pkg.root,
    packageVersion: ctx.pkg.version,
    config: options.config,
    platform: ctx.io.platform,
    arch: ctx.io.arch,
    ...(options.scanRoot !== undefined ? { scanRoot: options.scanRoot } : {}),
    ...(options.untrusted !== undefined ? { untrusted: options.untrusted } : {}),
  });
  const supervisor = new EngineSupervisor({
    launch,
    stateDir: ctx.dirs().state,
    clientVersion: ctx.pkg.version,
    env: ctx.io.env,
    platform: ctx.io.platform,
    ...(options.onProgress ? { onProgress: options.onProgress } : {}),
    onRestart: (line) => ctx.print.info(line),
  });
  const client = new EngineClient(supervisor, ctx.deps.timeouts ?? DEFAULT_TIMEOUTS);
  return { launch, supervisor, client };
}

/** Wrap an unexpected value as an error for the CLI's top-level handler. */
export function asHunterkaiError(error: unknown): HunterkaiError {
  return error instanceof HunterkaiError ? error : new HunterkaiError(`internal error: ${errorMessage(error)}`);
}
