/**
 * `hunterkai policy status|init|accept [path]`: check, draft and accept a repository's route
 * policy, which says which routes need authentication or a role and which objects need an
 * ownership check (docs/engine-design.md, section 11).
 *
 * - `status` shows the policy as a scan would find it: where it is, its rules, and whether it is
 *   in force.
 * - `init` scans the repository and writes the draft policy the engine builds from its route
 *   inventory. Every rule in it is a suggestion; it says `draft: true` and counts for nothing until
 *   a person reviews it, deletes that line and accepts it.
 * - `accept` is a person's step at a terminal: it shows the policy as the engine reads it and,
 *   on yes, writes the acceptance record beside it (who, when, and the hash of the policy's
 *   bytes). It refuses to run under an agent host's marker and without a terminal (in CI, in a
 *   pipe), and the MCP server has no tool for it. A policy that changes after it was accepted
 *   counts for nothing until it is accepted again.
 *
 * The engine alone reads and judges a policy; this command only writes the draft the engine
 * rendered and the acceptance record a person confirmed. The interactive app's `/policy` uses the
 * same pieces (`preparePolicy`, `writeDraft`, `writeAcceptance`).
 *
 * @module
 */

import { lstat } from 'node:fs/promises';
import { userInfo } from 'node:os';
import path from 'node:path';

import type { EngineClient } from '../engine/client.js';
import { EXIT, HunterkaiError, UsageError, errorCode, type ExitCode } from '../errors.js';
import { sanitizeMultiline } from '../escape.js';
import { writeFileAtomic, writeJsonAtomic } from '../file-system.js';
import { show } from '../io.js';
import { canonicalPath, isPathInside, type Env } from '../paths.js';
import { IN_TREE_POLICY, acceptancePath, exists, locatePolicy, type PolicyLocation } from '../policy.js';
import { interactiveBlocker } from '../tui/terminal.js';
import type { PolicyAcceptance, PolicyCheckResult, PolicyDraftResult } from '../types.js';
import { agentHostMarker } from './dismiss.js';
import { isYes, readAnswerLine } from './history.js';
import { prepareScanTarget, requireCompleteScan, startEngine, type CommandContext, type ScanTarget } from './context.js';

/** Options of the `policy` commands. */
export interface PolicyOptions {
  /** Work on the policy kept in the user's configuration, outside the repository. */
  outside?: boolean;
  /** `init`: replace an existing policy with a new draft. */
  force?: boolean;
  /** `accept`: the name the acceptance record gives (default: the operating system's user name). */
  by?: string;
}

/** Longest name an acceptance record takes (the engine reads at most this). */
export const MAX_ACCEPTED_BY = 128;

/** Pattern of a policy hash as the engine writes it. */
export const POLICY_HASH = /^blake3-[0-9a-f]{64}$/;

/** A repository, its trust, and where its route policy is. */
export interface PreparedPolicy {
  target: ScanTarget;
  location: PolicyLocation;
}

/** Resolve the repository, its trust and where its policy is. */
export async function preparePolicy(
  ctx: CommandContext,
  pathArg: string | undefined,
  outside: boolean,
): Promise<PreparedPolicy> {
  const target = await prepareScanTarget(ctx, pathArg ?? '.', false);
  const configDir = ctx.dirs().config;
  if (isPathInside(canonicalPath(configDir), target.root, ctx.io.platform)) {
    throw new UsageError(
      'the HunterKai configuration directory lies inside this repository, so a policy kept there would be ' +
        'part of the repository; set HUNTERKAI_CONFIG_DIR to a directory outside it',
    );
  }
  const location = await locatePolicy(configDir, target.root, ctx.io.platform, target.trusted, outside);
  return { target, location };
}

/** How a message names the policy file: its in-tree path, or its path in the configuration. */
export function policyFileLabel(p: PreparedPolicy): string {
  return p.location.outside ? show(p.location.file) : show(IN_TREE_POLICY.split(path.sep).join('/'));
}

/** How a message names the acceptance record of a policy file. */
export function acceptanceLabel(p: PreparedPolicy): string {
  const recordFile = acceptancePath(p.location.file);
  return show(p.location.outside ? recordFile : path.join('.hunterkai', path.basename(recordFile)).split(path.sep).join('/'));
}

/** Refuse to write through a `.hunterkai` that is a symbolic link or a file. */
export async function checkInTreeDir(root: string): Promise<void> {
  const dir = path.join(root, '.hunterkai');
  try {
    const info = await lstat(dir);
    if (!info.isDirectory()) {
      throw new UsageError(`${show(dir)} is not a directory (symbolic links are not followed); nothing was written`);
    }
  } catch (error) {
    if (errorCode(error) === 'ENOENT') return;
    throw error;
  }
}

/** The policy as a scan of the repository would find it, described for a person to review. */
export async function checkPolicy(client: EngineClient, p: PreparedPolicy): Promise<PolicyCheckResult> {
  return client.policyCheck({
    root: p.target.root,
    trusted: p.target.trusted,
    ...(p.location.outside ? { policy_file: p.location.file } : {}),
    max_chars: 64_000,
  });
}

/** Notes on a policy that exists but is not the one scans read. */
export async function shadowNoteLines(p: PreparedPolicy): Promise<string[]> {
  const inTree = path.join(p.target.root, IN_TREE_POLICY);
  if (!p.location.outside || !(await exists(inTree))) return [];
  return [
    p.target.trusted
      ? 'note: the repository also holds .hunterkai/policy.yaml; scans do not read it while a policy is kept outside the repository'
      : 'note: the repository holds .hunterkai/policy.yaml, which scans read only when you trust the repository ' +
        '(hunterkai trust); the policy kept outside the repository is read instead',
  ];
}

/**
 * Write a draft the engine built (`policy_draft`) where the policy lives. Refuses a draft that is
 * not marked as one, a `.hunterkai` that is not a plain directory, and, unless `replace`, an
 * existing policy. A team shares the in-tree policy; the one in the user's configuration stays
 * private.
 */
export async function writeDraft(p: PreparedPolicy, draft: PolicyDraftResult, replace: boolean): Promise<void> {
  if (!p.location.outside) await checkInTreeDir(p.target.root);
  if (!replace && (await exists(p.location.file))) {
    throw new UsageError(`a route policy already exists at ${policyFileLabel(p)}; nothing was written`);
  }
  if (!/^draft: true$/m.test(draft.content)) {
    throw new HunterkaiError('the engine returned a draft policy that is not marked as a draft; nothing was written');
  }
  await writeFileAtomic(p.location.file, draft.content, p.location.outside ? {} : { mode: 0o644, dirMode: 0o755 });
}

/**
 * Refuse a policy acceptance in a process an agent host runs: accepting a policy is a person's
 * decision, as a dismissal is (`dismiss.ts`). `runs` names what the host runs ("this command",
 * "this app").
 */
export function refuseAcceptanceUnderAgentHost(env: Env, runs: string): void {
  const marker = agentHostMarker(env);
  if (marker !== undefined) {
    throw new UsageError(
      `accepting a route policy is a person's decision, and ${marker} is set: an agent host runs ${runs}. Run ` +
        'HunterKai yourself in your own terminal to accept it. Nothing was written.',
    );
  }
}

/** The name an acceptance record gives: `by`, else the operating system's user name. */
export function acceptanceName(by: string | undefined): string {
  let name = by;
  if (name === undefined) {
    try {
      name = userInfo().username;
    } catch {
      name = undefined;
    }
  }
  const trimmed = (name ?? '').trim();
  if (trimmed === '') throw new UsageError('give your name with --by <name>: it goes into the acceptance record');
  if ([...trimmed].length > MAX_ACCEPTED_BY) throw new UsageError(`--by is at most ${MAX_ACCEPTED_BY} characters`);
  if (/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/.test(trimmed)) {
    throw new UsageError('--by holds a control or invisible character');
  }
  return trimmed;
}

/**
 * Write the acceptance record of the policy whose hash a person reviewed and confirmed, then let
 * the engine judge it: returns the policy's state after the write (`accepted` unless the policy
 * changed while it was being reviewed).
 */
export async function writeAcceptance(
  client: EngineClient,
  p: PreparedPolicy,
  hash: string,
  by: string,
  now: Date,
): Promise<PolicyCheckResult> {
  if (!POLICY_HASH.test(hash)) throw new HunterkaiError('the engine did not return the policy\'s hash; nothing was written');
  if (!p.location.outside) await checkInTreeDir(p.target.root);
  const record: PolicyAcceptance = { version: 1, policy_hash: hash, accepted_by: by, accepted_at: now.toISOString() };
  await writeJsonAtomic(acceptancePath(p.location.file), record, p.location.outside ? {} : { mode: 0o644, dirMode: 0o755 });
  return checkPolicy(client, p);
}

/** `policy status [path]`. */
export async function policyStatusCommand(
  ctx: CommandContext,
  pathArg: string | undefined,
  options: PolicyOptions,
): Promise<ExitCode> {
  const p = await preparePolicy(ctx, pathArg, options.outside === true);
  const session = await startEngine(ctx, { config: p.target.config, scanRoot: p.target.root });
  try {
    const result = await checkPolicy(session.client, p);
    ctx.print.out(`${sanitizeMultiline(result.text).trimEnd()}\n`);
    ctx.print.line(`policy file: ${policyFileLabel(p)}`);
    for (const note of await shadowNoteLines(p)) ctx.print.info(note);
    if (result.policy.state === 'none') {
      ctx.print.line('Draft one with: hunterkai policy init' + (p.location.outside ? ' --outside' : ''));
    }
    return EXIT.ok;
  } finally {
    await session.supervisor.shutdown();
  }
}

/**
 * `policy init [path]`: write a draft policy built from the repository's route inventory. A scan in
 * which a stage failed gives none: a route it missed would be missing from the draft without a word.
 */
export async function policyInitCommand(
  ctx: CommandContext,
  pathArg: string | undefined,
  options: PolicyOptions,
): Promise<ExitCode> {
  const p = await preparePolicy(ctx, pathArg, options.outside === true);
  if (!p.location.outside) await checkInTreeDir(p.target.root);
  if ((await exists(p.location.file)) && options.force !== true) {
    throw new UsageError(
      `a route policy already exists at ${policyFileLabel(p)}; review it and run hunterkai policy accept, or pass --force ` +
        'to replace it with a new draft',
    );
  }
  const session = await startEngine(ctx, { config: p.target.config, scanRoot: p.target.root });
  try {
    const scan = await session.client.scan({
      root: p.target.root,
      config: {
        mode: 'offline',
        trusted: p.target.trusted,
        ...(p.target.policyFile !== undefined ? { policy_file: p.target.policyFile } : {}),
      },
    });
    requireCompleteScan(scan.scan_id, scan.summary, 'no draft route policy was written');
    const draft = await session.client.policyDraft({ scan_id: scan.scan_id });
    await writeDraft(p, draft, options.force === true);
    ctx.print.line(
      `wrote a draft route policy to ${policyFileLabel(p)}: ${draft.rules} suggested rule${draft.rules === 1 ? '' : 's'} ` +
        `for ${draft.routes} route${draft.routes === 1 ? '' : 's'} (scan ${show(scan.scan_id)})`,
    );
    if (draft.rules_omitted > 0 || draft.routes_unwritable > 0) {
      ctx.print.line(
        `${draft.rules_omitted} rule(s) did not fit and ${draft.routes_unwritable} route(s) could not be written as ` +
          'patterns; the draft says so in its comments',
      );
    }
    ctx.print.line(
      'It counts for nothing until you review every rule, delete the `draft: true` line and run hunterkai policy accept' +
        (p.location.outside ? ' --outside.' : '.'),
    );
    if (p.location.outside && !options.outside) {
      ctx.print.info(
        'note: the repository is not trusted, so the policy is kept in your configuration, outside the repository, ' +
          'where every scan of it reads it',
      );
    }
    for (const note of await shadowNoteLines(p)) ctx.print.info(note);
    return EXIT.ok;
  } finally {
    await session.supervisor.shutdown();
  }
}

/** `policy accept [path]`: a person's step at a terminal. */
export async function policyAcceptCommand(
  ctx: CommandContext,
  pathArg: string | undefined,
  options: PolicyOptions,
): Promise<ExitCode> {
  refuseAcceptanceUnderAgentHost(ctx.io.env, 'this command');
  const blocker = interactiveBlocker(ctx.io);
  if (blocker !== undefined) {
    throw new UsageError(
      `accepting a route policy is a person's step at a terminal, and here ${blocker}; run hunterkai policy accept ` +
        'yourself in a terminal (it is never done over MCP or in a non-interactive run). Nothing was written.',
    );
  }
  const by = acceptanceName(options.by);
  const p = await preparePolicy(ctx, pathArg, options.outside === true);
  if (!p.location.outside) await checkInTreeDir(p.target.root);
  const session = await startEngine(ctx, { config: p.target.config, scanRoot: p.target.root });
  try {
    const result = await checkPolicy(session.client, p);
    const state = result.policy.state;
    if (state === 'none') {
      throw new UsageError(`there is no route policy at ${policyFileLabel(p)}; draft one with hunterkai policy init`);
    }
    ctx.print.out(`${sanitizeMultiline(result.text).trimEnd()}\n`);
    switch (state) {
      case 'ignored-untrusted':
        throw new UsageError(
          'scans of this repository do not read its in-tree policy, because the repository is not trusted: run ' +
            'hunterkai trust first, or keep the policy outside the repository (hunterkai policy init --outside)',
        );
      case 'invalid':
        throw new UsageError('the policy is not valid, so it cannot be accepted; fix it and run hunterkai policy accept again');
      case 'draft':
        throw new UsageError(
          'the policy is still a draft: review every rule, delete the `draft: true` line, then run hunterkai policy ' +
            'accept again',
        );
      case 'accepted':
        ctx.print.line(
          `already accepted${result.policy.accepted_by ? ` by ${show(result.policy.accepted_by)}` : ''}` +
            `${result.policy.accepted_at ? ` at ${show(result.policy.accepted_at)}` : ''}, and unchanged; nothing to do`,
        );
        return EXIT.ok;
      case 'unaccepted':
      case 'changed':
        break;
    }
    const hash = result.policy.hash;
    if (hash === undefined || !POLICY_HASH.test(hash)) {
      throw new HunterkaiError('the engine did not return the policy\'s hash; nothing was written');
    }
    if (state === 'changed') ctx.print.info('The policy changed after it was last accepted.');
    ctx.io.stderr.write(
      `Accept this route policy as ${show(by)}? From the next scan on, its violations become findings, held at ` +
        'Plausible (route checks are read from the code\'s shape and can be wrong). [y/N] ',
    );
    const answer = await readAnswerLine(ctx.io.stdin);
    if (answer === undefined) {
      ctx.io.stderr.write('\n');
      throw new UsageError('no answer was read from standard input; nothing was written');
    }
    if (!isYes(answer)) {
      ctx.print.line('not accepted; nothing was written');
      return EXIT.ok;
    }
    // The engine judges the record: the policy may have changed while it was being reviewed.
    const after = await writeAcceptance(session.client, p, hash, by, ctx.io.now());
    if (after.policy.state !== 'accepted') {
      ctx.print.error(
        'the policy changed while it was being reviewed, so the record written does not accept it; review it again ' +
          'and run hunterkai policy accept again',
      );
      return EXIT.failure;
    }
    ctx.print.line(`accepted: ${policyFileLabel(p)} (${hash.slice(0, 19)}…); the record is ${acceptanceLabel(p)}`);
    if (!p.location.outside) {
      ctx.print.line('Commit both files so that trusted scans of the repository (CI included) read the policy.');
    }
    return EXIT.ok;
  } finally {
    await session.supervisor.shutdown();
  }
}
