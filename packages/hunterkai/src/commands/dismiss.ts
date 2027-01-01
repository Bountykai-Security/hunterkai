/**
 * `hunterkai dismiss`: record, list and remove a person's dismissals of findings.
 *
 * The engine writes the record (`.hunterkai/dismissals/<occurrence id>.json` in the repository,
 * plus an entry in the disposition log of the state directory); this command only asks and
 * passes the answer on. A dismissal is a person's decision, so it needs a person's
 * confirmation. The exact rule ([`confirmationPlan`]):
 *
 * 1. When the environment shows that an agent host runs the command ([`AGENT_HOST_MARKERS`]:
 *    Claude Code sets `CLAUDECODE` in the shell it runs commands in, Codex sets `CODEX_SANDBOX`
 *    or `CODEX_SANDBOX_NETWORK_DISABLED` in its sandbox, Cursor sets `CURSOR_AGENT`), the command
 *    refuses, on a terminal or not and with `--yes` or not: the decision is not the person's own
 *    command. `trust` and the settings that say where code is sent or which engine runs follow
 *    this rule too: trusting a repository switches on the dismissals it carries.
 * 2. When standard input and standard error are both terminals, the command shows the finding and
 *    asks; only `y` or `yes` dismisses. `--yes` does not skip the question on a terminal.
 * 3. Without a terminal, the command refuses, unless `--yes` is given **and** the `CI`
 *    environment variable is set (to anything but empty, `0` or `false`): a person's own CI job
 *    that passes `--yes` on purpose. The record then says `ci-yes` instead of `terminal`.
 * 4. The MCP server has no tool for it, and the chat's model has none either.
 *
 * Rule 1 catches an agent host's own shell; it is not a boundary against a program that edits
 * its environment. What makes a dismissal accountable is that the engine records who, when and
 * how it was confirmed, in the file the team reviews and commits and in the disposition log.
 *
 * Removing a dismissal only reopens a finding, so `--remove` needs no confirmation. `--list`
 * changes nothing and shows lapsed dismissals (the finding is no longer what was reviewed, so it is open
 * again) on their own lines. It says first when a stage of the scan it compares with failed, since a
 * finding can then be missing from it.
 *
 * @module
 */

import { userInfo } from 'node:os';

import type { Confirmation, DismissalEntry, FindingBrief } from '../engine/review-schema.js';
import { FINDING_REF_PATTERN, SCAN_ID_PATTERN } from '../engine/schema.js';
import { EXIT, UsageError, type ExitCode } from '../errors.js';
import { show, type CliIo } from '../io.js';
import type { Env } from '../paths.js';
import { TrustStore } from '../trust.js';
import { TIER_LABELS } from '../types.js';
import { incompleteComparison, loadUserConfig, resolveDirectory, startEngine, withoutScan, type CommandContext } from './context.js';
import { isYes, readAnswerLine } from './history.js';
import { trustLine } from './host.js';

/** Options of `dismiss`. */
export interface DismissOptions {
  reason?: string;
  scan?: string;
  path?: string;
  by?: string;
  yes?: boolean;
  list?: boolean;
  remove?: string;
}

/** Longest reason the engine accepts, in characters. */
export const MAX_REASON_CHARS = 4096;

/** How a person's confirmation of a review record is obtained. */
export type ConfirmationPlan =
  | { kind: 'ask' }
  | { kind: 'ci-yes' }
  | { kind: 'refuse'; reason: string };

/**
 * Environment variables an agent host sets in the shell it runs commands in: `CLAUDECODE`
 * (Claude Code), `CODEX_SANDBOX` and `CODEX_SANDBOX_NETWORK_DISABLED` (Codex, in its sandbox),
 * `CURSOR_AGENT` (Cursor).
 */
export const AGENT_HOST_MARKERS = ['CLAUDECODE', 'CODEX_SANDBOX', 'CODEX_SANDBOX_NETWORK_DISABLED', 'CURSOR_AGENT'] as const;

/** The first agent-host marker the environment sets (to anything but empty), if any. */
export function agentHostMarker(env: Env): string | undefined {
  return AGENT_HOST_MARKERS.find((name) => (env[name]?.trim() ?? '') !== '');
}

/**
 * Refuse `what` (a dismissal, a baseline, trusting a repository) in a process an agent host runs
 * (rule 1). `runs` names what the host runs: the app, or one command.
 */
export function refuseUnderAgentHost(env: Env, what: string, runs: 'this app' | 'this command' = 'this app'): void {
  const marker = agentHostMarker(env);
  if (marker !== undefined) {
    throw new UsageError(
      `${what} is a person's decision, and ${marker} is set: an agent host runs ${runs}. Run HunterKai ` +
        'yourself in your own terminal. Nothing was changed.',
    );
  }
}

/** True when `CI` marks a CI run: set, and not empty, `0` or `false`. */
export function isCiRun(env: Env): boolean {
  const value = env.CI?.trim().toLowerCase();
  return value !== undefined && value !== '' && value !== '0' && value !== 'false';
}

/** True when both standard input and standard error are terminals: a person can answer. */
export function hasTerminal(io: CliIo): boolean {
  return io.stdin.isTTY === true && io.stderr.isTTY === true;
}

/**
 * The exact rule for a dismissal or a baseline: refuse a command an agent host runs; ask on a
 * terminal; without one, refuse unless `--yes` is given on a CI run.
 */
export function confirmationPlan(io: CliIo, yes: boolean, what: string): ConfirmationPlan {
  const marker = agentHostMarker(io.env);
  if (marker !== undefined) {
    return {
      kind: 'refuse',
      reason:
        `${what} is a person's decision, and ${marker} is set: an agent host runs this command. Run it ` +
        'yourself in your own terminal. Nothing was changed.',
    };
  }
  if (hasTerminal(io)) return { kind: 'ask' };
  if (yes && isCiRun(io.env)) return { kind: 'ci-yes' };
  if (yes) {
    return {
      kind: 'refuse',
      reason:
        '--yes is accepted only on a CI run (the CI environment variable set) without a terminal; ' +
        `run the command in a terminal to confirm ${what} yourself. Nothing was changed.`,
    };
  }
  return {
    kind: 'refuse',
    reason:
      `${what} is a person's decision and needs a confirmation: run the command in a terminal, or ` +
      'pass --yes in your own CI job (with the CI environment variable set). Nothing was changed.',
  };
}

/**
 * Get a person's confirmation following [`confirmationPlan`]: the confirmation to record, or
 * `undefined` when the person said no. A refusal is a usage error.
 */
export async function obtainConfirmation(
  ctx: CommandContext,
  yes: boolean,
  what: string,
  lines: readonly string[],
  question: string,
): Promise<Confirmation | undefined> {
  const plan = confirmationPlan(ctx.io, yes, what);
  if (plan.kind === 'refuse') throw new UsageError(plan.reason);
  if (plan.kind === 'ci-yes') {
    for (const line of lines) ctx.print.info(line);
    ctx.print.info('confirmed with --yes on a CI run');
    return 'ci-yes';
  }
  for (const line of lines) ctx.print.info(line);
  if (yes) ctx.print.info('(--yes does not skip the question on a terminal)');
  ctx.io.stderr.write(`${question} [y/N] `);
  const answer = await readAnswerLine(ctx.io.stdin);
  if (answer === undefined) {
    ctx.io.stderr.write('\n');
    throw new UsageError('no answer was read, so nothing was changed');
  }
  return isYes(answer) ? 'terminal' : undefined;
}

/** Who records the decision: `--by`, else the operating-system user name. */
export function authorName(by: string | undefined): string {
  if (by !== undefined) {
    const trimmed = by.trim();
    if (trimmed.length === 0 || trimmed.length > 256 || /[\p{Cc}\u202a-\u202e\u2066-\u2069]/u.test(trimmed)) {
      throw new UsageError('--by must be a name of 1 to 256 characters without control characters');
    }
    return trimmed;
  }
  try {
    const name = userInfo().username.trim();
    return name.length > 0 && name.length <= 256 ? name : 'unknown';
  } catch {
    return 'unknown';
  }
}

/** Check `--reason` before anything starts. */
export function checkReason(reason: string | undefined): string {
  const text = reason?.trim() ?? '';
  if (text.length === 0) {
    throw new UsageError('a dismissal needs a reason: --reason "<why this is not a vulnerability>"');
  }
  if ([...text].length > MAX_REASON_CHARS) throw new UsageError(`the reason is longer than ${MAX_REASON_CHARS} characters`);
  if (/[\p{Cc}\u202a-\u202e\u2066-\u2069]/u.test(text)) {
    throw new UsageError('the reason may not hold control characters or line breaks');
  }
  return text;
}

/** One line about a finding: id, tier, title and place, every repository string escaped. */
export function findingLine(f: FindingBrief): string {
  const place = f.line > 0 ? `${show(f.path)}:${f.line}` : show(f.path);
  const scope = f.scope === 'test' ? ' [test code]' : '';
  return `${show(f.id)}  ${TIER_LABELS[f.tier]}  ${show(f.title)}  at ${place}${scope}`;
}

const STATE_LABELS: Record<DismissalEntry['state'], string> = {
  active: 'active',
  lapsed: 'LAPSED',
  'no-finding': 'no finding',
  'not-checked': 'not checked',
  invalid: 'INVALID',
  capped: 'CAPPED',
};

/** What a state means, for the listing. */
const STATE_NOTES: Record<DismissalEntry['state'], string> = {
  active: 'the finding is dismissed while its evidence stays the same',
  lapsed: 'the evidence, the scope or the number of findings just like it changed since it was dismissed: the finding is open again',
  'no-finding': 'the latest scan does not report this finding',
  'not-checked': 'no scan of this repository to compare with yet',
  invalid: 'not a valid dismissal file: scans ignore it',
  capped: 'more dismissal files than HunterKai reads: none is honoured',
};

/** Lines of a dismissal listing. */
export function dismissalLines(entries: readonly DismissalEntry[]): string[] {
  const lines: string[] = [];
  for (const e of entries) {
    lines.push(`${STATE_LABELS[e.state]}  ${show(e.occurrence_id ?? e.path)}  (${STATE_NOTES[e.state]})`);
    if (e.finding) lines.push(`    ${findingLine(e.finding)}`);
    if (e.reason !== undefined) lines.push(`    reason: ${show(e.reason)}`);
    if (e.author !== undefined || e.time !== undefined) {
      lines.push(`    by ${show(e.author ?? 'unknown')} at ${show(e.time ?? 'unknown time')}`);
    }
  }
  return lines;
}

async function isTrusted(ctx: CommandContext, root: string): Promise<boolean> {
  const store = await TrustStore.load(ctx.dirs().config, ctx.io.platform);
  return store.isTrusted(root);
}

/** Run `dismiss`, `dismiss --list` or `dismiss --remove`. */
export async function dismissCommand(ctx: CommandContext, id: string | undefined, options: DismissOptions): Promise<ExitCode> {
  const modes = [id !== undefined, options.list === true, options.remove !== undefined].filter(Boolean).length;
  if (modes !== 1) throw new UsageError('give a finding id to dismiss, or --list, or --remove <id>');
  if (options.scan !== undefined && !SCAN_ID_PATTERN.test(options.scan)) {
    throw new UsageError(`${show(options.scan)} is not a scan id`);
  }
  const ref = id ?? options.remove;
  if (ref !== undefined && !FINDING_REF_PATTERN.test(ref)) {
    throw new UsageError(`${show(ref)} is not a finding id (HK-0001) or an occurrence id (hk1-…)`);
  }
  if (options.list || options.remove !== undefined) {
    if (options.reason !== undefined) throw new UsageError('--reason applies only when dismissing a finding');
    if (options.yes) throw new UsageError('--yes applies only when dismissing a finding');
  }
  const reason = id !== undefined ? checkReason(options.reason) : undefined;
  const author = authorName(options.by);
  const root = await resolveDirectory(options.path ?? '.', ctx);
  const config = await loadUserConfig(ctx);
  const trusted = await isTrusted(ctx, root);
  const scan = options.scan !== undefined ? { scan_id: options.scan } : {};
  // `args` follow the command, up to the place of its --path.
  const orHowToName = (args: string) => (error: unknown): never => {
    throw options.scan !== undefined ? error : withoutScan(error, root, `hunterkai dismiss ${args}`);
  };
  const { client, supervisor } = await startEngine(ctx, { config });
  try {
    if (options.list) {
      const first = await client.listDismissals({ root, ...scan, limit: 1000 });
      const entries = [...first.dismissals];
      while (entries.length < first.total) {
        const page = await client.listDismissals({ root, ...scan, offset: entries.length, limit: 1000 });
        if (page.dismissals.length === 0) break;
        entries.push(...page.dismissals);
      }
      if (first.total === 0) {
        ctx.print.line(`no dismissal is recorded in ${show(root)}`);
        return EXIT.ok;
      }
      for (const line of incompleteComparison(first)) ctx.print.line(line);
      const c = first.counts;
      ctx.print.line(
        `${first.total} dismissal${first.total === 1 ? '' : 's'} in ${show(root)}: ${c.active} active, ${c.lapsed} lapsed, ` +
          `${c.no_finding} with no finding, ${c.invalid + c.capped} invalid` +
          (first.scan_id !== undefined ? ` (compared with scan ${show(first.scan_id)})` : ' (no scan to compare with yet)'),
      );
      for (const line of dismissalLines(entries)) ctx.print.line(line);
      if (c.lapsed > 0) {
        ctx.print.line(
          `${c.lapsed} lapsed: the findings are open again; review them and dismiss again with hunterkai dismiss <id> --reason …`,
        );
      }
      if (!trusted) {
        ctx.print.line('this repository is not trusted, so scans ignore its dismissals until you run:');
        ctx.print.line(trustLine(root, ctx.io.platform));
      }
      return EXIT.ok;
    }

    if (options.remove !== undefined) {
      const removed = await client.removeDismissal({ root, id: options.remove, author, ...scan }).catch(orHowToName(`--remove ${options.remove}`));
      if (removed.removed) {
        ctx.print.line(`removed ${show(removed.path)}: the finding is open again in the next scan`);
        if (removed.journal && !removed.journal.recorded) {
          ctx.print.info(`warning: the removal was not added to the disposition log: ${show(removed.journal.reason ?? 'unknown reason')}`);
        }
      } else {
        ctx.print.line(`no dismissal of ${show(removed.occurrence_id)} is recorded; nothing was changed`);
      }
      return EXIT.ok;
    }

    const ref = id as string;
    const explained = await client
      .explain(options.scan !== undefined ? { id: ref, scan_id: options.scan } : { id: ref, root })
      .catch(orHowToName(`${ref} --reason "<why>"`));
    const f = explained.finding;
    const brief: FindingBrief = {
      id: f.id,
      title: f.title,
      tier: f.tier,
      class: f.class,
      path: f.location.path,
      line: f.location.span.start_line,
      cone_signature: f.cone_signature,
      disposition: f.disposition,
      ...(f.scope !== undefined ? { scope: f.scope } : {}),
    };
    const lines = [
      `Dismiss this finding of scan ${show(explained.scan_id)}?`,
      `  ${findingLine(brief)}`,
      `  reason: ${show(reason as string)}`,
      `  by: ${show(author)}`,
      `HunterKai writes .hunterkai/dismissals/${show(f.occurrence_id)}.json in ${show(root)}. Trusted scans honour it ` +
        'while the finding\'s evidence (its cone signature) stays the same; any change reopens it.',
    ];
    if (!trusted) {
      lines.push('This repository is not trusted, so scans ignore the dismissal until you run:', trustLine(root, ctx.io.platform));
    }
    const confirmation = await obtainConfirmation(ctx, options.yes === true, 'a dismissal', lines, 'Dismiss?');
    if (confirmation === undefined) {
      ctx.print.line('not dismissed; nothing was changed');
      return EXIT.ok;
    }
    const result = await client.dismiss({
      root,
      id: f.occurrence_id,
      scan_id: explained.scan_id,
      reason: reason as string,
      author,
      confirmation,
    });
    ctx.print.line(
      `dismissed ${show(result.finding.id)} (${show(result.occurrence_id)}): ${result.replaced ? 'replaced' : 'wrote'} ${show(result.path)}`,
    );
    if (!result.journal.recorded) {
      ctx.print.info(`warning: the dismissal was not added to the disposition log: ${show(result.journal.reason ?? 'unknown reason')}`);
    }
    ctx.print.info('commit the file to share the dismissal; it lapses when the finding\'s evidence changes');
    return EXIT.ok;
  } finally {
    await supervisor.shutdown();
  }
}
