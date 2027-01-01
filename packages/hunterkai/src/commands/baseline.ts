/**
 * `hunterkai baseline`: accept a scan's current findings, so CI can fail on new findings only.
 *
 * `hunterkai baseline [path]` scans the repository (trusted only if you ran `hunterkai trust` on
 * it), shows how many findings it would accept, and asks; the engine then writes
 * `.hunterkai/baseline.json`: every open or already baselined finding by occurrence id, with its
 * rule id and cone signature, and no code, path or secret. `--scan <id>` accepts an earlier
 * scan's findings instead of scanning. The confirmation follows the same rule as a dismissal
 * (`dismiss.ts`): asked on a terminal, `--yes` only on a CI run without one. A scan in which a stage
 * failed is refused: its findings are not complete, so the baseline would drop accepted ones.
 *
 * A trusted scan then marks each accepted finding `baselined` while its evidence (cone signature)
 * is unchanged, and `--fail-on` counts only open findings. `hunterkai baseline --show` lists the
 * entries against the latest scan, lapsed entries (the finding is no longer what was accepted) on their own.
 * It says first when a stage of that scan failed, since an accepted finding can then be missing from it.
 *
 * @module
 */

import type { BaselineEntry } from '../engine/review-schema.js';
import { SCAN_ID_PATTERN } from '../engine/schema.js';
import { EXIT, UsageError, type ExitCode } from '../errors.js';
import { show } from '../io.js';
import { TrustStore } from '../trust.js';
import {
  incompleteComparison,
  prepareScanTarget,
  requireCompleteScan,
  resolveDirectory,
  loadUserConfig,
  startEngine,
  type CommandContext,
} from './context.js';
import { authorName, findingLine, obtainConfirmation } from './dismiss.js';
import { trustLine } from './host.js';

/** Options of `baseline`. */
export interface BaselineOptions {
  scan?: string;
  by?: string;
  yes?: boolean;
  show?: boolean;
}

const STATE_NOTES: Record<BaselineEntry['state'], string> = {
  active: 'accepted while its evidence stays the same',
  lapsed: 'LAPSED: the evidence, the scope or the number of findings just like it changed, the finding is open again',
  'no-finding': 'the latest scan does not report this finding',
  'not-checked': 'no scan to compare with yet',
  invalid: 'invalid',
  capped: 'capped',
};

/** Lines of a baseline listing. */
export function baselineLines(entries: readonly BaselineEntry[]): string[] {
  const lines: string[] = [];
  for (const e of entries) {
    lines.push(`${show(e.occurrence_id)}  ${show(e.rule_id)}  ${STATE_NOTES[e.state]}`);
    if (e.finding) lines.push(`    ${findingLine(e.finding)}`);
  }
  return lines;
}

/** Run `baseline` or `baseline --show`. */
export async function baselineCommand(ctx: CommandContext, pathArg: string | undefined, options: BaselineOptions): Promise<ExitCode> {
  if (options.scan !== undefined && !SCAN_ID_PATTERN.test(options.scan)) {
    throw new UsageError(`${show(options.scan)} is not a scan id`);
  }
  if (options.show && options.yes) throw new UsageError('--yes applies only when writing a baseline');
  const author = options.show ? '' : authorName(options.by);

  if (options.show) {
    const root = await resolveDirectory(pathArg ?? '.', ctx);
    const config = await loadUserConfig(ctx);
    const store = await TrustStore.load(ctx.dirs().config, ctx.io.platform);
    const { client, supervisor } = await startEngine(ctx, { config });
    try {
      const scan = options.scan !== undefined ? { scan_id: options.scan } : {};
      const first = await client.readBaseline({ root, ...scan, limit: 1000 });
      const entries = [...first.entries];
      while (entries.length < first.total) {
        const page = await client.readBaseline({ root, ...scan, offset: entries.length, limit: 1000 });
        if (page.entries.length === 0) break;
        entries.push(...page.entries);
      }
      if (first.file === 'absent') {
        ctx.print.line(`no baseline in ${show(root)}; write one with hunterkai baseline`);
        return EXIT.ok;
      }
      if (first.file === 'invalid') {
        ctx.print.line(`${show(first.path)} is not a valid baseline, so scans ignore it; write it again with hunterkai baseline`);
        return EXIT.ok;
      }
      for (const line of incompleteComparison(first)) ctx.print.line(line);
      const c = first.counts;
      ctx.print.line(
        `${first.total} baseline ${first.total === 1 ? 'entry' : 'entries'} in ${show(first.path)}: ${c.active} active, ` +
          `${c.lapsed} lapsed, ${c.no_finding} with no finding` +
          (first.scan_id !== undefined ? ` (compared with scan ${show(first.scan_id)})` : ' (no scan to compare with yet)'),
      );
      for (const line of baselineLines(entries)) ctx.print.line(line);
      if (!store.isTrusted(root)) {
        ctx.print.line('this repository is not trusted, so scans ignore its baseline until you run:');
        ctx.print.line(trustLine(root, ctx.io.platform));
      }
      return EXIT.ok;
    } finally {
      await supervisor.shutdown();
    }
  }

  const target = await prepareScanTarget(ctx, pathArg ?? '.', false);
  const { client, supervisor } = await startEngine(ctx, { config: target.config, scanRoot: target.root });
  try {
    let scanId = options.scan;
    if (scanId === undefined) {
      const scan = await client.scan({ root: target.root, config: { mode: 'offline', trusted: target.trusted } });
      scanId = scan.scan_id;
      ctx.print.info(`scan ${show(scanId)}: ${scan.summary.findings.total} finding(s)`);
      requireCompleteScan(scanId, scan.summary, 'no baseline was written');
    }
    const accepted = await client.findings({ scan_id: scanId, dispositions: ['open', 'baselined'], include_tests: true, limit: 0 });
    const production = await client.findings({ scan_id: scanId, dispositions: ['open', 'baselined'], limit: 0 });
    const inTests = accepted.total - production.total;
    const lines = [
      `Accept ${accepted.total} finding(s) of scan ${show(scanId)} as the baseline of ${show(target.root)}?` +
        (inTests > 0 ? ` (${inTests} of them in test code)` : ''),
      'HunterKai writes .hunterkai/baseline.json: occurrence ids, rule ids and cone signatures only. Trusted scans then mark ' +
        'these findings baselined while their evidence stays the same, and --fail-on counts only new findings.',
    ];
    if (!target.trusted) {
      lines.push('This repository is not trusted, so scans ignore the baseline until you run:', trustLine(target.root, ctx.io.platform));
    }
    const confirmation = await obtainConfirmation(ctx, options.yes === true, 'a baseline', lines, 'Write the baseline?');
    if (confirmation === undefined) {
      ctx.print.line('no baseline written; nothing was changed');
      return EXIT.ok;
    }
    const result = await client.writeBaseline({ root: target.root, scan_id: scanId, author, confirmation });
    ctx.print.line(
      `wrote ${show(result.path)}: ${result.entries} ${result.entries === 1 ? 'entry' : 'entries'} ` +
        `(${result.added} added, ${result.kept} kept, ${result.dropped} dropped; ${result.dismissed} dismissed and ` +
        `${result.refuted} refuted finding(s) left out)`,
    );
    ctx.print.info('commit the file to share the baseline; an entry lapses when its finding\'s evidence changes');
    return EXIT.ok;
  } finally {
    await supervisor.shutdown();
  }
}
