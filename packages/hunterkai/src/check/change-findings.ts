/**
 * The findings of a change, sorted by what a check does with them.
 *
 * For a scan, a finding is new when its evidence touches the change. It also reads files that Git
 * ignores where it cannot take Git's own list of files, and no push sends them. So a finding that lies
 * in such files alone is only counted.
 *
 * @module
 */

import { readAllFindings } from '../chat/tools.js';
import type { EngineClient } from '../engine/client.js';
import { mostSevere } from '../tui/finding-view.js';
import { DEFAULT_SHOWN_TIERS, DISPOSITIONS, type Finding, type FindingsParams } from '../types.js';

/** What a scan found, seen from the change. */
export interface ChangeFindings {
  /** Those of the change that a report lists by default, the most severe first. */
  readonly findings: readonly Finding[];
  /** Those of the change that HunterKai could not decide, less than candidates, the most severe first. */
  readonly undecided: readonly Finding[];
  /** Those of the change whose rules are held for review. */
  readonly held: readonly Finding[];
  /** The others of the change, which are only counted. */
  readonly counted: {
    /** In tests and examples. */
    readonly tests: number;
    /** In files that Git ignores. */
    readonly ignored: number;
    /** Closed by a decision that this project brings, but listed by default without it. */
    readonly closed: number;
  };
  /** Findings that a report lists by default and that the change does not touch. */
  readonly others: number;
  /** All findings of the change were read. */
  readonly complete: boolean;
}

/** Why a finding does not count any more. */
const CLOSED = DISPOSITIONS.filter((disposition) => disposition !== 'open');
/** Closed findings that are looked at. The rest is counted as it is. */
const MAX_CLOSED = 1000;

/** The files that the evidence of a finding names. */
function filesOf({ location, source, witness = [] }: Finding): string[] {
  return [location, ...(source === undefined ? [] : [source]), ...witness.map((step) => step.location)].map((place) => place.path);
}

/** Read what a scan found; `ignored` are the files it read that Git ignores. */
export async function findingsOfChange(client: EngineClient, scanId: string, ignored: ReadonlySet<string>): Promise<ChangeFindings> {
  // The findings whose evidence touches the change; of a full scan, all of them.
  const ofChange = { dispositions: ['open'], scope: 'new' } satisfies Partial<FindingsParams>;
  const byDefault = { scan_id: scanId, tiers: [...DEFAULT_SHOWN_TIERS], limit: 1 };
  const { findings: all, complete } = await readAllFindings({ findings: (params: FindingsParams) => client.findings({ ...params, ...ofChange }) }, scanId);
  const { tests_hidden: tests = 0 } = await client.findings({ ...byDefault, ...ofChange });
  const { total } = await client.findings({ ...byDefault, dispositions: ['open'] });
  const closed = await client.findings({ ...byDefault, dispositions: CLOSED, scope: 'new', limit: MAX_CLOSED });

  const isListed = (finding: Finding): boolean => DEFAULT_SHOWN_TIERS.includes(finding.tier);
  const isHeld = (finding: Finding): boolean => finding.blocking_cause === 'held-rule';
  const isIgnored = (finding: Finding): boolean => filesOf(finding).every((file) => ignored.has(file));
  const pushed = all.filter((finding) => !isIgnored(finding));
  const listed = pushed.filter(isListed);
  const undecided = pushed.filter((finding) => !isListed(finding) && !isHeld(finding));
  const held = pushed.filter(isHeld);
  return {
    findings: mostSevere(listed, listed.length),
    undecided: mostSevere(undecided, undecided.length),
    held: mostSevere(held, held.length),
    counted: {
      tests,
      ignored: all.length - pushed.length,
      closed: closed.total - closed.findings.filter(isIgnored).length,
    },
    others: complete ? Math.max(0, total - all.filter(isListed).length) : 0,
    complete,
  };
}
