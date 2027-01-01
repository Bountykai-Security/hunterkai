/**
 * Handing findings to a coding agent, and seeing afterwards what is left of them.
 *
 * This is all a caller needs, be it the command (`commands/handover.ts`) or the app:
 *
 * 1. [`fixesTarget`] says where the file goes, or refuses, before anything else is done.
 * 2. [`prepareHandover`] takes the last scan or makes a new one, chooses the findings and writes the
 *    text. No file is changed yet.
 * 3. The person answers [`writeQuestion`]; then [`writeHandover`] writes the file and remembers what
 *    is in it. A file that stands there already is called HunterKai's own only when [`isLastFile`]
 *    says so; otherwise [`unknownFileLine`] warns of it.
 * 4. To start an agent: [`agentRefusal`] before anything else, then [`findAgent`]; the person
 *    answers [`startQuestion`]; then [`agentSession`] and [`startAgent`]. The caller gives up the
 *    terminal and stops its engine first, because the agent starts HunterKai as a tool of its own.
 * 5. [`checkHandover`] scans again and compares; [`comparisonLines`] are the four lists to show.
 *
 * What the project wrote is escaped in every text these functions return.
 *
 * @module
 */

import { createHash } from 'node:crypto';
import path from 'node:path';

import type { McpHost } from '../commands/option-choices.js';
import { UsageError } from '../errors.js';
import { readTextFileBounded } from '../file-system.js';
import { show } from '../io.js';
import type { Finding } from '../types.js';
import { agentLabel } from './agents.js';
import { compareFindings, missingFiles, readComparedScan, type Comparison } from './comparison.js';
import { FIXES_FILE_NAME, writeFixesFile, type FixesTarget } from './fixes-file.js';
import { scanNow, type HandoverFolder } from './last-scan.js';
import type { HandoverSources, PreparedHandover } from './prepare.js';
import { readHandoverRecord, saveHandoverRecord, storedHandover, type HandoverRecord } from './record.js';

export { FIRST_PROMPT, agentLabel, agentRefusal, agentSession, byHandLine, commandByHand, findAgent, startAgent } from './agents.js';
export type { AgentConnection, AgentProgram, AgentSearch, AgentSession } from './agents.js';
export { comparisonLines, nothingLeft } from './comparison.js';
export type { ComparedFinding, ComparedRow, ComparedScan, Comparison } from './comparison.js';
export { handoverCounts, moreThanRead } from './document.js';
export type { HandoverText } from './document.js';
export { FIXES_FILE_NAME, fixesTarget } from './fixes-file.js';
export type { ChosenPlace, FixesTarget } from './fixes-file.js';
export { lastScan } from './last-scan.js';
export type { HandoverEngine, HandoverFolder, HandoverScan } from './last-scan.js';
export { prepareHandover } from './prepare.js';
export type { HandoverSources, PreparedHandover } from './prepare.js';
export { MAX_HANDOVER_FINDINGS, parseFindingIds } from './selection.js';
export type { HandoverChoice, LeftOutFinding } from './selection.js';

/** Where a hand-over is remembered. */
export interface HandoverMemory {
  /** The user's state directory. */
  readonly stateDir: string;
  readonly platform: NodeJS.Platform;
}

/** Largest findings file read. HunterKai writes much smaller ones. */
const MAX_FILE_BYTES = 4 * 1024 * 1024;

function textDigest(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

/**
 * Whether the file that stands at `target` is the one HunterKai wrote last for the folder, unchanged.
 * That it begins like one says nothing: a project can bring such a file along, with orders of its own
 * for an agent.
 */
export async function isLastFile(memory: HandoverMemory, root: string, target: FixesTarget): Promise<boolean> {
  if (!target.replaces) return false;
  const record = await readHandoverRecord(memory.stateDir, root, memory.platform);
  if (record === undefined) return false;
  const text = await readTextFileBounded(target.file, MAX_FILE_BYTES).catch(() => undefined);
  return text !== undefined && textDigest(text) === record.written;
}

/** What to say of a findings file that stays where it is and is not HunterKai's last one. */
export function unknownFileLine(target: FixesTarget): string {
  return `HunterKai has no record of writing ${show(target.file)} as it is. It may have come with the project: do not give it to an agent.`;
}

/** The question before the file is written. `last`: what [`isLastFile`] says of the file that is replaced. */
export function writeQuestion(root: string, target: FixesTarget, last = false): string {
  const usual = path.dirname(target.file) === root && path.basename(target.file) === FIXES_FILE_NAME;
  const quotes = 'quotes lines of your code; secrets HunterKai recognised are masked.';
  if (!target.replaces) return `${usual ? `Write ${FIXES_FILE_NAME} into ${show(root)}?` : `Write ${show(target.file)}?`} It ${quotes}`;
  if (last) {
    return `${usual ? `Replace the ${FIXES_FILE_NAME} that HunterKai wrote into ${show(root)} before?` : `Replace ${show(target.file)}, which HunterKai wrote before?`} It ${quotes}`;
  }
  const what = usual ? `the ${FIXES_FILE_NAME} in ${show(root)}` : show(target.file);
  return `Replace ${what}? HunterKai has no record of writing it as it is. The new one ${quotes}`;
}

/** The question before an agent is started. */
export function startQuestion(agent: McpHost): string {
  return `Start ${agentLabel(agent)} here? It can change your code. It asks you as you have set it up.`;
}

/** The hand-over a comparison is about. */
type ComparedHandover = Pick<HandoverRecord, 'hunterkai' | 'listed' | 'lessSure' | 'scan'>;

/** What [`checkHandover`] needs of a hand-over that was written, or `undefined` when nothing was. */
function comparedHandover({ version }: Pick<HandoverSources, 'version'>, { handover, compared }: PreparedHandover): ComparedHandover | undefined {
  if (handover === undefined) return undefined;
  const idsOf = (findings: readonly Finding[]): string[] => findings.map((finding) => finding.occurrence_id);
  const lessSure = idsOf(handover.lessSure);
  return { hunterkai: version, listed: [...idsOf(handover.findings), ...lessSure], ...(lessSure.length === 0 ? {} : { lessSure }), scan: compared };
}

/** Write a prepared hand-over, and remember it for [`checkHandover`]. */
export async function writeHandover(
  sources: Pick<HandoverSources, 'version'>,
  memory: HandoverMemory,
  prepared: PreparedHandover,
  target: FixesTarget,
): Promise<void> {
  const { handover, folder } = prepared;
  const record = comparedHandover(sources, prepared);
  if (handover === undefined || record === undefined) return;
  await writeFixesFile(target, handover.text, memory.platform);
  await saveHandoverRecord(memory.stateDir, { version: 1, root: folder.root, written: textDigest(handover.text), ...record }, memory.platform);
}

/** What became of the last hand-over of a folder. */
export interface CheckedHandover {
  readonly comparison: Comparison;
  /** Findings of the hand-over, those that HunterKai is less sure of included. */
  readonly listed: number;
  /** The version of HunterKai that made the scan of the hand-over, when it is not this one: its rules may differ. */
  readonly otherVersion?: string;
}

/** The last hand-over of a folder. Throws a user-facing error when there is none to compare with. */
async function lastHandover(memory: HandoverMemory, folder: HandoverFolder): Promise<ComparedHandover> {
  const record = await storedHandover(memory.stateDir, folder.root, memory.platform);
  if (record === undefined) {
    throw new UsageError(`HunterKai wrote no findings file for ${show(folder.root)} yet, so there is nothing to compare with. \`hunterkai handover\` writes one`);
  }
  if ('unusable' in record) {
    throw new UsageError(
      `HunterKai wrote a findings file for ${show(folder.root)}, but what it keeps of it cannot be used (${show(record.unusable)}), so there is nothing to compare with. \`hunterkai handover\` writes a new one`,
    );
  }
  return record;
}

/**
 * Scan a folder again and compare it with its last hand-over. `onScan` is called before the scan
 * begins. With `written`, it is compared with that hand-over, whichever was written since: an agent can
 * have written one of its own.
 */
export async function checkHandover(
  sources: Pick<HandoverSources, 'engine' | 'version'>,
  memory: HandoverMemory,
  folder: HandoverFolder,
  onScan: () => void = () => undefined,
  written?: PreparedHandover,
): Promise<CheckedHandover> {
  const record = (written === undefined ? undefined : comparedHandover(sources, written)) ?? (await lastHandover(memory, folder));
  onScan();
  const { scanId } = await scanNow(sources.engine, folder);
  const { scan, ledger } = await readComparedScan(sources.engine, scanId);
  const listed = new Set(record.listed);
  const files = record.scan.findings.filter((finding) => listed.has(finding.occurrence_id)).flatMap((finding) => finding.files);
  const comparison = compareFindings({
    earlier: record.scan,
    later: scan,
    ledger,
    asked: record.listed,
    mayStay: new Set(record.lessSure),
    goneFiles: await missingFiles(folder.root, files),
  });
  const made = record.scan.version ?? record.hunterkai;
  return { comparison, listed: record.listed.length, ...(made === (scan.version ?? sources.version) ? {} : { otherVersion: show(made) }) };
}
