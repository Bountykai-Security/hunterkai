/**
 * From a scan to the text of a hand-over: read the findings and the ledger, choose, find the fix
 * notes, write the text, and keep what a later comparison needs. Nothing here changes a file.
 *
 * @module
 */

import type { FixNoteReader } from '../chat/fix-notes.js';
import { readAllFindings } from '../chat/tools.js';
import { EngineRpcError } from '../engine/errors.js';
import { UsageError } from '../errors.js';
import { show } from '../io.js';
import type { Finding } from '../types.js';
import { comparedScan, type ComparedScan } from './comparison.js';
import { renderHandover, type HandoverForm, type HandoverText } from './document.js';
import { scanForHandover, type HandoverEngine, type HandoverFolder, type HandoverScan } from './last-scan.js';
import { selectFindings, type HandoverChoice, type LeftOutFinding } from './selection.js';

/** What the text of a hand-over needs of HunterKai. */
export interface HandoverSources {
  readonly engine: HandoverEngine;
  readonly notes: FixNoteReader;
  /** HunterKai's version: a scan that another one made is not used. */
  readonly version: string;
}

/** A hand-over made from one scan. */
export interface ScanHandover {
  /** The text and the findings in it; `undefined` when the scan has nothing to hand over, no finding of a rule held for review either. */
  readonly handover?: HandoverText;
  /** The scan, as a later comparison reads it. */
  readonly compared: ComparedScan;
  /** Named findings that are not in it, when [`HandoverChoice.skipUnavailable`] left some out. */
  readonly leftOut?: readonly LeftOutFinding[];
}

/** A hand-over that is ready to be written. */
export interface PreparedHandover extends ScanHandover {
  readonly folder: HandoverFolder;
  readonly scan: HandoverScan;
}

/** The fix notes the findings name, by id. */
export async function fixNotes(findings: readonly Finding[], reader: FixNoteReader): Promise<Map<string, string>> {
  const notes = new Map<string, string>();
  for (const id of new Set(findings.map((finding) => finding.fix_note))) {
    const note = await reader.read(id);
    if (note !== undefined) notes.set(id, note);
  }
  return notes;
}

/** A finding of a scan by its id, or `undefined` when the scan has none with that id. */
async function findingById(engine: HandoverEngine, scanId: string, id: string): Promise<Finding | undefined> {
  try {
    return (await engine.explain({ scan_id: scanId, id })).finding;
  } catch (error) {
    if (error instanceof EngineRpcError && error.kind === 'unknown_finding') return undefined;
    throw error;
  }
}

/** The findings with these ids that a scan has and that are not among `read`. */
async function notRead(engine: HandoverEngine, scanId: string, ids: readonly string[], read: readonly Finding[]): Promise<Finding[]> {
  const found = new Map<string, Finding>();
  for (const id of ids) {
    if (read.some((finding) => finding.id === id || finding.occurrence_id === id)) continue;
    const finding = await findingById(engine, scanId, id);
    if (finding !== undefined) found.set(finding.occurrence_id, finding);
  }
  return [...found.values()];
}

/** Write the text for the chosen findings of a completed scan. `earlier`: see [`selectFindings`]. */
export async function handoverOfScan(
  sources: Pick<HandoverSources, 'engine' | 'notes'>,
  scanId: string,
  choice: HandoverChoice = {},
  earlier?: ReadonlyMap<string, string>,
  form: HandoverForm = 'file',
): Promise<ScanHandover> {
  const { findings: read, complete } = await readAllFindings(sources.engine, scanId, undefined, true);
  const named = complete ? [] : (choice.ids ?? []).map((id) => earlier?.get(id) ?? id);
  const findings = [...read, ...(await notRead(sources.engine, scanId, named, read))];
  const coverage = await sources.engine.coverage({ scan_id: scanId, files: true, max_chars: 200 });
  const { engine_version: version, ledger } = coverage;
  const compared = comparedScan(scanId, findings, complete, coverage);
  const { leftOut, ...chosen } = selectFindings(findings, choice, earlier);
  const made: ScanHandover = { compared, ...(leftOut === undefined ? {} : { leftOut }) };
  if (chosen.findings.length + chosen.lessSure.length === 0) return made;
  const notes = await fixNotes([...chosen.findings, ...chosen.lessSure], sources.notes);
  return { ...made, handover: renderHandover({ form, ...(version === undefined ? {} : { version }), scanId, ...chosen, complete, notes, ledger }) };
}

/**
 * The occurrence ids of the display ids a person read in the last scan, when the hand-over is made
 * from a newer one: display ids count anew in every scan.
 */
async function idsOfLastScan(engine: HandoverEngine, ids: readonly string[], scan: HandoverScan): Promise<Map<string, string>> {
  const occurrences = new Map<string, string>();
  if (!scan.made) return occurrences;
  for (const id of ids.filter((name) => name.startsWith('HK-'))) {
    if (scan.previousLost === true) {
      throw new UsageError(
        `${show(id)} is an id of the last scan, which cannot be read any more, and such ids count anew in every scan. \`hunterkai scan\` shows the ids there are now. Nothing was written.`,
      );
    }
    if (scan.previousScanId === undefined) break;
    const finding = await findingById(engine, scan.previousScanId, id);
    if (finding === undefined) throw new UsageError(`${show(id)} is not a finding of the last scan. Nothing was written.`);
    occurrences.set(id, finding.occurrence_id);
  }
  return occurrences;
}

/**
 * Take the last scan of a folder, or make a new one, and write the text for the chosen findings.
 * `onScan` is told why before a new scan begins.
 */
export async function prepareHandover(
  sources: HandoverSources,
  folder: HandoverFolder,
  choice: HandoverChoice = {},
  onScan?: (why: string) => void,
): Promise<PreparedHandover> {
  const scan = await scanForHandover(sources, folder, onScan);
  const earlier = choice.ids === undefined ? undefined : await idsOfLastScan(sources.engine, choice.ids, scan);
  return { folder, scan, ...(await handoverOfScan(sources, scan.scanId, choice, earlier)) };
}
