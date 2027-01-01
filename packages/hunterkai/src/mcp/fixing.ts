/**
 * What the MCP server offers for fixing findings: the text of the prompt `fix_findings`, and the
 * lists of the tool `compare_scans`.
 *
 * The prompt gives an agent the text `hunterkai handover` writes to a file, for the last scan of the
 * folder. The tool says what became of the findings of an earlier scan, with the comparison
 * `hunterkai handover --check` makes. Both only read what the engine and an earlier hand-over keep.
 *
 * A comparison of scans of two folders would call every finding of the first one gone. So the engine
 * is asked whether a scan that was named is a scan of the folder.
 *
 * @module
 */

import type { FixNoteReader } from '../chat/fix-notes.js';
import { EngineRpcError } from '../engine/errors.js';
import { UsageError } from '../errors.js';
import { escapeLine } from '../escape.js';
import { compareFindings, comparisonLines, missingFiles, readComparedScan, type ComparedScan } from '../handover/comparison.js';
import { moreThanRead } from '../handover/document.js';
import { FIXES_FILE_NAME } from '../handover/fixes-file.js';
import { lastScan, scanOutdated, scanStart, type HandoverEngine } from '../handover/last-scan.js';
import { handoverOfScan } from '../handover/prepare.js';
import type { HandoverRecord } from '../handover/record.js';
import { isHandoverFinding, isHeldFinding } from '../handover/selection.js';
import { mostSevere } from '../tui/finding-view.js';

/** A finished scan of this session. */
export interface SessionScan {
  readonly scanId: string;
  /** The canonical folder it read. */
  readonly root: string;
  /** The last completed scan of that folder before it. */
  readonly previous?: string;
}

/** What the prompt and the comparison need of the session and of the installation. */
export interface FixingContext {
  /** HunterKai's version. */
  readonly version: string;
  /** The finished scans of this session, the latest first. */
  readonly scans: () => readonly SessionScan[];
  /** The project folder the host names; `undefined` when it names none. */
  readonly projectFolder: () => Promise<string | undefined>;
  readonly notes: () => Promise<FixNoteReader>;
  /** The last hand-over of a folder, when `hunterkai handover` wrote one. */
  readonly lastHandover: (root: string) => Promise<HandoverRecord | undefined>;
}

/** The scans `compare_scans` was called with. */
export interface NamedScans {
  readonly earlier?: string;
  readonly later?: string;
}

/** The folder a host means when it names none: the one of the last scan of this session, or the project folder. */
async function currentFolder(context: FixingContext): Promise<string | undefined> {
  return context.scans()[0]?.root ?? (await context.projectFolder());
}

/** The folder of an answer, as every answer about a scan names it. */
function folderLine(root: string): string {
  return `folder: ${escapeLine(root, 1000)}`;
}

/** The message of `fix_findings`: the findings of the last scan as a task, or what to do first. */
export async function fixFindingsText(engine: HandoverEngine, context: FixingContext): Promise<string> {
  const root = await currentFolder(context);
  const last = root === undefined ? undefined : await lastScan(engine, root);
  if (root === undefined || last === undefined) {
    return (
      'HunterKai has no finished scan of this project that it can read. Call `scan` with the absolute path of the project folder, and `scan_status` ' +
      'until the scan is done. Then ask the user to choose this command again: it will hold the findings as a task.'
    );
  }
  const sources = { engine, notes: await context.notes(), version: context.version };
  const { handover, compared } = await handoverOfScan(sources, last.scanId, {}, undefined, 'message');
  if (handover === undefined) {
    return [
      folderLine(root),
      `HunterKai has no open finding to fix in scan ${escapeLine(last.scanId, 128)}. That does not mean that the code is secure.`,
      ...(compared.complete ? [] : [moreThanRead()]),
      ...(compared.failed.length > 0 ? ['A part of the scan failed, so findings are missing from it.'] : []),
    ].join('\n');
  }
  // Only what moves the lines matters here, so the scan is asked about as it was made.
  const moved = await scanOutdated(engine, { root, trusted: last.trusted }, last);
  const doubts = [
    ...(moved === undefined ? [] : ['The code may have changed since this scan, so lines may have moved and findings may be missing.']),
    ...(compared.version === context.version
      ? []
      : [
          `${compared.version === undefined ? 'It is not known which version of HunterKai' : `HunterKai ${escapeLine(compared.version, 40)}`} made this scan and this is ` +
            `${context.version}, so findings may be missing, and some may be ones this version does not report any more.`,
        ]),
  ];
  return [
    folderLine(root),
    ...(doubts.length === 0
      ? []
      : [`${doubts.join(' ')} To work with the code as it is now, call \`scan\` and \`scan_status\` first, and then ask the user to choose this command again.`]),
    '',
    handover.text,
  ].join('\n');
}

/**
 * Whether the engine still has a scan that was named. A scan of another folder is refused.
 */
async function hasScan(engine: HandoverEngine, root: string, scanId: string): Promise<boolean> {
  try {
    await engine.readBaseline({ root, scan_id: scanId, limit: 0 });
    return true;
  } catch (error) {
    if (!(error instanceof EngineRpcError)) throw error;
    if (error.kind === 'unknown_scan') return false;
    if (error.kind !== 'invalid_params') throw error;
    throw new UsageError(
      `scan ${escapeLine(scanId, 128)} did not read ${escapeLine(root, 1000)}. Two scans can be compared when both read the same folder; ` +
        'to compare scans of another folder, scan that folder in this session first',
    );
  }
}

/** The scan before the latest one of a folder, as far as this session or the last hand-over knows it. */
function scanBefore(context: FixingContext, root: string, latest: string, record: HandoverRecord | undefined): string | undefined {
  const own = context.scans().filter((scan) => scan.root === root);
  return (
    own.find((scan) => scan.scanId === latest)?.previous ??
    own.find((scan) => scan.scanId !== latest)?.scanId ??
    (record?.scan.scanId === latest ? undefined : record?.scan.scanId)
  );
}

/** The text of `compare_scans`, at most about `maxChars` long. Throws a user-facing error for what cannot be compared. */
export async function compareScansText(engine: HandoverEngine, context: FixingContext, named: NamedScans, maxChars: number): Promise<string> {
  if (named.later !== undefined && named.earlier === undefined) throw new UsageError('give the earlier scan_id as well, or neither of the two');
  const known = context.scans().find((scan) => scan.scanId === named.later) ?? context.scans().find((scan) => scan.scanId === named.earlier);
  const root = known?.root ?? (await currentFolder(context));
  if (root === undefined) throw new UsageError('no folder was scanned in this session: call scan with its absolute path first');
  const later = named.later ?? (await lastScan(engine, root))?.scanId;
  if (later === undefined) throw new UsageError(`${escapeLine(root, 1000)} has no finished scan that HunterKai can read: call scan first`);
  const record = await context.lastHandover(root);
  const earlier = named.earlier ?? scanBefore(context, root, later, record);
  if (earlier === undefined || earlier === later) {
    throw new UsageError(
      `${escapeLine(later, 128)} is the ${earlier === undefined ? 'only scan of this folder that this session knows' : 'latest scan of this folder'}, so there is nothing ` +
        'to compare it with yet. After the code was changed, call scan again and then compare_scans',
    );
  }
  const [start, end] = [scanStart(earlier), scanStart(later)];
  if (start !== undefined && end !== undefined && start > end) {
    throw new UsageError(`scan ${escapeLine(earlier, 128)} is newer than scan ${escapeLine(later, 128)}: give them the other way round`);
  }
  if (named.later !== undefined && !(await hasScan(engine, root, later))) throw new UsageError(notKept(later));

  const handedOver = record?.scan.scanId === earlier ? record : undefined;
  const kept = await hasScan(engine, root, earlier);
  if (!kept && handedOver === undefined) throw new UsageError(notKept(earlier));
  const before: ComparedScan = kept || handedOver === undefined ? (await readComparedScan(engine, earlier)).scan : handedOver.scan;
  const { scan: after, ledger } = await readComparedScan(engine, later);
  // A hand-over remembers where the evidence of its own findings lies, and not that of the others:
  // when only the hand-over is left of a scan, nothing can be said about those.
  const others = [isHandoverFinding, isHeldFinding].flatMap((which) => (kept ? mostSevere(before.findings.filter(which), Infinity) : []));
  const asked = [...new Set([...(handedOver?.listed ?? []), ...others.map((finding) => finding.occurrence_id)])];
  const wanted = new Set(asked);
  const files = before.findings.filter((finding) => wanted.has(finding.occurrence_id)).flatMap((finding) => finding.files);
  // What the last hand-over holds outside its part "Less sure" is a task like any other, whatever its rule is
  // and whichever scans are compared: these ids stay the same from scan to scan.
  const tasks = new Set(record?.listed.filter((id) => record.lessSure?.includes(id) !== true));
  const mayStay = new Set(asked.filter((id) => !tasks.has(id)));
  const comparison = compareFindings({ earlier: before, later: after, ledger, asked, mayStay, goneFiles: await missingFiles(root, files) });

  const head = [
    `scan ${escapeLine(later, 128)} compared with the earlier scan ${escapeLine(earlier, 128)}`,
    folderLine(root),
    'The ids are those of the earlier scan, except under "New", under "Less sure, and new" and after "now".',
  ];
  if (handedOver !== undefined) {
    const count = handedOver.listed.length === 1 ? 'the finding' : `the ${handedOver.listed.length} findings`;
    head.push(
      kept
        ? `${count[0]?.toUpperCase()}${count.slice(1)} of the last ${FIXES_FILE_NAME} come${handedOver.listed.length === 1 ? 's' : ''} first in the lists.`
        : `HunterKai does not have the whole earlier scan any more, so only ${count} of the last ${FIXES_FILE_NAME} ${handedOver.listed.length === 1 ? 'is' : 'are'} compared.`,
    );
  }
  if (before.version !== undefined && after.version !== undefined && before.version !== after.version) {
    head.push(
      `HunterKai ${escapeLine(before.version, 40)} made the earlier scan and ${escapeLine(after.version, 40)} the later one. Their rules can differ, so a finding can come or go for that reason alone.`,
    );
  }
  const size = head.reduce((sum, line) => sum + line.length + 1, 0);
  return [...head, ...comparisonLines(comparison, maxChars - size)].join('\n');
}

/** What to say about a scan that is not stored. */
function notKept(scanId: string): string {
  return `HunterKai has no scan ${escapeLine(scanId, 128)} (it keeps only the last scans of a folder)`;
}
