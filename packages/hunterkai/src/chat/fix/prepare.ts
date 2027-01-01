/**
 * Preparing a fix request: everything that happens before the user is asked for consent.
 *
 * The finding and its evidence chain come from the engine (`explain`). The files a fix may touch
 * are the files on the finding's witness (its source, every step and its sink; the location of a
 * finding without a witness), and only those the engine classified as source code in the scan's
 * coverage ledger: dependency manifests, lockfiles, workflows and configuration are never
 * changed. Each file must also pass the path checks of `source-file.ts`. Secrets are masked with
 * the engine's own secret findings and HunterKai's generic checks, in the evidence chain as in
 * the excerpts, which are chosen around the witness lines. Nothing leaves the machine here.
 *
 * @module
 */

import type { CoverageResult, FileKind, Finding } from '../../types.js';
import type { FixRequestFile, LineRange } from '../events.js';
import type { FixNoteReader } from '../fix-notes.js';
import type { ChatEngine, KnownFindings, ScanState } from '../tools.js';
import { buildFixRequest, FIX_SYSTEM_PROMPT, type RequestFile } from './prompt.js';
import { escapeCodeLine, excerptRanges, maskedInRanges, rangeLines, readSourceFile } from './source-file.js';

/** Caps of a fix request. */
export interface RequestLimits {
  /** Lines sent from one file. */
  readonly maxLinesPerFile: number;
  /** Lines sent in all. */
  readonly maxLines: number;
  /** Files sent. */
  readonly maxFiles: number;
}

/** Default caps: 400 lines per file, 1,200 in all, 8 files. */
export const DEFAULT_REQUEST_LIMITS: RequestLimits = { maxLinesPerFile: 400, maxLines: 1200, maxFiles: 8 };

/** Witness files listed as not sent, at most. */
const MAX_EXCLUDED = 50;
/** Lines of one location used as witness lines, at most. */
const MAX_LOCATION_LINES = 50;
/** Lines one engine secret finding masks, at most. */
const MAX_SECRET_LINES = 64;

/** A prepared fix request. */
export interface PreparedFix {
  readonly finding: Finding;
  readonly scanId: string;
  readonly files: readonly RequestFile[];
  /** What the consent request shows about each file sent. */
  readonly views: readonly FixRequestFile[];
  /** Witness files that are not sent, and why (paths escaped). */
  readonly excluded: ReadonlyArray<{ readonly path: string; readonly reason: string }>;
  readonly system: string;
  readonly user: string;
  /** Secrets masked in `user`: in its evidence chain and in the lines of its files. */
  readonly maskedSecrets: number;
  /** The findings of the scan the fix is based on: the re-scan after the fix is compared with them. */
  readonly baseline: KnownFindings;
}

/** Why a fix cannot be prepared. */
export interface FixPreparationRefusal {
  readonly refusal: string;
  readonly problems: readonly string[];
}

/** What preparation needs. */
export interface PrepareInput {
  readonly engine: ChatEngine;
  readonly scans: ScanState;
  readonly root: string;
  readonly platform: NodeJS.Platform;
  readonly fixNotes: FixNoteReader;
  readonly limits?: RequestLimits;
}

/** File kinds a fix may change: source code the engine parses, and Vue and Svelte components. */
function editableKind(kind: FileKind): boolean {
  return typeof kind === 'object' || kind === 'vue' || kind === 'svelte';
}

function kindName(kind: FileKind): string {
  return typeof kind === 'object' ? `${kind.source} source` : kind;
}

/** The witness files of a finding in order (source first), each with its witness lines (1-based). */
export function witnessFiles(finding: Finding): Map<string, number[]> {
  const out = new Map<string, number[]>();
  const add = (location: { path: string; span: { start_line: number; end_line: number } } | undefined): void => {
    if (!location) return;
    const first = location.span.start_line;
    if (!Number.isSafeInteger(first) || first < 1) return;
    const lines = out.get(location.path) ?? [];
    const last = Math.min(Math.max(first, location.span.end_line), first + MAX_LOCATION_LINES);
    for (let n = first; n <= last; n++) lines.push(n);
    out.set(location.path, lines);
  };
  add(finding.source);
  for (const step of finding.witness ?? []) add(step.location);
  add(finding.location);
  return out;
}

/** 0-based indexes of the lines the engine's secret findings cover, by path. */
export function secretLines(findings: readonly Finding[]): Map<string, Set<number>> {
  const out = new Map<string, Set<number>>();
  for (const f of findings) {
    if (f.secret === undefined && f.class !== 'hardcoded-secret') continue;
    const first = f.location.span.start_line;
    if (!Number.isSafeInteger(first) || first < 1) continue;
    const last = Math.min(Math.max(first, f.location.span.end_line), first + MAX_SECRET_LINES);
    const lines = out.get(f.location.path) ?? new Set<number>();
    for (let n = first; n <= last; n++) lines.add(n - 1);
    out.set(f.location.path, lines);
  }
  return out;
}

/**
 * Prepare the fix request for finding `ref`. Engine failures (an unknown finding, a dead engine)
 * are thrown; everything that only makes the fix impossible is a refusal.
 */
export async function prepareFix(ref: string, input: PrepareInput): Promise<PreparedFix | FixPreparationRefusal> {
  const limits = input.limits ?? DEFAULT_REQUEST_LIMITS;
  const scanId = input.scans.scanId;
  const explained = await input.engine.explain(scanId !== undefined ? { id: ref, scan_id: scanId } : { id: ref, root: input.root });
  const finding = explained.finding;
  const witness = witnessFiles(finding);
  if (witness.size === 0) return { refusal: 'the finding names no file', problems: [] };

  const coverage: CoverageResult = await input.engine.coverage({ scan_id: explained.scan_id, files: true, max_chars: 200 });
  const rows = new Map(coverage.ledger.files.map((row) => [row.path, row]));
  const known = await input.scans.findings(explained.scan_id);
  const secrets = secretLines(known.findings);

  const files: RequestFile[] = [];
  const views: FixRequestFile[] = [];
  const excluded: Array<{ path: string; reason: string }> = [];
  const exclude = (rel: string, reason: string): void => {
    if (excluded.length < MAX_EXCLUDED) excluded.push({ path: escapeCodeLine(rel).slice(0, 512), reason });
  };
  let budget = limits.maxLines;
  for (const [rel, lines] of witness) {
    const row = rows.get(rel);
    if (!row) {
      exclude(rel, "it is not in the scan's coverage ledger");
      continue;
    }
    if (!editableKind(row.kind)) {
      exclude(rel, `the engine classifies it as ${kindName(row.kind)}, and a fix changes only source code`);
      continue;
    }
    if (row.status === 'skipped') {
      exclude(rel, `the engine skipped it (${row.rule})`);
      continue;
    }
    if (files.length >= limits.maxFiles) {
      exclude(rel, `a fix request sends at most ${limits.maxFiles} files`);
      continue;
    }
    const read = await readSourceFile(input.root, rel, input.platform, secrets.get(rel) ?? new Set());
    if ('refused' in read) {
      exclude(rel, read.refused);
      continue;
    }
    // The witness lines belong to the file as it was scanned; a file that changed since would
    // send the wrong code.
    if (row.size !== read.bytes.length) {
      exclude(rel, `it changed after scan ${explained.scan_id}; scan again before asking for a fix`);
      continue;
    }
    const ranges: LineRange[] = excerptRanges(read, lines, Math.min(limits.maxLinesPerFile, budget));
    if (ranges.length === 0) {
      exclude(rel, budget <= 0 ? 'the request already holds as many lines as allowed' : 'its witness lines are not in the file');
      continue;
    }
    budget -= rangeLines(ranges);
    files.push({ file: read, ranges });
    views.push({
      path: escapeCodeLine(rel),
      ranges,
      lines: rangeLines(ranges),
      fileLines: read.lines.length,
      maskedSecrets: maskedInRanges(read, ranges),
    });
  }
  if (files.length === 0) {
    return {
      refusal: "no file on the finding's witness can be changed safely",
      problems: excluded.map((e) => `${e.path}: ${e.reason}`),
    };
  }
  const noteText = await input.fixNotes.read(finding.fix_note);
  const request = buildFixRequest({
    finding,
    scanId: explained.scan_id,
    evidence: explained.text,
    noteId: finding.fix_note,
    noteText,
    files,
  });
  return {
    finding,
    scanId: explained.scan_id,
    files,
    views,
    excluded,
    system: FIX_SYSTEM_PROMPT,
    user: request.text,
    maskedSecrets: request.evidenceMasks + views.reduce((n, view) => n + view.maskedSecrets, 0),
    baseline: known,
  };
}
