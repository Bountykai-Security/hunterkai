/**
 * Validation of a proposed fix, before the user sees it.
 *
 * A diff passes only when every rule holds:
 *
 * - it parses as a unified diff within the size caps;
 * - it changes only files on the finding's witness that were read for the request (so they lie
 *   inside the repository root, with no symbolic link on the way, and are text files the engine
 *   classified as source code);
 * - no path is absolute, escapes the root, or names HunterKai's configuration, version-control
 *   metadata or CI workflows;
 * - it creates, deletes, renames or copies no file, changes no file mode (so it can create no
 *   executable) and holds no binary patch;
 * - every hunk applies cleanly: its context and removed lines match the file exactly (trailing
 *   white space aside), at the stated line or at one unambiguous place;
 * - it changes only lines inside the excerpts that were sent;
 * - no added line holds a masked-secret placeholder, a control character, an invisible or blank
 *   character (such as a bidirectional override or a filler) or a long run of white space between
 *   two pieces of code, and the change stays within its size caps.
 *
 * The result holds the new bytes of each file (line endings, byte-order mark and the final
 * newline of the original kept) and a re-rendered diff for display.
 *
 * @module
 */

import { MAX_FIX_FILE_BYTES, escapeCodeLine, pathProblem, protectedPath, type SourceFile } from './source-file.js';
import type { LineRange } from '../events.js';
import { MASK_CLOSE, MASK_OPEN } from './secret-mask.js';
import { DEFAULT_DIFF_LIMITS, parseUnifiedDiff, type DiffLine, type Hunk } from './unified-diff.js';

/** Caps of a fix. */
export interface FixLimits {
  /** Largest diff, in bytes. */
  readonly maxDiffBytes: number;
  /** Most added plus removed lines over all files. */
  readonly maxChangedLines: number;
  /** Longest added line, in characters. */
  readonly maxAddedLineChars: number;
  /** Most a file may grow, in bytes. */
  readonly maxGrowthBytes: number;
}

/** Default caps of a fix. */
export const DEFAULT_FIX_LIMITS: FixLimits = {
  maxDiffBytes: 128 * 1024,
  maxChangedLines: 600,
  maxAddedLineChars: 4000,
  maxGrowthBytes: 256 * 1024,
};

/** What a fix may touch. */
export interface FixScope {
  /** The witness files that were read and may change, by repository-relative path. */
  readonly files: ReadonlyMap<string, SourceFile>;
  /** The excerpts sent for each file. */
  readonly ranges: ReadonlyMap<string, readonly LineRange[]>;
}

/** The new content of one file. */
export interface FileChange {
  readonly file: SourceFile;
  readonly content: Buffer;
  readonly added: number;
  readonly removed: number;
  /** The diff of this file, re-rendered for display. */
  readonly diff: string;
}

/** A validated fix, or why it was refused. */
export type FixValidation =
  | { readonly ok: true; readonly changes: readonly FileChange[]; readonly diff: string }
  | { readonly ok: false; readonly problems: readonly string[] };

/**
 * Characters a reader of the change could not see: control, format and separator characters, the
 * default-ignorable characters of Unicode (fillers, joiners, variation selectors; some of them are
 * valid in a JavaScript name) and the empty Braille pattern.
 */
const UNSAFE_ADDED = /(?!\t)[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800]/u;
/** Most white-space characters in a row between two pieces of code on one added line. */
const MAX_INNER_SPACE = 20;
const LONG_INNER_SPACE = new RegExp(`\\S\\s{${MAX_INNER_SPACE + 1}}\\s*\\S`, 'u');

/** Why an added line is refused, or `undefined`. */
function addedLineProblem(text: string, max: number): string | undefined {
  if (text.includes(MASK_OPEN) || text.includes(MASK_CLOSE)) return 'writes a masked-secret placeholder into the code';
  if (UNSAFE_ADDED.test(text)) return 'adds a control or invisible character (such as a bidirectional override or a filler)';
  if (LONG_INNER_SPACE.test(text)) {
    return `puts more than ${MAX_INNER_SPACE} white-space characters in a row inside a line, which can push code out of sight`;
  }
  if (text.length > max) return `adds a line longer than ${max} characters`;
  return undefined;
}

/** True when a diff line stands for line `index` of the file. */
function lineMatches(file: SourceFile, index: number, text: string): boolean {
  const raw = file.lines[index];
  const shown = file.display[index];
  if (raw === undefined || shown === undefined) return false;
  if (text === raw || text === shown) return true;
  const trimmed = text.trimEnd();
  return trimmed === raw.trimEnd() || trimmed === shown.trimEnd();
}

/** Where a hunk's old lines start (0-based), or why it cannot be placed. */
function locate(file: SourceFile, old: readonly DiffLine[], expected: number, cursor: number): number | 'none' | 'ambiguous' {
  const count = file.lines.length;
  if (old.length === 0) return expected >= cursor && expected <= count ? expected : 'none';
  const at = (p: number): boolean => p >= cursor && p + old.length <= count && old.every((l, k) => lineMatches(file, p + k, l.text));
  if (at(expected)) return expected;
  let found: number | undefined;
  for (let p = cursor; p + old.length <= count; p++) {
    if (!at(p)) continue;
    if (found !== undefined) return 'ambiguous';
    found = p;
  }
  return found ?? 'none';
}

function insideRanges(line: number, ranges: readonly LineRange[]): boolean {
  return ranges.some((r) => line >= r.start && line <= r.end);
}

interface Line {
  text: string;
  eol: string;
}

/** Apply one file's hunks in memory. */
function applyFile(
  file: SourceFile,
  hunks: readonly Hunk[],
  ranges: readonly LineRange[],
  limits: FixLimits,
): { change: FileChange; changed: number } | { problems: string[] } {
  const name = file.rel;
  const problems: string[] = [];
  const out: Line[] = [];
  const rendered: string[] = [`--- a/${escapeCodeLine(name)}`, `+++ b/${escapeCodeLine(name)}`];
  let cursor = 0;
  let delta = 0;
  let added = 0;
  let removed = 0;
  for (const [h, hunk] of hunks.entries()) {
    if (!hunk.lines.some((l) => l.kind !== ' ')) continue;
    for (const l of hunk.lines) {
      if (l.kind !== '+') continue;
      const problem = addedLineProblem(l.text, limits.maxAddedLineChars);
      if (problem) {
        problems.push(`${name}: hunk ${h + 1} ${problem}`);
        break;
      }
    }
    const old = hunk.lines.filter((l) => l.kind !== '+');
    const expected = old.length === 0 ? hunk.oldStart : hunk.oldStart - 1;
    const pos = locate(file, old, expected, cursor);
    if (pos === 'none') {
      problems.push(`${name}: hunk ${h + 1} does not apply: its context and removed lines do not match the file`);
      continue;
    }
    if (pos === 'ambiguous') {
      problems.push(`${name}: hunk ${h + 1} matches more than one place in the file`);
      continue;
    }
    // Every change must lie inside the code that was sent.
    let j = pos;
    for (const l of hunk.lines) {
      if (l.kind === ' ') j += 1;
      else if (l.kind === '-') {
        if (!insideRanges(j + 1, ranges)) problems.push(`${name}: hunk ${h + 1} removes line ${j + 1}, outside the code that was sent`);
        j += 1;
      } else if (!ranges.some((r) => j >= r.start - 1 && j <= r.end)) {
        problems.push(`${name}: hunk ${h + 1} adds code after line ${j}, outside the code that was sent`);
      }
    }
    for (let k = cursor; k < pos; k++) out.push({ text: file.lines[k] ?? '', eol: file.eols[k] ?? '' });
    const oldLines = old.length;
    const newLines = hunk.lines.filter((l) => l.kind !== '-').length;
    const oldStart = oldLines === 0 ? pos : pos + 1;
    const newStart = newLines === 0 ? pos + delta : pos + delta + 1;
    rendered.push(`@@ -${oldStart},${oldLines} +${newStart},${newLines} @@`);
    j = pos;
    for (const l of hunk.lines) {
      if (l.kind === ' ') {
        out.push({ text: file.lines[j] ?? '', eol: file.eols[j] ?? '' });
        rendered.push(` ${file.display[j] ?? ''}`);
        j += 1;
      } else if (l.kind === '-') {
        rendered.push(`-${file.display[j] ?? ''}`);
        removed += 1;
        j += 1;
      } else {
        out.push({ text: l.text, eol: file.eol });
        rendered.push(`+${escapeCodeLine(l.text)}`);
        added += 1;
      }
    }
    delta += newLines - oldLines;
    cursor = j;
  }
  if (problems.length > 0) return { problems };
  for (let k = cursor; k < file.lines.length; k++) out.push({ text: file.lines[k] ?? '', eol: file.eols[k] ?? '' });
  // Every line but the last ends with a line ending; the last ends as the original's did.
  const endsWithNewline = (file.eols.at(-1) ?? '') !== '';
  for (let k = 0; k < out.length; k++) {
    const line = out[k] as Line;
    if (k < out.length - 1) {
      if (line.eol === '') line.eol = file.eol;
    } else {
      line.eol = endsWithNewline ? (line.eol === '' ? file.eol : line.eol) : '';
    }
  }
  const content = Buffer.from(`${file.bom ? '\ufeff' : ''}${out.map((l) => l.text + l.eol).join('')}`, 'utf8');
  if (content.length > MAX_FIX_FILE_BYTES) return { problems: [`${name}: the changed file would be larger than ${MAX_FIX_FILE_BYTES} bytes`] };
  if (content.length - file.bytes.length > limits.maxGrowthBytes) {
    return { problems: [`${name}: the change adds more than ${limits.maxGrowthBytes} bytes`] };
  }
  return {
    change: { file, content, added, removed, diff: rendered.join('\n') },
    changed: added + removed,
  };
}

/** Validate a diff against what the fix may touch. Never throws. */
export function validateFix(diffText: string, scope: FixScope, limits: FixLimits = DEFAULT_FIX_LIMITS): FixValidation {
  const parsed = parseUnifiedDiff(diffText, { ...DEFAULT_DIFF_LIMITS, maxBytes: limits.maxDiffBytes });
  if (!parsed.ok) return parsed;
  if (parsed.files.length === 0) return { ok: false, problems: ['the answer holds no file change'] };
  const problems: string[] = [];
  const changes: FileChange[] = [];
  const seen = new Set<string>();
  let changed = 0;
  for (const [index, patch] of parsed.files.entries()) {
    const label = `file ${index + 1}`;
    if (patch.badPath !== undefined) {
      problems.push(`${label}: a path cannot be read (${escapeCodeLine(patch.badPath)})`);
      continue;
    }
    if (patch.binary) problems.push(`${label}: binary changes are not allowed`);
    for (const header of patch.extended) {
      if (/^(old|new) mode /.test(header)) problems.push(`${label}: changes a file mode (a fix never makes a file executable)`);
      else if (header.startsWith('new file mode')) problems.push(`${label}: creates a new file`);
      else if (header.startsWith('deleted file mode')) problems.push(`${label}: deletes a file`);
      else if (!header.startsWith('index ')) problems.push(`${label}: renames or copies a file`);
    }
    if (patch.oldPath === undefined || patch.newPath === undefined) {
      if (!patch.binary && patch.extended.length === 0) problems.push(`${label}: has no file header (--- and +++)`);
      continue;
    }
    if (patch.oldPath === null && patch.newPath === null) {
      problems.push(`${label}: has no file path`);
      continue;
    }
    if (patch.oldPath === null) {
      problems.push(`${label}: creates a new file`);
      continue;
    }
    if (patch.newPath === null) {
      problems.push(`${label}: deletes a file`);
      continue;
    }
    let from = patch.oldPath;
    let to = patch.newPath;
    if (from.startsWith('a/') && to.startsWith('b/')) {
      from = from.slice(2);
      to = to.slice(2);
    }
    if (from !== to) {
      problems.push(`${label}: renames ${escapeCodeLine(from)} to ${escapeCodeLine(to)}`);
      continue;
    }
    const rel = from;
    const pathIssue = pathProblem(rel) ?? protectedPath(rel);
    if (pathIssue) {
      problems.push(`${escapeCodeLine(rel)}: ${pathIssue}`);
      continue;
    }
    const file = scope.files.get(rel);
    if (!file) {
      problems.push(`${escapeCodeLine(rel)}: not one of the files on the finding's witness that were sent`);
      continue;
    }
    if (seen.has(rel)) {
      problems.push(`${escapeCodeLine(rel)}: changed more than once in the diff`);
      continue;
    }
    seen.add(rel);
    if (patch.hunks.length === 0) {
      problems.push(`${escapeCodeLine(rel)}: has no hunk`);
      continue;
    }
    const result = applyFile(file, patch.hunks, scope.ranges.get(rel) ?? [], limits);
    if ('problems' in result) {
      problems.push(...result.problems);
      continue;
    }
    changed += result.changed;
    if (!result.change.content.equals(file.bytes)) changes.push(result.change);
  }
  if (problems.length > 0) return { ok: false, problems };
  if (changed > limits.maxChangedLines) {
    return { ok: false, problems: [`the diff changes ${changed} lines; at most ${limits.maxChangedLines} are allowed`] };
  }
  if (changes.length === 0) return { ok: false, problems: ['the diff changes nothing'] };
  return { ok: true, changes, diff: changes.map((c) => c.diff).join('\n') };
}
