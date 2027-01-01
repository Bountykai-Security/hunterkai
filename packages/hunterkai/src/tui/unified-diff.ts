/**
 * Reading a unified diff for display: each line typed (file header, hunk header, addition,
 * removal, context) and escaped, so the app can colour it. The diff comes from a model, so every
 * line is untrusted text. A line is never cut: the user approves what these lines show.
 *
 * @module
 */

import { displayLine, reviewLine } from './sanitize.js';

/** The role of one diff line. */
export type DiffLineKind = 'file' | 'hunk' | 'add' | 'remove' | 'context' | 'note';

/** One escaped diff line. */
export interface DiffLine {
  kind: DiffLineKind;
  text: string;
}

/** A parsed diff. */
export interface ParsedDiff {
  lines: DiffLine[];
  /** Files named by `+++` headers (escaped), in order. */
  files: string[];
  added: number;
  removed: number;
  /** Lines left out because the diff was longer than `maxLines`. */
  omitted: number;
}

/** Most diff lines kept for display. */
export const MAX_DIFF_LINES = 5000;

const HUNK_HEADER = /^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@/;

function count(value: string | undefined): number {
  if (value === undefined) return 1;
  const n = Number(value);
  return Number.isSafeInteger(n) && n >= 0 ? n : 0;
}

/**
 * Parse a unified diff. Inside a hunk, its header's line counts decide where the hunk ends, so a
 * removed line that starts with `--` is never mistaken for a file header. Lines beyond `maxLines`
 * are counted, not kept.
 */
export function parseUnifiedDiff(text: string, maxLines = MAX_DIFF_LINES): ParsedDiff {
  const raw = text.replace(/\r\n?/g, '\n').replace(/\n$/, '').split('\n');
  const lines: DiffLine[] = [];
  const files: string[] = [];
  let added = 0;
  let removed = 0;
  let oldLeft = 0;
  let newLeft = 0;
  for (const line of raw) {
    let kind: DiffLineKind;
    const inHunk = oldLeft > 0 || newLeft > 0;
    const header = HUNK_HEADER.exec(line);
    if (header) {
      kind = 'hunk';
      oldLeft = count(header[1]);
      newLeft = count(header[2]);
    } else if (inHunk && line.startsWith('+')) {
      kind = 'add';
      newLeft -= 1;
    } else if (inHunk && line.startsWith('-')) {
      kind = 'remove';
      oldLeft -= 1;
    } else if (line.startsWith('\\')) {
      kind = 'note';
    } else if (inHunk && (line.startsWith(' ') || line.length === 0)) {
      kind = 'context';
      oldLeft -= 1;
      newLeft -= 1;
    } else if (line.startsWith('+') && !line.startsWith('+++ ')) {
      kind = 'add';
    } else if (line.startsWith('-') && !line.startsWith('--- ')) {
      kind = 'remove';
    } else {
      kind = line.startsWith(' ') ? 'context' : 'file';
      oldLeft = 0;
      newLeft = 0;
    }
    oldLeft = Math.max(0, oldLeft);
    newLeft = Math.max(0, newLeft);
    if (kind === 'add') added += 1;
    if (kind === 'remove') removed += 1;
    if (kind === 'file' && line.startsWith('+++ ') && files.length < 100) {
      files.push(displayLine(line.slice(4).replace(/^b\//, ''), 300));
    }
    if (lines.length < maxLines) lines.push({ kind, text: reviewLine(line) });
  }
  return { lines, files, added, removed, omitted: Math.max(0, raw.length - lines.length) };
}
