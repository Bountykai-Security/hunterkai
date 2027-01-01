/**
 * A parser of unified diffs, as a model writes them for a fix.
 *
 * It reads plain unified diffs and git-style diffs (`diff --git` with its extended header lines),
 * records every header a fix must not use (mode changes, new or deleted files, renames, copies,
 * binary patches) so the validator can refuse them, and accepts hunk headers whose line counts
 * are wrong: the counts are recomputed from the hunk's lines. Size, line, file and hunk counts
 * are capped before any work.
 *
 * @module
 */

/** One line of a hunk. */
export interface DiffLine {
  /** `' '` context, `-` removed, `+` added. */
  readonly kind: ' ' | '-' | '+';
  readonly text: string;
}

/** One hunk, with the line numbers its header claims. */
export interface Hunk {
  readonly oldStart: number;
  readonly oldCount: number;
  readonly newStart: number;
  readonly newCount: number;
  readonly lines: readonly DiffLine[];
}

/** The change of one file. A path is `null` for `/dev/null` and `undefined` when not given. */
export interface FilePatch {
  oldPath: string | null | undefined;
  newPath: string | null | undefined;
  /** Git extended header lines (`old mode 100644`, `rename from x`...). */
  readonly extended: string[];
  binary: boolean;
  readonly hunks: Hunk[];
  /** A path that could not be read (bad quoting), kept for the error message. */
  badPath?: string;
}

/** Caps of one diff. */
export interface DiffLimits {
  readonly maxBytes: number;
  readonly maxLines: number;
  readonly maxFiles: number;
  readonly maxHunks: number;
}

/** Default caps: 128 KiB, 4,000 lines, 16 files, 200 hunks. */
export const DEFAULT_DIFF_LIMITS: DiffLimits = { maxBytes: 128 * 1024, maxLines: 4000, maxFiles: 16, maxHunks: 200 };

/** A parsed diff, or why it could not be read. */
export type ParsedDiff = { readonly ok: true; readonly files: readonly FilePatch[] } | { readonly ok: false; readonly problems: readonly string[] };

const EXTENDED = /^(old mode|new mode|deleted file mode|new file mode|similarity index|dissimilarity index|rename from|rename to|copy from|copy to|index) /;
const HUNK_HEADER = /^@@ -(\d{1,9})(?:,(\d{1,9}))? \+(\d{1,9})(?:,(\d{1,9}))? @@/;

/** Read a path of a `---` or `+++` line: git's C-style quoting, a tab-separated timestamp, `/dev/null`. */
export function parseDiffPath(raw: string): { path: string | null } | { bad: string } {
  let value = raw;
  if (value.startsWith('"')) {
    const bytes: number[] = [];
    let i = 1;
    let closed = false;
    while (i < value.length) {
      const ch = value[i] as string;
      if (ch === '"') {
        closed = true;
        break;
      }
      if (ch === '\\') {
        const next = value[i + 1] ?? '';
        const simple: Record<string, number> = { '\\': 0x5c, '"': 0x22, t: 0x09, n: 0x0a, r: 0x0d, a: 0x07, b: 0x08, f: 0x0c, v: 0x0b };
        if (next in simple) {
          bytes.push(simple[next] as number);
          i += 2;
          continue;
        }
        const octal = /^[0-7]{3}/.exec(value.slice(i + 1, i + 4));
        if (octal) {
          bytes.push(Number.parseInt(octal[0], 8));
          i += 4;
          continue;
        }
        return { bad: raw.slice(0, 200) };
      }
      bytes.push(...Buffer.from(ch, 'utf8'));
      i += 1;
    }
    if (!closed) return { bad: raw.slice(0, 200) };
    try {
      value = new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(bytes));
    } catch {
      return { bad: raw.slice(0, 200) };
    }
  } else {
    const tab = value.indexOf('\t');
    if (tab !== -1) value = value.slice(0, tab);
    value = value.trimEnd();
  }
  return { path: value === '/dev/null' ? null : value };
}

function newPatch(): FilePatch {
  return { oldPath: undefined, newPath: undefined, extended: [], binary: false, hunks: [] };
}

/** Parse a unified diff. */
export function parseUnifiedDiff(text: string, limits: DiffLimits = DEFAULT_DIFF_LIMITS): ParsedDiff {
  if (Buffer.byteLength(text, 'utf8') > limits.maxBytes) {
    return { ok: false, problems: [`the diff is larger than ${limits.maxBytes} bytes`] };
  }
  const lines = text.split('\n').map((l) => (l.endsWith('\r') ? l.slice(0, -1) : l));
  if (lines.at(-1) === '') lines.pop();
  if (lines.length > limits.maxLines) return { ok: false, problems: [`the diff has more than ${limits.maxLines} lines`] };

  const files: FilePatch[] = [];
  let current: FilePatch | undefined;
  let hunks = 0;
  let i = 0;
  const fail = (problem: string): ParsedDiff => ({ ok: false, problems: [problem] });

  while (i < lines.length) {
    const line = lines[i] as string;
    if (line.startsWith('diff --git ')) {
      current = newPatch();
      files.push(current);
      i += 1;
      continue;
    }
    if (current && current.oldPath === undefined && EXTENDED.test(line)) {
      current.extended.push(line);
      i += 1;
      continue;
    }
    if (line.startsWith('Binary files ') || line === 'GIT binary patch') {
      if (!current) {
        current = newPatch();
        files.push(current);
      }
      current.binary = true;
      i += 1;
      continue;
    }
    if (line.startsWith('--- ') && (lines[i + 1] ?? '').startsWith('+++ ')) {
      if (!current || current.oldPath !== undefined) {
        current = newPatch();
        files.push(current);
      }
      const from = parseDiffPath(line.slice(4));
      const to = parseDiffPath((lines[i + 1] as string).slice(4));
      if ('bad' in from || 'bad' in to) {
        current.badPath = 'bad' in from ? from.bad : 'bad' in to ? to.bad : '';
        current.oldPath = null;
        current.newPath = null;
      } else {
        current.oldPath = from.path;
        current.newPath = to.path;
      }
      i += 2;
      continue;
    }
    if (line.startsWith('@@')) {
      if (!current || current.newPath === undefined) return fail(`line ${i + 1}: a hunk comes before its file header (--- and +++)`);
      const header = HUNK_HEADER.exec(line);
      if (!header) return fail(`line ${i + 1}: a malformed hunk header`);
      hunks += 1;
      if (hunks > limits.maxHunks) return fail(`the diff has more than ${limits.maxHunks} hunks`);
      const oldCount = header[2] === undefined ? 1 : Number(header[2]);
      const newCount = header[4] === undefined ? 1 : Number(header[4]);
      i += 1;
      const body: DiffLine[] = [];
      let oldSeen = 0;
      let newSeen = 0;
      while (i < lines.length) {
        const l = lines[i] as string;
        const wanted = oldSeen < oldCount || newSeen < newCount;
        if (l.startsWith('\\')) {
          // "\ No newline at end of file": the file's own ending is kept, so it is only skipped.
          i += 1;
          continue;
        }
        if (l.startsWith('@@') || l.startsWith('diff --git ')) break;
        const nextIsHeader = l.startsWith('--- ') && (lines[i + 1] ?? '').startsWith('+++ ');
        // A file header followed by a hunk ends this hunk even when its counts promised more lines.
        if (nextIsHeader && (lines[i + 2] ?? '').startsWith('@@')) break;
        if (!wanted && (nextIsHeader || !/^[ +-]/.test(l))) break;
        if (l === '') {
          // An empty context line whose leading space was lost.
          body.push({ kind: ' ', text: '' });
          oldSeen += 1;
          newSeen += 1;
          i += 1;
          continue;
        }
        const kind = l[0];
        if (kind !== ' ' && kind !== '-' && kind !== '+') break;
        if (kind !== '+') oldSeen += 1;
        if (kind !== '-') newSeen += 1;
        body.push({ kind, text: l.slice(1) });
        i += 1;
      }
      if (body.length === 0) return fail(`the hunk at line ${i} is empty`);
      current.hunks.push({
        oldStart: Number(header[1]),
        oldCount: body.filter((b) => b.kind !== '+').length,
        newStart: Number(header[3]),
        newCount: body.filter((b) => b.kind !== '-').length,
        lines: body,
      });
      continue;
    }
    if (line.trim() === '' || files.length === 0) {
      // Blank lines between files, and text before the first file header, are not part of a change.
      i += 1;
      continue;
    }
    return fail(`line ${i + 1} is not part of a unified diff`);
  }
  if (files.length > limits.maxFiles) return fail(`the diff changes more than ${limits.maxFiles} files`);
  return { ok: true, files };
}
