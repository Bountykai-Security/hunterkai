/**
 * Reading the files a fix may change, and choosing the excerpts a fix request sends.
 *
 * A file is read only when its repository-relative path is clean (no absolute path, no `..`, no
 * control characters), the path is not protected (see [`protectedPath`]), it lies inside the
 * repository root with no symbolic link on the way, it is a regular file of bounded size with no
 * other hard link, and it is UTF-8 text. Lines keep their own line endings and a leading
 * byte-order mark, so a fix can be written back byte for byte.
 *
 * Excerpts cover the functions on the finding's witness: the block that encloses each witness
 * line, found from the indentation of the code (Python `def` and `class` blocks; braces of
 * JavaScript and TypeScript functions), or a window of lines around it when no block is found.
 * They are capped per file and in total, and the block search has a fixed work bound.
 *
 * @module
 */

import { createHash } from 'node:crypto';
import { lstat, readFile, realpath } from 'node:fs/promises';
import path from 'node:path';

import { errorCode } from '../../errors.js';
import { isPathInside } from '../../paths.js';
import type { LineRange } from '../events.js';
import { maskFileLines } from './secret-mask.js';

/** Largest file a fix reads or changes. */
export const MAX_FIX_FILE_BYTES = 1024 * 1024;
/** Lines of context around a witness line when no enclosing block is found. */
const WINDOW_LINES = 20;
/** Largest enclosing block used whole. */
const MAX_BLOCK_LINES = 250;
/** How far one block search walks. */
const MAX_SCAN_LINES = 4000;
/** Line visits one excerpt computation may spend before it falls back to windows. */
const MAX_BLOCK_WORK = 200_000;
/** Longest line tested as a block header. */
const MAX_HEADER_LINE_CHARS = 1000;
/** Witness lines of one file used to choose excerpts. */
const MAX_FOCUS_LINES = 64;

/** A file of the repository, read for a fix. */
export interface SourceFile {
  /** Repository-relative path with forward slashes. */
  readonly rel: string;
  /** Absolute path. */
  readonly abs: string;
  /** The bytes as read. */
  readonly bytes: Buffer;
  /** SHA-256 of the bytes. */
  readonly sha256: string;
  /** Permission bits, kept when the file is rewritten. */
  readonly mode: number;
  /** The lines, without line endings (and without the byte-order mark). */
  readonly lines: readonly string[];
  /** The ending of each line: `\n`, `\r\n`, `\r`, or `` for a last line without one. */
  readonly eols: readonly string[];
  readonly bom: boolean;
  /** The ending added lines get: the most common one of the file. */
  readonly eol: string;
  /** What the model sees of each line: secrets masked, unsafe characters escaped. */
  readonly display: readonly string[];
  /** Masks on each line. */
  readonly masks: readonly number[];
}

/** Why a path cannot be used, or `undefined` when it is clean. */
export function pathProblem(rel: string): string | undefined {
  if (rel.length === 0) return 'the path is empty';
  if (rel.length > 1024) return 'the path is too long';
  if (/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(rel)) return 'the path contains control or invisible characters';
  if (rel.includes('\\')) return 'the path contains a backslash';
  if (rel.startsWith('/') || /^[A-Za-z]:/.test(rel)) return 'the path is absolute';
  const segments = rel.split('/');
  if (segments.some((s) => s === '' || s === '.' || s === '..')) return 'the path has an empty, "." or ".." segment';
  return undefined;
}

/** Extensions of the files the engine parses as code (`FileKind::is_code` in `hunterkai-core`). */
export const SOURCE_EXTENSIONS: ReadonlySet<string> = new Set(['py', 'pyw', 'js', 'mjs', 'cjs', 'jsx', 'ts', 'mts', 'cts', 'tsx', 'vue', 'svelte']);

/** Dependency lockfiles, by the names `hunterkai-core` classifies as lockfiles. */
const LOCKFILE_NAMES = new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lockb',
  'bun.lock',
  'poetry.lock',
  'pipfile.lock',
  'uv.lock',
  'pdm.lock',
]);

/**
 * Package manifests, by the names `hunterkai-core` classifies as manifests, plus `setup.py`: a
 * Python file, but one that declares a package and runs when it is installed.
 */
const MANIFEST_NAMES = new Set(['package.json', 'requirements.txt', 'pyproject.toml', 'pipfile', 'setup.cfg', 'setup.py']);

/**
 * Why a path is protected from fixes, or `undefined`. A fix never changes:
 *
 * - HunterKai's own in-tree configuration (`.hunterkai/`);
 * - version-control metadata (`.git/`) or CI and workflow configuration (`.github/`);
 * - dependency lockfiles and package manifests;
 * - hidden files and files in hidden directories, where tool, CI and hook configuration lives;
 * - type declarations, and anything that is not Python, JavaScript or TypeScript source.
 *
 * Names are compared case-insensitively, which only makes the check stricter.
 */
export function protectedPath(rel: string): string | undefined {
  const segments = rel.toLowerCase().split('/');
  const name = segments.at(-1) ?? '';
  if (segments.includes('.hunterkai')) return 'it is HunterKai configuration (.hunterkai/)';
  if (segments.includes('.git')) return 'it is version-control metadata (.git/)';
  if (segments[0] === '.github') return 'it is CI or workflow configuration (.github/)';
  if (LOCKFILE_NAMES.has(name)) return 'it is a dependency lockfile';
  if (MANIFEST_NAMES.has(name) || (name.startsWith('requirements') && name.endsWith('.txt'))) {
    return 'it is a package manifest';
  }
  if (segments.some((s) => s.startsWith('.'))) {
    return 'it is a hidden file or lies in a hidden directory, where tool, CI and hook configuration lives';
  }
  if (/\.d\.[mc]?ts$/.test(name) || name.endsWith('.pyi')) return 'it is a type declaration file';
  const dot = name.lastIndexOf('.');
  if (dot <= 0 || !SOURCE_EXTENSIONS.has(name.slice(dot + 1))) {
    return 'a fix changes only Python, JavaScript and TypeScript source files';
  }
  return undefined;
}

/** Split text into lines, keeping each line's ending. */
export function splitLines(text: string): { lines: string[]; eols: string[] } {
  const lines: string[] = [];
  const eols: string[] = [];
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text.charCodeAt(i);
    if (ch === 10 || ch === 13) {
      const crlf = ch === 13 && text.charCodeAt(i + 1) === 10;
      lines.push(text.slice(start, i));
      eols.push(crlf ? '\r\n' : ch === 13 ? '\r' : '\n');
      if (crlf) i += 1;
      start = i + 1;
    }
  }
  if (start < text.length) {
    lines.push(text.slice(start));
    eols.push('');
  }
  return { lines, eols };
}

/** Escape what must not reach a prompt or a terminal raw: every control and format character but tab. */
export function escapeCodeLine(line: string): string {
  return line.replace(/(?!\t)[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, (ch) => `\\u{${(ch.codePointAt(0) ?? 0).toString(16)}}`);
}

/** The most common line ending of a file (LF when there is none). */
function dominantEol(eols: readonly string[]): string {
  const counts = new Map<string, number>();
  for (const eol of eols) if (eol !== '') counts.set(eol, (counts.get(eol) ?? 0) + 1);
  let best = '\n';
  let most = 0;
  for (const [eol, n] of counts) {
    if (n > most) {
      best = eol;
      most = n;
    }
  }
  return best;
}

/** A file could not be read for a fix. */
export interface FileRefusal {
  readonly refused: string;
}

/** A repository file that passed the path checks. */
export interface CheckedFile {
  readonly abs: string;
  readonly mode: number;
  readonly size: number;
}

/**
 * Check that `rel` names a regular file inside `root` that a fix may touch: a clean path that is
 * not protected, no symbolic link on the way, no other hard link, and at most
 * `MAX_FIX_FILE_BYTES`. It runs again right before a file is written.
 */
export async function checkRepositoryFile(root: string, rel: string, platform: NodeJS.Platform): Promise<CheckedFile | FileRefusal> {
  const problem = pathProblem(rel) ?? protectedPath(rel);
  if (problem) return { refused: problem };
  // On Windows these name devices or alternate data streams, never a plain file.
  if (platform === 'win32' && /[<>:"|?*]/.test(rel)) return { refused: 'the path contains a character Windows reserves' };
  const abs = path.join(root, ...rel.split('/'));
  let info;
  try {
    info = await lstat(abs);
  } catch (error) {
    return { refused: errorCode(error) === 'ENOENT' ? 'the file does not exist' : 'the file cannot be read' };
  }
  if (info.isSymbolicLink()) return { refused: 'the file is a symbolic link' };
  if (!info.isFile()) return { refused: 'it is not a regular file' };
  if (info.nlink > 1) return { refused: 'the file has other hard links, so a change could reach outside the repository' };
  if (info.size > MAX_FIX_FILE_BYTES) return { refused: `the file is larger than ${MAX_FIX_FILE_BYTES} bytes` };
  let real: string;
  try {
    real = await realpath(abs);
  } catch {
    return { refused: 'the file cannot be resolved' };
  }
  const fold = platform === 'win32' || platform === 'darwin';
  const same = fold ? real.toLowerCase() === abs.toLowerCase() : real === abs;
  if (!same || !isPathInside(real, root, platform)) {
    return { refused: 'a directory on its path is a symbolic link, or it lies outside the repository' };
  }
  return { abs, mode: info.mode & 0o7777, size: info.size };
}

/**
 * Read a repository file for a fix. `secretLines` holds the 0-based indexes of the lines the
 * engine's secret findings cover; they are masked whole.
 */
export async function readSourceFile(
  root: string,
  rel: string,
  platform: NodeJS.Platform,
  secretLines: ReadonlySet<number> = new Set(),
): Promise<SourceFile | FileRefusal> {
  const checked = await checkRepositoryFile(root, rel, platform);
  if ('refused' in checked) return checked;
  const { abs } = checked;
  let bytes: Buffer;
  try {
    bytes = await readFile(abs);
  } catch {
    return { refused: 'the file cannot be read' };
  }
  if (bytes.length > MAX_FIX_FILE_BYTES) return { refused: `the file is larger than ${MAX_FIX_FILE_BYTES} bytes` };
  if (bytes.includes(0)) return { refused: 'it is a binary file' };
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return { refused: 'it is not UTF-8 text' };
  }
  const bom = text.startsWith('\ufeff');
  const body = bom ? text.slice(1) : text;
  const { lines, eols } = splitLines(body);
  const masked = maskFileLines(lines, secretLines);
  return {
    rel,
    abs,
    bytes,
    sha256: createHash('sha256').update(bytes).digest('hex'),
    mode: checked.mode,
    lines,
    eols,
    bom,
    eol: dominantEol(eols),
    display: masked.lines.map(escapeCodeLine),
    masks: masked.counts,
  };
}

/** How a file's blocks are found. */
type BlockStyle = 'indent' | 'brace' | 'none';

function blockStyle(rel: string): BlockStyle {
  const ext = path.posix.extname(rel).toLowerCase();
  if (ext === '.py' || ext === '.pyw') return 'indent';
  if (['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts', '.vue', '.svelte'].includes(ext)) return 'brace';
  return 'none';
}

function indentOf(line: string): number {
  let n = 0;
  for (const ch of line) {
    if (ch === ' ') n += 1;
    else if (ch === '\t') n += 8 - (n % 8);
    else break;
  }
  return n;
}

function blank(line: string | undefined): boolean {
  return line === undefined || line.trim() === '';
}

/** A fixed amount of line visits shared by the block searches of one excerpt computation. */
class WorkBound {
  private left: number;

  constructor(limit: number) {
    this.left = limit;
  }

  /** Spend one visit; false once the bound is used up. */
  spend(): boolean {
    this.left -= 1;
    return this.left >= 0;
  }
}

const PY_HEADER = /^[ \t]*(?:async[ \t]+def|def|class)[ \t(:]/;

function isPythonHeader(line: string): boolean {
  return line.length <= MAX_HEADER_LINE_CHARS && PY_HEADER.test(line);
}

/** The Python `def` or `class` block around `focus` (0-based), as [start, end] indexes. */
function indentBlock(lines: readonly string[], focus: number, work: WorkBound): [number, number] | undefined {
  let probe = focus;
  while (probe < lines.length && blank(lines[probe]) && probe - focus < MAX_SCAN_LINES) {
    if (!work.spend()) return undefined;
    probe += 1;
  }
  const focusIndent = probe < lines.length ? indentOf(lines[probe] ?? '') : 0;
  let header = -1;
  for (let i = focus; i >= 0 && focus - i <= MAX_SCAN_LINES; i--) {
    if (!work.spend()) return undefined;
    const line = lines[i] ?? '';
    if (blank(line)) continue;
    if (isPythonHeader(line) && (i === focus || indentOf(line) < focusIndent)) {
      header = i;
      break;
    }
  }
  if (header < 0) return undefined;
  let start = header;
  const headerIndent = indentOf(lines[header] ?? '');
  while (start > 0 && header - start < 64 && /^[ \t]*@/.test(lines[start - 1] ?? '') && indentOf(lines[start - 1] ?? '') === headerIndent) {
    start -= 1;
  }
  let end = header;
  let inString: string | undefined;
  for (let j = header + 1; j < lines.length && j - header <= MAX_SCAN_LINES; j++) {
    if (!work.spend()) return undefined;
    const line = lines[j] ?? '';
    const quotes = line.length <= MAX_HEADER_LINE_CHARS ? ((line.match(/"""|'''/g) ?? []) as string[]) : [];
    if (inString !== undefined) {
      end = j;
      if (quotes.filter((q) => q === inString).length % 2 === 1) inString = undefined;
      continue;
    }
    if (blank(line)) continue;
    const trimmed = line.trimStart();
    // A closing bracket continues the statement above it (a long signature or call).
    if (indentOf(line) <= headerIndent && !/^[)\]}]/.test(trimmed)) break;
    end = j;
    for (const q of ['"""', "'''"]) {
      if (quotes.filter((x) => x === q).length % 2 === 1) inString = q;
    }
  }
  return [start, end];
}

/** Words that open a block but never a function. */
const CONTROL_WORDS = new Set(['if', 'for', 'while', 'switch', 'catch', 'with', 'return', 'else', 'do', 'try', 'finally', 'await', 'new', 'typeof']);

/** A method or function signature: modifiers, a name, type parameters, then the parameter list. */
const SIGNATURE =
  /^(?:(?:export|default|public|private|protected|static|async|override|readonly|get|set)[ \t]+){0,8}(#?[A-Za-z_$][\w$]{0,200})[ \t]{0,8}(?:<[^<>]{0,200}>)?[ \t]{0,8}\(/;

/** True for a line that opens a JavaScript or TypeScript function. */
function isJsHeader(line: string): boolean {
  if (line.length > MAX_HEADER_LINE_CHARS) return false;
  const trimmed = line.trim();
  if (trimmed === '') return false;
  if (/\bfunction\b/.test(trimmed)) return true;
  const opens = trimmed.endsWith('{');
  if (trimmed.endsWith('=>') || (opens && trimmed.includes('=>'))) return true;
  if (!opens) return false;
  const match = SIGNATURE.exec(trimmed);
  return match !== null && !CONTROL_WORDS.has(match[1] ?? '');
}

/** The brace-delimited function around `focus` (0-based), as [start, end] indexes. */
function braceBlock(lines: readonly string[], focus: number, work: WorkBound): [number, number] | undefined {
  let probe = focus;
  while (probe < lines.length && blank(lines[probe]) && probe - focus < MAX_SCAN_LINES) {
    if (!work.spend()) return undefined;
    probe += 1;
  }
  const focusIndent = probe < lines.length ? indentOf(lines[probe] ?? '') : 0;
  for (let i = focus; i >= 0 && focus - i <= MAX_SCAN_LINES; i--) {
    if (!work.spend()) return undefined;
    const line = lines[i] ?? '';
    if (blank(line) || !isJsHeader(line)) continue;
    const headerIndent = indentOf(line);
    if (i !== focus && headerIndent >= focusIndent) continue;
    for (let j = i + 1; j < lines.length && j - i <= MAX_SCAN_LINES; j++) {
      if (!work.spend()) return undefined;
      const next = lines[j] ?? '';
      if (blank(next)) continue;
      const indent = indentOf(next);
      if (indent === headerIndent && /^[}\])]/.test(next.trimStart())) {
        if (j >= focus) return [i, j];
        break;
      }
      if (indent < headerIndent) {
        if (j - 1 >= focus) return [i, j - 1];
        break;
      }
    }
  }
  return undefined;
}

/** Merge ranges that overlap or nearly touch. */
export function mergeRanges(ranges: readonly LineRange[], gap = 3): LineRange[] {
  const sorted = [...ranges].sort((a, b) => a.start - b.start || a.end - b.end);
  const out: LineRange[] = [];
  for (const r of sorted) {
    const last = out.at(-1);
    if (last && r.start <= last.end + gap + 1) out[out.length - 1] = { start: last.start, end: Math.max(last.end, r.end) };
    else out.push({ ...r });
  }
  return out;
}

/** Lines covered by ranges. */
export function rangeLines(ranges: readonly LineRange[]): number {
  return ranges.reduce((n, r) => n + (r.end - r.start + 1), 0);
}

/**
 * The excerpts (1-based, inclusive line ranges) of `file` around the witness lines `focus`
 * (1-based), at most `maxLines` lines in all.
 */
export function excerptRanges(file: SourceFile, focus: readonly number[], maxLines: number): LineRange[] {
  const count = file.lines.length;
  const lines = [...new Set(focus.filter((n) => Number.isSafeInteger(n) && n >= 1 && n <= count))]
    .sort((a, b) => a - b)
    .slice(0, MAX_FOCUS_LINES);
  if (count === 0 || lines.length === 0 || maxLines <= 0) return [];
  const style = blockStyle(file.rel);
  const work = new WorkBound(MAX_BLOCK_WORK);
  const window = (n: number, radius: number): LineRange => ({ start: Math.max(1, n - radius), end: Math.min(count, n + radius) });
  const blocks: LineRange[] = lines.map((n) => {
    const found =
      style === 'indent' ? indentBlock(file.lines, n - 1, work) : style === 'brace' ? braceBlock(file.lines, n - 1, work) : undefined;
    if (found && found[1] - found[0] + 1 <= MAX_BLOCK_LINES) return { start: found[0] + 1, end: found[1] + 1 };
    return window(n, WINDOW_LINES);
  });
  let merged = mergeRanges(blocks);
  if (rangeLines(merged) <= maxLines) return merged;
  // Too much: fall back to windows around the witness lines, shrinking until they fit.
  for (let radius = WINDOW_LINES; radius >= 0; radius = radius > 4 ? Math.floor(radius / 2) : radius - 1) {
    merged = mergeRanges(lines.map((n) => window(n, radius)), 0);
    if (rangeLines(merged) <= maxLines) return merged;
  }
  return mergeRanges(lines.slice(0, maxLines).map((n) => window(n, 0)), 0);
}

/** Render excerpts with line numbers, as the model sees them. */
export function renderExcerpts(file: SourceFile, ranges: readonly LineRange[]): string {
  const width = String(ranges.at(-1)?.end ?? 1).length;
  const out: string[] = [];
  for (const [k, r] of ranges.entries()) {
    if (k > 0) out.push(`${' '.repeat(width)} | ...`);
    for (let n = r.start; n <= r.end; n++) out.push(`${String(n).padStart(width)} | ${file.display[n - 1] ?? ''}`);
  }
  return out.join('\n');
}

/** Masks in the lines `ranges` cover. */
export function maskedInRanges(file: SourceFile, ranges: readonly LineRange[]): number {
  let total = 0;
  for (const r of ranges) for (let n = r.start; n <= r.end; n++) total += file.masks[n - 1] ?? 0;
  return total;
}
