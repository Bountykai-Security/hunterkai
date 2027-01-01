/**
 * Masking of secrets in the code a fix request sends.
 *
 * Five checks decide what is masked:
 *
 * 1. the lines of the engine's own secret findings in the file (from the scan the fix is based
 *    on), which carry the engine's data-driven knowledge of credential formats. Each such line is
 *    masked whole, keeping its indentation, so a span measured on differently normalised text
 *    can never leave part of a secret visible;
 * 2. every line of a PEM private-key block;
 * 3. generic shapes HunterKai checks itself: a quoted value assigned to a name that says it holds
 *    a credential, also inside another quoted value (a command line, a connection string, JSON in a
 *    string), and the password of a URL;
 * 4. the CLI's redactor: each part of the line it would redact is masked when that part is itself
 *    a registered key or key-shaped, or does not look like code. (The redactor also matches
 *    `name = value` pairs for log lines; in code that pattern would hit ordinary expressions such
 *    as `token = request.headers.get(...)`, which are left alone.)
 * 5. a line longer than 4,000 characters is masked whole: it is not code a person reviews, and
 *    no pattern is run over it.
 *
 * Text the engine renders about a finding ([`maskEvidence`]) goes through checks 3 and 4 as well,
 * and through two of its own, because the engine quotes a source line on one line and cuts it: a
 * private key anywhere in a line, and a credential whose end was cut off.
 *
 * Checks 3 and 4 find ranges of the line as it is written, and the ranges are masked together. So the
 * mask of a value never hides the quote or the name by which a credential around it is found.
 *
 * A value that the engine masked already is left as it is; one that holds more than the engine's mask
 * is masked.
 *
 * A mask shows the length only, never a prefix or a digest. Masking is deterministic, so a line
 * the model copies back as context can be matched to the file again. Every pattern has bounded
 * repetition, so a hostile line costs linear time.
 *
 * @module
 */

import { REDACTED, SHOWN_SECRET, redactor } from '../../redact.js';

/** Opens every mask. It never appears in a line a fix may add. */
export const MASK_OPEN = '\u27e6';
/** Closes every mask. */
export const MASK_CLOSE = '\u27e7';

/** Lines longer than this many characters are masked whole. */
export const MAX_MASKED_LINE_CHARS = 4000;

/** The masked display of one file. */
export interface MaskedLines {
  /** One display line per file line. */
  readonly lines: readonly string[];
  /** Masks per line. */
  readonly counts: readonly number[];
}

/** The mask of a value of `chars` characters. */
export function maskText(chars: number): string {
  return `${MASK_OPEN}masked secret, ${chars} chars${MASK_CLOSE}`;
}

/** Names that say a value is a credential (matched anywhere in an identifier or a key). */
const CREDENTIAL_NAME =
  /(?:pass(?:word|wd|phrase)?|secret|token|api[-_]?key|apikey|access[-_]?key|private[-_]?key|client[-_]?secret|credentials?|auth(?:orization)?)/i;

/**
 * `name = "value"`, `name: 'value'`, `"name": "value"`, `name => "value"`, and an assignment with
 * a type annotation (`name: str = "value"`, `name: string = 'value'`). Inside a string the quotes of
 * a pair may be escaped (`name=\"value\"`), and its value ends where the string does, if not before.
 */
const ASSIGNMENT =
  /([A-Za-z_$][\w$.-]{0,80}|"[^"\n]{1,80}"|'[^'\n]{1,80}')([ \t]{0,8}(?::[ \t]{0,8}[A-Za-z_$][\w$.<>[\]|, \t]{0,60}?[ \t]{0,8}=|:=|=>|[:=])[ \t]{0,8})(\\{0,3}(["'`]))((?:(?!\3|\4)(?:\\.|[^\\\n])){6,1024})(?:\3|\4)/g;

/** A value the engine masked, and nothing else. */
const ENGINE_MASK = new RegExp(`^${SHOWN_SECRET}$`);

/** `scheme://user:password@host`. */
const URL_PASSWORD = /([a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/@'"`]{1,128}:)([^\s@/'"`]{3,256})(@)/gi;

/** [`ASSIGNMENT`] whose value runs to the end of the text without its closing quote. */
const CUT_ASSIGNMENT =
  /([A-Za-z_$][\w$.-]{0,80}|"[^"\n]{1,80}"|'[^'\n]{1,80}')([ \t]{0,8}(?::[ \t]{0,8}[A-Za-z_$][\w$.<>[\]|, \t]{0,60}?[ \t]{0,8}=|:=|=>|[:=])[ \t]{0,8})(\\{0,3}(["'`]))((?:(?!\3|\4)(?:\\.|[^\\\n])){1,1024}\\?)$/g;

/** Code that goes on after a string: ` + name`, `, name`, `)`, ` % name`, `.format(`. */
const CODE_AFTER_STRING = /^(?:[ \t]{0,8}[+,;)\]}]| % |\.\w{1,40}\()/;

/** [`URL_PASSWORD`] cut before its `@`. A port number is not a password. */
const CUT_URL_PASSWORD = /([a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/@'"`]{1,128}:)(?!\d{1,5}$)([^\s@/'"`]{1,256})$/gi;

/** What follows a value the engine quoted: the marker of a cut, and the closing backtick of a step. */
const QUOTED_VALUE_END = /(?:… \[\d{1,12} more characters?\])?`?$/;

/** A private key inside one line, to its end marker or to the end of the line. */
const INLINE_PEM = /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----|$)/g;

const PEM_BEGIN = /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----/;
const PEM_END = /-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----/;

/** A character range `[start, end)` of a line. */
interface Range {
  start: number;
  end: number;
}

/** The values one pattern finds assigned to a credential. */
interface Assigned {
  /** Values of pairs that stand in no other. */
  readonly own: Range[];
  /** Values of pairs inside another quoted value. */
  readonly nested: Range[];
}

function charCount(text: string): number {
  return [...text].length;
}

/**
 * Whether `name op "value"` assigns a credential. The name next to the value may stand in the
 * operator: `label: name = "value"` and `host: str, name="value"` read like a name with a type
 * annotation. The label may be the engine's own, an `else:` or a word of a message.
 */
function isCredential(name: string, op: string): boolean {
  return CREDENTIAL_NAME.test(name) || CREDENTIAL_NAME.test(op);
}

/** `line` with each range replaced by what `by` makes of it. Ranges that overlap become one. */
function replaceRanges(
  line: string,
  ranges: readonly Range[],
  by: (part: string) => string,
): { text: string; count: number } {
  const merged: Range[] = [];
  for (const range of [...ranges].sort((a, b) => a.start - b.start)) {
    const last = merged.at(-1);
    if (last !== undefined && range.start < last.end) last.end = Math.max(last.end, range.end);
    else merged.push({ ...range });
  }
  let text = '';
  let cursor = 0;
  for (const { start, end } of merged) {
    text += line.slice(cursor, start) + by(line.slice(start, end));
    cursor = end;
  }
  return { text: text + line.slice(cursor), count: merged.length };
}

/** `line` with each range masked. */
function maskRanges(line: string, ranges: readonly Range[]): { text: string; count: number } {
  return replaceRanges(line, ranges, (part) => maskText(charCount(part)));
}

/** `line` with each range blanked: every other character keeps its place. */
function blankRanges(line: string, ranges: readonly Range[]): string {
  return replaceRanges(line, ranges, (part) => MASK_OPEN.padEnd(part.length)).text;
}

/**
 * The values `pattern` ([`ASSIGNMENT`] or [`CUT_ASSIGNMENT`]) finds assigned to a credential.
 *
 * Every pair is looked at, also one inside the value of another: a match consumes only its name, so
 * `args="login --password='...'"` and `{"DSN": "host=db passwd='...'"}` hide nothing. Each search
 * starts further on in the line, so the bounds of the pattern keep the time linear.
 *
 * Where a string ends right after `password=`, its closing quote looks like the start of a value:
 * in `url = "https://host/?token=" + token + "&page="`, ` + token + ` is code. A pair found in a
 * quoted value therefore ends with that value when code goes on after it.
 */
function credentialRanges(line: string, pattern: RegExp): Assigned {
  const own: Range[] = [];
  const nested: Range[] = [];
  /** The closing quote of the last pair that stands in no other. */
  let closing: Range = { start: -1, end: -1 };
  pattern.lastIndex = 0;
  for (let match = pattern.exec(line); match !== null; match = pattern.exec(line)) {
    const [, name = '', op = '', quote = '', , value = ''] = match;
    const opening = match.index + name.length + op.length;
    const start = opening + quote.length;
    const end = start + value.length;
    // Escaped quotes stand in a string.
    const outermost = match.index >= closing.end && quote.length === 1;
    if (isCredential(name, op) && !value.includes(MASK_OPEN) && !ENGINE_MASK.test(value)) {
      const leaves = opening <= closing.start && closing.start < end && CODE_AFTER_STRING.test(line.slice(closing.end, end));
      const range = { start, end: leaves ? closing.start : end };
      if (range.start < range.end) (outermost ? own : nested).push(range);
    }
    if (outermost) closing = { start: end, end: end + quote.length };
    // What reads as a quoted name may run from the end of one string to the start of the next.
    pattern.lastIndex = /^["']/.test(name) ? match.index + 1 : opening;
  }
  return { own, nested };
}

/** The passwords `pattern` ([`URL_PASSWORD`] or [`CUT_URL_PASSWORD`]) finds in URLs. */
function urlPasswordRanges(line: string, pattern: RegExp): Range[] {
  const ranges: Range[] = [];
  for (const { index, 1: head = '', 2: password = '' } of line.matchAll(pattern)) {
    const start = index + head.length;
    if (!password.includes(MASK_OPEN)) ranges.push({ start, end: start + password.length });
  }
  return ranges;
}

/**
 * The parts of `line` the redactor replaces, found by aligning its output with the line. When the
 * alignment is ambiguous, the rest of the line from the first replaced part counts as replaced.
 */
function redactedRanges(line: string): Range[] {
  const redacted = redactor.redact(line);
  if (redacted === line) return [];
  const parts = redacted.split(REDACTED);
  const first = parts[0] ?? '';
  if (!line.startsWith(first)) return [{ start: 0, end: line.length }];
  const ranges: Range[] = [];
  let pos = first.length;
  for (let k = 1; k < parts.length; k++) {
    const next = parts[k] ?? '';
    const last = k === parts.length - 1;
    let at: number;
    if (last) at = line.endsWith(next) ? line.length - next.length : -1;
    else at = next === '' ? -1 : line.indexOf(next, pos + 1);
    if (at < pos) return [...ranges, { start: pos, end: line.length }];
    ranges.push({ start: pos, end: at });
    pos = at + next.length;
  }
  return ranges;
}

/** True for a part that reads as code (a name or an expression), not as a credential value. */
function looksLikeCode(part: string): boolean {
  if (part.length >= 24 && /\d/.test(part)) return false;
  if (/^[A-Za-z_$]+$/.test(part)) return true;
  return /[.([]/.test(part) && /^[\w$.()[\]]+$/.test(part) && !/\d{4,}/.test(part);
}

/** The parts of a line the redactor would replace, unless they read as code. */
function redactableRanges(line: string): Range[] {
  return redactedRanges(line).filter((r) => {
    const part = line.slice(r.start, r.end);
    if (part.includes(MASK_OPEN) || part.trim() === '') return false;
    return redactor.redact(part) !== part || !looksLikeCode(part);
  });
}

/** A line masked whole, keeping its indentation. */
export function maskWholeLine(line: string): string {
  const indent = /^[ \t]*/.exec(line)?.[0] ?? '';
  return `${indent}${maskText(charCount(line) - charCount(indent))}`;
}

/**
 * Mask generic credential shapes and what the redactor would replace in one line, together with the
 * values in `cut`. The redactor reads the line without the values of pairs of their own, which are
 * found whole. It still reads the nested ones, so a mask inside a string never leaves more of the
 * line visible than no mask there would.
 */
function maskPatterns(line: string, cut: Assigned = { own: [], nested: [] }): { text: string; count: number } {
  const assigned = credentialRanges(line, ASSIGNMENT);
  const own = [...cut.own, ...assigned.own, ...urlPasswordRanges(line, URL_PASSWORD)];
  const redactable = redactableRanges(blankRanges(line, own));
  return maskRanges(line, [...own, ...cut.nested, ...assigned.nested, ...redactable]);
}

/** Mask one line that is not part of a key block or an engine secret finding. */
export function maskLine(line: string): { text: string; count: number } {
  if (line.length > MAX_MASKED_LINE_CHARS) return { text: maskWholeLine(line), count: 1 };
  return maskPatterns(line);
}

/** Mask one line the engine rendered. */
function maskEvidenceLine(line: string): { text: string; count: number } {
  let count = 0;
  const text = line.replace(INLINE_PEM, (key) => {
    count += 1;
    return maskText(charCount(key));
  });
  const end = text.search(QUOTED_VALUE_END);
  const quoted = text.slice(0, end);
  const { own, nested } = credentialRanges(quoted, CUT_ASSIGNMENT);
  const masked = maskPatterns(quoted, { own: [...own, ...urlPasswordRanges(quoted, CUT_URL_PASSWORD)], nested });
  return { text: masked.text + text.slice(end), count: count + masked.count };
}

/**
 * Mask text the engine rendered about a finding (its title and evidence chain, a list, a slice)
 * before a model receives it. It quotes source lines, so it gets the checks the excerpts get. The
 * engine has already masked the values its own secret findings cover. No line is masked for its
 * length alone: the engine caps every value it quotes, and a long line is a list of them.
 */
export function maskEvidence(text: string): { text: string; count: number } {
  let count = 0;
  const lines = text.split('\n').map((line) => {
    const masked = maskEvidenceLine(line);
    count += masked.count;
    return masked.text;
  });
  return { text: lines.join('\n'), count };
}

/**
 * Mask every line of a file. `secretLines` holds the 0-based indexes of the lines the engine's
 * secret findings cover; they are masked whole.
 */
export function maskFileLines(lines: readonly string[], secretLines: ReadonlySet<number>): MaskedLines {
  const out: string[] = [];
  const counts: number[] = [];
  let inKey = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    const begins = line.length <= MAX_MASKED_LINE_CHARS && PEM_BEGIN.test(line);
    if (inKey || begins || secretLines.has(i)) {
      out.push(line.trim() === '' ? line : maskWholeLine(line));
      counts.push(line.trim() === '' ? 0 : 1);
      if (begins) inKey = true;
      if (inKey && line.length <= MAX_MASKED_LINE_CHARS && PEM_END.test(line)) inKey = false;
      continue;
    }
    const masked = maskLine(line);
    out.push(masked.text);
    counts.push(masked.count);
  }
  return { lines: out, counts };
}
