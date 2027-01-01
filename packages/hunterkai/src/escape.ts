/**
 * Escaping of text before it reaches a terminal or another program.
 *
 * Repository content is data: a file name, a symbol or an error message that quotes one can carry
 * terminal escape sequences, bidirectional-text controls or invisible characters. Every string the
 * CLI prints that it did not write itself goes through one of these functions.
 *
 * @module
 */

/**
 * Characters that must never reach a terminal raw: control characters (C0, DEL, C1), format
 * characters (bidirectional controls, zero-width characters, soft hyphen, tag characters) and the
 * Unicode line and paragraph separators.
 */
const UNSAFE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;

/** Unsafe characters other than newline and tab, for multi-line text. */
const UNSAFE_MULTILINE = /(?![\n\t])[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;

/** C1 controls, DEL and format characters that are legal inside JSON strings but unsafe raw. */
const UNSAFE_IN_JSON = /[\u007f-\u009f\p{Cf}\p{Zl}\p{Zp}]/gu;

/** The first `#` of `##[name ...]` or `##area[name ...]`, which a CI runner reads as a command anywhere in a line. */
const RUNNER_BRACKET_COMMAND = /#(?=#[A-Za-z]*\[)/g;

/** The first `:` of a line that starts with `::`, white space before it left out: the other form of such a command. */
const RUNNER_LINE_COMMAND = /^([^\S\r\n\u2028\u2029]*):(?=:)/gm;

function visible(ch: string): string {
  const cp = ch.codePointAt(0) ?? 0;
  return `\\u{${cp.toString(16)}}`;
}

/**
 * Escape one line of untrusted text: every unsafe character, newlines included, becomes a visible
 * `\u{...}` escape. The result is cut to `maxLength` characters with a marker.
 */
export function escapeLine(text: string, maxLength = 4096): string {
  const escaped = text.replace(UNSAFE, visible);
  if (escaped.length <= maxLength) return escaped;
  return `${escaped.slice(0, maxLength)}… [${escaped.length - maxLength} more characters]`;
}

/**
 * Backstop for multi-line text the engine rendered (reports, explanations): keeps newlines and
 * tabs, turns `\r\n` into `\n`, and escapes every other unsafe character. Engine output is
 * already escaped, so this normally changes nothing.
 */
export function sanitizeMultiline(text: string): string {
  return text.replace(/\r\n/g, '\n').replace(UNSAFE_MULTILINE, visible);
}

/**
 * Text for people, as a command prints it, without commands for the runner of a CI job. A runner
 * reads commands from whatever a step prints, so a file name or a quoted source line of a pull
 * request could mask words of the log, fold it, add an annotation or set an output of the step. The
 * first character of such a command becomes a visible `\u{...}` escape, whatever its name is: the
 * names a runner knows are not fixed. A report the engine rendered has none left.
 */
export function withoutRunnerCommands(text: string): string {
  return text.replace(RUNNER_BRACKET_COMMAND, visible).replace(RUNNER_LINE_COMMAND, (_, space: string) => `${space}${visible(':')}`);
}

/**
 * Backstop for JSON or SARIF text printed to a terminal: replaces raw C1 controls, DEL, format
 * characters, line separators and the first `#` of a command for a CI runner
 * ([`withoutRunnerCommands`]) with JSON `\uXXXX` escapes. The JSON value is unchanged, because
 * these characters may only appear inside strings, where the escape means the same thing. A line of
 * JSON never starts with `::`.
 */
export function sanitizeJsonText(text: string): string {
  return text.replace(RUNNER_BRACKET_COMMAND, '\\u0023').replace(UNSAFE_IN_JSON, (ch) => {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp > 0xffff) {
      // Astral format characters (tag characters): escape as a UTF-16 surrogate pair.
      const hi = 0xd800 + ((cp - 0x10000) >> 10);
      const lo = 0xdc00 + ((cp - 0x10000) & 0x3ff);
      return `\\u${hi.toString(16)}\\u${lo.toString(16)}`;
    }
    return `\\u${cp.toString(16).padStart(4, '0')}`;
  });
}
