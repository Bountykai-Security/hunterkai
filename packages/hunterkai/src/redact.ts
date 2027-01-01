/**
 * Redaction of secrets from anything the CLI logs or prints.
 *
 * Provider keys are registered with a [`Redactor`] as soon as they are read, and every log line,
 * error message and diagnostic passes through it. Key-shaped strings and credential headers are
 * redacted even when their value was never registered.
 *
 * @module
 */

import { createHash } from 'node:crypto';

/** The replacement text for a redacted value. */
export const REDACTED = '[redacted]';

/**
 * A secret as the engine (`MaskedSecret` of `hunterkai_core`) and [`maskSecret`] show it, such as
 * `Rk47…(16 chars, #f15ffeb3)`: the text of a pattern.
 */
export const SHOWN_SECRET = String.raw`[^\n\u2026]{0,4}\u2026\(\d{1,10} chars, #[0-9a-f]{8}\)`;

/** How a value begins that is hidden already: redacted, masked by chat/fix/secret-mask.ts, or no more than the engine's mask. */
const HIDDEN_VALUE = String.raw`\[redacted\]|\x60?(?:\u27e6masked secret|${SHOWN_SECRET}(?:$|[\s"'\x60,;)}\]\\]))`;

/** Key-shaped tokens of common providers and credential headers, redacted wherever they appear. */
const KEY_SHAPED: ReadonlyArray<[RegExp, string]> = [
  // Anthropic and OpenAI-style API keys (sk-ant-..., sk-proj-..., sk-...).
  [/\bsk-ant-[A-Za-z0-9_-]{8,}/g, REDACTED],
  [/\bsk-[A-Za-z0-9_-]{16,}/g, REDACTED],
  // AWS access key ids.
  [/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, REDACTED],
  // GitHub tokens.
  [/\bgh[pousr]_[A-Za-z0-9]{20,}/g, REDACTED],
  // Authorization header values.
  [/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, `$1 ${REDACTED}`],
  // name: value and name=value pairs whose name says they hold a credential. A value that is
  // hidden already stays as it is.
  [
    new RegExp(
      String.raw`((?:x-api-key|api[-_]?key|authorization|access[-_]?token|refresh[-_]?token|client[-_]?secret|password|secret|token)["']?\s*[:=]\s*["']?)(?!${HIDDEN_VALUE})(?!(?:Bearer|Basic)\s)[^\s"',;}]{6,}`,
      'gi',
    ),
    `$1${REDACTED}`,
  ],
];

/** Redacts registered secret values and key-shaped strings. */
export class Redactor {
  private readonly secrets = new Set<string>();

  /** Register a secret value. Values shorter than 8 characters are too generic to match safely. */
  add(value: string | undefined): void {
    if (value !== undefined && value.length >= 8) this.secrets.add(value);
  }

  /** True when at least one secret value is registered. */
  get size(): number {
    return this.secrets.size;
  }

  /** Redact registered values (longest first) and key-shaped strings from `text`. */
  redact(text: string): string {
    let out = text;
    const values = [...this.secrets].sort((a, b) => b.length - a.length);
    for (const value of values) {
      if (out.includes(value)) out = out.split(value).join(REDACTED);
    }
    for (const [pattern, replacement] of KEY_SHAPED) {
      out = out.replace(pattern, replacement);
    }
    return out;
  }
}

/** The process-wide redactor: every key the CLI reads is registered here. */
export const redactor = new Redactor();

/** Header names whose values are credentials. */
const CREDENTIAL_HEADERS = new Set(['authorization', 'x-api-key', 'api-key', 'proxy-authorization', 'cookie']);

/** A copy of `headers` with credential header values replaced, for logs and errors. */
export function redactHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers)) {
    out[name] = CREDENTIAL_HEADERS.has(name.toLowerCase()) ? REDACTED : redactor.redact(value);
  }
  return out;
}

/**
 * A masked display of a secret: a short prefix, the length and a digest, never the value. The
 * prefix rule matches the engine's `MaskedSecret` (4 characters from 16, 2 from 8, else none).
 */
export function maskSecret(value: string): string {
  const chars = [...value];
  const keep = chars.length >= 16 ? 4 : chars.length >= 8 ? 2 : 0;
  const digest = createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 8);
  return `${chars.slice(0, keep).join('')}…(${chars.length} chars, #${digest})`;
}
