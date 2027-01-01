/**
 * Making text safe to put in an event: redacted and escaped for a terminal.
 *
 * Model answers, tool outputs and repository strings all pass through here before a session
 * emits them, so a display can print every event field as it is.
 *
 * @module
 */

import { escapeLine, sanitizeMultiline } from '../escape.js';
import { redactor } from '../redact.js';

/** Multi-line text: secrets redacted, carriage returns dropped, every other unsafe character escaped. */
export function displayText(text: string, maxChars = 1_048_576): string {
  const safe = sanitizeMultiline(redactor.redact(text.replace(/\r/g, '')));
  return safe.length > maxChars ? `${safe.slice(0, maxChars)}…` : safe;
}

/** One line: secrets redacted and every unsafe character, newlines included, escaped. */
export function displayLine(text: string, maxChars = 512): string {
  return escapeLine(redactor.redact(text), maxChars);
}

/** A value as one line of JSON, redacted, escaped and capped. */
export function displayJson(value: unknown, maxChars = 2000): string {
  let json: string;
  try {
    json = JSON.stringify(value) ?? 'null';
  } catch {
    json = '"(not serializable)"';
  }
  return displayLine(json, maxChars);
}
