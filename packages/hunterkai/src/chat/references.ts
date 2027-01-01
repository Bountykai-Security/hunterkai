/**
 * Finding ids the model mentions, and which of them the engine did not report.
 *
 * The model may cite only what the tools returned. A display id (`HK-0001`) or an occurrence id
 * (`hk1-` and 24 hex characters) in its answer that is not a finding of the session's current
 * scan is surfaced as an AI note, so a display never takes the model's claim for a finding.
 *
 * @module
 */

import type { KnownFindings } from './tools.js';

/** Finding ids checked in one answer, at most. */
export const MAX_REFERENCES = 20;

const REFERENCE = /\b(?:HK-\d{1,9}|hk1-[0-9a-f]{24})\b/g;

/** The distinct finding ids in `text`, in order of first mention, at most `MAX_REFERENCES`. */
export function findingReferences(text: string): string[] {
  const seen = new Set<string>();
  for (const match of text.matchAll(REFERENCE)) {
    seen.add(match[0]);
    if (seen.size >= MAX_REFERENCES) break;
  }
  return [...seen];
}

/** The ids in `refs` that are neither a display id nor an occurrence id of `known`. */
export function unknownReferences(refs: readonly string[], known: KnownFindings): string[] {
  const ids = new Set<string>();
  for (const f of known.findings) {
    ids.add(f.id);
    ids.add(f.occurrence_id);
  }
  return refs.filter((ref) => !ids.has(ref));
}
