/**
 * What HunterKai remembers of the last hand-over of a folder: the findings that were handed over,
 * and enough of its scan to compare a later one with it.
 *
 * The engine keeps only the last scans of a folder, and an agent may scan after every single fix. So
 * the record holds its own copy. It lies in the user's state directory, never in the scanned folder,
 * and holds no code: ids, titles, places, and digests of the statements, of the checks near them, and
 * of the names of the files the scan could not analyse in full.
 *
 * @module
 */

import path from 'node:path';

import { z } from 'zod';

import { repositoryKey } from '../chat/history.js';
import { MAX_KNOWN_FINDINGS } from '../chat/tools.js';
import { BlockingCauseSchema, ScanIdSchema, VulnClassSchema, DispositionSchema } from '../engine/schema.js';
import { readJsonFileBounded, writeFileAtomic } from '../file-system.js';
import { CLAIM_TYPES, FINDING_SCOPES, SEVERITIES, TIERS } from '../types.js';
import { MAX_UNFINISHED_FILES, type ComparedScan } from './comparison.js';
import { MAX_LESS_SURE_FINDINGS } from './document.js';
import { MAX_HANDOVER_FINDINGS } from './selection.js';

/** Text of a record. No system HunterKai runs on has longer paths. */
const Text = z.string().max(40_000);

const ComparedFindingSchema = z.object({
  id: Text,
  occurrence_id: Text,
  rule_id: Text,
  cone_signature: Text,
  title: Text,
  tier: z.enum(TIERS),
  blocking_cause: BlockingCauseSchema.optional(),
  class: VulnClassSchema,
  severity: z.enum(SEVERITIES),
  claim_type: z.enum(CLAIM_TYPES),
  disposition: DispositionSchema,
  scope: z.enum(FINDING_SCOPES).optional(),
  location: z.object({ path: Text, span: z.object({ start_line: z.number().int().min(0) }), snippet: Text.optional() }),
  files: z.array(Text).max(256),
  checks: z.array(Text).max(256),
});

/** Findings of one hand-over, at most. */
const MAX_LISTED = MAX_HANDOVER_FINDINGS + MAX_LESS_SURE_FINDINGS;

const RecordSchema = z.object({
  version: z.literal(1),
  root: z.string(),
  hunterkai: Text,
  written: Text,
  listed: z.array(Text).min(1).max(MAX_LISTED),
  lessSure: z.array(Text).max(MAX_LESS_SURE_FINDINGS).optional(),
  scan: z.object({
    scanId: ScanIdSchema,
    // Findings a person named can be others than the first ones HunterKai reads.
    findings: z.array(ComparedFindingSchema).max(MAX_KNOWN_FINDINGS + MAX_LISTED),
    complete: z.boolean(),
    failed: z.array(Text).max(64),
    version: Text.optional(),
    policy: Text.optional(),
    limited: z.array(z.object({ name: Text, work: z.number().int().min(0) })).max(512),
    unfollowed: z.array(Text).max(256),
    unfinished: z.array(Text).max(MAX_UNFINISHED_FILES),
  }),
});

/** A hand-over, as HunterKai remembers it. */
export interface HandoverRecord {
  readonly version: 1;
  /** The canonical folder. */
  readonly root: string;
  /** The version of HunterKai that wrote the hand-over. The scan says which one made it. */
  readonly hunterkai: string;
  /** SHA-256 of the text that was written: a project can bring a file along that only looks like it. */
  readonly written: string;
  /** Occurrence ids of the findings in the hand-over, in its order. */
  readonly listed: readonly string[];
  /** Those of them that stood in the part "Less sure", which an agent may leave as they are; absent when none did. */
  readonly lessSure?: readonly string[];
  /** The scan it was made from. */
  readonly scan: ComparedScan;
}

/** Largest record read. */
const MAX_RECORD_BYTES = 32 * 1024 * 1024;

/** The folder of the state directory that holds what hand-overs need. */
export function handoverDir(stateDir: string): string {
  return path.join(stateDir, 'handover');
}

function recordFile(stateDir: string, root: string, platform: NodeJS.Platform): string {
  return path.join(handoverDir(stateDir), `${repositoryKey(root, platform)}.json`);
}

/** Remember a hand-over in place of the last one of its folder. */
export async function saveHandoverRecord(stateDir: string, record: HandoverRecord, platform: NodeJS.Platform): Promise<void> {
  const listed = new Set(record.listed);
  const text = (scan: ComparedScan): string => `${JSON.stringify({ ...record, scan })}\n`;
  // Where the evidence lies and what stands near it matter for the findings of the hand-over only; the
  // others are kept to tell which findings are new.
  const findings = record.scan.findings.map((finding) => (listed.has(finding.occurrence_id) ? finding : { ...finding, files: [], checks: [] }));
  let kept = text({ ...record.scan, findings });
  // Without the others, new findings cannot be told from them, and a comparison says so.
  if (Buffer.byteLength(kept) > MAX_RECORD_BYTES) {
    kept = text({ ...record.scan, findings: findings.filter((finding) => listed.has(finding.occurrence_id)), complete: false });
  }
  await writeFileAtomic(recordFile(stateDir, record.root, platform), kept);
}

/** What is kept of the last hand-over of a folder: `undefined` when there was none, `unusable` when it cannot be read back. */
export async function storedHandover(stateDir: string, root: string, platform: NodeJS.Platform): Promise<HandoverRecord | { readonly unusable: string } | undefined> {
  const file = recordFile(stateDir, root, platform);
  let value: unknown;
  try {
    value = await readJsonFileBounded(file, MAX_RECORD_BYTES);
  } catch {
    return { unusable: file };
  }
  if (value === undefined) return undefined;
  const record = RecordSchema.safeParse(value);
  return record.success && repositoryKey(record.data.root, platform) === repositoryKey(root, platform) ? record.data : { unusable: file };
}

/** The last hand-over of a folder; `undefined` when there is none, or when its record is of no use. */
export async function readHandoverRecord(stateDir: string, root: string, platform: NodeJS.Platform): Promise<HandoverRecord | undefined> {
  const stored = await storedHandover(stateDir, root, platform);
  return stored === undefined || 'unusable' in stored ? undefined : stored;
}
