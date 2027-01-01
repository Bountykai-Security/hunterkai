/**
 * What the interactive app needs from the rest of HunterKai, as one interface. The real
 * implementation (`engine-services.ts`) drives the engine and the configuration files; tests use a
 * fake. The app itself never touches files, processes or the network directly.
 *
 * @module
 */

import type { RemovedHistories, StoredHistory } from '../chat/history.js';
import type { McpHost } from '../commands/mcp.js';
import type { ProviderId } from '../config.js';
import type { AppSettings } from '../onboarding/app-settings.js';
import type { AgentInstallResult } from '../onboarding/agent-install.js';
import type { PushRule } from '../onboarding/push-rule.js';
import type { LocalProbe } from '../onboarding/local-models.js';
import type { SetupChoices } from '../onboarding/setup-choices.js';
import type {
  CandidateTotals,
  FileTotals,
  Finding,
  InventoryResult,
  PolicyCheckResult,
  ProgressParams,
  ScanSummary,
} from '../types.js';
import type {
  BaselineList,
  BaselineResult,
  DismissResult,
  DismissalList,
  RemoveDismissalResult,
  VerifyResult,
} from '../engine/review-schema.js';
import type { ChatFactory } from './chat-port.js';
import type { HandoverServices } from './handover-services.js';
import type { ScanReading } from './scan-words.js';

/** A repository (a scan root) and its trust state. */
export interface RepositoryState {
  /** Canonical absolute path. */
  root: string;
  /** True when the user trusts it (`hunterkai trust`). */
  trusted: boolean;
  /** False when trust cannot be recorded (the configuration directory lies inside it). */
  canTrust: boolean;
  /** True when HunterKai's own records lie inside it, as in a home folder, so that a scan of it is refused. */
  holdsRecords?: boolean;
}

/** One scan to run. */
export interface ScanRequest {
  /** Directory as the user typed it, relative to the app's folder; a leading `~` is their home directory. */
  path: string;
  /** Untrusted mode: in-tree `.hunterkai/` settings are ignored. */
  audit: boolean;
  /**
   * A diff scan against this Git base revision, already checked (`engine/diff-scan.ts`): the
   * whole tree is analysed, and the findings whose evidence touches the change are selected.
   */
  diff?: string;
  onProgress: (progress: ProgressParams) => void;
  signal: AbortSignal;
}

/** A finished scan. */
export interface ScanOutcome {
  scanId: string;
  root: string;
  audit: boolean;
  trusted: boolean;
  /** What the engine counted; missing for a scan that was made before the app was opened. */
  summary?: ScanSummary;
  /** Set for a scan that was made before the app was opened. */
  earlier?: EarlierScan;
}

/** What a person has to know about a scan that was made before the app was opened. */
export interface EarlierScan {
  /** When it began; missing when its id does not say it. */
  startedAt?: Date;
  /** Why it may not describe the code any more, such as `2 files changed since the last scan (a.py, b.py)`. */
  outdated?: string;
}

/** The findings of a scan, in report order. */
export interface FindingList {
  findings: Finding[];
  /** How many the scan has; more than `findings.length` when the list was capped. */
  total: number;
  /** How many more it has in test or example code: they are not listed. */
  inTests?: number;
}

/** The coverage ledger summary of a scan. */
export interface CoverageView {
  /** Engine-rendered summary (escape before showing, as with any engine text). */
  text: string;
  truncated: boolean;
  totals: FileTotals;
  candidates: CandidateTotals;
}

/** A dismissal the user confirmed in the app (on this terminal). */
export interface DismissRequest {
  /** The scanned root. */
  root: string;
  /** The scan the finding belongs to. */
  scanId: string;
  /** Display id or occurrence id. */
  id: string;
  reason: string;
}

/** Where a repository's route policy is, and what a scan of the repository reads in it. */
export interface PolicyView {
  /** How messages name the policy file (escaped): its in-tree path, or its path in the configuration. */
  file: string;
  /** How messages name the acceptance record beside it (escaped). */
  record: string;
  /** Kept in the user's configuration, outside the repository. */
  outside: boolean;
  /** The repository is trusted, so its in-tree policy is read. */
  trusted: boolean;
  /** The policy as the engine reads it, described for review (`policy_check`). */
  check: PolicyCheckResult;
  /** Notes on a policy that exists but is not the one scans read (escaped). */
  notes: string[];
}

/** A draft route policy the app wrote. */
export interface PolicyDraftWritten {
  /** How messages name the file (escaped). */
  file: string;
  outside: boolean;
  rules: number;
  routes: number;
  rulesOmitted: number;
  routesUnwritable: number;
}

/** An acceptance record the app wrote, and the policy's state as the engine judges it after. */
export interface PolicyAccepted {
  /** How messages name the policy and its record (escaped). */
  file: string;
  record: string;
  outside: boolean;
  acceptedBy: string;
  /** `accepted`, unless the policy changed while it was being reviewed. */
  check: PolicyCheckResult;
}

/**
 * The route inventory and the route policy, as the app uses them. The engine reads and judges
 * every policy; the app writes only a draft the engine built and an acceptance record a person
 * confirmed on this terminal.
 */
export interface RouteServices {
  /** A page of a scan's route inventory, with up to `pointers` Assist pointers (read-only). */
  routes(scanId: string, offset: number, limit: number, pointers: number): Promise<InventoryResult>;
  /** The route policy of the repository at `root`; `outside`: the one kept in the configuration. */
  policyStatus(root: string, outside: boolean): Promise<PolicyView>;
  /**
   * Write the draft the engine builds from a scan's inventory where the policy lives, after the
   * user confirmed it here. An existing policy is replaced only with `replace`.
   */
  writePolicyDraft(root: string, scanId: string, options: { outside: boolean; replace: boolean }): Promise<PolicyDraftWritten>;
  /**
   * The name an acceptance record would give. Throws when a person cannot accept a policy here:
   * the app runs under an agent host's marker, or no user name is known.
   */
  policyAcceptor(): string;
  /**
   * Write the acceptance record of the policy with `hash`, which the user reviewed and confirmed on
   * this terminal. Refused under an agent host's marker, as a dismissal is.
   */
  acceptPolicy(root: string, hash: string, outside: boolean): Promise<PolicyAccepted>;
}

/** The review records and verify bundles, as the app uses them. The engine writes every record. */
export interface ReviewServices {
  /** The name that a record of this app gives as its author: the user name on this computer. */
  recordAuthor(): string;
  /** Record a dismissal the user confirmed on this terminal. */
  dismiss(request: DismissRequest): Promise<DismissResult>;
  /** Remove the dismissal of a finding (it is open again). */
  removeDismissal(root: string, id: string): Promise<RemoveDismissalResult>;
  /** The dismissals of a repository against its latest scan (at most 1000). */
  listDismissals(root: string): Promise<DismissalList>;
  /** Write the baseline from a scan, after the user confirmed it on this terminal. */
  writeBaseline(root: string, scanId: string): Promise<BaselineResult>;
  /** The baseline of a repository against its latest scan (at most 1000 entries). */
  readBaseline(root: string): Promise<BaselineList>;
  /** Re-derive a scan's verify bundle cold from the folder it scanned. */
  verify(root: string, scanId: string, signal: AbortSignal): Promise<VerifyResult>;
}

/** The configured model provider, as setup and the status bar need it. */
export interface ModelSettings {
  provider: ProviderId;
  /** The model id, or undefined when none is set and the provider has no default. */
  model: string | undefined;
  baseUrl: string | undefined;
  /** Where a key for the provider is, if anywhere. The key itself is never exposed. */
  keySource: 'environment' | 'config' | undefined;
  /** The environment variable that would hold the key. */
  keyVariable: string;
}

/** Everything setup needs. */
export interface SetupServices {
  /** The folder the app was started in. */
  readonly cwd: string;
  /** The user's configuration directory (outside every repository). */
  readonly configDir: string;
  /** The operating system, which decides who can read what setup saves. */
  readonly platform: NodeJS.Platform;
  repository(pathArg: string): Promise<RepositoryState>;
  modelSettings(provider?: ProviderId): Promise<ModelSettings>;
  /**
   * Ask the known local model servers for their models. Runs only when the user chose it, and
   * throws in a version of the app that calls no model.
   */
  probeLocalServers(): Promise<LocalProbe[]>;
  /** Register HunterKai with an agent host (`dryRun`: only say what would happen). */
  installAgent(host: McpHost, dryRun: boolean): Promise<AgentInstallResult>;
  /** The rule that asks an agent to check its changes before it pushes, for all projects: where it goes or, with `write`, what was written. */
  pushRule(host: McpHost, write: boolean): Promise<PushRule>;
  /** Save setup; returns what was saved, one line each. */
  saveSetup(choices: SetupChoices): Promise<string[]>;
}

/** Everything the app needs. */
export interface AppServices extends SetupServices, ReviewServices, RouteServices, HandoverServices {
  loadSettings(): Promise<AppSettings>;
  saveSettings(settings: AppSettings): Promise<void>;
  /** Set the model of the configured provider. */
  setModel(model: string): Promise<void>;
  scan(request: ScanRequest): Promise<ScanOutcome>;
  /** The findings of a scan; `selected`: only those a diff scan selected. */
  findings(scanId: string, selected?: boolean): Promise<FindingList>;
  /** Which code a scan read, and which it did not. */
  reading(scanId: string): Promise<ScanReading>;
  /** The fix notes that ship with HunterKai, by id; an id without a note is left out. */
  fixNotes(ids: readonly string[]): Promise<ReadonlyMap<string, string>>;
  /** The engine-rendered evidence chain of one finding. */
  explain(scanId: string, id: string): Promise<string>;
  coverage(scanId: string): Promise<CoverageView>;
  /** Opens chat sessions (own key or local model); throws in a version of the app that calls no model. */
  openChat: ChatFactory;
  /**
   * The stored conversations of the repository at `root`, or, with `all`, of every repository.
   * Nothing is changed. Their text comes from files on disk: escape it before showing it.
   */
  storedConversations(root: string, all: boolean): Promise<StoredHistory[]>;
  /** Delete exactly these stored conversations (conversation files only). */
  deleteConversations(entries: readonly StoredHistory[]): Promise<RemovedHistories>;
  /** Messages from below the app (engine restarts), shown in the transcript. */
  onNotice(listener: (text: string) => void): void;
  /** Stop the engine and release everything. Safe to call twice. */
  close(): Promise<void>;
}
