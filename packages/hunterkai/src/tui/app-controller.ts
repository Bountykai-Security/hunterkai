/**
 * The interactive app's state and behaviour, apart from rendering.
 *
 * The controller owns the transcript, the status bar, the overlays (setup, findings browser, fix
 * approval) and the work in progress (a scan, a chat turn, a fix). Components subscribe to its
 * snapshots and call its methods; it calls [`AppServices`] for everything outside the app. All
 * text that did not come from the app itself is escaped before it enters a snapshot.
 *
 * @module
 */

import type { StoredHistory } from '../chat/history.js';
import { MCP_HOSTS, type McpHost } from '../commands/option-choices.js';
import { deletionQuestionLines, deletionResultLines, formatBytes, listConversationLines } from '../chat/history-report.js';
import { MAX_REASON_CHARS } from '../commands/dismiss.js';
import { diffSummaryLine, revisionProblem } from '../engine/diff-scan.js';
import type { BaselineList, DismissalEntry, DismissalList } from '../engine/review-schema.js';
import { FINDING_REF_PATTERN } from '../engine/schema.js';
import { errorMessage } from '../errors.js';
import { usesOwnModel, type AppFeatures } from '../features.js';
import { AGENT_HOST_NAMES } from '../onboarding/agent-install.js';
import {
  APP_MODES,
  APP_MODE_LABELS,
  DEFAULT_BUDGET_USD,
  availableModes,
  defaultSettings,
  effectiveMode,
  formatDollars,
  needsSetup,
  parseBudget,
  type AppMode,
  type AppSettings,
} from '../onboarding/app-settings.js';
import { FIRST_PROMPT, FIXES_FILE_NAME, MAX_HANDOVER_FINDINGS, agentLabel, moreThanRead, nothingLeft, unknownFileLine, type Comparison, type LeftOutFinding } from '../handover/index.js';
import { isHandoverFinding, isHeldFinding } from '../handover/selection.js';
import type { SetupChoices } from '../onboarding/setup-choices.js';
import type { UpdateCheck } from '../update/check.js';
import { FIRST_NOTICE, type UpdateNews } from '../update/news.js';
import { redactor } from '../redact.js';
import type { Disposition, Finding, PolicyCheckResult, ProgressParams, ScanSummary } from '../types.js';
import {
  MAX_PROPOSAL_DIFF_CHARS,
  type ChatEvent,
  type ChatSessionPort,
  type FixConsentInfo,
  type FixOutcome,
  type FixProposal,
  type NoteSource,
} from './chat-port.js';
import { comparedWith, comparisonPage, comparisonSummary } from './comparison-view.js';
import type { DetailLine } from './detail-rows.js';
import { listedFinding, type ListedFinding } from './finding-list.js';
import { findingSummary, mostSevere, placeOf, severitiesOf, type SeverityCount } from './finding-view.js';
import { HELD_FOR_REVIEW, canHandOver, countOf, heldForReview, isListedFirst, listCaveat, listSummary, offerWords, toHandOver } from './finding-words.js';
import type { AgentChoice, HandoverChoices, ReadyHandover, ScanWatch } from './handover-services.js';
import { InputHistory } from './input-history.js';
import { nextStep, type NextAction, type NextStep } from './next-step.js';
import { ROUTES_PAGE_SIZE, ROUTE_POINTERS, pageCount, pointerList, policyLine, routePage } from './routes-view.js';
import { displayBlock, displayLine, reviewLine } from './sanitize.js';
import {
  HOLDS_RECORDS,
  coverageLines,
  measuredWords,
  nothingChecked,
  progressWords,
  readingWords,
  secondsWords,
  startScan,
  whenWords,
  withReport,
  type RunningScan,
  type ScanReading,
} from './scan-words.js';
import type { AppServices, ModelSettings, PolicyView, RepositoryState, ScanOutcome } from './services.js';
import { asWord, listedCommands, parseInput, suggest, typedWords, type SlashCommandName, type Suggestion, type TypedWord } from './slash-commands.js';
import { parseUnifiedDiff, type ParsedDiff } from './unified-diff.js';

/** How a transcript line is styled. */
export type EntryTone = 'info' | 'success' | 'warning' | 'error' | 'muted';

/** One finished item of the transcript. Every string in it is already escaped. */
export type TranscriptEntry =
  | { id: number; kind: 'banner'; version: string; folder: string }
  | { id: number; kind: 'user'; text: string }
  | { id: number; kind: 'assistant'; text: string }
  | { id: number; kind: 'line'; tone: EntryTone; text: string }
  | { id: number; kind: 'block'; title: string; text: string }
  | {
      id: number;
      kind: 'scan';
      title: string;
      /** How much code was read and how long that took, in a few characters. */
      measured?: string;
      /** How many findings there are, and which code was read. */
      before: readonly string[];
      /** How many findings of each severity there are to read first; none when the list opens right below. */
      severities?: readonly SeverityCount[];
      /** The first findings of the list; none when the list opens right below. */
      findings: readonly ListedFinding[];
      /** How many more the list has, when it does not open by itself. */
      more: number;
      /** What a person should know before they rely on the result. */
      remarks: readonly string[];
      /** What the result means, and the time it took. */
      after: readonly string[];
    }
  | { id: number; kind: 'tool'; name: string; summary: string; ok: boolean }
  | { id: number; kind: 'note'; heading: string; title: string | undefined; text: string }
  | { id: number; kind: 'diff'; title: string; diff: ParsedDiff }
  | { id: number; kind: 'help'; rows: Array<{ command: string; summary: string }>; /** Free text goes to a model. */ chat: boolean };

/** `Omit` applied to each member of a union. */
type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;

/** An entry before it gets its id. */
type NewEntry = DistributiveOmit<TranscriptEntry, 'id'>;

/** What the status bar shows about scanning. */
export type ScanStatus =
  /** The app has just opened, and does not know yet whether this folder was scanned before. */
  | { state: 'looking' }
  | { state: 'none' }
  | { state: 'running' }
  /** `nothingChecked`: no code was read, so that no findings say nothing. `when`: it was made before the app was opened. */
  | { state: 'done'; findings: number; nothingChecked: boolean; /** A stage of the scan failed. */ incomplete?: boolean; when?: string }
  | { state: 'failed' }
  | { state: 'cancelled' };

/** The status bar. Strings are escaped. */
export interface StatusView {
  repository: string;
  trusted: boolean;
  mode: AppMode;
  /** False in a version of the app that calls no model: the bar then leaves out the model and the spend. */
  usesOwnModel: boolean;
  model: string;
  spentUsd: number;
  /** True when part of the spend is a booked upper bound (the provider returned no usage). */
  spentIsUpperBound: boolean;
  capUsd: number;
  scan: ScanStatus;
}

/** A fix waiting for the user's yes or no. */
export interface FixReview {
  /** The finding as the list on screen names it. */
  findingId: string;
  /** Its id that stays the same from scan to scan. */
  occurrenceId: string;
  /** Its title and place, escaped. */
  subject: string;
  summary: string | undefined;
  diff: ParsedDiff;
}

/** A fix request waiting for the user's permission to be sent. Every string is escaped. */
export interface ConsentReview {
  requestId: string;
  findingId: string;
  /** The finding's id that stays the same from scan to scan, when the chat engine gives it. */
  occurrenceId: string | undefined;
  /** The finding's title and place, when it is in the list on screen. */
  subject: string | undefined;
  /** Provider, model and endpoint: "anthropic/model at https://api.anthropic.com". */
  destination: string;
  /** True for a local model: the request stays on this machine. */
  local: boolean;
  files: ReadonlyArray<{ path: string; lines: number; maskedSecrets: number }>;
  totalLines: number;
  maskedSecrets: number;
  excluded: ReadonlyArray<{ path: string; reason: string }>;
  bytes: number;
  /** Upper bound of the call's cost, when the chat engine gives one. */
  worstCaseUsd: number | undefined;
  /** Exactly what will be sent, line by line. */
  requestLines: readonly string[];
}

/** The user's answer to a consent request: send once, send and remember, or do not send. */
export type ConsentChoice = 'once' | 'remember' | 'no';

/** A question about something the app is about to change. Every string is escaped. */
export interface ConfirmReview {
  title: string;
  /** What would change, line by line. */
  lines: readonly string[];
  question: string;
  /** What `y` does, for the key hint. */
  yes: string;
  /** What `n` does, for the key hint. */
  no: string;
}

/** What a person should know about a scan before they rely on its findings. Every string is escaped. */
export interface ScanAbout {
  /** Which code was read. */
  reading: string;
  /** No code was read, so that no findings say nothing. */
  nothingChecked: boolean;
  /** A stage of the scan failed, so that findings can be missing. The first remarks say which. */
  incomplete: boolean;
  /** What else could mislead: settings that did not count, a search that failed, what is not listed. */
  remarks: readonly string[];
  /** The name of the folder that was scanned, escaped. */
  folder?: string;
  /** How many files of code were read and how long that took, in a few characters. */
  measured?: string;
}

/** The findings of a scan, as the results show them. */
export interface ResultsView {
  scanId: string;
  findings: readonly Finding[];
  /** How many the scan has: more than `findings` when the list was cut. */
  total: number;
  /** The installed fix notes, by id. */
  notes: ReadonlyMap<string, string>;
  about: ScanAbout;
  /** The scan was compared with the one before it, and there is a page that says what became of its findings. */
  compared: boolean;
  /** Where to begin, after another screen was opened from there. */
  place?: ResultsPlace;
}

/** A place in the results. */
export interface ResultsPlace {
  /** Occurrence id of the finding. */
  finding: string | undefined;
  /** Its page is open, and not the list. */
  page: boolean;
  /** The words the list was searched for. */
  find: string;
}

/** The choice of who gets the findings. Every string is escaped. */
export interface HandoverView {
  title: string;
  about: string;
  /** How many findings the agent gets. */
  count: number;
  agents: ReadonlyArray<{ host: McpHost; label: string }>;
  /** What there is to know, one sentence each. */
  notes: readonly string[];
}

/** The finding a reason is asked for. Every string is escaped. */
export interface DismissView {
  finding: ListedFinding;
}

/** What became of the findings of a hand-over, or of the scan before. Every string is escaped. */
export interface ComparisonView {
  summary: string;
  lines: readonly DetailLine[];
  /** Findings that `a` gives to an agent; 0 when it is not offered. */
  open: number;
  /** Other open findings of the scan, when `a` gives the ones to read first: HunterKai is less sure of them. */
  lessSure: number;
  /** It was opened from the list of findings, and leads back there. */
  fromList?: boolean;
}

/** What covers the input box. */
export type Overlay =
  | { kind: 'setup'; firstRun: boolean; settings: AppSettings }
  | ({ kind: 'findings' } & ResultsView)
  | { kind: 'handover'; view: HandoverView }
  | { kind: 'comparison'; view: ComparisonView }
  | { kind: 'dismiss'; view: DismissView }
  | { kind: 'fix'; review: FixReview }
  | { kind: 'consent'; review: ConsentReview }
  | { kind: 'confirm'; review: ConfirmReview };

/** Work in progress, shown below the transcript. */
export interface LiveView {
  /** The assistant's answer so far (escaped). */
  assistant: string;
  /** Tool calls in flight, with the engine's progress when a tool reports it. */
  tools: ReadonlyArray<{ id: string; name: string; summary: string; progress?: string }>;
  /** One line about what is running ("Scanning: parse 120/480"). */
  activity: string | undefined;
  /** The scan that is running. `activity` says the same in one line. */
  scan?: RunningScan | undefined;
  /** Something stands in the input box, where the menu of the commands can open now. */
  typing: boolean;
  /** A short hint ("Press Ctrl+C again to exit"). */
  hint: string | undefined;
}

/** What is running. */
export type BusyKind = 'scan' | 'chat' | 'fix' | 'task';

/** Everything the components render. Replaced, never mutated, on every change. */
export interface AppSnapshot {
  phase: 'starting' | 'ready' | 'exiting';
  /**
   * Changes when the transcript starts over (after /clear, or when it grew past its bound), so the
   * static area renders from the new start. Entries already printed stay in the terminal.
   */
  epoch: number;
  /** Changes when the user asked to clear the screen. */
  clears: number;
  entries: readonly TranscriptEntry[];
  live: LiveView;
  overlay: Overlay | undefined;
  status: StatusView;
  busy: BusyKind | undefined;
  /** Finding ids of the last scan, for autocomplete. */
  findingIds: readonly string[];
  /** What to do next, for the main screen. */
  next: NextStep;
}

/** What the app needs of the question to npm whether there is a newer version (`update/check.ts`). */
export type AppUpdates = Pick<UpdateCheck, 'personKnows' | 'news' | 'personWasTold' | 'ask' | 'close'>;

/** Options of the controller. */
export interface AppControllerOptions {
  /** This package's version, for the banner. */
  version: string;
  /** What this version of the app offers. */
  features: AppFeatures;
  /** How long a first Ctrl+C keeps the second one armed. */
  exitWindowMs?: number;
  /** Reads what is known about newer versions; gives `undefined` when the question to npm is switched off. */
  updates?: () => Promise<AppUpdates | undefined>;
}

/** Most transcript entries kept in memory; beyond this the transcript starts a new epoch. */
const MAX_ENTRIES = 2000;
/** Longest assistant answer kept. */
const MAX_ASSISTANT_CHARS = 400_000;
/** Milliseconds between two UI updates from the progress of a scan: eight in a second. */
const PROGRESS_INTERVAL_MS = 125;

const OFFLINE_CHAT_MESSAGE =
  'Chat needs a model, and HunterKai is offline: the engine scans with zero model calls and your code ' +
  'stays on this machine. To chat, add your own API key (Anthropic, or an OpenAI-compatible server) or a ' +
  'local model with /setup, then switch with /mode byok or /mode local. Scans, /findings, /explain, ' +
  '/coverage, /routes and /policy work offline.';

const CHAT_NOT_IN_VERSION =
  'Chat is not in this version: your text was not sent anywhere. Type / to see what you can do here. ' +
  'Your coding agent answers questions about the findings: /handover gives them to it, and it sends what it reads to its own provider.';

const FIX_NOT_IN_VERSION =
  '/fix is not in this version: nothing was sent and no file was changed. /findings says how to fix each finding. ' +
  'Your coding agent can write the change: /handover gives it the findings, and it sends what it reads to its own provider.';

/** The heading of an AI note, by where it came from. */
const NOTE_HEADINGS: Readonly<Record<NoteSource, string>> = {
  model: 'AI note (written by the model, not checked by the engine)',
  'unverified-reference': 'AI note: the model named a finding the engine does not know',
  'fix-explanation': "AI note: the model's explanation of its change (not checked by the engine)",
};

/** What an applied fix says when the re-scan still lists the finding: that alone does not mean the fix is wrong. */
const STILL_LISTED =
  'Applied. HunterKai still lists this finding. It does not yet evaluate every kind of check, such as one inside a ' +
  'helper function. Review the change yourself.';

/** What a chat turn that ended early says, by its outcome. */
const TURN_END_LINES: Readonly<Record<string, { tone: EntryTone; text: string }>> = {
  cancelled: { tone: 'muted', text: 'Stopped. Nothing more was sent to the model.' },
  limit: { tone: 'warning', text: 'The answer stopped at the per-turn limit of model calls and tool calls.' },
  refused: { tone: 'warning', text: 'The model declined to answer.' },
};

/** Most findings a finished scan lists; /findings lists all. */
const SCAN_FINDINGS = 5;
/** Findings named one by one because they are not handed over, at most. */
const MAX_LEFT_OUT = 5;
/** Files, and folders, that were not read, at most, that /coverage names. */
const UNREAD_FILES = 100;

/** Most consent requests kept waiting. */
const MAX_PENDING_CONSENTS = 20;

/** A policy hash as the engine writes it. */
const POLICY_HASH = /^blake3-[0-9a-f]{64}$/;

const COVERAGE_USAGE = "Use /coverage to see which files were read, or /coverage details for the engine's own record.";
const ROUTES_USAGE = 'Use /routes (the first page), /routes <page>, /routes next, /routes prev or /routes pointers.';
const POLICY_USAGE =
  'Use /policy (its status), /policy draft (write a draft from the last scan; /policy draft replace replaces one), ' +
  'or /policy accept. Add outside for the policy kept in your configuration, outside the repository.';

/** What a finding is about, for a question that names it: its title and place, escaped. */
function subjectOf(finding: Finding): string {
  const { title, place } = findingSummary(finding);
  return `${title} · ${place}`;
}

/** Escape a consent request for the prompt; `finding` is the one it is about, when the app has it. */
export function consentReview(info: FixConsentInfo, finding?: Finding): ConsentReview {
  const model = info.model.length > 0 ? `/${displayLine(info.model, 200)}` : '';
  const endpoint = info.endpoint.length > 0 ? ` at ${displayLine(info.endpoint, 300)}` : '';
  return {
    requestId: info.requestId,
    findingId: normaliseFindingId(info.findingId) ?? displayLine(info.findingId, 60),
    occurrenceId: info.occurrenceId,
    subject: finding === undefined ? undefined : subjectOf(finding),
    destination: `${displayLine(info.provider, 100)}${model}${endpoint}`,
    local: info.local,
    files: info.files.map((f) => ({ path: displayLine(f.path, 300), lines: f.lines, maskedSecrets: f.maskedSecrets })),
    totalLines: info.totalLines,
    maskedSecrets: info.maskedSecrets,
    excluded: info.excluded.map((e) => ({ path: displayLine(e.path, 300), reason: displayLine(e.reason, 300) })),
    bytes: info.bytes,
    worstCaseUsd: info.worstCaseUsd,
    requestLines: info.text.split(/\r\n?|\n/).map(reviewLine),
  };
}

const AGENT_MODE_MESSAGE =
  `In agent mode your agent host (${AGENT_HOST_NAMES}) does the thinking and calls HunterKai over MCP. ` +
  'It sends what it reads to its own provider. Ask your agent there.';

const AGENT_CHAT_MESSAGE = `${AGENT_MODE_MESSAGE} To chat here as well, add a key or a local model with /setup.`;

/** A finding id as typed: `hk-12` is accepted as `HK-12`. */
export function normaliseFindingId(value: string): string | undefined {
  const id = /^hk-\d{1,9}$/i.test(value) ? value.toUpperCase() : value;
  return FINDING_REF_PATTERN.test(id) ? id : undefined;
}

/** What failed in a scan, one escaped sentence for each stage. Findings may be missing from it then. */
function failuresOf(scan: { summary?: Pick<ScanSummary, 'failures'> | undefined }): string[] {
  return (scan.summary?.failures ?? []).map((failure) => displayLine(failure, 1000));
}

/** What a list of accepted findings begins with when a stage of the scan it compares with failed. */
function incompleteComparison(list: BaselineList | DismissalList): string[] {
  const failures = failuresOf({ summary: list });
  if (failures.length === 0) return [];
  const scan = displayLine(list.scan_id ?? '', 128);
  return [`Scan ${scan} is not complete, so a finding can be missing from it and still be in the code. ${failures.join(' ')}`];
}

/** A mode by its name, with what it is where that says more. */
function modeWords(mode: AppMode): string {
  const label = APP_MODE_LABELS[mode];
  return label === mode ? mode : `${mode} (${label})`;
}

function modelLabel(mode: AppMode, model: ModelSettings | undefined): string {
  switch (mode) {
    case 'offline':
      return 'none';
    case 'agent':
      return "your agent's";
    case 'local':
      return model?.model ? `${displayLine(model.model, 80)} (local)` : 'not set';
    case 'byok':
      return model?.model ? `${model.provider}/${displayLine(model.model, 80)}` : `${model?.provider ?? 'anthropic'}/not set`;
  }
}

/** What a scan without findings says, honestly. */
const NOTHING_FOUND = 'no findings. That does not mean the code is secure.';

/** `text` as a sentence of its own. */
function sentence(text: string): string {
  return `${text.charAt(0).toUpperCase()}${text.slice(1)}${text.endsWith('.') ? '' : '.'}`;
}

/** The scan selected the findings of a change (`/scan --diff`). */
function isDiffScan(scan: ScanOutcome): boolean {
  return scan.summary?.diff !== undefined;
}

function folderName(root: string): string {
  const parts = root.split(/[\\/]+/).filter((p) => p.length > 0);
  return displayLine(parts.at(-1) ?? root, 80);
}

/** The name of a folder by the path that a person typed: `..` names none. */
function folderToScan(path: string): string {
  const name = folderName(path);
  return /^\.+$/.test(name) ? 'that folder' : name;
}

/** Which finding a question is about. */
function findingLine(finding: Finding): string {
  return `${displayLine(finding.id, 20)}  ${displayLine(finding.title, 200)}  at ${placeOf(finding.location)}`;
}

/** Gives up the terminal while `work` runs, and takes it back afterwards. */
export type TerminalLoan = <T>(work: () => Promise<T>) => Promise<T>;

/** Who gets the findings: an agent, or nobody yet, and only the file is written. */
export type HandoverTarget = McpHost | 'file';

/** What is to be handed over. */
export interface HandoverRequest {
  /** Only these findings, by occurrence id. Without it, the ones to read first. */
  ids?: readonly string[];
  /** Who gets them, when that is chosen already. */
  target?: HandoverTarget;
  /** Where the results were left for it. */
  place?: ResultsPlace;
}

/** A hand-over that waits for the choice of who gets it. */
interface HandoverPlan {
  readonly root: string;
  readonly ids: readonly string[] | undefined;
  /** No person named these findings, so those of rules held for review stand in the part "Less sure". */
  readonly heldApart: boolean;
  readonly choices: HandoverChoices;
}

/** What is wrong with the reason of a dismissal. */
function reasonProblem(reason: string): string | undefined {
  const tooLong = [...reason].length > MAX_REASON_CHARS;
  return tooLong || /[\p{Cc}\u202a-\u202e\u2066-\u2069]/u.test(reason) ? `The reason must be one line of at most ${MAX_REASON_CHARS} characters.` : undefined;
}

/** That findings somebody chose are not in a hand-over, in one sentence. */
function leftOutWords(leftOut: readonly LeftOutFinding[]): string {
  const [gone, closed] = [leftOut.filter((f) => f.gone).length, leftOut.filter((f) => !f.gone).length];
  const why = [...(gone > 0 ? [`${gone === 1 ? 'one is' : `${gone} are`} not found any more`] : []), ...(closed > 0 ? [`${closed === 1 ? 'one is' : `${closed} are`} closed by now`] : [])];
  return `Not all of the findings you chose are in it: ${why.join(', and ')}.`;
}

const HANDOVER_USAGE = 'Use /handover to choose an agent, /handover <id> for one finding, /handover file to only write the file, or /handover check to scan again and see what is left.';

/** The app's state machine. */
export class AppController {
  /** Input history of this session. */
  readonly history = new InputHistory();
  /** What this version of the app offers. */
  readonly features: AppFeatures;

  private snapshot: AppSnapshot;
  private readonly listeners = new Set<() => void>();
  private nextId = 1;
  private settings: AppSettings = defaultSettings();
  private model: ModelSettings | undefined;
  private repo: RepositoryState | undefined;
  private lastScan: ScanOutcome | undefined;
  private findings: Finding[] = [];
  private findingsTotal = 0;
  /** How many more the scan has in test or example code. */
  private inTests = 0;
  /** The scan `findings` are of; undefined until they were loaded. */
  private findingsScanId: string | undefined;
  /** What each of `findings` is, by its id, for the menu of a command that takes one. */
  private findingWords: ReadonlyMap<string, string> = new Map();
  /** The installed fix notes of `findings`, by id. */
  private fixNotes: ReadonlyMap<string, string> = new Map();
  /** Which code the last scan read; undefined when that could not be asked. */
  private reading: ScanReading | undefined;
  /** The last scan that read code. The next one is compared with it: a scan that read nothing knows no finding. */
  private lastReading: ScanOutcome | undefined;
  /** What became of the findings of the scan before the last one, or of those that were handed over. */
  private changes: { scanId: string; sentence: string; view: ComparisonView } | undefined;
  /** What the last scan was asked to do, to do it again, and the folder it was of when it is known. */
  private lastRequest: { path: string; audit: boolean; diff?: string; root?: string } | undefined;
  /** The folder the app was opened in. */
  private startedIn: RepositoryState | undefined;
  /** Something stands in the input box, so nothing may cover it. */
  private typing = false;
  /** The hand-over the person is choosing an agent for. */
  private handover: HandoverPlan | undefined;
  /** The folder in which a file was written for an agent that works on it now. */
  private agentWorksIn: string | undefined;
  /** Where the results were left for another screen. */
  private place: ResultsPlace | undefined;
  /** The finding a reason is asked for, and where the results go on once it is dismissed. */
  private dismissing: { id: string; after: ResultsPlace } | undefined;
  /**
   * Folders the person said in this session that they do not trust. A yes is not kept here: the
   * services know what counts now, also after an `/audit`, which takes it back for its scan.
   */
  private readonly notTrusted = new Set<string>();
  /** Give the terminal to a program while `work` runs. */
  private lendTerminal: TerminalLoan = (work) => work();
  /** What was said while a program has the terminal. */
  private held: NewEntry[] | undefined;
  /** Loading the findings of a scan the chat session made; it never rejects. */
  private findingsLoad: Promise<void> = Promise.resolve();
  /** Files changed after the last scan: since an earlier session, or by an applied fix without a finished re-scan. */
  private scanIsBehind = false;
  private chat: ChatSessionPort | undefined;
  private chatKey = '';
  private spentBaseUsd = 0;
  private sessionSpentUsd = 0;
  private upperBound = false;
  private scanAbort: AbortController | undefined;
  private assistantRaw = '';
  private pendingFix: FixProposal | undefined;
  private pendingConsents: ConsentReview[] = [];
  private pendingConfirm: ((yes: boolean) => Promise<void>) | undefined;
  /** The status bar's scan part from before a chat-started scan took it over, to put back when it ends. */
  private statusBeforeChatScan: ScanStatus | undefined;
  private exitTimer: NodeJS.Timeout | undefined;
  private updates: AppUpdates | undefined;
  private lastProgressAt = 0;
  private closed = false;
  /** The `/routes` page shown last, and of which scan. */
  private routesPage = 0;
  private routesScanId: string | undefined;

  constructor(
    private readonly services: AppServices,
    private readonly options: AppControllerOptions,
  ) {
    this.features = options.features;
    this.snapshot = {
      phase: 'starting',
      epoch: 0,
      clears: 0,
      entries: [],
      live: { assistant: '', tools: [], activity: undefined, typing: false, hint: undefined },
      overlay: undefined,
      status: {
        repository: folderName(services.cwd),
        trusted: false,
        mode: 'offline',
        usesOwnModel: usesOwnModel(options.features),
        model: 'none',
        spentUsd: 0,
        spentIsUpperBound: false,
        capUsd: DEFAULT_BUDGET_USD,
        scan: { state: 'looking' },
      },
      busy: undefined,
      findingIds: [],
      next: nextStep({ scan: 'none', findings: 0, nothingChecked: false, outdated: false, agentIsWorking: false, again: this.again() }),
    };
    services.onNotice((text) => this.addLine('muted', displayLine(text, 2000)));
  }

  // ----------------------------------------------------------------------------------------------
  // Subscription
  // ----------------------------------------------------------------------------------------------

  /** Listen for changes; returns the unsubscribe function. */
  readonly subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  /** The current snapshot. */
  readonly getSnapshot = (): AppSnapshot => this.snapshot;

  private update(change: Partial<AppSnapshot>): void {
    this.snapshot = { ...this.snapshot, ...change };
    for (const listener of [...this.listeners]) listener();
  }

  private updateLive(change: Partial<LiveView>): void {
    this.update({ live: { ...this.snapshot.live, ...change } });
  }

  private updateStatus(change: Partial<StatusView>): void {
    this.update({ status: { ...this.snapshot.status, ...change } });
  }

  private add(entry: NewEntry): void {
    if (this.held !== undefined) {
      this.held.push(entry);
      return;
    }
    const created = { ...entry, id: this.nextId++ } as TranscriptEntry;
    if (this.snapshot.entries.length >= MAX_ENTRIES) {
      // Printed entries stay in the terminal; only the memory of them is released.
      this.update({ entries: [created], epoch: this.snapshot.epoch + 1 });
    } else {
      this.update({ entries: [...this.snapshot.entries, created] });
    }
  }

  private addLine(tone: EntryTone, text: string): void {
    this.add({ kind: 'line', tone, text });
  }

  private addError(context: string, error: unknown): void {
    const message = displayLine(redactor.redact(errorMessage(error)), 4000);
    this.addLine('error', `${context}: ${message}`);
  }

  // ----------------------------------------------------------------------------------------------
  // Start and stop
  // ----------------------------------------------------------------------------------------------

  /** Load settings and the folder's state; opens setup on the first run. */
  async start(): Promise<void> {
    let problem: unknown;
    try {
      this.settings = await this.services.loadSettings();
    } catch (error) {
      problem = error;
    }
    // The first screen of a first start says what HunterKai is itself, and needs the room.
    if (!needsSetup(this.settings) || problem !== undefined) {
      this.add({ kind: 'banner', version: displayLine(this.options.version, 40), folder: displayLine(this.services.cwd, 500) });
    }
    if (problem !== undefined) this.addError('cannot read the app settings', problem);
    await this.refreshRepository(this.services.cwd);
    this.startedIn = this.repo;
    this.renewNextStep();
    await this.refreshModel();
    this.updates = await this.options.updates?.();
    if (needsSetup(this.settings)) {
      this.update({ phase: 'ready', overlay: { kind: 'setup', firstRun: true, settings: this.settings } });
      this.startUpdates();
      return;
    }
    this.update({ phase: 'ready' });
    if (this.mode !== this.settings.mode) {
      this.addLine(
        'info',
        `The mode you saved (${APP_MODE_LABELS[this.settings.mode]}) is not in this version, so the app works offline. Your settings were not changed.`,
      );
    }
    this.startUpdates();
    this.addStartHint();
    this.lookForLastScan();
  }

  /** Bring back the results of the last scan. What there is to do is said when it is known whether there are any. */
  private lookForLastScan(): void {
    void this.recallLastScan().finally(() => {
      if (this.snapshot.status.scan.state === 'looking') this.updateStatus({ scan: { state: 'none' } });
    });
  }

  /**
   * Bring back the results of the last scan of this folder, made in an earlier session or by a
   * command, so that nobody has to scan again only to read them. When there is none, or it cannot be
   * read, a scan is what there is to do, as at every first start.
   */
  private async recallLastScan(): Promise<void> {
    const root = this.repo?.root;
    /** The person has begun something else meanwhile, and that comes first. */
    const overtaken = (): boolean => this.closed || this.lastScan !== undefined || this.snapshot.busy !== undefined;
    if (root === undefined || overtaken()) return;
    const scan = await this.services.earlierScan(root).catch(() => undefined);
    if (scan === undefined || overtaken()) return;
    this.lastScan = scan;
    this.lastRequest = { path: root, audit: false, root };
    this.scanIsBehind = scan.earlier?.outdated !== undefined;
    await this.loadFindings(scan.scanId);
    if (this.closed || this.lastScan !== scan || this.findingsScanId !== scan.scanId || this.snapshot.busy !== undefined) return;
    const { findings, findingsTotal } = this;
    const about = this.aboutScan(scan);
    const { startedAt, outdated } = scan.earlier ?? {};
    const when = startedAt === undefined ? undefined : whenWords(startedAt);
    this.updateStatus({ scan: { state: 'done', findings: findingsTotal, nothingChecked: about.nothingChecked, incomplete: about.incomplete, ...(when === undefined ? {} : { when }) } });
    this.addLine('info', `The last scan of this folder${when === undefined ? '' : `, on ${when}`}: ${about.nothingChecked ? about.reading : findings.length > 0 ? listSummary(findings, findingsTotal) : NOTHING_FOUND}`);
    if (outdated !== undefined) this.addLine('info', sentence(outdated));
    this.addWarnings(scan);
    this.renewNextStep();
  }

  /** True when HunterKai asks npm for newer versions. The setup says so. */
  get asksForUpdates(): boolean {
    return this.updates !== undefined;
  }

  /**
   * Show what is known about newer and withdrawn versions, and ask npm when it is time. A person who
   * was not told yet reads it now, here or on the first screen of the setup, and this run asks nothing.
   */
  private startUpdates(): void {
    const { updates } = this;
    if (updates === undefined || this.closed) return;
    if (updates.personKnows) {
      if (updates.news) this.addUpdateNews(updates.news);
      void updates.ask((news) => this.addUpdateNews(news));
    } else if (this.snapshot.overlay === undefined) {
      this.addLine('muted', FIRST_NOTICE);
      updates.personWasTold();
    }
  }

  private addUpdateNews(news: UpdateNews): void {
    if (news.warning !== undefined) this.addLine('warning', news.warning);
    for (const line of [news.available, news.update, news.where, news.releases]) if (line !== undefined) this.addLine('info', line);
  }

  /** The mode the app works in: the saved one, or offline when this version does not offer it. */
  private get mode(): AppMode {
    return effectiveMode(this.settings.mode, this.features);
  }

  private addStartHint(): void {
    if (this.startedIn?.holdsRecords === true) {
      this.addLine('info', HOLDS_RECORDS);
      this.addLine('muted', 'Type /help for commands.');
      return;
    }
    this.addLine(
      'muted',
      this.features.ownKeyChat
        ? 'Type /help for commands, /scan to scan this folder, or ask a question.'
        : 'Type /help for commands, or /scan to scan this folder.',
    );
  }

  private async refreshRepository(pathArg: string): Promise<void> {
    try {
      this.repo = await this.services.repository(pathArg);
      this.updateStatus({ repository: folderName(this.repo.root), trusted: this.repo.trusted });
    } catch (error) {
      this.addError('cannot read this folder', error);
    }
  }

  private async refreshModel(): Promise<void> {
    try {
      this.model = await this.services.modelSettings();
    } catch (error) {
      this.model = undefined;
      this.addError('cannot read the configuration', error);
    }
    this.updateStatus({
      mode: this.mode,
      model: modelLabel(this.mode, this.model),
      capUsd: this.settings.budget_usd,
    });
  }

  /** Stop everything (engine, chat). Safe to call twice. */
  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    if (this.exitTimer) clearTimeout(this.exitTimer);
    this.scanAbort?.abort();
    await this.updates?.close();
    await this.closeChat();
    await this.services.close().catch(() => undefined);
  }

  /** Leave the app. What was found is not lost, and the last line on the screen says so. */
  exit(): void {
    const scan = this.lastScan;
    if (scan !== undefined && this.findingsTotal > 0 && !isDiffScan(scan)) {
      this.addLine('info', `The results are kept. To read them again, start HunterKai in ${displayLine(scan.root, 500)}`);
    }
    this.update({ phase: 'exiting' });
  }

  // ----------------------------------------------------------------------------------------------
  // Input
  // ----------------------------------------------------------------------------------------------

  /** Autocomplete suggestions for the input as typed. */
  suggestions(input: string): Suggestion[] {
    return suggest(input, this.snapshot.findingIds, this.features, this.findingWords);
  }

  /** Handle one submission from the input box. */
  async submit(raw: string): Promise<void> {
    if (this.snapshot.phase !== 'ready' || this.snapshot.overlay) return;
    this.disarmExit();
    const parsed = parseInput(raw);
    if (parsed.kind === 'empty') return;
    this.history.push(raw);
    if (parsed.kind === 'unknown') {
      this.addLine('warning', `Unknown command /${displayLine(parsed.name, 60)}. Type /help for the list.`);
      return;
    }
    if (parsed.kind === 'chat') {
      await this.chatTurn(parsed.text);
      return;
    }
    this.add({ kind: 'user', text: displayLine(raw.trim(), 2000) });
    await this.runCommand(parsed.name, parsed.args, parsed.rest);
  }

  /** Enter on an empty input box: the first thing to do next, as if its command were typed. */
  async takeNextStep(): Promise<void> {
    if (this.snapshot.busy !== undefined || this.snapshot.status.scan.state === 'looking') return;
    await this.submit(this.snapshot.next.enter.command);
  }

  /** The input box says whether something stands in it: the results never open over it. */
  setTyping(typing: boolean): void {
    this.typing = typing;
    if (this.snapshot.live.typing !== typing) this.updateLive({ typing });
  }

  /** Esc: stop what is running. Returns true when something was cancelled. */
  cancel(): boolean {
    const busy = this.snapshot.busy;
    if (busy === 'scan' && this.scanAbort) {
      this.scanAbort.abort();
      return true;
    }
    if ((busy === 'chat' || busy === 'fix') && this.chat) {
      this.chat.cancel();
      return true;
    }
    return false;
  }

  /**
   * Ctrl+C: cancel what is running; otherwise the first press arms exit and the second, within
   * the window, leaves. Returns what happened.
   */
  interrupt(): 'cancelled' | 'armed' | 'exit' {
    if (this.snapshot.overlay?.kind === 'fix') {
      void this.answerFix(false);
      return 'cancelled';
    }
    if (this.snapshot.overlay?.kind === 'consent') {
      void this.answerConsent('no');
      return 'cancelled';
    }
    if (this.snapshot.overlay?.kind === 'confirm') {
      void this.answerConfirm(false);
      return 'cancelled';
    }
    if (this.cancel()) return 'cancelled';
    if (this.exitTimer) {
      this.disarmExit();
      this.exit();
      return 'exit';
    }
    this.exitTimer = setTimeout(() => this.disarmExit(), this.options.exitWindowMs ?? 2000);
    this.exitTimer.unref?.();
    this.updateLive({ hint: 'Press Ctrl+C again to exit.' });
    return 'armed';
  }

  private disarmExit(): void {
    if (this.exitTimer) clearTimeout(this.exitTimer);
    this.exitTimer = undefined;
    if (this.snapshot.live.hint !== undefined) this.updateLive({ hint: undefined });
  }

  // ----------------------------------------------------------------------------------------------
  // Commands
  // ----------------------------------------------------------------------------------------------

  private refuseWhileBusy(): boolean {
    const busy = this.snapshot.busy;
    if (busy === undefined) return false;
    const what = busy === 'scan' ? 'a scan' : busy === 'chat' ? 'an answer' : busy === 'fix' ? 'a fix' : 'a command';
    this.addLine('warning', `Wait for ${what} to finish, or press Esc to cancel it.`);
    return true;
  }

  private async runCommand(name: SlashCommandName, args: string[], rest: string): Promise<void> {
    switch (name) {
      case 'help':
        this.add({
          kind: 'help',
          rows: listedCommands(this.features).map((c) => ({ command: c.args ? `/${c.name} ${c.args}` : `/${c.name}`, summary: c.summary })),
          chat: this.features.ownKeyChat,
        });
        return;
      case 'clear':
        this.update({ entries: [], epoch: this.snapshot.epoch + 1, clears: this.snapshot.clears + 1 });
        return;
      case 'exit':
        this.exit();
        return;
      case 'setup':
        if (this.refuseWhileBusy()) return;
        this.update({ overlay: { kind: 'setup', firstRun: false, settings: this.settings } });
        return;
      case 'budget':
        await this.budgetCommand(args[0]);
        return;
      case 'model':
        await this.modelCommand(args[0]);
        return;
      case 'mode':
        await this.modeCommand(args[0]);
        return;
      case 'history':
        if (this.refuseWhileBusy()) return;
        await this.historyCommand(args);
        return;
      case 'dismiss':
        if (this.refuseWhileBusy()) return;
        await this.dismissCommand(args, rest);
        return;
      case 'baseline':
        if (this.refuseWhileBusy()) return;
        await this.baselineCommand(args);
        return;
      case 'verify':
        if (this.refuseWhileBusy()) return;
        await this.verifyCommand();
        return;
      case 'scan':
      case 'audit': {
        if (this.refuseWhileBusy()) return;
        const parsed = this.scanArguments(rest, name);
        if (parsed) await this.scanCommand(parsed.path, name === 'audit', parsed.diff);
        return;
      }
      case 'routes':
        if (this.refuseWhileBusy()) return;
        await this.routesCommand(args);
        return;
      case 'policy':
        if (this.refuseWhileBusy()) return;
        await this.policyCommand(args);
        return;
      case 'findings':
        await this.findingsCommand();
        return;
      case 'handover':
        if (this.refuseWhileBusy()) return;
        await this.handoverCommand(args);
        return;
      case 'explain':
        if (this.refuseWhileBusy()) return;
        await this.explainCommand(args[0]);
        return;
      case 'coverage':
        if (this.refuseWhileBusy()) return;
        await this.coverageCommand(args);
        return;
      case 'fix':
        if (this.refuseWhileBusy()) return;
        await this.fixCommand(args[0]);
        return;
    }
  }

  private requireScan(): ScanOutcome | undefined {
    if (this.lastScan === undefined) {
      const how = this.startedIn?.holdsRecords === true ? 'type /scan and the path of a project' : 'press Enter, or type /scan, to scan this folder';
      this.addLine(
        'info',
        this.snapshot.status.scan.state === 'looking'
          ? 'HunterKai is still looking for the last scan of this folder. Try again in a moment.'
          : `There are no results yet: ${how}.`,
      );
    }
    return this.lastScan;
  }

  private findingIdArgument(value: string | undefined, usage: string): string | undefined {
    if (value === undefined) {
      this.addLine('warning', `Give a finding id: ${usage}`);
      return undefined;
    }
    const id = normaliseFindingId(value);
    if (!id) this.addLine('warning', `${displayLine(value, 60)} is not a finding id (HK-0001) or an occurrence id (hk1-…).`);
    return id;
  }

  private async task<T>(activity: string, work: () => Promise<T>): Promise<T | undefined> {
    this.update({ busy: 'task' });
    this.updateLive({ activity });
    try {
      return await work();
    } finally {
      this.update({ busy: undefined });
      this.updateLive({ activity: undefined });
    }
  }

  /**
   * The arguments of `/scan` and `/audit`: at most one path, which can hold spaces, and `--diff <base>`
   * (or `--diff=<base>`) for a diff scan, the base checked as `hunterkai scan --diff` checks it.
   */
  private scanArguments(rest: string, name: 'scan' | 'audit'): { path: string; diff?: string } | undefined {
    const words = typedWords(rest, this.services.platform);
    let path: string | undefined;
    /** The word the path ended with so far. */
    let last: TypedWord | undefined;
    let diff: string | undefined;
    for (let i = 0; i < words.length; i += 1) {
      const word = words[i] as TypedWord;
      const { text, exact } = word;
      if (!exact && (text === '--diff' || text.startsWith('--diff='))) {
        diff = text === '--diff' ? words[(i += 1)]?.text : text.slice('--diff='.length);
        if (diff === undefined || diff.length === 0) {
          this.addLine('warning', `Give a Git base revision after --diff, for example /${name} --diff origin/main.`);
          return undefined;
        }
        continue;
      }
      // A dash between two words is part of a name.
      if (!exact && text.startsWith('-') && !/^-+$/.test(text)) {
        this.addLine('warning', `Unknown option ${displayLine(text, 60)}: /${name} takes [path] [--diff <base>].`);
        return undefined;
      }
      if (last === undefined) path = text;
      else if (last === words[i - 1] && !last.exact && !exact) path += `${rest.slice(last.to, word.from)}${text}`;
      else {
        this.addLine('warning', `Give at most one path: /${name} [path] [--diff <base>].`);
        return undefined;
      }
      last = word;
    }
    const problem = diff === undefined ? undefined : revisionProblem(diff);
    if (problem !== undefined) {
      this.addLine('warning', `--diff: ${problem}. Nothing was scanned.`);
      return undefined;
    }
    return { path: path ?? '.', ...(diff !== undefined ? { diff } : {}) };
  }

  private async scanCommand(pathArg: string, audit: boolean, diff?: string): Promise<void> {
    const abort = new AbortController();
    const before = this.lastScan;
    if (before !== undefined && !this.aboutScan(before).nothingChecked) this.lastReading = before;
    const request = { path: pathArg, audit, ...(diff !== undefined ? { diff } : {}) };
    let done = false;
    this.scanAbort = abort;
    this.lastProgressAt = 0;
    this.update({ busy: 'scan' });
    this.updateStatus({ scan: { state: 'running' } });
    this.showScan(pathArg === '.' ? folderName(this.startedIn?.root ?? this.services.cwd) : folderToScan(pathArg));
    try {
      const outcome = await this.services.scan({
        ...request,
        signal: abort.signal,
        onProgress: (progress) => this.onProgress(progress),
      });
      this.lastScan = outcome;
      this.lastRequest = { ...request, root: outcome.root };
      this.scanIsBehind = false;
      this.repo = { root: outcome.root, trusted: outcome.trusted, canTrust: this.repo?.canTrust ?? true };
      this.updateStatus({ repository: folderName(outcome.root), trusted: outcome.trusted });
      this.showAfterScan('Loading the findings');
      await this.loadFindings(outcome.scanId, isDiffScan(outcome));
      await this.compareWith(this.lastReading, outcome, this.lastReading === before ? 'the scan before' : 'the last scan that could read the code');
      this.reportScan(outcome);
      done = true;
    } catch (error) {
      // One that was stopped can be made again. One of another folder that failed would only fail again.
      const canWork = pathArg === '.' ? this.startedIn?.holdsRecords !== true : abort.signal.aborted;
      if (this.lastScan === undefined) this.lastRequest = canWork ? request : undefined;
      if (abort.signal.aborted) {
        this.updateStatus({ scan: { state: 'cancelled' } });
        this.addLine('warning', 'Scan cancelled. Nothing was recorded for it.');
      } else {
        this.updateStatus({ scan: { state: 'failed' } });
        this.addError('The scan did not complete', error);
      }
    } finally {
      this.scanAbort = undefined;
      this.update({ busy: undefined });
      this.updateLive({ activity: undefined, scan: undefined });
      this.renewNextStep();
    }
    if (done) this.openResults();
  }

  /** Work out what became of the findings of the scan `before` in the scan `now`, when both are of the same folder. `name`: what to call the one before. */
  private async compareWith(before: ScanOutcome | undefined, now: ScanOutcome, name: string): Promise<void> {
    if (before === undefined || before.root !== now.root || before.scanId === now.scanId || isDiffScan(before) || isDiffScan(now)) return;
    this.showAfterScan('Comparing with the scan before');
    // The results are complete without it, for example when the engine does not have the earlier scan any more.
    const compared = await this.services.compareScans(now.root, before.scanId, now.scanId).catch(() => undefined);
    if (compared === undefined) return;
    const summary = comparisonSummary(compared.comparison, compared.listed);
    if (summary === '') return;
    const startedAt = before.earlier?.startedAt;
    this.changes = {
      scanId: now.scanId,
      sentence: comparedWith(startedAt === undefined ? name : `the scan of ${whenWords(startedAt)}`, summary),
      view: { summary, lines: comparisonPage(compared, this.options.version, false), ...this.leftToGive(compared.comparison), fromList: true },
    };
  }

  /** The findings that the page of a comparison offers to an agent. When nothing it is about is left, the ones HunterKai is less sure of are no reason to go on. */
  private leftToGive(comparison: Comparison): Pick<ComparisonView, 'open' | 'lessSure'> {
    const left = toHandOver(this.findings);
    const toRead = left.some(isHandoverFinding);
    const open = nothingLeft(comparison) && !toRead ? 0 : left.length;
    return { open, lessSure: toRead ? this.findings.filter(canHandOver).length - left.length : 0 };
  }

  /** Show what became of the findings of the scan before. `place`: where the list is now. */
  showChanges(place: ResultsPlace | undefined): void {
    if (this.changes === undefined || this.changes.scanId !== this.lastScan?.scanId) return;
    this.place = place;
    this.update({ overlay: { kind: 'comparison', view: this.changes.view } });
  }

  /** The command that does the last scan again, and which folder that is. */
  private again(): NextAction {
    const { path, audit, diff, root } = this.lastRequest ?? { path: this.chatRoot(), root: this.chatRoot(), audit: false };
    const here = path === '.' || (root ?? path) === this.startedIn?.root;
    const words = [audit ? '/audit' : '/scan', ...(here ? [] : [asWord(path, this.services.platform)]), ...(diff === undefined ? [] : ['--diff', asWord(diff, this.services.platform)])];
    return { command: words.join(' '), does: `scan ${here ? 'this folder' : folderToScan(root ?? path)} again` };
  }

  /** Scan again what the last scan covered. */
  async scanAgain(): Promise<void> {
    if (this.refuseWhileBusy()) return;
    const { path, audit, diff } = this.lastRequest ?? { path: this.chatRoot(), audit: false };
    await this.scanCommand(path, audit, diff);
  }

  /** The results of `scan` are loaded and nothing else is open. They open by themselves then, unless somebody is typing. */
  private resultsAreReady(scan: ScanOutcome): boolean {
    return this.findingsScanId === scan.scanId && this.snapshot.overlay === undefined;
  }

  /** Show the results of a scan as soon as it is done, unless the person is typing or has to answer something. */
  private openResults(): void {
    const scan = this.lastScan;
    if (scan === undefined || !this.resultsAreReady(scan)) return;
    if (this.typing) this.addLine('info', 'The results are ready: type /findings to read them.');
    else this.update({ overlay: this.resultsOf(scan) });
  }

  /** Work out what to do next, after the state it depends on has changed. */
  private renewNextStep(): void {
    const { state } = this.snapshot.status.scan;
    const stopped = (state === 'failed' || state === 'cancelled') && this.lastRequest !== undefined;
    const scan = this.lastScan !== undefined ? 'done' : stopped ? 'stopped' : 'none';
    const { findings } = this;
    const { mode, agent_host: agent } = this.settings;
    this.update({
      next: nextStep({
        scan,
        findings: this.findingsTotal,
        giving: offerWords(findings, this.findingsTotal),
        nothingChecked: this.lastScan !== undefined && this.aboutScan(this.lastScan).nothingChecked,
        outdated: this.scanIsBehind,
        agentIsWorking: this.agentWorksIn !== undefined && this.agentWorksIn === this.lastScan?.root,
        again: this.again(),
        holdsRecords: this.startedIn?.holdsRecords === true,
        agent: mode === 'agent' && agent !== undefined ? agentLabel(agent) : undefined,
      }),
    });
  }

  /** Work with the findings of a scan that was made on the way to something else. */
  private async adoptScan(scan: ScanOutcome): Promise<void> {
    this.lastScan = scan;
    this.lastRequest = { path: scan.root, audit: scan.audit, root: scan.root };
    this.scanIsBehind = false;
    this.repo = { root: scan.root, trusted: scan.trusted, canTrust: this.repo?.canTrust ?? true };
    this.updateStatus({ repository: folderName(scan.root), trusted: scan.trusted });
    await this.loadFindings(scan.scanId);
    const { nothingChecked: nothing, incomplete } = this.aboutScan(scan);
    this.updateStatus({ scan: { state: 'done', findings: this.findingsTotal, nothingChecked: nothing, incomplete } });
    this.addWarnings(scan);
    this.renewNextStep();
  }

  /** A scan of `folder` begins: show where it is. */
  private showScan(folder: string): void {
    const scan = startScan(folder, Date.now());
    this.updateLive({ activity: `${progressWords(scan.report)} · Esc stops the scan`, scan });
  }

  private onProgress(progress: ProgressParams): void {
    const { scan } = this.snapshot.live;
    const now = Date.now();
    // A new phase of the scan on screen shows at once: its first report can be the only one for a long time.
    const isNews = scan !== undefined && progress.phase !== scan.report.phase;
    if (!isNews && now - this.lastProgressAt < PROGRESS_INTERVAL_MS) return;
    this.lastProgressAt = now;
    this.updateLive({ activity: `${progressWords(progress)} · Esc stops the scan`, ...(scan === undefined ? {} : { scan: withReport(scan, progress) }) });
  }

  /** The engine is done with the scan, and the app does `activity` with the result. */
  private showAfterScan(activity: string): void {
    const { scan } = this.snapshot.live;
    this.updateLive({ activity, ...(scan === undefined ? {} : { scan: { ...withReport(scan, { phase: 'done', done: 0, total: null }), after: activity } }) });
  }

  /** What failed in `scan`. A new scan says it in its summary; of a scan of an earlier session only the coverage does. */
  private failedIn(scan: ScanOutcome): string[] {
    const read = this.findingsScanId === scan.scanId ? this.reading?.failures : undefined;
    return [...new Set([...failuresOf(scan), ...(read ?? [])])];
  }

  /** What to know about a scan before relying on its findings. The findings of the scan were loaded before. */
  private aboutScan(scan: ScanOutcome): ScanAbout {
    const { summary, earlier } = scan;
    const { reading } = this;
    // What failed comes first. The notices hold it too.
    const failures = this.failedIn(scan);
    const remarks = [...failures];
    if (this.changes?.scanId === scan.scanId) remarks.push(this.changes.sentence);
    if (earlier !== undefined) {
      const when = earlier.startedAt === undefined ? 'This scan was made before the app was opened.' : `This scan is of ${whenWords(earlier.startedAt)}.`;
      remarks.push(earlier.outdated === undefined ? when : `${when} ${sentence(earlier.outdated)}`);
    }
    const read = reading === undefined ? 'HunterKai could not say which files it read: /coverage asks again.' : readingWords(reading);
    return {
      reading: `${read}${failures.length > 0 ? ' A part of this scan failed, so findings can be missing.' : ''}`,
      nothingChecked: summary?.source_files === 0 || (reading !== undefined && nothingChecked(reading)),
      incomplete: failures.length > 0,
      folder: folderName(scan.root),
      measured: measuredWords(reading, summary?.wall_ms),
      remarks: [...remarks, ...this.warningsOf(scan).filter((warning) => !failures.includes(warning))],
    };
  }

  /**
   * What the counts of a scan do not say. A scan of an earlier session has no summary any more, so
   * the same is taken from its ledger and its findings: a result never looks cleaner the next day.
   */
  private warningsOf(scan: ScanOutcome): string[] {
    const { summary } = scan;
    const { reading } = this;
    const warnings: string[] = [];
    if (summary?.diff) warnings.push(`Only the findings of a change are listed (${displayLine(diffSummaryLine(summary.diff), 1000)}).`);
    // The page of a finding says when its rule is held for review, so only a list without all of them needs that said here.
    const more = this.findingsTotal > this.findings.length;
    const allListed = this.findingsScanId === scan.scanId && !more;
    const notices = summary === undefined ? [...(reading?.notices ?? []), ...heldForReview(this.findings, more)] : (summary.notices ?? []).map((notice) => displayLine(notice, 1000));
    warnings.push(...notices.filter((notice) => !allListed || !notice.startsWith(HELD_FOR_REVIEW)));
    if (reading !== undefined && reading.ignoredSettings > 0) {
      const own = 'This folder brings its own settings for HunterKai, for example findings that somebody dismissed.';
      warnings.push(
        scan.audit
          ? 'The settings for HunterKai that this folder brings itself were ignored, as /audit does.'
          : this.repo?.root === scan.root && this.repo.trusted
            ? `${own} This scan ignored them. You trust the folder, so the next scan uses them.`
            : `${own} They were ignored, because you have not said that you trust it: /setup asks.`,
      );
    }
    const lapsed = summary === undefined ? (reading?.lapsed ?? 0) : (summary.review?.lapsed ?? 0);
    if (lapsed > 0) {
      warnings.push(`${lapsed} earlier ${lapsed === 1 ? 'decision' : 'decisions'} to close a finding ${lapsed === 1 ? 'does' : 'do'} not count any more, because the code or the finding changed: it is open again (/dismiss list, /baseline show).`);
    }
    const tests = summary === undefined ? this.inTests : (summary.test_scope?.total ?? 0);
    if (tests > 0) {
      warnings.push(`${countOf(tests, 'more finding')} in test or example code ${tests === 1 ? 'is' : 'are'} not listed (hunterkai scan --include-tests lists them).`);
    }
    return warnings;
  }

  /** Keep what a scan does not say where it can be read again: a small screen has no room for it above the list. */
  private addWarnings(scan: ScanOutcome): void {
    for (const warning of this.warningsOf(scan)) this.addLine('info', `Note: ${warning}`);
  }

  /** Say what a scan found and read. The findings of the scan were loaded before. */
  private reportScan(scan: ScanOutcome): void {
    const { findings, findingsTotal } = this;
    const about = this.aboutScan(scan);
    this.updateStatus({ scan: { state: 'done', findings: findingsTotal, nothingChecked: about.nothingChecked, incomplete: about.incomplete } });
    const opens = this.resultsAreReady(scan) && !this.typing;
    const first = opens ? [] : findings.filter(isListedFirst);
    const listed = mostSevere(first, SCAN_FINDINGS).map(listedFinding);
    const found = this.findingsScanId !== scan.scanId ? [] : [findings.length > 0 ? listSummary(findings, findingsTotal) : about.nothingChecked ? '' : sentence(NOTHING_FOUND)];
    this.add({
      kind: 'scan',
      title: `Scan of ${folderName(scan.root)}${scan.audit ? ', as code you do not trust' : ''}${about.incomplete ? ' (not complete)' : ''}`,
      // The results say it themselves when they open right below.
      ...(opens || about.measured === undefined ? {} : { measured: about.measured }),
      before: [...found, about.reading].filter((line) => line !== ''),
      severities: severitiesOf(first),
      findings: listed,
      more: opens ? 0 : Math.max(0, findingsTotal - listed.length),
      remarks: about.remarks,
      after: [
        ...(findings.length > 0 ? [listCaveat(findings)] : []),
        ...(scan.summary === undefined ? [] : [`Scan ${displayLine(scan.scanId, 128)} took ${secondsWords(scan.summary.wall_ms)}.`]),
      ],
    });
  }

  /**
   * Load the findings of a scan. The list of an earlier scan is dropped first: its ids name other
   * findings. A findings list that is open follows, so that no id is read in one scan and used in another.
   */
  private async loadFindings(scanId: string, selected = false): Promise<void> {
    this.findings = [];
    this.findingsTotal = 0;
    this.inTests = 0;
    this.findingsScanId = undefined;
    this.reading = undefined;
    this.update({ findingIds: [] });
    try {
      const list = await this.services.findings(scanId, selected);
      const notes = await this.services.fixNotes(list.findings.map((f) => f.fix_note));
      const reading = await this.services.reading(scanId).catch(() => undefined);
      if (this.lastScan?.scanId !== scanId) return;
      this.reading = reading;
      this.findingsScanId = scanId;
      this.findings = list.findings;
      this.findingWords = new Map(
        list.findings.map((f) => {
          const { severity, title, place } = findingSummary(f);
          return [f.id, `${severity} · ${title} · ${place}`];
        }),
      );
      this.fixNotes = notes;
      this.findingsTotal = list.total;
      this.inTests = list.inTests ?? 0;
      const ids = list.findings.map((f) => f.id).filter((id) => FINDING_REF_PATTERN.test(id));
      this.update({ findingIds: ids });
    } catch (error) {
      this.addError('cannot load the findings', error);
    }
    this.renewOpenList(scanId);
  }

  /** Put the findings of `scanId` in a findings list open on another scan, or close it when they could not be loaded. */
  private renewOpenList(scanId: string): void {
    const overlay = this.snapshot.overlay;
    if (overlay?.kind !== 'findings' || overlay.scanId === scanId) return;
    if (this.findingsScanId === scanId && this.lastScan !== undefined) {
      this.update({ overlay: this.resultsOf(this.lastScan) });
      this.addLine('info', `The open findings list now shows scan ${displayLine(scanId, 128)}, which numbers its findings anew.`);
    } else {
      this.closeOverlay();
      this.addLine('warning', `The open findings list was closed: it was of scan ${displayLine(overlay.scanId, 128)}.`);
    }
  }

  /** True when no stage of `scan` failed. Otherwise says why no record is taken from it: `outcome` is what was not done. */
  private isComplete(scan: ScanOutcome, outcome: string): boolean {
    const failures = this.failedIn(scan);
    if (failures.length === 0) return true;
    this.addLine('warning', `${outcome}: scan ${displayLine(scan.scanId, 128)} is not complete. ${failures.join(' ')}`);
    return false;
  }

  /** The findings of `scan` are loaded, or were loaded now. False after saying why they are not. */
  private async haveFindings(scan: ScanOutcome): Promise<boolean> {
    if (this.findingsScanId === scan.scanId) return true;
    if (this.refuseWhileBusy()) return false;
    await this.task('Loading the findings…', () => this.loadFindings(scan.scanId, isDiffScan(scan)));
    return this.findingsScanId === scan.scanId;
  }

  private async findingsCommand(): Promise<void> {
    const scan = this.requireScan();
    if (!scan || !(await this.haveFindings(scan))) return;
    this.update({ overlay: this.resultsOf(scan) });
  }

  /** The list of the loaded findings, which are those of `scan`. */
  private resultsOf(scan: ScanOutcome): { kind: 'findings' } & ResultsView {
    return { kind: 'findings', scanId: scan.scanId, findings: this.findings, total: this.findingsTotal, notes: this.fixNotes, about: this.aboutScan(scan), compared: this.changes?.scanId === scan.scanId };
  }

  /** Close the findings browser (or any overlay that can simply close). */
  closeOverlay(): void {
    const kind = this.snapshot.overlay?.kind;
    if (kind === 'fix' || kind === 'consent' || kind === 'confirm') return;
    this.update({ overlay: undefined });
    this.showNextConsent();
  }

  // ----------------------------------------------------------------------------------------------
  // Handing findings to a coding agent
  // ----------------------------------------------------------------------------------------------

  /** The app says how it gives up the terminal. */
  setTerminal(lend: TerminalLoan): void {
    this.lendTerminal = lend;
  }

  /** `/handover [<id>|file|check|<agent>]`. */
  private async handoverCommand(args: string[]): Promise<void> {
    const [first] = args;
    const word = first?.toLowerCase();
    if (args.length > 1) {
      this.addLine('warning', HANDOVER_USAGE);
      return;
    }
    if (word === 'check') {
      await this.compareHandover();
      return;
    }
    const target = word === 'file' ? 'file' : MCP_HOSTS.find((host) => host === word);
    if (first === undefined || word === 'all' || target !== undefined) {
      await this.handOver(target === undefined ? {} : { target });
      return;
    }
    const id = normaliseFindingId(first);
    if (id === undefined) {
      this.addLine('warning', HANDOVER_USAGE);
      return;
    }
    const scan = this.requireScan();
    if (!scan || !(await this.haveFindings(scan))) return;
    const finding = this.findings.find((f) => f.id === id || f.occurrence_id === id);
    if (finding === undefined) this.addLine('warning', `${displayLine(id, 60)} is not in the list of the last scan: /findings shows it.`);
    else await this.handOver({ ids: [finding.occurrence_id] });
  }

  /** Hand findings over: choose who gets them, look at what is written and started, and say yes. */
  async handOver({ ids, target, place }: HandoverRequest = {}): Promise<void> {
    const scan = this.requireScan();
    if (!scan || this.refuseWhileBusy() || !(await this.haveFindings(scan))) return;
    this.place = place;
    const named = ids === undefined ? undefined : new Set(ids);
    const chosen = named === undefined ? toHandOver(this.findings) : this.findings.filter((f) => canHandOver(f) && named.has(f.occurrence_id));
    if (chosen.length === 0) {
      this.update({ overlay: undefined });
      this.addLine('info', this.findings.length === 0 ? 'There is no finding to hand over. That does not mean that the code is secure.' : 'There is no open finding to hand over.');
      return;
    }
    /** The scan that is written down has findings that this list leaves out, or shows as closed. */
    const listsLess = isDiffScan(scan) || (this.repo?.trusted !== true && this.findings.some((f) => f.disposition === 'human_dismissed'));
    const toRead = chosen.some(isHandoverFinding);
    /** Those of rules held for review, which go into a part of their own when nobody named them. */
    const held = ids === undefined ? this.findings.filter(isHeldFinding) : [];
    /** There are no others, and only the file knows how many of them it has room for. */
    const onlyHeld = ids === undefined && chosen.every(isHeldFinding);
    /** The ones to read first, or those of held rules when there are no others, are chosen again from the scan that is written down. Others have to be named. */
    const byDefault = ids === undefined && !listsLess && (toRead || onlyHeld);
    let choices: HandoverChoices | undefined;
    try {
      choices = await this.task('Looking for your coding agents', () => this.services.handoverChoices(scan.root));
    } catch (error) {
      this.update({ overlay: undefined });
      this.addError('The findings cannot be handed over', error);
    }
    if (choices === undefined) return;
    const most = onlyHeld ? chosen : mostSevere(chosen, MAX_HANDOVER_FINDINGS);
    const plan: HandoverPlan = {
      root: scan.root,
      ids: byDefault ? undefined : [...new Set([...most, ...held].map((f) => f.occurrence_id))],
      heldApart: ids === undefined,
      choices,
    };
    if (target !== undefined) {
      this.update({ overlay: undefined });
      await this.carryOut(plan, target);
      return;
    }
    this.handover = plan;
    const notes: string[] = [];
    if (!toRead) {
      const [these, they, each] = most.length === 1 ? ['this finding', 'it can well be a false alarm', 'it'] : ['these findings', 'they can well be false alarms', 'each of them'];
      notes.push(`HunterKai is less sure of ${these}, so ${they}. The file asks your agent to check ${each} before it changes anything.${onlyHeld && most.length > 1 ? ' It holds as many of them as there is room for; `hunterkai scan --show plausible` lists all of them.' : ''}`);
    }
    if (held.length > 0 && !onlyHeld) {
      notes.push('Findings of rules that are held for review follow in a part of their own, as many as there is room for. Most of them are likely to be false alarms.');
    }
    if (chosen.length > most.length) notes.push(`An agent gets at most ${MAX_HANDOVER_FINDINGS} findings at a time, the most severe ones first. Hand over again when these are done.`);
    if (choices.refusal !== undefined) notes.push(`HunterKai cannot start an agent here: ${displayLine(choices.refusal, 500)}.`);
    else if (choices.notFound.length > 0) notes.push(`Not found on this computer: ${choices.notFound.join(', ')}.`);
    this.update({
      overlay: {
        kind: 'handover',
        view: {
          title: `Give ${most.length === 1 ? 'the finding' : onlyHeld ? 'findings' : `${most.length} findings`} to your coding agent`,
          about: 'It gets a file with the lines of code, why each one matters, and how to fix it. Nothing is written or started before you say yes.',
          count: most.length,
          agents: choices.agents.map(({ host, label }) => ({ host, label })),
          notes,
        },
      },
    });
  }

  /** Go back to the results from another screen, to the place where they were left. */
  backToResults(): void {
    const scan = this.lastScan;
    const place = this.place;
    this.place = undefined;
    if (scan === undefined || this.findingsScanId !== scan.scanId) {
      this.update({ overlay: undefined });
      return;
    }
    this.update({ overlay: { ...this.resultsOf(scan), ...(place === undefined ? {} : { place }) } });
  }

  /** The person chose who gets the findings. */
  async chooseHandover(target: HandoverTarget): Promise<void> {
    const plan = this.handover;
    if (plan === undefined || this.snapshot.overlay?.kind !== 'handover') return;
    this.handover = undefined;
    this.update({ overlay: undefined });
    await this.carryOut(plan, target);
  }

  /** Scan again where something changed, ask, write the file, and start the agent. */
  private async carryOut(plan: HandoverPlan, target: HandoverTarget): Promise<void> {
    const agent = plan.choices.agents.find(({ host }) => host === target);
    if (target !== 'file' && agent === undefined) {
      this.addLine('warning', `${displayLine(target, 40)} was not found on this computer${plan.choices.refusal === undefined ? '' : ', or cannot be started here'}. /handover file writes the file for any agent.`);
      return;
    }
    if (agent !== undefined && plan.choices.needsTrust) {
      const trusted = await this.askToTrust(plan.root, [
        `${agent.label} works in ${displayLine(plan.root, 500)}: it reads the code, can change it, and can run its programs, for example its tests. HunterKai starts an agent only in code you trust.`,
        'HunterKai then also uses the settings for it that the folder brings itself, for example findings that somebody dismissed.',
      ]);
      if (!trusted) {
        this.backToResults();
        return;
      }
    }
    const ready = await this.watchScan('The findings cannot be handed over', (watch) => this.services.prepareHandover(plan.root, plan.ids, watch, plan.heldApart));
    if (ready === undefined) return;
    // They are named as in the list they were chosen from: a new scan numbers its findings anew.
    for (const line of this.leftOutLines(ready.leftOut)) this.addLine('info', line);
    if (ready.scan !== undefined) await this.adoptScan(ready.scan);
    const file = displayLine(ready.file, 500);
    if (ready.count === 0) {
      const wereNamed = ready.leftOut.length > 0;
      if (!wereNamed) this.addLine('info', 'There is no finding to hand over any more. That does not mean that the code is secure.');
      if (ready.incomplete) this.addLine('warning', 'A part of the scan failed, so findings can be missing from it.');
      if (ready.standing === 'last-file') this.addLine('info', `${file} from an earlier hand-over is still there. Delete it when you do not need it any more.`);
      this.warnOfUnknownFile(ready);
      // The scan can have others to go on with.
      if (wereNamed) this.backToResults();
      return;
    }
    const lines = [
      `HunterKai ${ready.standing === 'nothing' ? 'writes' : 'replaces'} ${file}${ready.standing === 'last-file' ? ', which it wrote before' : ''}: ${ready.holds} with lines of your code. Secrets that it recognised are masked.`,
      ...(ready.standing === 'unknown' ? ['There is such a file already. HunterKai has no record of writing it as it is, so it may have come with the project.'] : []),
      ...(agent === undefined
        ? ['Your agent works through that file. Do not commit it: it lists weaknesses of your code.']
        : [
            `Then it starts ${agent.label} here (${displayLine(agent.program, 300)}), which works through the file, can change your code, and sends what it reads to its own provider. It asks for your permission as you have set it up in ${agent.label}.`,
            `When you leave ${agent.label}, HunterKai scans again and shows what is left.`,
          ]),
      ...(ready.leftOut.length > 0 ? [leftOutWords(ready.leftOut)] : []),
      ...(ready.left > 0 ? [`${ready.complete ? '' : 'At least '}${countOf(ready.left, 'more finding')} ${ready.left === 1 ? 'is' : 'are'} not in the file.`] : []),
      ...(ready.complete ? [] : [moreThanRead()]),
      ...(ready.incomplete ? ['A part of the scan failed, so findings can be missing.'] : []),
    ];
    const yes = await this.ask({
      title: agent === undefined ? 'Write the file for your agent?' : `Give ${countOf(ready.count - ready.lessSure || ready.count, 'finding')} to ${agent.label}?`,
      lines,
      question: 'Go on?',
      yes: agent === undefined ? 'write the file' : `write the file and start ${agent.label}`,
      no: 'go back',
    });
    if (!yes) {
      this.addLine('info', 'Nothing was written and nothing was started.');
      this.warnOfUnknownFile(ready);
      this.backToResults();
      return;
    }
    this.place = undefined;
    try {
      await this.task('Writing the file', () => ready.write());
    } catch (error) {
      this.addError('The file was not written', error);
      return;
    }
    this.addLine('success', `Wrote ${file}: ${ready.holds}. Do not commit it: it lists weaknesses of your code.`);
    if (agent === undefined) this.waitForAgent(plan.root, [`Next: open your coding agent in ${displayLine(plan.root, 500)} and tell it: ${FIRST_PROMPT}`]);
    else await this.runAgent(agent, plan.root, ready);
  }

  /** Why findings that were named are not handed over, by the ids and places of the list they were chosen from. */
  private leftOutLines(leftOut: readonly LeftOutFinding[]): string[] {
    const lines = leftOut.slice(0, MAX_LEFT_OUT).map(({ id, why, gone }) => {
      const finding = this.findings.find((f) => f.occurrence_id === id);
      const name = finding === undefined ? displayLine(id, 60) : `${displayLine(finding.id, 40)} (${displayLine(finding.title, 200)}, ${placeOf(finding.location)})`;
      return `${name} is not handed over: it ${gone ? 'is not found any more. That alone does not prove that it is fixed, so read the change' : why}.`;
    });
    return leftOut.length > lines.length ? [...lines, `Neither are ${leftOut.length - lines.length} more.`] : lines;
  }

  /** Warn of a findings file that stays in the folder and that HunterKai did not write as it is: an agent would follow it. */
  private warnOfUnknownFile({ file, standing }: Pick<ReadyHandover, 'file' | 'standing'>): void {
    if (standing === 'unknown') this.addLine('warning', displayLine(unknownFileLine({ file, replaces: true }), 1000));
  }

  /** Ask whether the person trusts the code in `root`, and keep the yes. `lines` say what follows from it. */
  private async askToTrust(root: string, lines: readonly string[]): Promise<boolean> {
    const yes = await this.ask({ title: 'Do you trust the code in this folder?', lines, question: 'Do you trust it?', yes: 'yes, I know this code', no: 'no' });
    if (!yes) {
      this.notTrusted.add(root);
      return false;
    }
    this.notTrusted.delete(root);
    try {
      await this.services.trustFolder(root);
    } catch (error) {
      this.addError('The folder was not marked as trusted', error);
      return false;
    }
    if (this.repo?.root === root) this.repo = { ...this.repo, trusted: true };
    this.addLine('info', 'This folder is marked as trusted. /setup changes that.');
    return true;
  }

  /** Give the terminal to an agent; when it ends, see what is left of the hand-over that was written for it. */
  private async runAgent(agent: AgentChoice, root: string, written: ReadyHandover): Promise<void> {
    const { label } = agent;
    this.agentWorksIn = root;
    this.update({ busy: 'task' });
    try {
      // The agent starts HunterKai itself, on the same stored scans; a chat session would hold the engine.
      await this.closeChat();
      const ready = await this.services.readyAgent(root, agent.host);
      for (const notice of ready.notices) this.addLine('info', displayLine(notice, 1000));
      this.addLine('info', `Starting ${label}. HunterKai goes on here when you leave it.`);
      const { code } = await this.lend(() => ready.start());
      this.addLine('info', `${label} has ended${code === 0 ? '' : code === null ? ' by a signal' : ` with status ${code}`}.`);
    } catch (error) {
      this.addError(`${label} could not be started`, error);
      this.waitForAgent(root, [displayBlock(agent.byHand)]);
      return;
    } finally {
      this.update({ busy: undefined });
      this.updateLive({ activity: undefined });
    }
    await this.compareHandover(written);
  }

  /** The file is written, and the person starts the agent in `root` themselves. */
  private waitForAgent(root: string, lines: readonly string[]): void {
    for (const line of lines) this.addLine('info', line);
    this.addLine('info', 'Come back here when it is done: HunterKai then scans again and shows what is left.');
    this.agentWorksIn = root;
    this.renewNextStep();
  }

  /** Scan again and show what became of the findings that were handed over: those of `written`, or of the last file. */
  async compareHandover(written?: ReadyHandover): Promise<void> {
    if (this.refuseWhileBusy()) return;
    const compared = await this.watchScan('HunterKai could not compare', (watch) =>
      written === undefined ? this.services.compareHandover(this.chatRoot(), watch) : written.compare(watch),
    );
    if (compared === undefined) return;
    if (this.agentWorksIn === compared.scan.root) this.agentWorksIn = undefined;
    await this.adoptScan(compared.scan);
    const { comparison, listed } = compared;
    const summary = comparisonSummary(comparison, listed);
    this.addLine(nothingLeft(comparison) ? 'success' : 'info', comparedWith(FIXES_FILE_NAME, summary));
    const view: ComparisonView = { summary, lines: comparisonPage(compared, this.options.version), ...this.leftToGive(comparison) };
    // The list of the findings leads back to it.
    this.changes = { scanId: compared.scan.scanId, sentence: comparedWith('the findings that were handed over', summary), view: { ...view, fromList: true } };
    if (this.typing) this.addLine('info', 'Type /handover check to see the comparison.');
    else this.update({ overlay: { kind: 'comparison', view } });
  }

  /** A program has the terminal, so nothing of the app may be written to it. */
  get terminalIsLent(): boolean {
    return this.held !== undefined;
  }

  /** Give the terminal to `work`. What is said meanwhile is shown afterwards: the screen is not the app's. */
  private async lend<T>(work: () => Promise<T>): Promise<T> {
    this.held = [];
    try {
      return await this.lendTerminal(work);
    } finally {
      const { held } = this;
      this.held = undefined;
      for (const entry of held ?? []) this.add(entry);
    }
  }

  /** Run work that may scan, with its progress on screen; Esc stops it. Undefined when it was stopped or failed, which was said. */
  private async watchScan<T>(context: string, work: (watch: ScanWatch) => Promise<T>): Promise<T | undefined> {
    const abort = new AbortController();
    const before = this.snapshot.status.scan;
    this.scanAbort = abort;
    this.lastProgressAt = 0;
    this.update({ busy: 'scan' });
    this.updateLive({ activity: 'Looking at what changed' });
    try {
      return await work({
        signal: abort.signal,
        onScan: (why) => {
          this.addLine('muted', `A new scan is needed: ${displayLine(why, 700)}.`);
          this.updateStatus({ scan: { state: 'running' } });
          this.showScan(this.snapshot.status.repository);
        },
        onProgress: (progress) => this.onProgress(progress),
      });
    } catch (error) {
      if (abort.signal.aborted) this.addLine('warning', 'Stopped. Nothing was written and nothing was started.');
      else this.addError(context, this.withDisplayIds(error));
      return undefined;
    } finally {
      this.scanAbort = undefined;
      this.update({ busy: undefined });
      this.updateLive({ activity: undefined, scan: undefined });
      if (this.snapshot.status.scan.state === 'running') this.updateStatus({ scan: before });
    }
  }

  /** An error that names findings by the ids the app sent, with the ids the person reads instead. */
  private withDisplayIds(error: unknown): string {
    let text = errorMessage(error);
    for (const { id, occurrence_id } of this.findings) text = text.replaceAll(occurrence_id, id);
    return text;
  }

  /** Ask a yes/no question and wait for the answer. */
  private ask(review: ConfirmReview): Promise<boolean> {
    return new Promise((resolve) => {
      this.pendingConfirm = async (yes) => resolve(yes);
      this.update({ overlay: { kind: 'confirm', review } });
    });
  }

  /** Show the engine's evidence chain of one finding. */
  async explainCommand(value: string | undefined): Promise<void> {
    const scan = this.requireScan();
    if (!scan) return;
    const id = this.findingIdArgument(value, '/explain <id>');
    if (!id) return;
    try {
      const text = await this.task(`Explaining ${id}…`, () => this.services.explain(scan.scanId, id));
      if (text !== undefined) this.add({ kind: 'block', title: `Evidence chain of ${id}`, text: displayBlock(text) });
    } catch (error) {
      this.addError(`cannot explain ${id}`, error);
    }
  }

  /** `/coverage`: which files the last scan read, and which not; `/coverage details`: the engine's own record of it. */
  private async coverageCommand(args: string[]): Promise<void> {
    const scan = this.requireScan();
    if (!scan) return;
    const [what, ...extra] = args.map((arg) => arg.toLowerCase());
    if ((what !== undefined && what !== 'details') || extra.length > 0) {
      this.addLine('warning', COVERAGE_USAGE);
      return;
    }
    try {
      if (what === undefined) {
        const known = this.findingsScanId === scan.scanId ? this.reading : undefined;
        const reading = known ?? (await this.task('Looking up which files were read', () => this.services.reading(scan.scanId)));
        if (reading === undefined) return;
        const lines = [...coverageLines(reading, UNREAD_FILES), "/coverage details shows the engine's own record."];
        this.add({ kind: 'block', title: 'Which files were read', text: lines.join('\n') });
        return;
      }
      const view = await this.task('Reading the coverage ledger…', () => this.services.coverage(scan.scanId));
      if (!view) return;
      const t = view.totals;
      const lines = [
        displayBlock(view.text),
        '',
        `Totals: ${t.universe} files; ${t.analysed} analysed, ${t.partial} partial, ${t.crashed} crashed, ${t.capped} capped, ` +
          `${t.skipped} skipped, ${t.not_analysed} not analysed, ${t.skipped_dir_files} in skipped directories.`,
        `Candidates: ${view.candidates.total}, each in exactly one state.`,
      ];
      if (view.truncated) lines.push('The summary was cut; `hunterkai scan --format json` has the full ledger.');
      this.add({ kind: 'block', title: `Coverage ledger of scan ${displayLine(scan.scanId, 128)}`, text: lines.join('\n') });
    } catch (error) {
      this.addError('cannot read the coverage ledger', error);
    }
  }

  /**
   * `/routes [page|next|prev|pointers]`: the last scan's route inventory, a page at a time, with
   * the Assist pointers about each route; `pointers` lists the ranked pointers. Read-only.
   */
  private async routesCommand(args: string[]): Promise<void> {
    const scan = this.requireScan();
    if (!scan) return;
    const action = args[0]?.toLowerCase();
    if (args.length > 1) {
      this.addLine('warning', ROUTES_USAGE);
      return;
    }
    try {
      if (action === 'pointers') {
        const result = await this.task('Reading the Assist pointers…', () => this.services.routes(scan.scanId, 0, 1, ROUTE_POINTERS));
        if (!result) return;
        const view = pointerList(result, this.failedIn(scan));
        this.add({ kind: 'block', title: view.title, text: view.text });
        return;
      }
      const current = this.routesScanId === scan.scanId ? this.routesPage : 0;
      let page: number;
      if (action === undefined) page = 1;
      else if (action === 'next') page = current + 1;
      else if (action === 'prev' || action === 'previous') page = Math.max(1, current - 1);
      else if (/^[1-9]\d{0,5}$/.test(action)) page = Number(action);
      else {
        this.addLine('warning', ROUTES_USAGE);
        return;
      }
      const offset = (page - 1) * ROUTES_PAGE_SIZE;
      const result = await this.task('Reading the route inventory…', () =>
        this.services.routes(scan.scanId, offset, ROUTES_PAGE_SIZE, ROUTE_POINTERS),
      );
      if (!result) return;
      if (result.routes.length === 0 && result.total > 0) {
        const pages = pageCount(result.total);
        this.addLine('info', `The route inventory has ${pages} page${pages === 1 ? '' : 's'}: /routes ${pages} shows the last.`);
        return;
      }
      this.routesScanId = scan.scanId;
      this.routesPage = page;
      const view = routePage(result, page, ROUTES_PAGE_SIZE, this.failedIn(scan));
      this.add({ kind: 'block', title: view.title, text: view.text });
    } catch (error) {
      this.addError('cannot read the route inventory', error);
    }
  }

  /**
   * `/policy [status|draft|accept] [outside]`: the repository's route policy as a scan finds it;
   * a draft built from the last scan's inventory, written only on yes; or its acceptance, a
   * person's step on this terminal, written only on yes and refused under an agent host's marker.
   */
  private async policyCommand(args: string[]): Promise<void> {
    const words = args.map((a) => a.toLowerCase());
    const outside = words.includes('outside');
    const replace = words.includes('replace');
    const rest = words.filter((w) => w !== 'outside' && w !== 'replace');
    const action = rest[0] ?? 'status';
    if (rest.length > 1 || !['status', 'draft', 'accept'].includes(action) || (replace && action !== 'draft')) {
      this.addLine('warning', POLICY_USAGE);
      return;
    }
    if (action === 'draft') await this.askToDraftPolicy(outside, replace);
    else if (action === 'accept') await this.askToAcceptPolicy(outside);
    else await this.showPolicy(outside);
  }

  /** The engine's description of a policy, and where it is, as transcript lines. */
  private policyLines(check: PolicyCheckResult, file: string, outside: boolean, notes: readonly string[]): string[] {
    const lines = [
      displayBlock(check.text),
      '',
      `Policy file: ${displayLine(file, 500)}${outside ? ' (in your configuration, outside the repository)' : ''}`,
      ...notes.map((n) => displayLine(n, 1000)),
    ];
    if (check.truncated) lines.push('The description was cut; hunterkai policy status shows the same text.');
    return lines;
  }

  private async showPolicy(outside: boolean): Promise<void> {
    const root = this.chatRoot();
    try {
      const view = await this.task('Reading the route policy…', () => this.services.policyStatus(root, outside));
      if (!view) return;
      const lines = this.policyLines(view.check, view.file, view.outside, view.notes);
      lines.push(`In force: ${view.check.policy.state === 'accepted' ? 'yes' : 'no'}. ${policyLine(view.check.policy, false)}.`);
      if (view.check.policy.state === 'none') {
        lines.push(`Write a draft from the last scan with /policy draft${view.outside && outside ? ' outside' : ''}.`);
      }
      this.add({ kind: 'block', title: 'Route policy', text: lines.join('\n') });
    } catch (error) {
      this.addError('cannot read the route policy', error);
    }
  }

  private async askToDraftPolicy(outside: boolean, replace: boolean): Promise<void> {
    const scan = this.requireScan();
    if (!scan || !this.isComplete(scan, 'No draft written')) return;
    let view: PolicyView | undefined;
    try {
      view = await this.task('Reading the route policy…', () => this.services.policyStatus(scan.root, outside));
    } catch (error) {
      this.addError('cannot read the route policy', error);
      return;
    }
    if (!view) return;
    const file = displayLine(view.file, 500);
    const existing = view.check.policy.state !== 'none';
    if (existing && !replace) {
      this.addLine(
        'warning',
        `A route policy already exists at ${file} (${view.check.policy.state}): review it and run /policy accept, ` +
          `or /policy draft replace${outside ? ' outside' : ''} to replace it with a new draft (asks first). Nothing was written.`,
      );
      return;
    }
    const lines = [
      `HunterKai writes a draft route policy built from the route inventory of scan ${displayLine(scan.scanId, 128)} to ${file}` +
        `${view.outside ? ', in your configuration, outside the repository' : ''}.`,
      'Every rule in it is a suggestion from what the routes carry today. It is marked draft: true and counts for nothing ' +
        'until you review every rule, delete that line and run /policy accept.',
    ];
    if (existing) lines.push(`It replaces the policy there, which is ${view.check.policy.state} now.`);
    if (view.outside && !outside) {
      lines.push('This repository is not trusted, so the policy is kept in your configuration, where every scan of it reads it.');
    }
    this.pendingConfirm = (yes) => this.finishPolicyDraft(yes, scan, outside, replace);
    this.update({
      overlay: {
        kind: 'confirm',
        review: { title: existing ? 'Replace the route policy with a new draft?' : 'Write a draft route policy?', lines, question: 'Write the draft?', yes: 'write', no: 'cancel' },
      },
    });
  }

  private async finishPolicyDraft(yes: boolean, scan: ScanOutcome, outside: boolean, replace: boolean): Promise<void> {
    if (!yes) {
      this.addLine('info', 'No draft written. Nothing was changed.');
      return;
    }
    try {
      const written = await this.task('Writing the draft route policy…', () =>
        this.services.writePolicyDraft(scan.root, scan.scanId, { outside, replace }),
      );
      if (!written) return;
      this.addLine(
        'success',
        `Wrote a draft route policy to ${displayLine(written.file, 500)}: ${written.rules} suggested rule${written.rules === 1 ? '' : 's'} ` +
          `for ${written.routes} route${written.routes === 1 ? '' : 's'}. It counts for nothing until you review every rule, ` +
          'delete the draft: true line and run /policy accept.',
      );
      if (written.rulesOmitted > 0 || written.routesUnwritable > 0) {
        this.addLine(
          'muted',
          `${written.rulesOmitted} rule(s) did not fit and ${written.routesUnwritable} route(s) could not be written as patterns; the draft says so in its comments.`,
        );
      }
    } catch (error) {
      this.addError('cannot write the draft route policy', error);
    }
  }

  private async askToAcceptPolicy(outside: boolean): Promise<void> {
    let by: string;
    try {
      by = this.services.policyAcceptor();
    } catch (error) {
      this.addError('Not accepted', error);
      return;
    }
    const root = this.chatRoot();
    let view: PolicyView | undefined;
    try {
      view = await this.task('Reading the route policy…', () => this.services.policyStatus(root, outside));
    } catch (error) {
      this.addError('cannot read the route policy', error);
      return;
    }
    if (!view) return;
    const file = displayLine(view.file, 500);
    const policy = view.check.policy;
    if (policy.state === 'none') {
      this.addLine('warning', `There is no route policy at ${file}: /policy draft writes one from the last scan.`);
      return;
    }
    this.add({ kind: 'block', title: 'Route policy to review', text: this.policyLines(view.check, view.file, view.outside, view.notes).join('\n') });
    switch (policy.state) {
      case 'ignored-untrusted':
        this.addLine(
          'warning',
          'Scans of this repository do not read its in-tree policy, because the repository is not trusted: run hunterkai trust ' +
            'first, or keep the policy outside the repository (/policy draft outside). Nothing was written.',
        );
        return;
      case 'invalid':
        this.addLine('warning', 'The policy is not valid, so it cannot be accepted: fix it and run /policy accept again. Nothing was written.');
        return;
      case 'draft':
        this.addLine(
          'warning',
          'The policy is still a draft: review every rule, delete the draft: true line, then run /policy accept again. Nothing was written.',
        );
        return;
      case 'accepted':
        this.addLine('info', `Already accepted and unchanged: ${policyLine(policy, false)}. Nothing to do.`);
        return;
      case 'unaccepted':
      case 'changed':
        break;
    }
    const hash = policy.hash;
    if (hash === undefined || !POLICY_HASH.test(hash)) {
      this.addLine('error', "The engine did not return the policy's hash, so it cannot be accepted. Nothing was written.");
      return;
    }
    const lines = [
      `Policy ${file} (${hash.slice(0, 19)}…), ${policy.rules} rule${policy.rules === 1 ? '' : 's'}, shown above` +
        `${policy.state === 'changed' ? '; it changed after it was last accepted' : ''}.`,
      `HunterKai writes ${displayLine(view.record, 500)} beside it: accepted by ${displayLine(by, 128)}, now, and the hash of its bytes.`,
      'From the next scan on, its violations become findings, held at Plausible (route checks are read from the code\'s shape and can be wrong). ' +
        'Any change to the policy voids the acceptance until it is accepted again.',
    ];
    const accepted = { root, hash, outside };
    this.pendingConfirm = (yes) => this.finishPolicyAcceptance(yes, accepted);
    this.update({
      overlay: { kind: 'confirm', review: { title: 'Accept this route policy?', lines, question: 'Accept?', yes: 'accept', no: 'leave it unaccepted' } },
    });
  }

  private async finishPolicyAcceptance(yes: boolean, request: { root: string; hash: string; outside: boolean }): Promise<void> {
    if (!yes) {
      this.addLine('info', 'Not accepted. Nothing was written.');
      return;
    }
    try {
      const result = await this.task('Recording the acceptance…', () => this.services.acceptPolicy(request.root, request.hash, request.outside));
      if (!result) return;
      if (result.check.policy.state !== 'accepted') {
        this.addLine(
          'error',
          'The policy changed while it was being reviewed, so the record written does not accept it: review it again and run /policy accept.',
        );
        return;
      }
      this.addLine(
        'success',
        `Accepted ${displayLine(result.file, 500)} as ${displayLine(result.acceptedBy, 128)}; the record is ${displayLine(result.record, 500)}.` +
          (result.outside ? '' : ' Commit both files so that trusted scans (CI included) read the policy.'),
      );
    } catch (error) {
      this.addError('cannot record the acceptance', error);
    }
  }

  /**
   * `/dismiss <id> <reason>`: show the finding and the reason, ask, and only on yes let the engine
   * write the dismissal (the yes on this terminal is the person's confirmation). `/dismiss list`
   * and `/dismiss remove <id>` list and remove dismissals.
   */
  private async dismissCommand(args: string[], rest: string): Promise<void> {
    const first = args[0]?.toLowerCase();
    if (first === 'list' && args.length === 1) {
      await this.listDismissals();
      return;
    }
    if (first === 'remove') {
      const id = this.findingIdArgument(args[1], '/dismiss remove <id>');
      if (!id) return;
      const root = this.lastScan?.root ?? this.chatRoot();
      try {
        const removed = await this.task('Removing the dismissal…', () => this.services.removeDismissal(root, id));
        if (!removed) return;
        if (removed.removed) this.mark(removed.occurrence_id, 'open');
        this.addLine(
          removed.removed ? 'success' : 'info',
          removed.removed
            ? `Removed ${displayLine(removed.path, 200)}: the finding is open again in the next scan.`
            : `No dismissal of ${displayLine(removed.occurrence_id, 60)} is recorded. Nothing was changed.`,
        );
      } catch (error) {
        this.addError('cannot remove the dismissal', error);
      }
      return;
    }
    const scan = this.requireScan();
    if (!scan) return;
    const id = this.findingIdArgument(args[0], '/dismiss <id> <reason>');
    if (!id) return;
    const reason = rest.slice((args[0] ?? '').length).trim();
    if (reason.length === 0) {
      this.addLine('warning', 'A dismissal needs a reason: /dismiss <id> <why this is not a vulnerability>');
      return;
    }
    const problem = reasonProblem(reason);
    if (problem !== undefined) {
      this.addLine('warning', problem);
      return;
    }
    this.confirmDismissing(scan, id, reason);
  }

  /** Dismiss a finding of the open list: ask why it is harmless. `place`: where the list is now, `after`: where it goes on. */
  startDismissing(id: string, place: ResultsPlace, after: ResultsPlace): void {
    const finding = this.findings.find((f) => f.occurrence_id === id);
    if (finding === undefined || this.refuseWhileBusy()) return;
    this.place = place;
    this.dismissing = { id, after };
    this.update({ overlay: { kind: 'dismiss', view: { finding: listedFinding(finding) } } });
  }

  /** The reason for the dismissal. Returns what is wrong with it, or goes on with the question. */
  giveReason(text: string): string | undefined {
    const scan = this.lastScan;
    const { dismissing } = this;
    if (scan === undefined || dismissing === undefined || this.snapshot.overlay?.kind !== 'dismiss') return undefined;
    const reason = text.trim();
    if (reason.length === 0) return 'Write a short reason, or press Esc to go back.';
    const problem = reasonProblem(reason);
    if (problem !== undefined) return problem;
    this.dismissing = undefined;
    this.confirmDismissing(scan, dismissing.id, reason, dismissing.after);
    return undefined;
  }

  /** Take a dismissal of the open list back, when the person says yes to what is lost with it. */
  async openAgain(id: string, place: ResultsPlace): Promise<void> {
    const scan = this.lastScan;
    if (scan === undefined || this.refuseWhileBusy()) return;
    this.place = place;
    this.update({ overlay: undefined });
    if (await this.askToOpenAgain(scan.root, id)) await this.dismissCommand(['remove', id], '');
    this.backToResults();
  }

  /** Show who dismissed a finding and why, and ask whether that record goes. */
  private async askToOpenAgain(root: string, id: string): Promise<boolean> {
    let list: DismissalList | undefined;
    try {
      list = await this.task('Reading the dismissals…', () => this.services.listDismissals(root));
    } catch (error) {
      this.addError('cannot read the dismissals', error);
    }
    if (list === undefined) return false;
    const record = list.dismissals.find((entry) => entry.occurrence_id === id);
    if (record === undefined && list.total <= list.dismissals.length) {
      this.addLine('info', `No dismissal of ${displayLine(id, 60)} is recorded. Nothing was changed.`);
      return false;
    }
    const finding = this.findings.find((f) => f.occurrence_id === id);
    const yes = await this.ask({
      title: 'Open this finding again?',
      lines: [
        finding === undefined ? displayLine(id, 40) : findingLine(finding),
        ...(record === undefined
          ? ['The folder has more dismissals than HunterKai lists, so it cannot show the reason of this one.']
          : [`Reason: ${displayLine(record.reason ?? 'none is recorded', 1000)}`, `By: ${displayLine(record.author ?? 'nobody is named', 300)}`]),
        `HunterKai deletes ${record === undefined ? 'the file of the dismissal' : displayLine(record.path, 300)} in the folder ${displayLine(root, 300)}, and the reason with it. The next scan lists the finding as open.`,
      ],
      question: 'Open it again?',
      yes: 'delete the dismissal',
      no: 'keep it closed',
    });
    if (!yes) this.addLine('info', 'Not opened again. Nothing was changed.');
    return yes;
  }

  /** Show exactly what a dismissal writes, and ask. `after`: the place in the results to go on at. */
  private confirmDismissing(scan: ScanOutcome, id: string, reason: string, after?: ResultsPlace): void {
    const finding = this.findings.find((f) => f.id === id || f.occurrence_id === id);
    const lines = [
      finding ? findingLine(finding) : `${displayLine(id, 40)} of scan ${displayLine(scan.scanId, 128)}`,
      `Reason: ${displayLine(reason, 1000)}`,
      `By: ${this.author()}`,
      `HunterKai writes this into the folder ${displayLine(scan.root, 300)}, as a file in .hunterkai/dismissals. Later scans then show the finding as closed. When its code changes, it is open again.`,
    ];
    if (scan.audit) lines.push('/audit ignores the settings a folder brings itself, this one too.');
    this.pendingConfirm = (yes) => this.finishDismissing(yes, scan, id, reason, after);
    this.update({
      overlay: {
        kind: 'confirm',
        review: { title: 'Dismiss this finding?', lines, question: 'Dismiss?', yes: 'dismiss', no: 'keep it open' },
      },
    });
  }

  /** Who a record that the app writes into the folder names. */
  private author(): string {
    return `${displayLine(this.services.recordAuthor(), 300)} (your user name on this computer)`;
  }

  private async finishDismissing(yes: boolean, scan: ScanOutcome, id: string, reason: string, after?: ResultsPlace): Promise<void> {
    const goOn = (place: ResultsPlace | undefined): void => {
      if (after === undefined) return;
      this.place = place;
      this.backToResults();
    };
    if (!yes) {
      this.addLine('info', 'Not dismissed. Nothing was changed.');
      goOn(this.place);
      return;
    }
    try {
      const result = await this.task('Recording the dismissal…', () => this.services.dismiss({ root: scan.root, scanId: scan.scanId, id, reason }));
      if (!result) return;
      this.mark(result.occurrence_id, 'human_dismissed');
      this.addLine(
        'success',
        `Dismissed ${displayLine(result.finding.id, 20)}: ${result.replaced ? 'replaced' : 'wrote'} ${displayLine(result.path, 200)}. Commit it to share it.`,
      );
      if (!result.journal.recorded) {
        this.addLine('warning', `The dismissal was not added to the disposition log: ${displayLine(result.journal.reason ?? 'unknown reason', 500)}`);
      }
      if (this.repo?.trusted === false && !scan.audit) await this.askToUseDismissals(scan.root);
    } catch (error) {
      this.addError('cannot record the dismissal', error);
      goOn(this.place);
      return;
    }
    goOn(after);
  }

  /** A dismissal is a setting in the folder itself, and counts only where the person trusts the folder. */
  private async askToUseDismissals(root: string): Promise<void> {
    const ignored = 'The dismissal is kept, but scans ignore it and list the finding again until you trust this folder: /setup asks.';
    // Asked once: a person who said no is only told what follows.
    const trusted =
      this.repo?.canTrust === true &&
      !this.notTrusted.has(root) &&
      (await this.askToTrust(root, [
        'The dismissal is a file in the folder itself, and so are other settings for HunterKai that somebody may have put there. They can hide findings.',
        'HunterKai therefore uses them only in a folder you trust. Otherwise the next scan lists the finding again.',
      ]));
    if (!trusted) this.addLine('warning', ignored);
  }

  /** Show a finding of the loaded list as the next scan does, without another scan. */
  private mark(occurrenceId: string, disposition: Disposition): void {
    if (!this.findings.some((f) => f.occurrence_id === occurrenceId && f.disposition !== disposition)) return;
    this.findings = this.findings.map((f) => (f.occurrence_id === occurrenceId ? { ...f, disposition } : f));
    this.renewNextStep();
  }

  private async listDismissals(): Promise<void> {
    const root = this.lastScan?.root ?? this.chatRoot();
    try {
      const list = await this.task('Reading the dismissals…', () => this.services.listDismissals(root));
      if (!list) return;
      if (list.total === 0) {
        this.addLine('info', `No dismissal is recorded in ${displayLine(root, 500)}.`);
        return;
      }
      const c = list.counts;
      const label = (e: DismissalEntry): string =>
        e.state === 'lapsed' ? 'LAPSED (the evidence, the scope or the number of findings just like it changed: open again)' : e.state === 'active' ? 'active' : e.state;
      const lines = [
        ...incompleteComparison(list),
        `${list.total} dismissal(s): ${c.active} active, ${c.lapsed} lapsed, ${c.no_finding} with no finding, ${c.invalid + c.capped} invalid.`,
        ...list.dismissals.map(
          (e) =>
            `${label(e)}  ${displayLine(e.finding?.id ?? e.occurrence_id ?? e.path, 200)}  ${displayLine(e.reason ?? '', 300)}` +
            (e.author !== undefined ? `  (by ${displayLine(e.author, 100)})` : ''),
        ),
      ];
      if (!list.scan_trusted) lines.push('The last scan was not trusted, so it did not honour these dismissals.');
      this.add({ kind: 'block', title: 'Dismissals', text: lines.join('\n') });
    } catch (error) {
      this.addError('cannot read the dismissals', error);
    }
  }

  /** `/baseline`: accept the last scan's findings, after asking; `/baseline show`: list it. */
  private async baselineCommand(args: string[]): Promise<void> {
    const action = args[0]?.toLowerCase();
    if (action === 'show' && args.length === 1) {
      const root = this.lastScan?.root ?? this.chatRoot();
      try {
        const list = await this.task('Reading the baseline…', () => this.services.readBaseline(root));
        if (!list) return;
        if (list.file !== 'valid') {
          this.addLine('info', list.file === 'absent' ? 'No baseline yet: /baseline writes one.' : 'The baseline file is not valid, so scans ignore it: /baseline writes it again.');
          return;
        }
        const c = list.counts;
        const lines = [
          ...incompleteComparison(list),
          `${list.total} entries: ${c.active} active, ${c.lapsed} lapsed (the evidence, the scope or the number of findings just like it changed: open again), ${c.no_finding} with no finding.`,
          ...list.entries
            .filter((e) => e.state !== 'active')
            .slice(0, 200)
            .map((e) => `${e.state === 'lapsed' ? 'LAPSED' : e.state}  ${displayLine(e.finding?.id ?? e.occurrence_id, 60)}  ${displayLine(e.rule_id, 100)}`),
        ];
        this.add({ kind: 'block', title: 'Baseline', text: lines.join('\n') });
      } catch (error) {
        this.addError('cannot read the baseline', error);
      }
      return;
    }
    if (action !== undefined) {
      this.addLine('warning', 'Use /baseline to accept the findings of the last scan, or /baseline show.');
      return;
    }
    const scan = this.requireScan();
    if (!scan || !this.isComplete(scan, 'No baseline written')) return;
    const lines = [
      `The ${scan.summary === undefined ? 'findings' : `${scan.summary.findings.total} finding(s)`} of scan ${displayLine(scan.scanId, 128)} that are not dismissed become the baseline of ${displayLine(scan.root, 300)}.`,
      `HunterKai writes .hunterkai/baseline.json: the ids, the rule and the cone signature of each finding, and when and by whom it was accepted: ${this.author()}. It holds no code. Trusted scans then mark these findings baselined while their evidence stays the same.`,
    ];
    if (!scan.trusted) lines.push('This folder is not trusted, so scans ignore the baseline until you trust it (hunterkai trust).');
    this.pendingConfirm = (yes) => this.finishBaseline(yes, scan);
    this.update({
      overlay: { kind: 'confirm', review: { title: 'Write the baseline?', lines, question: 'Write it?', yes: 'write', no: 'cancel' } },
    });
  }

  private async finishBaseline(yes: boolean, scan: ScanOutcome): Promise<void> {
    if (!yes) {
      this.addLine('info', 'No baseline written. Nothing was changed.');
      return;
    }
    try {
      const result = await this.task('Writing the baseline…', () => this.services.writeBaseline(scan.root, scan.scanId));
      if (!result) return;
      this.addLine(
        'success',
        `Wrote ${displayLine(result.path, 200)}: ${result.entries} entries (${result.added} added, ${result.kept} kept, ${result.dropped} dropped). Commit it to share it.`,
      );
    } catch (error) {
      this.addError('cannot write the baseline', error);
    }
  }

  /** `/verify`: re-derive the last scan from its folder and list every difference. */
  private async verifyCommand(): Promise<void> {
    const scan = this.requireScan();
    if (!scan) return;
    const abort = new AbortController();
    this.scanAbort = abort;
    this.lastProgressAt = 0;
    try {
      const result = await this.task(`Re-deriving scan ${displayLine(scan.scanId, 128)}…`, () =>
        this.services.verify(scan.root, scan.scanId, abort.signal),
      );
      if (!result) return;
      this.add({
        kind: 'block',
        title:
          (result.ok ? 'Verify: no difference' : `Verify: ${result.differences_total} difference(s)`) +
          ((result.failures ?? []).length > 0 ? ', but the re-derivation is not complete' : ''),
        text: displayBlock(result.text),
      });
    } catch (error) {
      if (abort.signal.aborted) this.addLine('info', 'Verify cancelled.');
      else this.addError('cannot verify the scan', error);
    } finally {
      this.scanAbort = undefined;
    }
  }

  /** `/history`: what is stored about this folder; `/history delete [all]`: delete it, after asking. */
  private async historyCommand(args: string[]): Promise<void> {
    const [action, scope, ...extra] = args.map((a) => a.toLowerCase());
    if (action === undefined) {
      await this.showStoredConversations();
      return;
    }
    if (action !== 'delete' || (scope !== undefined && scope !== 'all') || extra.length > 0) {
      this.addLine(
        'warning',
        "Use /history to see what is stored, /history delete to delete this folder's conversation, or /history delete all.",
      );
      return;
    }
    await this.askToDeleteConversations(scope === 'all');
  }

  private async showStoredConversations(): Promise<void> {
    const root = this.chatRoot();
    try {
      const stored = await this.task('Reading the stored conversations…', async () => ({
        here: await this.services.storedConversations(root, false),
        everywhere: await this.services.storedConversations(root, true),
      }));
      if (!stored) return;
      const escape = (text: string): string => displayLine(text, 500);
      const lines: string[] = [];
      if (stored.here.length === 0) lines.push(`No conversation about ${escape(root)} is stored.`);
      else lines.push(`Stored about ${escape(root)}:`, ...listConversationLines(stored.here, escape));
      const others = stored.everywhere.length - stored.here.length;
      if (others > 0) lines.push(`${others} more stored conversation${others === 1 ? '' : 's'} about other repositories.`);
      if (stored.everywhere.length > 0) lines.push('Delete with /history delete (this folder) or /history delete all. HunterKai asks first.');
      this.add({ kind: 'block', title: 'Stored conversations', text: lines.join('\n') });
    } catch (error) {
      this.addError('cannot read the stored conversations', error);
    }
  }

  private async askToDeleteConversations(all: boolean): Promise<void> {
    const root = this.chatRoot();
    let entries: StoredHistory[] | undefined;
    try {
      entries = await this.task('Reading the stored conversations…', () => this.services.storedConversations(root, all));
    } catch (error) {
      this.addError('cannot read the stored conversations', error);
      return;
    }
    if (entries === undefined) return;
    if (entries.length === 0) {
      const what = all ? 'No conversation is stored' : `No conversation about ${displayLine(root, 500)} is stored`;
      this.addLine('info', `${what}. Nothing was deleted.`);
      return;
    }
    const listed = entries;
    this.pendingConfirm = (yes) => this.finishDeletingConversations(yes, listed, all);
    this.update({
      overlay: {
        kind: 'confirm',
        review: {
          title: all ? 'Delete every stored conversation?' : 'Delete the stored conversation of this folder?',
          lines: deletionQuestionLines(listed, all ? 'all' : 'folder', (text) => displayLine(text, 500)).map((line) => displayLine(line, 1200)),
          question: 'Delete?',
          yes: 'delete',
          no: 'keep',
        },
      },
    });
  }

  /** The user's answer to the open yes/no question. */
  async answerConfirm(yes: boolean): Promise<void> {
    if (this.snapshot.overlay?.kind !== 'confirm') return;
    const action = this.pendingConfirm;
    this.pendingConfirm = undefined;
    this.update({ overlay: undefined });
    try {
      await action?.(yes);
    } catch (error) {
      this.addError('the answer could not be carried out', error);
    }
    this.showNextConsent();
  }

  private async finishDeletingConversations(yes: boolean, entries: readonly StoredHistory[], all: boolean): Promise<void> {
    if (!yes) {
      this.addLine('info', 'Not deleted. Nothing was changed.');
      return;
    }
    // Close the chat first: a session saves its conversation when it closes, and must not write it back.
    await this.closeChat();
    const result = await this.services.deleteConversations(entries);
    const escape = (text: string): string => displayLine(text, 500);
    const bytes = result.removed.reduce((sum, entry) => sum + entry.bytes, 0);
    const title = all ? 'Stored conversations deleted' : 'Stored conversation deleted';
    this.add({
      kind: 'block',
      title: result.failed.length > 0 ? `${title} (with errors)` : `${title}: ${formatBytes(bytes)} freed`,
      text: deletionResultLines(result, escape)
        .map((line) => displayLine(line, 1200))
        .join('\n'),
    });
  }

  /** Say that a command about the app's own model calls has no use in this version. Returns true when it said so. */
  private refuseModelCommand(name: 'budget' | 'model'): boolean {
    if (usesOwnModel(this.features)) return false;
    const instead =
      name === 'budget'
        ? 'hunterkai scan --byok on the command line takes its own cap (--budget).'
        : 'hunterkai scan --byok on the command line reads its model from hunterkai config set byok.model.';
    this.addLine('warning', `/${name} is not in this version: the app calls no model, so nothing was changed. ${instead}`);
    return true;
  }

  private async budgetCommand(value: string | undefined): Promise<void> {
    if (this.refuseModelCommand('budget')) return;
    const status = this.snapshot.status;
    if (value === undefined) {
      const spent = `${status.spentIsUpperBound ? 'at most ' : ''}${formatDollars(status.spentUsd)}`;
      this.addLine(
        'info',
        `Spent ${spent} of the ${formatDollars(status.capUsd)} cap in this session, as measured from the provider's reported usage. ` +
          'Change the cap with /budget <usd>.',
      );
      return;
    }
    const parsed = parseBudget(value);
    if ('error' in parsed) {
      this.addLine('warning', `Budget not changed: ${parsed.error}.`);
      return;
    }
    await this.saveSettings({ ...this.settings, budget_usd: parsed.usd });
    this.updateStatus({ capUsd: parsed.usd });
    this.addLine('success', `The spending cap is now ${formatDollars(parsed.usd)} (saved as your default).`);
    if (parsed.usd <= this.totalSpent()) this.addLine('warning', 'That is not more than what this session already spent: no further model call will be sent.');
  }

  private async modelCommand(value: string | undefined): Promise<void> {
    if (this.refuseModelCommand('model')) return;
    if (value === undefined) {
      const model = this.model;
      const where =
        model?.keySource === 'environment' ? `key from ${model.keyVariable}` : model?.keySource === 'config' ? 'key in your configuration' : 'no key set';
      const base = model?.baseUrl ? ` at ${displayLine(model.baseUrl, 300)}` : '';
      this.addLine(
        'info',
        `Mode: ${APP_MODE_LABELS[this.settings.mode]}. Model: ${model?.provider ?? 'anthropic'}/${displayLine(model?.model ?? 'not set', 200)}${base} (${where}). ` +
          'Change it with /model <model id>.',
      );
      return;
    }
    try {
      await this.services.setModel(value);
      await this.closeChat();
      await this.refreshModel();
      this.addLine('success', `The model is now ${displayLine(value, 200)}.`);
    } catch (error) {
      this.addError('Model not changed', error);
    }
  }

  private async modeCommand(value: string | undefined): Promise<void> {
    const current = this.mode;
    const modes = availableModes(this.features);
    if (value === undefined) {
      this.addLine('info', `Mode: ${modeWords(current)}. Switch with /mode ${modes.join('|')}.`);
      return;
    }
    const mode = APP_MODES.find((m) => m === value.toLowerCase());
    if (!mode) {
      this.addLine('warning', `Unknown mode ${displayLine(value, 40)}: use one of ${modes.join(', ')}.`);
      return;
    }
    if (!modes.includes(mode)) {
      this.addLine(
        'warning',
        `Mode ${mode} (${APP_MODE_LABELS[mode]}) is not in this version: the app calls no model. Use one of ${modes.join(', ')}; the mode stays ${current}.`,
      );
      return;
    }
    // Compared with the saved mode, not the effective one: choosing offline while this version
    // does not offer the saved mode is a choice to keep.
    if (mode === this.settings.mode) {
      this.addLine('info', `The mode is already ${modeWords(mode)}.`);
      return;
    }
    if (this.refuseWhileBusy()) return;
    if (mode === 'byok' && this.model?.keySource === undefined) {
      this.addLine('warning', `No ${this.model?.provider ?? 'anthropic'} key is set. Run /setup to add one; the mode stays ${this.settings.mode}.`);
      return;
    }
    if (mode === 'local' && (this.model?.baseUrl === undefined || this.model.model === undefined)) {
      this.addLine('warning', `No local model is set up. Run /setup and choose a local model; the mode stays ${this.settings.mode}.`);
      return;
    }
    await this.saveSettings({ ...this.settings, mode });
    await this.closeChat();
    await this.refreshModel();
    this.renewNextStep();
    this.addLine('success', `Mode: ${modeWords(mode)}.`);
    if (mode === 'agent') this.addLine('muted', this.features.ownKeyChat ? AGENT_CHAT_MESSAGE : AGENT_MODE_MESSAGE);
  }

  private async saveSettings(settings: AppSettings): Promise<void> {
    try {
      await this.services.saveSettings(settings);
      this.settings = settings;
    } catch (error) {
      this.settings = settings;
      this.addError('the change applies to this session only; it could not be saved', error);
    }
  }

  // ----------------------------------------------------------------------------------------------
  // Setup
  // ----------------------------------------------------------------------------------------------

  /** Setup finished: save the choices, and start the first scan when asked. */
  async finishSetup(choices: SetupChoices, firstScan: boolean): Promise<void> {
    this.update({ overlay: undefined });
    this.updates?.personWasTold();
    try {
      const lines = await this.services.saveSetup(choices);
      if (choices.trustFolder === false) this.notTrusted.add(choices.root);
      else if (choices.trustFolder === true) this.notTrusted.delete(choices.root);
      const where = `Kept in ${displayLine(this.services.configDir, 500)}, outside every repository. /setup changes it.`;
      this.add({ kind: 'block', title: 'Setup saved', text: [...lines.map((l) => displayLine(l, 1000)), where].join('\n') });
    } catch (error) {
      this.addError('Setup could not be saved', error);
    }
    try {
      this.settings = await this.services.loadSettings();
    } catch (error) {
      this.addError('cannot read the app settings', error);
    }
    await this.closeChat();
    await this.refreshRepository(this.repo?.root ?? this.services.cwd);
    await this.refreshModel();
    this.renewNextStep();
    if (firstScan) {
      await this.scanCommand('.', false);
      return;
    }
    this.addStartHint();
    this.lookForLastScan();
  }

  /** Setup was left without saving. */
  cancelSetup(firstRun: boolean): void {
    this.update({ overlay: undefined });
    this.updates?.personWasTold();
    this.addLine(
      'muted',
      firstRun
        ? 'Setup skipped: HunterKai works offline, and setup opens again next time. Type /setup to run it now.'
        : 'Setup closed; nothing was changed.',
    );
    if (firstRun) this.lookForLastScan();
  }

  // ----------------------------------------------------------------------------------------------
  // Chat and fixes
  // ----------------------------------------------------------------------------------------------

  private totalSpent(): number {
    return this.spentBaseUsd + this.sessionSpentUsd;
  }

  private chatAvailable(): boolean {
    if (!this.features.ownKeyChat) {
      this.addLine('warning', CHAT_NOT_IN_VERSION);
      return false;
    }
    const mode = this.mode;
    if (mode === 'offline') {
      this.addLine('warning', OFFLINE_CHAT_MESSAGE);
      return false;
    }
    if (mode === 'agent') {
      this.addLine('warning', AGENT_CHAT_MESSAGE);
      return false;
    }
    return true;
  }

  private async closeChat(): Promise<void> {
    const chat = this.chat;
    this.chat = undefined;
    this.pendingConsents = [];
    if (this.snapshot.overlay?.kind === 'consent') this.update({ overlay: undefined });
    this.chatKey = '';
    this.spentBaseUsd += this.sessionSpentUsd;
    this.sessionSpentUsd = 0;
    await chat?.close().catch(() => undefined);
  }

  /** The repository the chat is about: the last scan's, else the folder the app opened in. */
  private chatRoot(): string {
    return this.lastScan?.root ?? this.repo?.root ?? this.services.cwd;
  }

  /** What a chat session depends on: when it changes, the next message opens a new session. */
  private currentChatKey(): string {
    const mode = this.settings.mode === 'local' ? 'local' : 'byok';
    return JSON.stringify([
      mode,
      this.chatRoot(),
      this.lastScan?.scanId ?? '',
      this.lastScan?.audit === true,
      this.settings.budget_usd,
      this.model?.model ?? '',
    ]);
  }

  private async ensureChat(): Promise<ChatSessionPort> {
    const mode = this.settings.mode === 'local' ? 'local' : 'byok';
    // The conversation is about the tree of the last scan, so its scan id and files match.
    const root = this.chatRoot();
    const scanId = this.lastScan?.scanId;
    const audit = this.lastScan?.audit === true;
    const key = this.currentChatKey();
    if (this.chat && this.chatKey === key) return this.chat;
    await this.closeChat();
    const budgetUsd = Math.max(0, this.settings.budget_usd - this.totalSpent());
    this.chat = await this.services.openChat(
      { root, mode, budgetUsd, ...(scanId !== undefined ? { scanId } : {}), ...(audit ? { audit } : {}) },
      (event) => this.onChatEvent(event),
    );
    this.chatKey = key;
    return this.chat;
  }

  private async chatTurn(text: string): Promise<void> {
    this.add({ kind: 'user', text: displayBlock(text, 20_000, 200) });
    if (!this.chatAvailable()) return;
    if (this.refuseWhileBusy()) return;
    this.update({ busy: 'chat' });
    this.updateLive({ activity: 'Thinking… (Esc to stop)' });
    try {
      const chat = await this.ensureChat();
      await chat.send(text);
    } catch (error) {
      this.addError('The model could not answer', error);
    } finally {
      this.flushAssistant();
      this.restoreScanStatus();
      await this.findingsLoad;
      this.update({ busy: undefined });
      this.updateLive({ activity: undefined, tools: [] });
    }
  }

  /** Put the status bar's scan part back after a chat-started scan that did not finish. */
  private restoreScanStatus(): void {
    const before = this.statusBeforeChatScan;
    if (before === undefined) return;
    this.statusBeforeChatScan = undefined;
    if (this.snapshot.status.scan.state === 'running') this.updateStatus({ scan: before });
  }

  /**
   * A scan of the chat session finished, one the model started or the re-scan after an applied
   * fix: it is the scan the app works with from now on (findings, /explain, /fix), and the
   * conversation goes on in the same session. After a diff scan the app works with the findings it
   * selected, as after `/scan --diff`.
   */
  private adoptChatScan(event: Extract<ChatEvent, { type: 'scan_finished' }>): void {
    this.statusBeforeChatScan = undefined;
    const root = this.chatRoot();
    const sessionIsOpen = this.chat !== undefined && this.chatKey !== '';
    this.lastScan = { scanId: event.scanId, root, audit: this.lastScan?.audit === true, trusted: event.summary.trusted, summary: event.summary };
    this.scanIsBehind = false;
    this.repo = { root, trusted: event.summary.trusted, canTrust: this.repo?.canTrust ?? true };
    if (sessionIsOpen) this.chatKey = this.currentChatKey();
    this.updateStatus({
      trusted: event.summary.trusted,
      scan: { state: 'done', findings: event.summary.findings.total, nothingChecked: event.summary.source_files === 0, incomplete: failuresOf(event).length > 0 },
    });
    for (const failure of failuresOf(event)) this.addLine('warning', failure);
    const diff = event.summary.diff;
    if (diff) {
      this.addLine('muted', `Diff scan: ${displayLine(diffSummaryLine(diff), 1000)}. /findings lists the selected findings.`);
    }
    this.lastRequest = undefined;
    this.findingsLoad = this.loadFindings(event.scanId, diff !== undefined).then(() => this.renewNextStep());
  }

  private flushAssistant(whole?: string): void {
    if (this.assistantRaw.length === 0 && whole !== undefined) this.assistantRaw = whole.slice(0, MAX_ASSISTANT_CHARS);
    const text = this.assistantRaw.trim();
    this.assistantRaw = '';
    if (text.length > 0) this.add({ kind: 'assistant', text: displayBlock(text) });
    if (this.snapshot.live.assistant !== '') this.updateLive({ assistant: '' });
  }

  private onChatEvent(event: ChatEvent): void {
    switch (event.type) {
      case 'assistant_delta': {
        if (this.assistantRaw.length < MAX_ASSISTANT_CHARS) this.assistantRaw += event.text;
        this.updateLive({ assistant: displayBlock(this.assistantRaw) });
        return;
      }
      case 'assistant_done':
        this.flushAssistant(event.text);
        return;
      case 'turn_end': {
        this.flushAssistant();
        const line = TURN_END_LINES[event.outcome];
        if (line && this.snapshot.busy === 'chat') this.addLine(line.tone, line.text);
        return;
      }
      case 'tool_call': {
        this.flushAssistant();
        const tool = { id: displayLine(event.id, 200), name: displayLine(event.name, 100), summary: displayLine(event.summary, 300) };
        this.updateLive({ tools: [...this.snapshot.live.tools.filter((t) => t.id !== tool.id), tool].slice(-20) });
        return;
      }
      case 'tool_progress': {
        // A scan the model started: show it on the tool's line and in the status bar.
        this.statusBeforeChatScan ??= this.snapshot.status.scan;
        const now = Date.now();
        if (now - this.lastProgressAt < PROGRESS_INTERVAL_MS) return;
        this.lastProgressAt = now;
        const id = displayLine(event.id, 200);
        const count = event.total === null ? `${event.done}` : `${event.done}/${event.total}`;
        const phase = displayLine(event.phase, 60);
        const progress = `${phase} ${count}`.trim();
        this.updateLive({ tools: this.snapshot.live.tools.map((t) => (t.id === id ? { ...t, progress } : t)) });
        this.updateStatus({ scan: { state: 'running' } });
        return;
      }
      case 'scan_progress': {
        if (this.snapshot.busy !== 'fix') return;
        const now = Date.now();
        if (now - this.lastProgressAt < PROGRESS_INTERVAL_MS) return;
        this.lastProgressAt = now;
        const count = event.total === null ? `${event.done}` : `${event.done}/${event.total}`;
        this.updateLive({ activity: `Applying the change, then re-scanning: ${displayLine(event.phase, 60)} ${count}`.trim() });
        return;
      }
      case 'scan_finished':
        this.adoptChatScan(event);
        return;
      case 'tool_result': {
        const id = displayLine(event.id, 200);
        this.updateLive({ tools: this.snapshot.live.tools.filter((t) => t.id !== id) });
        this.restoreScanStatus();
        this.add({ kind: 'tool', name: displayLine(event.name, 100), summary: displayLine(event.summary, 500), ok: event.ok });
        return;
      }
      case 'cost': {
        if (event.totalUsd !== undefined) this.sessionSpentUsd = event.totalUsd;
        else if (event.deltaUsd !== undefined) this.sessionSpentUsd += event.deltaUsd;
        if (event.upperBound) this.upperBound = true;
        this.updateStatus({ spentUsd: this.totalSpent(), spentIsUpperBound: this.upperBound });
        return;
      }
      case 'note':
        this.flushAssistant();
        this.add({
          kind: 'note',
          heading: NOTE_HEADINGS[event.source ?? 'model'],
          title: event.title === undefined ? undefined : displayLine(event.title, 300),
          text: displayBlock(event.text, 20_000, 200),
        });
        return;
      case 'notice':
        this.addLine('muted', displayLine(redactor.redact(event.text), 4000));
        return;
      case 'fix_proposal': {
        const id = normaliseFindingId(event.proposal.findingId) ?? displayLine(event.proposal.findingId, 40);
        this.add({ kind: 'diff', title: `Proposed change for ${id} (to review and apply it, run /fix ${id})`, diff: parseUnifiedDiff(event.proposal.diff) });
        return;
      }
      case 'fix_refused': {
        const id = normaliseFindingId(event.findingId) ?? displayLine(event.findingId, 40);
        this.addLine('warning', `The change for ${id} was refused: ${displayLine(redactor.redact(event.reason), 2000)}. Nothing was changed.`);
        return;
      }
      case 'fix_result':
        this.reportFixOutcome(normaliseFindingId(event.findingId) ?? displayLine(event.findingId, 40), event.outcome);
        return;
      case 'consent_request':
        if (!event.request.complete) {
          this.addLine('warning', 'The fix request is too long to show in full, so it was not sent.');
          void this.chat?.answerConsent(event.request.requestId, { allow: false, remember: false }).catch(() => this.chat?.cancel());
          return;
        }
        if (this.pendingConsents.length < MAX_PENDING_CONSENTS) {
          const { occurrenceId, findingId } = event.request;
          const finding = this.findings.find((f) => (occurrenceId === undefined ? f.id === findingId : f.occurrence_id === occurrenceId));
          this.pendingConsents.push(consentReview(event.request, finding));
        }
        this.showNextConsent();
        return;
      case 'error':
        this.addLine('error', displayLine(redactor.redact(event.message), 4000));
        return;
    }
  }

  /** Show the oldest waiting consent request, unless something the user must answer is open. */
  private showNextConsent(): void {
    const kind = this.snapshot.overlay?.kind;
    if (kind === 'fix' || kind === 'consent' || kind === 'confirm' || kind === 'setup') return;
    const next = this.pendingConsents[0];
    if (next) this.update({ overlay: { kind: 'consent', review: next } });
  }

  /** Forget the consent requests of one finding (its fix ended), closing the prompt if it is open. */
  private dropConsents(finding: { id: string; occurrenceId: string }): void {
    const isAbout = (c: ConsentReview): boolean => (c.occurrenceId === undefined ? c.findingId === finding.id : c.occurrenceId === finding.occurrenceId);
    this.pendingConsents = this.pendingConsents.filter((c) => !isAbout(c));
    const overlay = this.snapshot.overlay;
    if (overlay?.kind === 'consent' && isAbout(overlay.review)) {
      this.update({ overlay: undefined });
      this.showNextConsent();
    }
  }

  /** The user's answer to the open consent request. */
  async answerConsent(choice: ConsentChoice): Promise<void> {
    const overlay = this.snapshot.overlay;
    if (overlay?.kind !== 'consent') return;
    const { review } = overlay;
    this.pendingConsents = this.pendingConsents.filter((c) => c.requestId !== review.requestId);
    this.update({ overlay: undefined });
    const allow = choice !== 'no';
    const chat = this.chat;
    try {
      if (!chat) throw new Error('the chat session has ended');
      await chat.answerConsent(review.requestId, { allow, remember: choice === 'remember' });
      if (!allow) this.addLine('info', `Not sent. The fix request for ${review.findingId} did not leave this machine.`);
      else this.addLine('muted', `Sent the request for ${review.findingId} to ${review.destination}${choice === 'remember' ? ' (remembered for this repository and model)' : ''}.`);
    } catch (error) {
      this.addError('The answer could not be passed to the chat engine', error);
      chat?.cancel();
    }
    this.showNextConsent();
  }

  private async fixCommand(value: string | undefined): Promise<void> {
    if (!this.features.fix) {
      this.addLine('warning', FIX_NOT_IN_VERSION);
      return;
    }
    const typed = this.findingIdArgument(value, '/fix <id>');
    if (!typed) return;
    const mode = this.mode;
    if (mode === 'offline' || mode === 'agent') {
      this.addLine(
        'warning',
        mode === 'offline'
          ? `/fix needs a model to write the change, and HunterKai is offline. Add a key or a local model with /setup. Meanwhile /explain ${typed} shows the evidence and the fix note.`
          : `In agent mode, ask your agent host to fix ${typed}; it reads the evidence over MCP. To fix from here, add a key or a local model with /setup.`,
      );
      return;
    }
    const scan = this.requireScan();
    if (!scan) return;
    if (this.scanIsBehind) {
      this.addLine('warning', 'Your files changed after the last scan: run /scan first, then /fix with an id of the refreshed list.');
      return;
    }
    if (!(await this.haveFindings(scan))) return;
    // Display ids are numbered per scan. The session gets the id that means this finding in any scan.
    const finding = this.findings.find((f) => f.id === typed || f.occurrence_id === typed);
    if (!finding) {
      this.addLine('warning', `${typed} is not in the list of scan ${displayLine(scan.scanId, 128)}: /findings shows it.`);
      return;
    }
    const id = displayLine(finding.id, 40);
    const occurrenceId = finding.occurrence_id;
    this.update({ busy: 'fix' });
    const subject = subjectOf(finding);
    this.updateLive({ activity: `Asking the model for a fix of ${id} (${subject})… (Esc to stop)` });
    try {
      const chat = await this.ensureChat();
      const proposal = await chat.fix(occurrenceId);
      this.flushAssistant();
      const summary = proposal.summary === undefined ? undefined : displayBlock(proposal.summary, 4000, 20);
      if (proposal.occurrenceId !== undefined && proposal.occurrenceId !== occurrenceId) {
        await proposal.reject();
        throw new Error('the chat engine answered about another finding; nothing was changed');
      }
      const diff = parseUnifiedDiff(proposal.diff);
      if (diff.omitted > 0 || proposal.diff.length >= MAX_PROPOSAL_DIFF_CHARS) {
        await proposal.reject();
        throw new Error('the change is too long to show in full, so it cannot be approved here; nothing was changed');
      }
      this.pendingFix = proposal;
      this.update({ overlay: { kind: 'fix', review: { findingId: id, occurrenceId, subject, summary, diff } } });
    } catch (error) {
      this.flushAssistant();
      this.dropConsents({ id, occurrenceId });
      this.addError(`No fix for ${id}`, error);
      this.update({ busy: undefined });
    } finally {
      this.updateLive({ activity: undefined, tools: [] });
    }
  }

  /** The user's explicit answer to a proposed fix. */
  async answerFix(approved: boolean): Promise<void> {
    const overlay = this.snapshot.overlay;
    const proposal = this.pendingFix;
    if (overlay?.kind !== 'fix' || !proposal) return;
    this.pendingFix = undefined;
    const { review } = overlay;
    this.update({ overlay: undefined });
    this.add({ kind: 'diff', title: `Proposed change for ${review.findingId}`, diff: review.diff });
    if (!approved) {
      try {
        await proposal.reject();
      } catch (error) {
        this.addError('the chat engine could not record the rejection', error);
      }
      this.addLine('info', `Not applied. Your files are unchanged; ${review.findingId} stays as it was.`);
      this.update({ busy: undefined });
      this.showNextConsent();
      return;
    }
    this.lastProgressAt = 0;
    this.updateLive({ activity: `Applying the change and re-scanning ${review.findingId}…` });
    const before = this.lastScan;
    // Until the re-scan is in, the last scan describes files as they were.
    this.scanIsBehind = true;
    try {
      const outcome = await proposal.apply();
      // A change that failed halfway names its backup: some files are not as they were scanned.
      if (!outcome.applied && outcome.backupDir === undefined) this.scanIsBehind = false;
      await this.findingsLoad;
      this.reportFixOutcome(review.findingId, outcome, { occurrenceId: review.occurrenceId, before });
    } catch (error) {
      this.addError('The change could not be applied', error);
    } finally {
      this.update({ busy: undefined });
      this.updateLive({ activity: undefined });
      this.showNextConsent();
    }
  }

  /**
   * Say what an applied fix did, and what the re-scan found. With `context` (the finding's lasting
   * id and the scan before the change), also say what the app's list holds now.
   */
  private reportFixOutcome(findingId: string, outcome: FixOutcome, context?: { occurrenceId: string; before: ScanOutcome | undefined }): void {
    const detail = outcome.detail === undefined ? '' : ` ${displayLine(redactor.redact(outcome.detail), 2000)}`;
    if (!outcome.applied) {
      this.addLine('warning', `The change was not applied.${detail}`);
      return;
    }
    if (outcome.backupDir !== undefined) {
      this.addLine('muted', `The files as they were before are in ${displayLine(outcome.backupDir, 4096)} (manifest.json names each one).`);
    }
    const unread = (outcome.notFullyAnalysed ?? []).map((file) => displayLine(file, 300));
    if (outcome.rescan === 'fixed' && unread.length > 0) {
      const files = `${unread.slice(0, 5).join(', ')}${unread.length > 5 ? ` and ${unread.length - 5} more` : ''}`;
      this.addLine(
        'warning',
        `Applied. ${findingId} is no longer listed, but HunterKai could not analyse all of the changed code (${files}). Review the change yourself.`,
      );
    } else if (outcome.rescan === 'fixed') {
      this.addLine('success', `Applied. The re-scan no longer reports ${findingId}. This does not prove the code is secure.`);
    } else if (outcome.rescan === 'still-present') {
      this.addLine('warning', STILL_LISTED);
    } else if (outcome.rescan === 'unclear') {
      this.addLine('warning', `Applied, but the re-scan does not say whether ${findingId} is fixed.${detail}`);
    } else {
      this.addLine('info', `Applied. No re-scan result came back; run /scan to check ${findingId}.${detail}`);
    }
    const scan = this.lastScan;
    const refreshed = context !== undefined && scan !== undefined && scan.scanId !== context.before?.scanId;
    if (outcome.newFindings !== undefined && outcome.newFindings > 0) {
      const n = outcome.newFindings;
      this.addLine(
        'warning',
        `The re-scan reported ${n} new finding${n === 1 ? '' : 's'} that the scan before the change did not. ${refreshed ? '/findings lists them.' : 'Run /scan, then /findings.'}`,
      );
    }
    if (outcome.incomplete) this.addLine('muted', 'The comparison may be incomplete: a finding list was cut at its cap.');
    if (!refreshed) return;
    const now = this.findings.find((f) => f.occurrence_id === context.occurrenceId);
    if (this.findingsScanId === scan.scanId) {
      // What /findings lists: the summary also counts findings in test code.
      const total = this.findingsTotal;
      const tests = scan.summary?.test_scope?.total ?? 0;
      this.addLine(
        'muted',
        `The list is now that of the re-scan: ${total} finding${total === 1 ? '' : 's'}, numbered anew.` +
          `${now === undefined ? '' : ` This finding is ${displayLine(now.id, 40)} there.`} /findings shows them.` +
          `${tests === 0 ? '' : ` ${tests} more in test, fixture or example code ${tests === 1 ? 'is' : 'are'} not in the list.`}`,
      );
    } else {
      this.addLine('muted', 'The list is now that of the re-scan, numbered anew. /findings shows it.');
    }
    if (context.before !== undefined && isDiffScan(context.before)) {
      this.addLine('muted', 'The re-scan covers the whole folder, so the list is no longer limited to what the diff scan selected.');
    }
  }
}
