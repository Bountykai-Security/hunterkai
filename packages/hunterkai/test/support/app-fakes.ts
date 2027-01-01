/**
 * Fakes for the interactive app's tests: in-memory services, a scripted chat session, and helpers
 * to wait for what an Ink tree renders.
 */

import type { RemovedHistories, StoredHistory } from '../../src/chat/history.js';
import type { McpHost } from '../../src/commands/mcp.js';
import type { ProviderId } from '../../src/config.js';
import type { AppFeatures } from '../../src/features.js';
import type { AppSettings } from '../../src/onboarding/app-settings.js';
import { agentRule } from '../../src/agent-rule/text.js';
import type { AgentInstallResult } from '../../src/onboarding/agent-install.js';
import type { PushRule } from '../../src/onboarding/push-rule.js';
import type { LocalProbe } from '../../src/onboarding/local-models.js';
import type { SetupChoices } from '../../src/onboarding/setup-choices.js';
import { adaptChatSession, type ChatSessionRequest } from '../../src/tui/chat-port.js';
import type {
  BaselineList,
  BaselineResult,
  DismissResult,
  DismissalList,
  RemoveDismissalResult,
  VerifyResult,
} from '../../src/engine/review-schema.js';
import { comparedScan, compareFindings } from '../../src/handover/comparison.js';
import type { CheckedHandover } from '../../src/handover/index.js';
import { selectFindings } from '../../src/handover/selection.js';
import { canHandOver } from '../../src/tui/finding-words.js';
import type { ComparedHandover, HandoverChoices, ReadyAgent, ReadyHandover, ScanWatch } from '../../src/tui/handover-services.js';
import type { ScanReading } from '../../src/tui/scan-words.js';
import type {
  AppServices,
  CoverageView,
  DismissRequest,
  FindingList,
  ModelSettings,
  PolicyAccepted,
  PolicyDraftWritten,
  PolicyView,
  RepositoryState,
  ScanOutcome,
  ScanRequest,
} from '../../src/tui/services.js';
import type {
  DiffSummary,
  Finding,
  InventoryPointer,
  InventoryResult,
  InventoryRoute,
  PolicyCheckResult,
  PolicyState,
  ReviewCounts,
  ScanSummary,
} from '../../src/types.js';
import { analysed, ledger } from '../handover/support/handover-fakes.js';
import { defaultFindings } from './mock-engine.js';

/** A fix note as they are written (`rules/fix-notes/`). */
export const SQL_NOTE = [
  '# Use bind parameters for SQL',
  '',
  'Applies to: SQL injection (CWE-89).',
  '',
  '## What is wrong',
  '',
  'Data from outside the program becomes part of the text of an SQL statement. A quote in that data',
  'changes the statement itself.',
  '',
  '## How to fix',
  '',
  '- Keep the SQL text constant and pass every value as a **bind parameter**. The driver sends values',
  '  separately from the statement.',
  '- Table names cannot be parameters.',
  '',
  '## Python',
  '',
  '```python',
  'cursor.execute("SELECT id FROM users WHERE email = ?", (email,))',
  '```',
  '',
  '## JavaScript',
  '',
  '```js',
  'await pool.execute("SELECT id FROM users WHERE email = ?", [email]);',
  '```',
  '',
].join('\n');

/** A version of the app with every optional feature. */
export const EVERY_FEATURE: AppFeatures = { fix: true, ownKeyChat: true };
/** A version of the app that calls no model of its own. */
export const NO_MODEL_FEATURES: AppFeatures = { fix: false, ownKeyChat: false };

/** Key presses as a terminal sends them. */
export const KEYS = {
  enter: '\r',
  escape: '\u001b',
  up: '\u001b[A',
  down: '\u001b[B',
  right: '\u001b[C',
  left: '\u001b[D',
  tab: '\t',
  backspace: '\u007f',
  ctrlC: '\u0003',
  pageDown: '\u001b[6~',
  pageUp: '\u001b[5~',
} as const;

/** Wait for Ink to process input and render (lone Esc needs more than Ink's 20 ms flush delay). */
export function settle(ms = 40): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Poll until `predicate` holds, or fail with the last frame. The limit is generous because a
 * render can take seconds while other test files run in parallel; it only bounds how long a
 * failing test waits.
 */
export async function waitUntil(predicate: () => boolean, describe: () => string, ms = 15_000): Promise<void> {
  const deadline = Date.now() + ms;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error(`timed out; last frame:\n${describe()}`);
    await settle(10);
  }
}

/** How the screens begin that have no frame: the list of the findings, and the page of one. */
const HEADS = [
  /^ {2}\/\/\/ (?:\d+ findings?\b|\d+ of \d+ findings?\b|None of the \d+ findings|The finding does not have|This scan has no findings|Nothing was checked)/gm,
  /^ {2}\/\/\/ (?:(?:Of|All) \d+ findings\b|The finding is\b|HunterKai cannot tell whether)/gm,
  /^ {3,}(?:CRITICAL|HIGH|MEDIUM|LOW|INFO) .*\d+ of \d+ · HK-/gm,
];

/** The part of a frame that is drawn again and again: the screen that is open, with the empty row above it, and what is below it. All of it when nothing was open yet. */
export function openScreen(frame: string): string {
  const begins = [frame.lastIndexOf('╭'), ...HEADS.map((head) => [...frame.matchAll(head)].at(-1)?.index ?? -1)];
  const at = Math.max(0, ...begins);
  return frame.slice(frame.slice(0, at).endsWith('\n\n') ? at - 1 : at);
}

/** Every frame Ink wrote, joined (what the terminal received). */
export function allOutput(frames: readonly string[]): string {
  return frames.join('\n');
}

/** The findings of a list on the screen: the id of each, and the word on its badge. The bars have the same words. */
export function badged(text: string): string[] {
  return [...text.matchAll(/^[ ▌]+(CRITICAL|HIGH|MEDIUM|LOW|INFO)\s+(?!█)\S[\s\S]*?(HK-\d{4})/gm)].map(([, word, id]) => `${id} ${word}`);
}

/** A scan summary for `findings`. */
export function summaryOf(findings: readonly Finding[]): ScanSummary {
  const counts = new Map<Finding['tier'], number>();
  for (const f of findings) counts.set(f.tier, (counts.get(f.tier) ?? 0) + 1);
  const byTier = [...counts.entries()];
  return {
    schema: '0.1',
    engine_version: '0.1.0',
    mode: 'offline',
    trusted: false,
    universe: 'filesystem',
    files: { universe: 5, analysed: 3, partial: 1, crashed: 0, capped: 0, skipped: 1, not_analysed: 0, skipped_dir_files: 3 },
    findings: { total: findings.length, by_tier: byTier },
    candidates: { total: 3, by_tier: [['candidate', 2], ['plausible', 1]] },
    wall_ms: 42,
  };
}

/** A route of the inventory, numbered `i`, with an authentication check and one object read. */
export function fakeRoute(i: number, change: Partial<InventoryRoute> = {}): InventoryRoute {
  const place = (line: number) => ({ path: 'app/views.py', line, col: 1 });
  return {
    id: `rt1-${i.toString(16).padStart(16, '0')}`,
    method: 'GET',
    path: `/notes/${i}`,
    action: false,
    framework: 'python/flask',
    rule: 'py.flask.route-decorator',
    registration: place(10 * i + 1),
    handler: { name: `app.views.note_${i}`, location: place(10 * i + 2) },
    group: 'app/views.py:1',
    checks: [
      { kind: 'authentication', via: 'decorator', basis: 'spec', name: 'flask_login.login_required', rule: 'py.flask-login.login-required', location: place(10 * i) },
    ],
    reads_principal: false,
    object_reads: [
      { model: 'Note', call: 'orm.get', rule: 'py.db.get', request_key: true, ownership: 'unchecked', location: place(10 * i + 3), ownership_location: null },
    ],
    ...change,
  };
}

/** An Assist pointer about the route numbered `i`. */
export function fakePointer(i: number, rank: number): InventoryPointer {
  return {
    rank,
    kind: 'unchecked-object-read',
    route: fakeRoute(i).id,
    siblings: 3,
    siblings_with: 2,
    check: null,
    model: 'Note',
    location: { path: 'app/views.py', line: 10 * i + 3, col: 1 },
    message: '2 of 3 sibling routes check ownership of this model; this one does not.',
  };
}

/** A `policy_check` answer in `state`. */
export function fakePolicyCheck(state: PolicyState, change: Partial<PolicyCheckResult['policy']> = {}): PolicyCheckResult {
  const present = state !== 'none';
  return {
    policy: {
      state,
      rules: present ? 2 : 0,
      violations: 0,
      ...(present ? { source: '.hunterkai/policy.yaml', hash: `blake3-${'ab'.repeat(32)}` } : {}),
      ...change,
    },
    draft: state === 'draft',
    rules: present ? { routes: 1, objects: 1, checks: 0, default: 'authentication' } : null,
    text: present ? `route policy .hunterkai/policy.yaml: ${state}\n  route rule 1: path /health require public` : 'no route policy',
    truncated: false,
  };
}

/** What a scripted chat session records and how it answers. */
export interface ChatScript {
  /** Text deltas sent for every message. */
  reply: string[];
  /** Cost reported after every message, as a running total. */
  costUsd: number;
  /** The diff proposed by `fix`. */
  diff: string;
  /** What `apply` reports. */
  rescanStillPresent: boolean;
  /** `apply` reports that the ids do not say which of several alike findings is gone. */
  rescanUnclear?: boolean;
  /** Ask for permission (a `fix-consent-request` event) before the fix request is sent. */
  askConsent: boolean;
  /** The user message of that request. */
  requestText: string;
  /**
   * When set, every message makes the model start a scan: progress, then the finished scan (or a
   * failure). With `diff`, the finished scan is a diff scan that reports this selection.
   */
  chatScan: { scanId: string; gate?: Promise<void>; fail?: boolean; diff?: DiffSummary } | undefined;
  /** When set, `apply` reports re-scan progress and then waits for this before it ends. */
  applyGate: Promise<void> | undefined;
  /** Answers given to consent requests. */
  consents: Array<{ requestId: string; allow: boolean; remember: boolean }>;
  sent: string[];
  /** The ids `fix` was called with. */
  fixes: string[];
  applied: string[];
  rejected: string[];
  requests: ChatSessionRequest[];
  cancelled: number;
  closed: number;
}

/** A default script. */
export function chatScript(change: Partial<ChatScript> = {}): ChatScript {
  return {
    reply: ['The flow ', 'starts at the request.'],
    costUsd: 0.25,
    diff: [
      '--- a/app/db.py',
      '+++ b/app/db.py',
      '@@ -30,2 +30,2 @@',
      ' def find(q):',
      '-    cur.execute("SELECT * FROM t WHERE a = \'" + q + "\'")',
      '+    cur.execute("SELECT * FROM t WHERE a = ?", (q,))',
      '',
    ].join('\n'),
    rescanStillPresent: false,
    askConsent: false,
    requestText: ['Finding HK-0002', '  app/db.py:31', '  password = [masked]'].join('\n'),
    chatScan: undefined,
    applyGate: undefined,
    consents: [],
    sent: [],
    fixes: [],
    applied: [],
    rejected: [],
    requests: [],
    cancelled: 0,
    closed: 0,
    ...change,
  };
}

/** A raw chat session object in the shape the chat engine provides, driven by `script`. */
export function scriptedSession(script: ChatScript): Record<string, unknown> {
  const listeners = new Set<(event: unknown) => void>();
  const emit = (event: unknown): void => {
    for (const listener of listeners) listener(event);
  };
  const consentWaiters = new Map<string, (allow: boolean) => void>();
  return {
    subscribe(listener: (event: unknown) => void) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    async send(text: string) {
      script.sent.push(text);
      const scan = script.chatScan;
      if (scan) {
        emit({ type: 'tool_call', id: 'scan1', name: 'scan', input: {} });
        emit({ type: 'tool_progress', id: 'scan1', phase: 'parse', done: 3, total: 10 });
        if (scan.gate) await scan.gate;
        if (!scan.fail) {
          const summary = summaryOf(defaultFindings());
          emit({ type: 'scan_finished', scanId: scan.scanId, summary: scan.diff === undefined ? summary : { ...summary, diff: scan.diff } });
        }
        emit({ type: 'tool_result', id: 'scan1', name: 'scan', ok: !scan.fail, summary: scan.fail ? 'the scan could not run' : 'scan finished' });
      }
      for (const delta of script.reply) emit({ type: 'assistant_delta', text: delta });
      emit({ type: 'tool_call', id: 't1', name: 'explain', input: { id: 'HK-0002' } });
      emit({ type: 'tool_result', id: 't1', name: 'explain', ok: true, summary: 'evidence chain read' });
      emit({ type: 'cost', total_usd: script.costUsd });
      emit({ type: 'note', text: 'The parameter is not validated.' });
      emit({ type: 'assistant_done' });
    },
    cancel() {
      script.cancelled += 1;
    },
    async answerConsent(requestId: string, answer: { allow: boolean; remember: boolean }) {
      script.consents.push({ requestId, ...answer });
      consentWaiters.get(requestId)?.(answer.allow);
      consentWaiters.delete(requestId);
    },
    async fix(ref: string) {
      script.fixes.push(ref);
      // Like the real session, answer with both ids of the finding, whichever one was given.
      const named = defaultFindings().find((f) => f.id === ref || f.occurrence_id === ref);
      const findingId = named?.id ?? ref;
      const occurrenceId = named?.occurrence_id;
      if (script.askConsent) {
        const requestId = `consent-${script.fixes.length}`;
        const allowed = new Promise<boolean>((resolve) => consentWaiters.set(requestId, resolve));
        emit({
          type: 'fix-consent-request',
          request: {
            requestId,
            findingId,
            occurrenceId,
            provider: 'anthropic',
            model: 'claude-opus-5-5',
            endpoint: 'https://api.anthropic.com',
            local: false,
            system: 'You propose minimal fixes.',
            user: script.requestText,
            files: [{ path: 'app/db.py', ranges: [{ start: 28, end: 34 }], lines: 7, maskedSecrets: 1 }],
            totalLines: 7,
            maskedSecrets: 1,
            excluded: [{ path: 'vendor/lib.py', reason: 'outside the repository' }],
            bytes: 912,
            worstCaseMicros: 42_000,
          },
        });
        if (!(await allowed)) {
          emit({ type: 'turn-end', turnId: 't-fix', outcome: 'declined' });
          return undefined;
        }
      }
      return {
        findingId,
        occurrenceId,
        diff: script.diff,
        summary: 'Use a bind parameter.',
        async apply() {
          script.applied.push(findingId);
          if (script.applyGate) {
            emit({ type: 'scan_progress', phase: 'parse', done: 2, total: 8 });
            await script.applyGate;
          }
          return { applied: true, rescan: { stillPresent: script.rescanStillPresent, ...(script.rescanUnclear ? { unclear: true } : {}) } };
        },
        async reject() {
          script.rejected.push(findingId);
        },
      };
    },
    async close() {
      script.closed += 1;
    },
  };
}

/** Which code a scan read: one file, all of it, unless `more` says otherwise. */
export function scanReading(more: Partial<ScanReading> = {}): ScanReading {
  return { code: 1, unread: [], failed: 0, leftOut: [], closed: [], folders: [], otherFiles: 0, ignoredSettings: 0, failures: [], lapsed: 0, notices: [], ...more };
}

/** In-memory services. Every call is logged in `calls`. */
export class FakeServices implements AppServices {
  cwd = '/work/project';
  configDir = '/home/user/.config/hunterkai';
  platform: NodeJS.Platform = 'linux';
  calls: string[] = [];
  settings: AppSettings = { version: 1, setup_revision: 1, mode: 'offline', budget_usd: 10 };
  repo: RepositoryState = { root: '/work/project', trusted: false, canTrust: true };
  model: ModelSettings = {
    provider: 'anthropic',
    model: 'claude-opus-5-5',
    baseUrl: undefined,
    keySource: undefined,
    keyVariable: 'HUNTERKAI_ANTHROPIC_API_KEY',
  };
  findingList: Finding[] = defaultFindings();
  probes: LocalProbe[] = [];
  saved: SetupChoices[] = [];
  agentRuns: Array<{ host: McpHost; dryRun: boolean }> = [];
  pushRules: Array<{ host: McpHost; write: boolean }> = [];
  script: ChatScript = chatScript();
  /** What the review records did, in the summary of a scan. */
  review: ReviewCounts | undefined;
  /** When set, `scan` waits for this before answering. */
  scanGate: Promise<void> | undefined;
  explainText = 'HK-0002  SQL injection\n  tier: candidate, not yet judged';
  /** What a diff scan reports (`scan` with `diff`). */
  diffSummary: DiffSummary = {
    source: 'git',
    base: 'origin/main',
    base_commit: 'a'.repeat(40),
    state: 'applied',
    changed_files: 2,
    whole_files: 0,
    changed_lines: 5,
    unmatched_entries: 0,
    invalid_entries: 0,
    base_results: { state: 'not-given', findings: 0 },
    selected: { total: 1, by_tier: [['candidate', 1]] },
    new: { total: 1, by_tier: [['candidate', 1]] },
  };
  /** The route inventory `routes` pages through. */
  routeList: InventoryRoute[] = [fakeRoute(1), fakeRoute(2)];
  routePointers: InventoryPointer[] = [fakePointer(1, 1)];
  /** What `policyStatus` reads, and how it names the files. */
  policyCheck: PolicyCheckResult = fakePolicyCheck('none');
  policyFile = '.hunterkai/policy.yaml';
  policyOutside = false;
  /** Set to make `policyAcceptor` refuse, as under an agent host's marker. */
  acceptorError: Error | undefined;
  /** The state the engine judges after `acceptPolicy` writes its record. */
  stateAfterAcceptance: PolicyState = 'accepted';
  drafts: Array<{ root: string; scanId: string; outside: boolean; replace: boolean }> = [];
  acceptances: Array<{ root: string; hash: string; outside: boolean }> = [];
  private noticeListeners: Array<(text: string) => void> = [];

  async repository(pathArg: string): Promise<RepositoryState> {
    this.calls.push(`repository ${pathArg}`);
    return this.repo;
  }

  async modelSettings(provider?: ProviderId): Promise<ModelSettings> {
    this.calls.push(`modelSettings ${provider ?? ''}`.trim());
    if (provider && provider !== this.model.provider) {
      return { provider, model: provider === 'anthropic' ? 'claude-opus-5-5' : undefined, baseUrl: undefined, keySource: undefined, keyVariable: provider === 'anthropic' ? 'HUNTERKAI_ANTHROPIC_API_KEY' : 'HUNTERKAI_OPENAI_API_KEY' };
    }
    return this.model;
  }

  async probeLocalServers(): Promise<LocalProbe[]> {
    this.calls.push('probeLocalServers');
    return this.probes;
  }

  async installAgent(host: McpHost, dryRun: boolean): Promise<AgentInstallResult> {
    this.agentRuns.push({ host, dryRun });
    return dryRun
      ? { ok: true, lines: [`would run: claude mcp add --scope user hunterkai -- node cli.js mcp`] }
      : { ok: true, lines: ['registered the hunterkai MCP server with claude-code'] };
  }

  async pushRule(host: McpHost, write: boolean): Promise<PushRule> {
    this.pushRules.push({ host, write });
    if (host === 'cursor') return { next: 'paste', lines: agentRule('all-projects').split('\n') };
    return write ? { next: 'say', lines: ['Wrote /home/user/.claude/rules/hunterkai.md.'] } : { next: 'ask', lines: ['/home/user/.claude/rules/hunterkai.md: a new file'] };
  }

  async saveSetup(choices: SetupChoices): Promise<string[]> {
    this.saved.push(choices);
    const agent_host = choices.agentHost ?? this.settings.agent_host;
    this.settings = { version: 1, setup_revision: 1, mode: choices.mode, budget_usd: choices.budgetUsd, ...(agent_host === undefined ? {} : { agent_host }) };
    return [`Mode: ${choices.mode}.`];
  }

  async loadSettings(): Promise<AppSettings> {
    return this.settings;
  }

  async saveSettings(settings: AppSettings): Promise<void> {
    this.calls.push(`saveSettings ${settings.mode} ${settings.budget_usd}`);
    this.settings = settings;
  }

  async setModel(model: string): Promise<void> {
    this.calls.push(`setModel ${model}`);
    this.model = { ...this.model, model };
  }

  async scan(request: ScanRequest): Promise<ScanOutcome> {
    this.calls.push(`scan ${request.path} audit=${request.audit}${request.diff !== undefined ? ` diff=${request.diff}` : ''}`);
    request.onProgress({ scan_id: 's-fake-1', phase: 'parse', done: 1, total: 4 });
    if (this.scanGate) {
      await Promise.race([
        this.scanGate,
        new Promise<void>((_resolve, reject) => {
          request.signal.addEventListener('abort', () => reject(new Error('scan cancelled')), { once: true });
        }),
      ]);
    }
    // After /audit an agent needs the person's yes again, as the real services say.
    if (request.audit) this.handover = { ...this.handover, needsTrust: true };
    const summary: ScanSummary = { ...summaryOf(this.findingList), ...(this.review !== undefined ? { review: this.review } : {}) };
    return {
      scanId: 's-fake-1',
      root: this.repo.root,
      audit: request.audit,
      trusted: this.repo.trusted,
      summary: request.diff === undefined ? summary : { ...summary, diff: { ...this.diffSummary, base: request.diff } },
    };
  }

  async findings(scanId: string, selected = false): Promise<FindingList> {
    this.calls.push(`findings ${scanId}${selected ? ' selected' : ''}`);
    this.found.set(scanId, this.findingList);
    return { findings: this.findingList, total: this.findingList.length, inTests: this.inTests };
  }

  /** The installed fix notes, by id. */
  notes = new Map([['sql-injection', SQL_NOTE]]);

  /** How many more findings every scan has in test code. */
  inTests = 0;

  /** Which code every scan read. */
  scanReading: ScanReading = scanReading({ code: 4, unread: [{ path: 'app/legacy.py', why: "read only in part: it has code that HunterKai's parser could not read" }] });

  async reading(): Promise<ScanReading> {
    return this.scanReading;
  }

  async fixNotes(ids: readonly string[]): Promise<ReadonlyMap<string, string>> {
    return new Map([...this.notes].filter(([id]) => ids.includes(id)));
  }

  /** The scan that was made before the app was opened. */
  earlier: ScanOutcome | undefined;

  async earlierScan(root: string): Promise<ScanOutcome | undefined> {
    this.calls.push(`earlierScan ${root}`);
    return this.earlier;
  }

  /** What every scan found, by its id, for a comparison of two of them. */
  private readonly found = new Map<string, Finding[]>();

  async compareScans(root: string, earlier: string, later: string): Promise<CheckedHandover> {
    this.calls.push(`compareScans ${root} ${earlier} ${later}`);
    const [before = [], now = []] = [earlier, later].map((id) => this.found.get(id));
    const asked = before.filter(canHandOver);
    const files = ledger([...new Set(asked.flatMap((f) => [f.location, ...(f.witness ?? []).map((step) => step.location)]).map(({ path }) => path))].map((path) => analysed(path)));
    return {
      comparison: compareFindings({
        earlier: comparedScan(earlier, before, true, { ledger: files }),
        later: comparedScan(later, now, true, { ledger: files }),
        ledger: files,
        asked: asked.map((f) => f.occurrence_id),
        namesNew: canHandOver,
      }),
      listed: asked.length,
    };
  }

  /** What can be done with the findings. */
  handover: HandoverChoices = {
    agents: [
      { host: 'claude-code', label: 'Claude Code', program: '/usr/local/bin/claude', byHand: 'To start it yourself, open /work/project and run claude' },
      { host: 'codex', label: 'Codex', program: '/usr/local/bin/codex', byHand: 'To start it yourself, open /work/project and run codex' },
    ],
    notFound: ['Cursor'],
    needsTrust: false,
    file: '/work/project/hunterkai-fixes.md',
    standing: 'nothing',
  };
  /** Why the last scan cannot be used for a hand-over, so that a new one is made. */
  scanIsOld: string | undefined;
  /** What the agent does while it has the terminal; its exit code. */
  agentWork: () => Promise<number | null> = async () => 0;
  /** The findings after the agent has worked. */
  findingsAfter: Finding[] | undefined;
  /** What a comparison could not read in full. */
  unfinishedAfter: string[] = [];
  /** False when the scan has more findings than HunterKai reads of one. */
  handoverComplete = true;
  private handedOver: readonly Finding[] = [];
  /** Those of them that stood under "Less sure". */
  private handedOverLessSure: readonly Finding[] = [];

  /** A scan that a hand-over makes: it says why, and can be stopped. */
  private async scanFor(scanId: string, why: string, watch: ScanWatch): Promise<ScanOutcome> {
    watch.onScan(why);
    this.calls.push(`scan for the hand-over: ${scanId}`);
    watch.onProgress({ scan_id: scanId, phase: 'parse', done: 2, total: 4 });
    if (this.scanGate) {
      await Promise.race([
        this.scanGate,
        new Promise<void>((_resolve, reject) => {
          watch.signal.addEventListener('abort', () => reject(new Error('scan cancelled')), { once: true });
        }),
      ]);
    }
    return { scanId, root: this.repo.root, audit: false, trusted: this.repo.trusted, summary: summaryOf(this.findingList) };
  }

  async handoverChoices(root: string): Promise<HandoverChoices> {
    this.calls.push(`handoverChoices ${root}`);
    return this.handover;
  }

  async trustFolder(root: string): Promise<void> {
    this.calls.push(`trustFolder ${root}`);
    this.repo = { ...this.repo, trusted: true };
    this.handover = { ...this.handover, needsTrust: false };
    this.scanIsOld = 'the last scan did not trust this folder';
  }

  async prepareHandover(root: string, ids: readonly string[] | undefined, watch: ScanWatch, heldApart = false): Promise<ReadyHandover> {
    this.calls.push(`prepareHandover ${root} ${ids?.join(',') ?? 'all'}`);
    const scan = this.scanIsOld === undefined ? undefined : await this.scanFor('s-fake-2', this.scanIsOld, watch);
    this.scanIsOld = undefined;
    const { findings, lessSure, left, leftOut = [] } = selectFindings(this.findingList, ids === undefined ? {} : { ids, skipUnavailable: true, heldApart });
    const chosen = [...findings, ...lessSure];
    return {
      count: chosen.length,
      lessSure: lessSure.length,
      holds: `${chosen.length} finding${chosen.length === 1 ? '' : 's'} (${chosen.length} in all)`,
      left,
      leftOut,
      complete: this.handoverComplete,
      incomplete: false,
      ...(scan === undefined ? {} : { scan }),
      file: this.handover.file,
      standing: this.handover.standing,
      write: async () => {
        this.calls.push(`write ${chosen.map((f) => f.id).join(',')}`);
        this.handedOver = chosen;
        this.handedOverLessSure = lessSure;
      },
      compare: async (next) => {
        this.calls.push('compare with this hand-over');
        return this.comparison(next);
      },
    };
  }

  async readyAgent(root: string, host: McpHost): Promise<ReadyAgent> {
    this.calls.push(`readyAgent ${root} ${host}`);
    return {
      label: 'Claude Code',
      notices: ['a notice about this session'],
      start: async () => {
        this.calls.push(`start ${host}`);
        const code = await this.agentWork();
        this.findingList = this.findingsAfter ?? this.findingList;
        return { code };
      },
    };
  }

  async compareHandover(root: string, watch: ScanWatch): Promise<ComparedHandover> {
    this.calls.push(`compareHandover ${root}`);
    return this.comparison(watch);
  }

  private async comparison(watch: ScanWatch): Promise<ComparedHandover> {
    const scan = await this.scanFor('s-fake-3', 'HunterKai compares the code with what it handed over', watch);
    const files = [...new Set(this.handedOver.flatMap((f) => [f.location, ...(f.witness ?? []).map((step) => step.location)]).map(({ path }) => path))].map((path) => analysed(path));
    const later = ledger([...files, ...this.unfinishedAfter.map((path) => ({ path, kind: { source: 'python' as const }, size: 10, status: 'partial' as const, reason: 'parse-errors' as const, ranges: [] }))]);
    const comparison = compareFindings({
      earlier: comparedScan('s-fake-1', this.handedOver, true, { ledger: ledger(files) }),
      later: comparedScan(scan.scanId, this.findingList, true, { ledger: later }),
      ledger: later,
      asked: this.handedOver.map((f) => f.occurrence_id),
      mayStay: new Set(this.handedOverLessSure.map((f) => f.occurrence_id)),
    });
    return { comparison, listed: this.handedOver.length, scan };
  }

  async explain(scanId: string, id: string): Promise<string> {
    this.calls.push(`explain ${scanId} ${id}`);
    return this.explainText;
  }

  async coverage(scanId: string): Promise<CoverageView> {
    this.calls.push(`coverage ${scanId}`);
    return {
      text: 'analysed 3 of 5 files; 2 not fully analysed',
      truncated: false,
      totals: summaryOf(this.findingList).files,
      candidates: { total: 3, by_tier: [['candidate', 2], ['plausible', 1]] },
    };
  }

  openChat: AppServices['openChat'] = async (request, onEvent) => {
    this.calls.push(`openChat ${request.mode} ${request.budgetUsd}`);
    this.script.requests.push(request);
    return adaptChatSession(scriptedSession(this.script), onEvent);
  };

  /** Stored conversations by repository, as the fake state directory holds them. */
  conversations: StoredHistory[] = [];

  async storedConversations(root: string, all: boolean): Promise<StoredHistory[]> {
    this.calls.push(`storedConversations ${all ? 'all' : root}`);
    return all ? this.conversations : this.conversations.filter((c) => c.root === root);
  }

  async deleteConversations(entries: readonly StoredHistory[]): Promise<RemovedHistories> {
    this.calls.push(`deleteConversations ${entries.length}`);
    const files = new Set(entries.map((e) => e.file));
    this.conversations = this.conversations.filter((c) => !files.has(c.file));
    return { removed: entries, gone: [], failed: [] };
  }

  /** What `verify` answers. */
  verifyResult: VerifyResult = {
    ok: true,
    scan_id: 's-fake-1',
    rescan_id: 's-fake-2',
    differences_total: 0,
    differences: [],
    checked: { candidates: 3, claims: 0, atoms: 0, files: 2 },
    text: 'verify: scan s-fake-1 was re-derived as scan s-fake-2 with no difference',
    truncated: false,
  };

  /** The finding with this display or occurrence id. */
  private named(id: string): Finding | undefined {
    return this.findingList.find((f) => f.id === id || f.occurrence_id === id);
  }

  recordAuthor(): string {
    return 'tester';
  }

  async dismiss(request: DismissRequest): Promise<DismissResult> {
    const finding = this.named(request.id);
    this.calls.push(`dismiss ${request.scanId} ${finding?.id ?? request.id} ${request.reason}`);
    const occurrence = finding?.occurrence_id ?? 'hk1-000000000000000000000002';
    return {
      scan_id: request.scanId,
      occurrence_id: occurrence,
      path: `.hunterkai/dismissals/${occurrence}.json`,
      replaced: false,
      cone_signature: 'cone1-000000000000000000000000',
      author: 'tester',
      time: '2026-11-29T10:00:00Z',
      engine_version: '0.1.0',
      confirmation: 'terminal',
      finding: {
        id: finding?.id ?? 'HK-0002',
        title: 'SQL injection',
        tier: 'candidate',
        class: 'sql-injection',
        path: 'app/db.py',
        line: 31,
        cone_signature: 'cone1-000000000000000000000000',
        disposition: 'open',
      },
      scan_trusted: true,
      journal: { recorded: true },
    };
  }

  async removeDismissal(_root: string, id: string): Promise<RemoveDismissalResult> {
    const finding = this.named(id);
    this.calls.push(`removeDismissal ${finding?.id ?? id}`);
    return { occurrence_id: finding?.occurrence_id ?? id, path: `.hunterkai/dismissals/${finding?.occurrence_id ?? id}.json`, removed: true, journal: { recorded: true } };
  }

  async listDismissals(root: string): Promise<DismissalList> {
    this.calls.push(`listDismissals ${root}`);
    return {
      scan_id: 's-fake-1',
      scan_trusted: true,
      total: 1,
      offset: 0,
      counts: { active: 0, lapsed: 1, no_finding: 0, not_checked: 0, invalid: 0, capped: 0 },
      dismissals: [
        {
          path: '.hunterkai/dismissals/hk1-000000000000000000000002.json',
          state: 'lapsed',
          occurrence_id: 'hk1-000000000000000000000002',
          reason: 'checked upstream',
          author: 'tester',
        },
      ],
    };
  }

  async writeBaseline(root: string, scanId: string): Promise<BaselineResult> {
    this.calls.push(`writeBaseline ${root} ${scanId}`);
    return {
      scan_id: scanId,
      path: '.hunterkai/baseline.json',
      entries: 3,
      added: 3,
      kept: 0,
      dropped: 0,
      dismissed: 0,
      refuted: 0,
      test_scope: 0,
      scan_trusted: true,
      confirmation: 'terminal',
    };
  }

  async readBaseline(root: string): Promise<BaselineList> {
    this.calls.push(`readBaseline ${root}`);
    return {
      path: '.hunterkai/baseline.json',
      file: 'absent',
      scan_trusted: true,
      total: 0,
      offset: 0,
      counts: { active: 0, lapsed: 0, no_finding: 0, not_checked: 0, invalid: 0, capped: 0 },
      entries: [],
    };
  }

  async verify(root: string, scanId: string): Promise<VerifyResult> {
    this.calls.push(`verify ${root} ${scanId}`);
    return { ...this.verifyResult, scan_id: scanId };
  }

  async routes(scanId: string, offset: number, limit: number, pointers: number): Promise<InventoryResult> {
    this.calls.push(`routes ${scanId} ${offset} ${limit}`);
    return {
      scan_id: scanId,
      total: this.routeList.length,
      offset,
      routes: this.routeList.slice(offset, offset + limit),
      routes_omitted: 0,
      test_code_registrations: 0,
      pointers: this.routePointers.slice(0, pointers),
      pointers_total: this.routePointers.length,
      unresolved_total: 0,
      frameworks: ['python/flask'],
      policy: this.policyCheck.policy,
      text: 'engine text the app does not show',
      truncated: false,
    };
  }

  async policyStatus(root: string, outside: boolean): Promise<PolicyView> {
    this.calls.push(`policyStatus ${root}${outside ? ' outside' : ''}`);
    return {
      file: this.policyFile,
      record: this.policyFile.replace(/\.yaml$/, '-acceptance.json'),
      outside: this.policyOutside || outside,
      trusted: this.repo.trusted,
      check: this.policyCheck,
      notes: [],
    };
  }

  async writePolicyDraft(root: string, scanId: string, options: { outside: boolean; replace: boolean }): Promise<PolicyDraftWritten> {
    this.calls.push(`writePolicyDraft ${root} ${scanId}`);
    this.drafts.push({ root, scanId, ...options });
    this.policyCheck = fakePolicyCheck('draft');
    return { file: this.policyFile, outside: options.outside, rules: 2, routes: this.routeList.length, rulesOmitted: 0, routesUnwritable: 0 };
  }

  policyAcceptor(): string {
    this.calls.push('policyAcceptor');
    if (this.acceptorError) throw this.acceptorError;
    return 'tester';
  }

  async acceptPolicy(root: string, hash: string, outside: boolean): Promise<PolicyAccepted> {
    this.calls.push(`acceptPolicy ${root} ${hash}`);
    this.acceptances.push({ root, hash, outside });
    this.policyCheck = fakePolicyCheck(this.stateAfterAcceptance, { accepted_by: 'tester' });
    return {
      file: this.policyFile,
      record: this.policyFile.replace(/\.yaml$/, '-acceptance.json'),
      outside,
      acceptedBy: 'tester',
      check: this.policyCheck,
    };
  }

  onNotice(listener: (text: string) => void): void {
    this.noticeListeners.push(listener);
  }

  /** Send a notice as the engine layer would. */
  notice(text: string): void {
    for (const listener of this.noticeListeners) listener(text);
  }

  async close(): Promise<void> {
    this.calls.push('close');
  }
}
