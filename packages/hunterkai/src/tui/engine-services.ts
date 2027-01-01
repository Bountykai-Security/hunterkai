/**
 * The app's services backed by the real engine and configuration files.
 *
 * One engine process serves the whole app session. It starts on the first scan or question that
 * needs it, and stops when the app closes or when a scan is cancelled (a running request cannot be
 * withdrawn, so cancelling stops the process; the next request starts a fresh one). Everything the
 * commands would print goes to the app's transcript instead of the terminal.
 *
 * @module
 */

import { homedir } from 'node:os';
import { PassThrough } from 'node:stream';

import { KEY_ENV_VARS, resolveProviderKey } from '../byok/keys.js';
import { findFixNotesDir, fixNoteReader } from '../chat/fix-notes.js';
import {
  commandContext,
  holdsState,
  loadUserConfig,
  outsidePolicyFor,
  prepareScanTarget,
  resolveDirectory,
  startEngine,
  type CommandContext,
  type EngineSession,
} from '../commands/context.js';
import { configKey, loadConfig, saveConfig, withConfigValue, type ProviderId } from '../config.js';
import { gitDiffParams, revisionProblem } from '../engine/diff-scan.js';
import { EngineIntegrityError } from '../engine/errors.js';
import { HunterkaiError, NotAvailableError, UsageError } from '../errors.js';
import { APP_FEATURES, usesOwnModel, type AppFeatures } from '../features.js';
import { loadSettings, saveSettings } from '../onboarding/app-settings.js';
import { installAgentHost } from '../onboarding/agent-install.js';
import { pushRule } from '../onboarding/push-rule.js';
import { probeLocalServers } from '../onboarding/local-models.js';
import { checkModelId, defaultModel, personOnlyChange, saveSetupChoices } from '../onboarding/setup-choices.js';
import { canonicalPath, expandHome, isPathInside } from '../paths.js';
import { TrustStore } from '../trust.js';
import type { Finding, ProgressParams } from '../types.js';
import type { EngineClient } from '../engine/client.js';
import type { ChatEngine } from '../chat/tools.js';
import { ChatEventRelay, adaptChatSession, loadChatEngine, type ChatFactory } from './chat-port.js';
import { authorName, refuseUnderAgentHost } from '../commands/dismiss.js';
import { checkoutTrusted } from '../commands/verify.js';
import {
  acceptanceLabel,
  acceptanceName,
  checkPolicy,
  policyFileLabel,
  preparePolicy,
  refuseAcceptanceUnderAgentHost,
  shadowNoteLines,
  writeAcceptance,
  writeDraft,
} from '../commands/policy.js';
import { handoverServices, type HandoverHost } from './handover-services.js';
import { HOLDS_RECORDS, readingOf } from './scan-words.js';
import type { AppServices, FindingList, ModelSettings, RepositoryState } from './services.js';

/** Most findings the app loads from one scan (the findings browser says when there are more). */
export const MAX_LOADED_FINDINGS = 5000;
/** Findings asked for per request. */
const PAGE_SIZE = 1000;
/** Characters of coverage summary asked for. */
const COVERAGE_CHARS = 8000;

/** A stream whose lines go to listeners (what commands print while the app runs). */
function noticeStream(deliver: (line: string) => void): PassThrough {
  const stream = new PassThrough();
  let buffered = '';
  stream.on('data', (chunk: Buffer) => {
    buffered += chunk.toString('utf8');
    if (buffered.length > 64_000) buffered = buffered.slice(-64_000);
    const lines = buffered.split(/\r?\n/);
    buffered = lines.pop() ?? '';
    for (const line of lines) if (line.trim().length > 0) deliver(line);
  });
  return stream;
}

/** Options of [`engineServices`]. */
export interface EngineServicesOptions {
  /** What the app offers (default: the features of this version). Without a feature that uses a model, no model is contacted. */
  features?: AppFeatures;
  /** Accept a model price table that is 90 or more days old for this run (`hunterkai --allow-stale-prices`). */
  allowStalePrices?: boolean;
}

/** Build the services for the app, from the context of the `hunterkai` invocation. */
export function engineServices(ctx: CommandContext, options: EngineServicesOptions = {}): AppServices {
  const listeners: Array<(text: string) => void> = [];
  const notices = noticeStream((line) => {
    for (const listener of listeners) listener(line);
  });
  const appCtx = commandContext({ ...ctx.io, stdout: notices, stderr: notices }, ctx.deps);
  const platform = ctx.io.platform;
  const features = options.features ?? APP_FEATURES;

  /** The two services that contact a model or a model server start here, whatever asked for them. */
  const requireOwnModel = (): void => {
    if (!usesOwnModel(features)) throw new NotAvailableError('this version of the app calls no model');
  };

  let session: EngineSession | undefined;
  let starting: Promise<EngineSession> | undefined;
  let progressSink: ((progress: ProgressParams) => void) | undefined;
  let closed = false;

  const engine = async (): Promise<EngineSession> => {
    if (closed) throw new NotAvailableError('the app is closing');
    if (session) return session;
    starting ??= (async () => {
      const config = await loadUserConfig(appCtx);
      return startEngine(appCtx, { config, onProgress: (p) => progressSink?.(p) });
    })().then(
      (started) => {
        session = started;
        starting = undefined;
        return started;
      },
      (error: unknown) => {
        starting = undefined;
        throw error;
      },
    );
    return starting;
  };

  const stopEngine = async (): Promise<void> => {
    const running = session ?? (await starting?.catch(() => undefined));
    session = undefined;
    starting = undefined;
    await running?.supervisor.shutdown();
  };

  /** Run `work` with the engine while its progress goes to the caller. */
  const watched: HandoverHost['watched'] = async ({ onProgress, signal }, work) => {
    const { client } = await engine();
    progressSink = onProgress;
    try {
      return await work(client);
    } catch (error) {
      // A cancelled request stops the engine process; start clean next time.
      if (signal.aborted) await stopEngine();
      throw error;
    } finally {
      progressSink = undefined;
    }
  };

  const modelSettings = async (provider?: ProviderId): Promise<ModelSettings> => {
    const config = await loadUserConfig(appCtx);
    const configured = config.byok?.provider ?? 'anthropic';
    const id = provider ?? configured;
    const same = id === configured;
    const key = resolveProviderKey(id, ctx.io.env, platform, config);
    return {
      provider: id,
      model: (same ? config.byok?.model : undefined) ?? defaultModel(id),
      baseUrl: same ? config.byok?.base_url : undefined,
      keySource: key?.source,
      keyVariable: KEY_ENV_VARS[id],
    };
  };

  /**
   * The engine as a chat session uses it. A scan the model starts reports its progress through the
   * supervisor's notification path (`progressSink`), so the chat's `scan` tool can show it; the
   * sink is put back when the scan ends. Scans have no total time limit (see `EngineClient.scan`):
   * a long scan runs as long as the engine keeps sending progress.
   */
  const chatEngine = (client: EngineClient): ChatEngine => ({
    scan: async (params, options = {}) => {
      const previous = progressSink;
      progressSink = options.onProgress ?? previous;
      try {
        return await client.scan(params, options.signal ? { signal: options.signal } : {});
      } finally {
        progressSink = previous;
      }
    },
    findings: (params) => client.findings(params),
    explain: (params) => client.explain(params),
    coverage: (params) => client.coverage(params),
    slice: (params) => client.slice(params),
  });

  const openChat: ChatFactory = async (request, onEvent) => {
    requireOwnModel();
    const createChatSession = await loadChatEngine();
    const relay = new ChatEventRelay();
    const session = await createChatSession({
      root: request.root,
      mode: request.mode,
      budgetUsd: request.budgetUsd,
      ...(request.scanId !== undefined ? { scanId: request.scanId } : {}),
      ...(request.audit === true ? { audit: true } : {}),
      ...(options.allowStalePrices === true ? { allowStalePrices: true } : {}),
      context: appCtx,
      engine: async () => chatEngine((await engine()).client),
      onEvent: relay.emit,
    });
    return adaptChatSession(session, onEvent, relay);
  };

  /** The name an acceptance record gives; refused under an agent host's marker, as a dismissal is. */
  const policyAcceptor = (): string => {
    refuseAcceptanceUnderAgentHost(ctx.io.env, 'this app');
    return acceptanceName(undefined);
  };

  return {
    cwd: ctx.io.cwd,
    get configDir() {
      return appCtx.dirs().config;
    },
    platform,

    async repository(pathArg: string): Promise<RepositoryState> {
      const root = await resolveDirectory(pathArg, appCtx);
      const configDir = appCtx.dirs().config;
      const canTrust = !isPathInside(configDir, root, platform);
      const store = await TrustStore.load(configDir, platform);
      return { root, trusted: canTrust && store.isTrusted(root), canTrust, holdsRecords: holdsState(appCtx, root) };
    },

    modelSettings,

    async probeLocalServers() {
      requireOwnModel();
      return probeLocalServers(ctx.deps.fetch ?? globalThis.fetch);
    },

    installAgent: (host, dryRun) => installAgentHost(appCtx, host, dryRun),

    pushRule: (host, write) => pushRule(appCtx, host, write),

    async saveSetup(choices) {
      const store = { configDir: appCtx.dirs().config, platform, now: ctx.io.now };
      const change = await personOnlyChange(store, choices);
      if (change !== undefined) refuseUnderAgentHost(ctx.io.env, change);
      return saveSetupChoices(store, choices);
    },

    loadSettings: () => loadSettings(appCtx.dirs().config),

    saveSettings: (settings) => saveSettings(appCtx.dirs().config, settings),

    async setModel(model: string): Promise<void> {
      const problem = checkModelId(model);
      if (problem) throw new UsageError(problem);
      const configDir = appCtx.dirs().config;
      const config = await loadConfig(configDir);
      await saveConfig(configDir, withConfigValue(config, configKey('byok.model'), model.trim()));
    },

    async scan(request) {
      const problem = request.diff === undefined ? undefined : revisionProblem(request.diff);
      if (problem !== undefined) throw new UsageError(`--diff: ${problem}`);
      const folder = expandHome(request.path, ctx.deps.home ?? homedir(), platform);
      if (holdsState(appCtx, await resolveDirectory(folder, appCtx))) throw new UsageError(HOLDS_RECORDS);
      const target = await prepareScanTarget(appCtx, folder, request.audit);
      // The same base check and Git as `hunterkai scan --diff`: Git only reads history.
      const diff = request.diff === undefined ? undefined : await gitDiffParams(request.diff, target.root, ctx.io.env, platform);
      const running = await engine();
      if (request.audit && isPathInside(running.launch.engine.realPath, target.root, platform)) {
        throw new EngineIntegrityError('refusing to audit a tree that contains the running engine');
      }
      const result = await watched(request, (client) =>
        client.scan(
          {
            root: target.root,
            config: {
              mode: 'offline',
              trusted: target.trusted,
              ...(target.policyFile !== undefined ? { policy_file: target.policyFile } : {}),
            },
            ...(diff === undefined ? {} : { diff }),
          },
          { signal: request.signal },
        ),
      );
      if (diff !== undefined && result.summary.diff === undefined) {
        throw new HunterkaiError('the engine did not run a diff scan; it is older than this CLI, so update it');
      }
      return { scanId: result.scan_id, root: target.root, audit: request.audit, trusted: target.trusted, summary: result.summary };
    },

    ...handoverServices({ ctx, appCtx, engine: async () => (await engine()).client, stopEngine, watched }),

    async findings(scanId: string, selected = false): Promise<FindingList> {
      const { client } = await engine();
      const findings: Finding[] = [];
      let total = 0;
      let inTests = 0;
      for (let offset = 0; findings.length < MAX_LOADED_FINDINGS; ) {
        const page = await client.findings({
          scan_id: scanId,
          offset,
          limit: PAGE_SIZE,
          ...(selected ? { scope: 'selected' as const } : {}),
        });
        total = page.total;
        inTests = page.tests_hidden ?? 0;
        findings.push(...page.findings.slice(0, MAX_LOADED_FINDINGS - findings.length));
        offset += page.findings.length;
        if (page.findings.length === 0 || offset >= page.total) break;
      }
      return { findings, total: Math.max(total, findings.length), inTests };
    },

    async reading(scanId) {
      const { client } = await engine();
      const { ledger, failures } = await client.coverage({ scan_id: scanId, files: true, max_chars: 200 });
      return readingOf(ledger, failures);
    },

    async fixNotes(ids) {
      const reader = fixNoteReader(await findFixNotesDir(ctx.pkg.root));
      const notes = new Map<string, string>();
      for (const id of new Set(ids)) {
        const note = await reader.read(id);
        if (note !== undefined) notes.set(id, note);
      }
      return notes;
    },

    async explain(scanId: string, id: string): Promise<string> {
      const { client } = await engine();
      return (await client.explain({ id, scan_id: scanId })).text;
    },

    async coverage(scanId: string) {
      const { client } = await engine();
      const result = await client.coverage({ scan_id: scanId, files: false, max_chars: COVERAGE_CHARS });
      return { text: result.text, truncated: result.truncated, totals: result.ledger.totals, candidates: result.ledger.candidates };
    },

    openChat,

    async routes(scanId, offset, limit, pointers) {
      const { client } = await engine();
      // The app renders the structured fields itself; the engine's text is not shown.
      return client.inventory({ scan_id: scanId, offset, limit, pointers, max_chars: 1000 });
    },

    async policyStatus(root, outside) {
      const p = await preparePolicy(appCtx, root, outside);
      const { client } = await engine();
      const check = await checkPolicy(client, p);
      return {
        file: policyFileLabel(p),
        record: acceptanceLabel(p),
        outside: p.location.outside,
        trusted: p.target.trusted,
        check,
        notes: await shadowNoteLines(p),
      };
    },

    async writePolicyDraft(root, scanId, options) {
      const p = await preparePolicy(appCtx, root, options.outside);
      const { client } = await engine();
      const draft = await client.policyDraft({ scan_id: scanId });
      await writeDraft(p, draft, options.replace);
      return {
        file: policyFileLabel(p),
        outside: p.location.outside,
        rules: draft.rules,
        routes: draft.routes,
        rulesOmitted: draft.rules_omitted,
        routesUnwritable: draft.routes_unwritable,
      };
    },

    policyAcceptor,

    async acceptPolicy(root, hash, outside) {
      const by = policyAcceptor();
      const p = await preparePolicy(appCtx, root, outside);
      const { client } = await engine();
      const check = await writeAcceptance(client, p, hash, by, ctx.io.now());
      return { file: policyFileLabel(p), record: acceptanceLabel(p), outside: p.location.outside, acceptedBy: by, check };
    },

    recordAuthor: () => authorName(undefined),

    async dismiss(request) {
      refuseUnderAgentHost(ctx.io.env, 'A dismissal');
      const { client } = await engine();
      return client.dismiss({
        root: request.root,
        id: request.id,
        scan_id: request.scanId,
        reason: request.reason,
        author: authorName(undefined),
        confirmation: 'terminal',
      });
    },

    async removeDismissal(root, id) {
      const { client } = await engine();
      return client.removeDismissal({ root, id, author: authorName(undefined) });
    },

    async listDismissals(root) {
      const { client } = await engine();
      return client.listDismissals({ root, limit: 1000 });
    },

    async writeBaseline(root, scanId) {
      refuseUnderAgentHost(ctx.io.env, 'A baseline');
      const { client } = await engine();
      return client.writeBaseline({ root, scan_id: scanId, author: authorName(undefined), confirmation: 'terminal' });
    },

    async readBaseline(root) {
      const { client } = await engine();
      return client.readBaseline({ root, limit: 1000 });
    },

    async verify(root, scanId, signal) {
      const running = await engine();
      const policyFile = await outsidePolicyFor(appCtx, root);
      // The checkout's trust is decided here, as for a scan; the bundle never decides it.
      const trusted = await checkoutTrusted(appCtx, root);
      try {
        return await running.client.verify(
          { root, scan_id: scanId, ...(policyFile !== undefined ? { policy_file: policyFile } : {}), trusted },
          { signal },
        );
      } catch (error) {
        // A cancelled request stops the engine process; start clean next time.
        if (signal.aborted) await stopEngine();
        throw error;
      }
    },

    async storedConversations(root, all) {
      const { listChatHistories } = await import('../chat/history.js');
      return listChatHistories(appCtx.dirs().state, { ...(all ? {} : { root: canonicalPath(root) }), platform });
    },

    async deleteConversations(entries) {
      const { removeChatHistories } = await import('../chat/history.js');
      return removeChatHistories(appCtx.dirs().state, entries);
    },

    onNotice(listener) {
      listeners.push(listener);
    },

    async close(): Promise<void> {
      if (closed) return;
      closed = true;
      await stopEngine();
      notices.end();
    },
  };
}
