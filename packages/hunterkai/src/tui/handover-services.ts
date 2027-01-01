/**
 * Handing findings to a coding agent from the app: what `handover/` does, with the app's one engine.
 *
 * The safety rules are those of `hunterkai handover`, and `handover/` keeps them: the file goes only
 * where nothing of the project stands, an agent's program is found through the person's `PATH` and
 * never in the scanned folder, and it is started only in code the person trusts, from their own
 * terminal. The person's answers are asked for by the app before [`ReadyHandover.write`],
 * [`HandoverServices.trustFolder`] and [`ReadyAgent.start`].
 *
 * @module
 */

import { homedir } from 'node:os';

import { findFixNotesDir, fixNoteReader } from '../chat/fix-notes.js';
import { prepareScanTarget, type CommandContext } from '../commands/context.js';
import { refuseUnderAgentHost } from '../commands/dismiss.js';
import { MCP_HOSTS, type McpHost } from '../commands/option-choices.js';
import type { EngineClient } from '../engine/client.js';
import { HunterkaiError, UsageError, errorMessage } from '../errors.js';
import {
  agentLabel,
  agentRefusal,
  agentSession,
  byHandLine,
  checkHandover,
  findAgent,
  fixesTarget,
  handoverCounts,
  isLastFile,
  lastScan,
  prepareHandover,
  startAgent,
  writeHandover,
  type CheckedHandover,
  type FixesTarget,
  type HandoverFolder,
  type HandoverMemory,
  type LeftOutFinding,
  type PreparedHandover,
} from '../handover/index.js';
import { compareFindings, missingFiles, readComparedScan } from '../handover/comparison.js';
import { UNREADABLE, scanOutdated, scanStart, type HandoverEngine } from '../handover/last-scan.js';
import { show } from '../io.js';
import { TrustStore } from '../trust.js';
import type { ProgressParams, ScanResult } from '../types.js';
import { canHandOver } from './finding-words.js';
import type { ScanOutcome } from './services.js';

/** An agent that can be started. */
export interface AgentChoice {
  readonly host: McpHost;
  /** Its name for people. */
  readonly label: string;
  /** Its program, outside the scanned folder. */
  readonly program: string;
  /** How the person starts it themselves. */
  readonly byHand: string;
}

/**
 * What stands where the findings go: nothing, the file HunterKai wrote last, or one that only begins like
 * a file of HunterKai. That one may have come with the project, with orders of its own for an agent.
 */
export type StandingFile = 'nothing' | 'last-file' | 'unknown';

/** What can be done with the findings of a folder. */
export interface HandoverChoices {
  /** The agents that are installed. */
  readonly agents: readonly AgentChoice[];
  /** Names of the agents HunterKai looked for and did not find. */
  readonly notFound: readonly string[];
  /** Why no agent can be started from this app, whatever the folder. */
  readonly refusal?: string;
  /** The person has not said yet that they trust the code, which an agent needs. */
  readonly needsTrust: boolean;
  /** The file the findings go into. */
  readonly file: string;
  readonly standing: StandingFile;
}

/** What a scan inside a hand-over tells the app. */
export interface ScanWatch {
  /** Called before a new scan begins, with the reason. */
  readonly onScan: (why: string) => void;
  readonly onProgress: (progress: ProgressParams) => void;
  readonly signal: AbortSignal;
}

/** A hand-over that waits for the person's yes. No file was changed. */
export interface ReadyHandover {
  /** Findings in it, those that HunterKai is less sure of included; 0 when there is nothing to hand over. */
  readonly count: number;
  /** Those of them that stand in the part "Less sure". */
  readonly lessSure: number;
  /** What it holds, in words: how many findings of each severity, and how many that HunterKai is less sure of. */
  readonly holds: string;
  /** Findings of a report that are not in it. */
  readonly left: number;
  /** Of the findings that were named, those that are gone or closed by now, each with the id it was named by. */
  readonly leftOut: readonly LeftOutFinding[];
  /** False when its scan has more findings than HunterKai reads of one: then `left` is a lower bound. */
  readonly complete: boolean;
  /** A part of its scan failed, so findings can be missing. */
  readonly incomplete: boolean;
  /** The scan, when a new one was made because something had changed. */
  readonly scan?: ScanOutcome;
  readonly file: string;
  readonly standing: StandingFile;
  /** Write the file, after the person said yes. */
  readonly write: () => Promise<void>;
  /** Scan again and compare with this hand-over, whichever was written since: an agent can write one of its own. */
  readonly compare: (watch: ScanWatch) => Promise<ComparedHandover>;
}

/** An agent that waits for the person's yes. */
export interface ReadyAgent {
  readonly label: string;
  /** What the person should know about this session. */
  readonly notices: readonly string[];
  /** Start it, give it the terminal, and wait for its end. The engine is stopped first. */
  readonly start: () => Promise<{ code: number | null }>;
}

/** What became of the last hand-over, and the scan that says so. */
export interface ComparedHandover extends CheckedHandover {
  readonly scan: ScanOutcome;
}

/** Going on with the findings of a scan: handing them over, seeing them again another day, and what became of them. */
export interface HandoverServices {
  /** The last completed scan of the canonical folder `root`, whoever made it; `undefined` when there is none. */
  earlierScan(root: string): Promise<ScanOutcome | undefined>;
  /**
   * What became of the open findings of the scan `earlier` of `root` in the scan `later`, and which
   * ones are new: the ones HunterKai is less sure of too, as in the list. Nothing is scanned.
   */
  compareScans(root: string, earlier: string, later: string): Promise<CheckedHandover>;
  /** What can be done with the findings of the canonical folder `root`. */
  handoverChoices(root: string): Promise<HandoverChoices>;
  /** Record that the person trusts the code in `root`. */
  trustFolder(root: string): Promise<void>;
  /**
   * Make a hand-over of the last scan, or of a new one when something changed. `ids`: only these findings, as
   * far as they are still open. `heldApart`: no person named each of them, so those of rules held for review
   * stand in the part "Less sure".
   */
  prepareHandover(root: string, ids: readonly string[] | undefined, watch: ScanWatch, heldApart?: boolean): Promise<ReadyHandover>;
  /** An agent to start in `root` with the file that was written there. */
  readyAgent(root: string, host: McpHost): Promise<ReadyAgent>;
  /** Scan again and compare with the last hand-over. */
  compareHandover(root: string, watch: ScanWatch): Promise<ComparedHandover>;
}

/** What the services need of the app. */
export interface HandoverHost {
  /** The context of the `hunterkai` invocation, with its real terminal. */
  readonly ctx: CommandContext;
  /** The context whose output goes to the transcript. */
  readonly appCtx: CommandContext;
  /** The app's engine. */
  readonly engine: () => Promise<EngineClient>;
  readonly stopEngine: () => Promise<void>;
  /** Run `work` with the engine while its progress goes to `watch`; a cancelled request stops the engine. */
  readonly watched: <T>(watch: Pick<ScanWatch, 'onProgress' | 'signal'>, work: (client: EngineClient) => Promise<T>) => Promise<T>;
}

/** A refusal in the words of the app: options of the command line mean nothing here. */
function forTheApp(error: unknown): HunterkaiError {
  return new HunterkaiError(errorMessage(error).replace('; choose another place with --output', '. It may have come with the project: do not give it to an agent. Move it away, or write to another place in a terminal, with `hunterkai handover --output <file>`.'));
}

/** The hand-over services over the app's engine. */
export function handoverServices({ ctx, appCtx, engine, stopEngine, watched }: HandoverHost): HandoverServices {
  const { platform } = ctx.io;
  const memory = (): HandoverMemory => ({ stateDir: ctx.dirs().state, platform });

  /** The folder as every scan of the app treats it. */
  const folderOf = async (root: string): Promise<HandoverFolder> => {
    const { root: canonical, trusted, trustedSince, policyFile } = await prepareScanTarget(appCtx, root, false);
    return { root: canonical, trusted, ...(trustedSince === undefined ? {} : { trustedSince }), ...(policyFile === undefined ? {} : { policyFile }) };
  };

  /** Where the findings of a folder go, and what stands there. */
  const placeFor = async (root: string): Promise<{ target: FixesTarget; standing: StandingFile }> => {
    const target = await fixesTarget(root, platform).catch((error: unknown) => {
      throw forTheApp(error);
    });
    return { target, standing: !target.replaces ? 'nothing' : (await isLastFile(memory(), root, target)) ? 'last-file' : 'unknown' };
  };

  /** The engine as `handover/` asks it, which also passes on what a scan returned. */
  const observed = (client: EngineClient, signal: AbortSignal, onResult: (result: ScanResult) => void): HandoverEngine => ({
    findings: (params) => client.findings(params),
    explain: (params) => client.explain(params),
    coverage: (params) => client.coverage(params),
    readBaseline: (params) => client.readBaseline(params),
    scan: async (params) => {
      const result = await client.scan(params, { signal });
      onResult(result);
      return result;
    },
  });
  const outcomeOf = (folder: HandoverFolder, result: ScanResult): ScanOutcome => ({
    scanId: result.scan_id,
    root: folder.root,
    audit: false,
    trusted: folder.trusted,
    summary: result.summary,
  });
  const findProgram = (host: McpHost, root: string): ReturnType<typeof findAgent> => findAgent(host, { env: ctx.io.env, platform, root, cwd: ctx.io.cwd, home: ctx.deps.home ?? homedir() });

  /** Scan again and compare with the hand-over `written`, or else with the last one of the folder. */
  const compare = async (folder: HandoverFolder, watch: ScanWatch, written?: PreparedHandover): Promise<ComparedHandover> => {
    let result: ScanResult | undefined;
    const checked = await watched(watch, (client) =>
      checkHandover(
        { engine: observed(client, watch.signal, (made) => (result = made)), version: ctx.pkg.version },
        memory(),
        folder,
        () => watch.onScan('HunterKai compares the code with what it handed over'),
        written,
      ),
    );
    if (result === undefined) throw new HunterkaiError('the comparison made no scan');
    return { ...checked, scan: outcomeOf(folder, result) };
  };

  return {
    async earlierScan(root) {
      const folder = await folderOf(root);
      const client = await engine();
      const last = await lastScan(client, folder.root);
      if (last === undefined) return undefined;
      const startedAt = scanStart(last.scanId);
      const outdated = await scanOutdated(client, folder, last, ctx.pkg.version);
      if (outdated === UNREADABLE) return undefined;
      return {
        scanId: last.scanId,
        root: folder.root,
        audit: false,
        trusted: last.trusted,
        earlier: { ...(startedAt === undefined ? {} : { startedAt: new Date(startedAt) }), ...(outdated === undefined ? {} : { outdated }) },
      };
    },

    async compareScans(root, earlier, later) {
      const client = await engine();
      const before = (await readComparedScan(client, earlier)).scan;
      const now = await readComparedScan(client, later);
      const asked = before.findings.filter(canHandOver);
      const comparison = compareFindings({
        earlier: before,
        later: now.scan,
        ledger: now.ledger,
        asked: asked.map((finding) => finding.occurrence_id),
        goneFiles: await missingFiles(root, asked.flatMap((finding) => finding.files)),
        namesNew: canHandOver,
      });
      const { version } = before;
      return { comparison, listed: asked.length, ...(version === undefined || version === (now.scan.version ?? ctx.pkg.version) ? {} : { otherVersion: version }) };
    },

    async handoverChoices(root) {
      const folder = await folderOf(root);
      const { target, standing } = await placeFor(folder.root);
      const last = await lastScan(await engine(), folder.root);
      // What stands in the way of any agent here, apart from trust, which the person can give now.
      const refusal = agentRefusal(ctx.io, { ...folder, trusted: true }, undefined);
      const agents: AgentChoice[] = [];
      const notFound: string[] = [];
      for (const host of MCP_HOSTS) {
        const program = findProgram(host, folder.root);
        if (program === undefined) notFound.push(agentLabel(host));
        else agents.push({ host, label: agentLabel(host), program: program.file, byHand: byHandLine(host, folder.root, platform) });
      }
      return {
        agents: refusal === undefined ? agents : [],
        notFound,
        ...(refusal === undefined ? {} : { refusal }),
        // Also after /audit, which treats the code as somebody else's: the person decides that again.
        needsTrust: agentRefusal(ctx.io, folder, last) !== refusal,
        file: target.file,
        standing,
      };
    },

    async trustFolder(root) {
      refuseUnderAgentHost(ctx.io.env, 'marking a folder as trusted');
      const store = await TrustStore.load(ctx.dirs().config, platform);
      if (!store.isTrusted(root)) await store.add(root, ctx.io.now());
    },

    async prepareHandover(root, ids, watch, heldApart = false) {
      const folder = await folderOf(root);
      const { target, standing } = await placeFor(folder.root);
      const notes = fixNoteReader(await findFixNotesDir(ctx.pkg.root));
      let result: ScanResult | undefined;
      const prepared = await watched(watch, (client) =>
        prepareHandover(
          { engine: observed(client, watch.signal, (made) => (result = made)), notes, version: ctx.pkg.version },
          folder,
          ids === undefined ? {} : { ids, skipUnavailable: true, heldApart },
          watch.onScan,
        ),
      );
      const { handover, compared, leftOut = [] } = prepared;
      return {
        count: handover === undefined ? 0 : handover.findings.length + handover.lessSure.length,
        lessSure: handover?.lessSure.length ?? 0,
        holds: handover === undefined ? '' : handoverCounts(handover),
        left: handover?.left ?? 0,
        leftOut,
        complete: compared.complete,
        incomplete: compared.failed.length > 0,
        ...(result === undefined ? {} : { scan: outcomeOf(folder, result) }),
        file: target.file,
        standing,
        write: () => writeHandover({ version: ctx.pkg.version }, memory(), prepared, target),
        compare: async (next) => compare(await folderOf(folder.root), next, prepared),
      };
    },

    async readyAgent(root, host) {
      const folder = await folderOf(root);
      const refusal = agentRefusal(ctx.io, folder, await lastScan(await engine(), folder.root));
      if (refusal !== undefined) throw new UsageError(refusal);
      const label = agentLabel(host);
      const program = findProgram(host, folder.root);
      if (program === undefined) throw new HunterkaiError(`there is no such program on your PATH outside this folder any more`);
      const session = await agentSession(host, { dirs: ctx.dirs(), home: ctx.deps.home ?? homedir() });
      return {
        label,
        notices: [...(session.notice === undefined ? [] : [session.notice]), ...program.leftOut.map((dir) => `${show(dir)} lies in this folder, so ${label} does not get it as part of its PATH`)],
        start: async () => {
          // The agent starts HunterKai as a tool of its own, on the same scans.
          await stopEngine();
          const end = await startAgent(program, session, folder.root, ctx.deps.runInTerminal);
          return { code: end.code };
        },
      };
    },

    async compareHandover(root, watch) {
      return compare(await folderOf(root), watch);
    },
  };
}
