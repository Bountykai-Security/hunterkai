/**
 * A fix turn: from a finding id to a validated proposal that waits for the user's yes.
 *
 * 1. The repository must be one the user marked trusted, and the session must not be in audit
 *    mode; otherwise nothing happens.
 * 2. The request is prepared locally (`prepare.ts`): the engine's evidence chain and the masked
 *    code of the files on the finding's witness.
 * 3. The user sees exactly what will be sent, to which provider, endpoint and model, and decides.
 *    Consent may be remembered for the repository and that destination, only if the user chooses.
 * 4. One call, under the budget, with no tools.
 * 5. The answer must hold one unified diff, which HunterKai validates (`validate.ts`) before the
 *    user sees it. The model's explanation is shown as an AI note.
 *
 * Nothing is written here: applying a proposal is a separate step after an explicit yes.
 *
 * @module
 */

import { EngineRpcError } from '../../engine/errors.js';
import { FINDING_REF_PATTERN } from '../../engine/schema.js';
import { errorMessage } from '../../errors.js';
import { sanitizeMultiline } from '../../escape.js';
import { displayLine, displayText } from '../display.js';
import type {
  ChatEvent,
  ConsentAnswer,
  ConsentDecision,
  FixConsentRequest,
  FixProposalView,
  FixTurnOutcome,
  LineRange,
} from '../events.js';
import type { FixNoteReader } from '../fix-notes.js';
import type { ChatLimits } from '../limits.js';
import type { ChatMeter } from '../meter.js';
import { callWorstCase, meteredCall, type CallRequest } from '../model-call.js';
import type { ChatModel } from '../model/setup.js';
import { costEvent } from '../conversation.js';
import type { ChatEngine, KnownFindings, ScanState } from '../tools.js';
import type { ConsentStore } from './consent.js';
import { prepareFix, type PreparedFix } from './prepare.js';
import { parseFixAnswer } from './prompt.js';
import type { SourceFile } from './source-file.js';
import { validateFix, type FileChange } from './validate.js';
import type { Finding } from '../../types.js';

/** Problems listed in one refusal, at most. */
const MAX_PROBLEMS = 50;

/** What a fix turn needs from its session. */
export interface FixTurnContext {
  readonly turnId: string;
  readonly signal: AbortSignal;
  readonly emit: (event: ChatEvent) => void;
  readonly root: string;
  readonly platform: NodeJS.Platform;
  readonly trusted: boolean;
  readonly audit: boolean;
  readonly engine: ChatEngine;
  readonly scans: ScanState;
  readonly fixNotes: FixNoteReader;
  readonly model: ChatModel;
  readonly meter: ChatMeter;
  readonly consent: ConsentStore;
  /** Show the request and wait for the user's answer; `undefined` when the turn was cancelled. */
  readonly askConsent: (request: FixConsentRequest) => Promise<ConsentAnswer | undefined>;
  readonly limits: ChatLimits;
  readonly now: () => Date;
  /** A new random id with this prefix. */
  readonly newId: (prefix: string) => string;
  readonly sleep?: (ms: number, signal: AbortSignal) => Promise<void>;
}

/** A proposal kept by the session until the user answers it. */
export interface PendingFix {
  readonly view: FixProposalView;
  readonly finding: Finding;
  readonly changes: readonly FileChange[];
  /** The findings of the scan the fix was based on. */
  readonly baseline: KnownFindings;
}

/** What `fix` resolves with: the proposal, or why there is none. */
export type FixTurnResult =
  | ({ readonly outcome: 'proposed' } & FixProposalView)
  | {
      readonly outcome: Exclude<FixTurnOutcome, 'proposed'>;
      readonly findingId: string;
      readonly reason: string;
      readonly problems: readonly string[];
    };

/** The end of a fix turn, with the proposal to keep when there is one. */
export interface FixTurnEnd {
  readonly result: FixTurnResult;
  readonly pending?: PendingFix;
}

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? '' : 's'}`;
}

/** The consent request for a prepared fix. */
function consentRequest(ctx: FixTurnContext, prepared: PreparedFix, worstCaseMicros: number): FixConsentRequest {
  const client = ctx.model.client;
  return {
    requestId: ctx.newId('consent'),
    findingId: displayLine(prepared.finding.id, 32),
    occurrenceId: displayLine(prepared.finding.occurrence_id, 64),
    scanId: displayLine(prepared.scanId, 128),
    provider: client.provider,
    model: displayLine(client.model, 200),
    endpoint: displayLine(client.endpoint, 512),
    local: ctx.model.local,
    system: prepared.system,
    user: prepared.user,
    files: prepared.views,
    totalLines: prepared.views.reduce((n, v) => n + v.lines, 0),
    maskedSecrets: prepared.maskedSecrets,
    excluded: prepared.excluded,
    bytes: Buffer.byteLength(prepared.system, 'utf8') + Buffer.byteLength(prepared.user, 'utf8'),
    worstCaseMicros,
  };
}

/** Run one fix turn for finding `ref`. Never throws. */
export async function runFixTurn(ctx: FixTurnContext, ref: string): Promise<FixTurnEnd> {
  const shownRef = displayLine(ref, 64);
  const refuse = (outcome: Exclude<FixTurnOutcome, 'proposed'>, reason: string, problems: readonly string[] = []): FixTurnEnd => {
    const safeReason = displayText(reason, 2000);
    const safeProblems = problems.slice(0, MAX_PROBLEMS).map((p) => displayLine(p, 600));
    if (problems.length > MAX_PROBLEMS) safeProblems.push(`and ${problems.length - MAX_PROBLEMS} more`);
    ctx.emit({ type: 'fix_refused', turnId: ctx.turnId, findingId: shownRef, outcome, reason: safeReason, problems: safeProblems });
    return { result: { outcome, findingId: shownRef, reason: safeReason, problems: safeProblems } };
  };

  if (!FINDING_REF_PATTERN.test(ref)) {
    return refuse('not-prepared', 'that is not a finding id: give a display id such as HK-0001 or an occurrence id (hk1-...)');
  }
  if (ctx.audit) {
    return refuse('not-trusted', 'fixes are not available in audit mode: HunterKai does not change a repository it audits');
  }
  if (!ctx.trusted) {
    return refuse(
      'not-trusted',
      'fixes are available only in a repository you marked trusted; this repository is not trusted ' +
        '(mark it with: hunterkai trust <path>)',
    );
  }

  let prepared: PreparedFix;
  try {
    const result = await prepareFix(ref, {
      engine: ctx.engine,
      scans: ctx.scans,
      root: ctx.root,
      platform: ctx.platform,
      fixNotes: ctx.fixNotes,
    });
    if ('refusal' in result) return refuse('not-prepared', result.refusal, result.problems);
    prepared = result;
  } catch (error) {
    if (ctx.signal.aborted) return refuse('cancelled', 'the fix was cancelled');
    if (error instanceof EngineRpcError && (error.kind === 'unknown_finding' || error.kind === 'unknown_scan')) {
      const where = ctx.scans.scanId === undefined ? 'the latest scan of this repository' : `scan ${ctx.scans.scanId}`;
      return refuse('not-prepared', `${where} has no finding ${shownRef}`);
    }
    return refuse('engine-error', `the engine could not explain the finding: ${errorMessage(error)}`);
  }

  const request: CallRequest = {
    system: prepared.system,
    messages: [{ role: 'user', parts: [{ type: 'text', text: prepared.user }] }],
    tools: [],
    maxOutputTokens: ctx.limits.maxFixOutputTokens,
  };
  const worst = callWorstCase(ctx.meter, request);
  if (!ctx.meter.fits(worst)) return refuse('budget', ctx.meter.refusalMessage(worst));

  const consent = consentRequest(ctx, prepared, worst);
  const destination = { provider: ctx.model.client.provider, endpoint: ctx.model.client.endpoint, model: ctx.model.client.model };
  const settled = (decision: ConsentDecision): void => {
    ctx.emit({
      type: 'fix_consent',
      requestId: consent.requestId,
      decision,
      ...(decision === 'remembered' ? { request: consent } : {}),
    });
  };
  if (ctx.consent.isRemembered(ctx.root, destination)) {
    settled('remembered');
  } else {
    const answer = await ctx.askConsent(consent);
    if (answer === undefined) {
      settled('cancelled');
      return refuse('cancelled', 'the fix was cancelled before anything was sent');
    }
    if (!answer.allow) {
      settled('declined');
      return refuse('declined', 'you declined; nothing was sent');
    }
    if (answer.remember === true) {
      try {
        await ctx.consent.remember(ctx.root, destination, ctx.now());
        settled('allowed-and-remembered');
      } catch (error) {
        ctx.emit({ type: 'notice', text: displayLine(`the consent could not be remembered: ${errorMessage(error)}`, 600) });
        settled('allowed');
      }
    } else {
      settled('allowed');
    }
  }

  const call = await meteredCall({
    client: ctx.model.client,
    meter: ctx.meter,
    request,
    signal: ctx.signal,
    timeoutMs: ctx.model.timeoutMs,
    maxRetries: ctx.limits.maxRetries,
    onCost: (cost) => ctx.emit(costEvent(ctx.turnId, ctx.meter, cost)),
    onRetry: (line) => ctx.emit({ type: 'notice', text: displayLine(line, 600) }),
    onNotice: (line) => ctx.emit({ type: 'notice', text: displayLine(line, 600) }),
    ...(ctx.sleep ? { sleep: ctx.sleep } : {}),
  });
  if (call.kind === 'budget') return refuse('budget', call.message);
  if (call.kind === 'failed') {
    if (call.cancelled) return refuse('cancelled', 'the fix was cancelled');
    return refuse('provider-error', `the model call failed: ${call.error.message}`);
  }
  if (call.response.stop === 'refusal') return refuse('refused', 'the model refused to propose a fix');
  const text = call.response.parts
    .filter((p) => p.type === 'text')
    .map((p) => p.text)
    .join('');
  const answer = parseFixAnswer(text);
  if (answer.kind === 'no-fix') return refuse('no-fix', `the model proposed no fix: ${answer.reason}`);
  if (answer.kind === 'invalid') {
    const cut = call.response.stop === 'max_tokens' ? ' (the answer was cut at the output cap)' : '';
    return refuse('invalid', `${answer.reason}${cut}; nothing was changed`);
  }

  const scope = {
    files: new Map<string, SourceFile>(prepared.files.map((f) => [f.file.rel, f.file])),
    ranges: new Map<string, readonly LineRange[]>(prepared.files.map((f) => [f.file.rel, f.ranges])),
  };
  const validated = validateFix(answer.diff, scope);
  if (!validated.ok) return refuse('invalid', 'the proposed change failed validation; nothing was changed', validated.problems);

  if (answer.explanation !== '') {
    const text = displayText(answer.explanation, 4000);
    ctx.emit({ type: 'ai_note', turnId: ctx.turnId, source: 'fix-explanation', label: 'AI note', title: 'The model explains its proposed fix', text });
  }
  const files = validated.changes.map((c) => ({ path: displayLine(c.file.rel, 512), added: c.added, removed: c.removed }));
  const added = files.reduce((n, f) => n + f.added, 0);
  const removed = files.reduce((n, f) => n + f.removed, 0);
  const view: FixProposalView = {
    proposalId: ctx.newId('proposal'),
    findingId: displayLine(prepared.finding.id, 32),
    occurrenceId: displayLine(prepared.finding.occurrence_id, 64),
    scanId: displayLine(prepared.scanId, 128),
    // Not redacted: the user must review exactly what will be written. The validator built it from
    // escaped lines, with secrets of the original lines masked.
    diff: sanitizeMultiline(validated.diff),
    files,
    summary:
      `A change to ${plural(files.length, 'file')} (${added} added, ${removed} removed ${removed === 1 ? 'line' : 'lines'}) ` +
      `proposed for ${displayLine(prepared.finding.id, 32)} (${prepared.finding.class}); validated by HunterKai, not applied yet`,
  };
  ctx.emit({ type: 'fix_proposal', proposal: view });
  return {
    result: { outcome: 'proposed', ...view },
    pending: { view, finding: prepared.finding, changes: validated.changes, baseline: prepared.baseline },
  };
}
