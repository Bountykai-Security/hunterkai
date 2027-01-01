/**
 * The HunterKai chat engine: a conversation with the user's own model about one repository, with
 * the engine's read-only tools, and the `/fix` flow.
 *
 * ## Opening a session
 *
 * ```ts
 * const session = await createChatSession({
 *   root,                 // absolute path of the repository
 *   context,              // the CLI's command context (process view, package, user directories)
 *   engine,               // the engine client, or an async function that starts it
 *   budgetUsd: 10,        // hard cap of the session
 *   mode: 'byok',         // or 'local': the loopback OpenAI-compatible server the user configured
 *   scanId,               // optional: the latest scan of the repository
 *   onEvent: (event) => show(event),
 * });
 * ```
 *
 * Models: the Anthropic Messages API and OpenAI-compatible APIs, streamed, with the keys and
 * prices of the BYOK funnel (`HUNTERKAI_ANTHROPIC_API_KEY`, `HUNTERKAI_OPENAI_API_KEY` or the
 * configuration file; never a generic provider variable). A local model (Ollama, LM Studio...)
 * must listen on a loopback address; it costs $0 and gets no provider key. There is no
 * subscription login of any kind. Every call reserves its worst case before it is sent, never
 * exceeds the cap, and a call that cannot be priced is never sent.
 *
 * Trust comes from the user's own trust records (`hunterkai trust <path>`); `audit: true` forces
 * untrusted mode. The conversation is stored per repository in the user's state directory,
 * outside the tree, capped, and deleted with `clearHistory()`. `listChatHistories` shows what is
 * stored, `removeChatHistories` deletes exactly the files a listing named, and
 * `deleteChatHistory` removes one repository's or every repository's.
 *
 * ## Driving it
 *
 * - `send(text)`: one chat turn; resolves with `{ turnId, outcome, text }` when it ends.
 * - `fix(findingId)`: one fix turn; resolves with the validated proposal (`outcome: 'proposed'`,
 *   with `proposalId`, `diff`, `files`, `summary`) or with why there is none (`reason`,
 *   `problems`). Only in a trusted repository. Before anything is sent, a `fix_consent_request`
 *   event shows exactly what would be sent and where; answer it with
 *   `answerConsent(requestId, { allow, remember })`, or pass `onConsentRequest(request)` in the
 *   options to answer it from a callback. Without an answer the fix waits until `cancel()`.
 * - `applyFix(proposalId)`: the user's explicit yes. Checks the files again, backs them up outside
 *   the tree, writes atomically and re-scans; resolves with `applied`, `backupId` and `rescan`
 *   (`stillPresent`, `newFindings`, `summary`). `rejectFix(proposalId)` discards a proposal.
 * - `undo()`: restores the files of the newest applied fix exactly; refuses when they changed after
 *   it (unless `{ force: true }`).
 * - `cancel()`: stops the running operation; `close()`: ends the session.
 * - Events: `onEvent` in the options, `subscribe(listener)`, or `for await (const e of
 *   session.events())`. See [`ChatEvent`]: `turn_start`, `text_delta`, `assistant_message`,
 *   `tool_call`, `tool_progress` (a scan the model started), `scan_finished` (that scan, or the
 *   re-scan after a fix), `tool_result`, `cost`, `scan_progress` (the re-scan after a fix),
 *   `ai_note`, `fix_consent_request`, `fix_consent`, `fix_proposal`, `fix_refused`, `fix_applied`,
 *   `fix_result`, `undo_result`, `notice`, `error`, `turn_end`. Every string in an event is redacted
 *   and escaped for a terminal.
 *
 * One operation runs at a time; a second one throws a `ChatSessionError` with code `busy`.
 *
 * ## What the model can and cannot do
 *
 * The tools are `scan`, `list_findings`, `explain`, `coverage`, `fix_note`, `get_code` (redacted
 * slices only) and `ai_note`, all answered by the engine except `ai_note`. The model cannot create,
 * change, dismiss or re-tier findings, write files, run commands or start a fix. Anything it
 * claims beyond the engine's findings is an AI note (`ai_note` event, labelled "AI note"), never a
 * finding. Repository text reaches it framed as untrusted data, and tool outputs are capped.
 * HunterKai never runs the repository's code, tests, package scripts or shell commands.
 *
 * @module
 */

export { createChatSession, ChatSession, ChatSessionError, MAX_BUDGET_USD } from './session.js';
export type { ChatContext, ChatSessionInfo, ChatSessionOptions, TranscriptEntry } from './session.js';
export type { ChatTurnResult } from './conversation.js';
export type { FixTurnResult } from './fix/flow.js';
export type {
  AiNoteSource,
  ChatErrorCode,
  ChatEvent,
  ChatTurnOutcome,
  ConsentAnswer,
  ConsentDecision,
  FixConsentRequest,
  FixFileView,
  FixProposalView,
  FixRequestFile,
  FixResultView,
  FixTurnOutcome,
  LineRange,
  NewFindingView,
  RescanView,
  TurnKind,
  TurnOutcome,
  UndoResultView,
} from './events.js';
export type { CallCost, CostSnapshot } from './meter.js';
export type { ChatLimits } from './limits.js';
export { DEFAULT_CHAT_LIMITS } from './limits.js';
export type { ChatModel, ChatModelChoice } from './model/setup.js';
export { resolveChatModel, isLoopbackHost } from './model/setup.js';
export type { ChatModelClient, ChatProviderKind } from './model/types.js';
export type { ChatEngine, ScanRequestOptions } from './tools.js';
export { deleteChatHistory, listChatHistories, removeChatHistories } from './history.js';
export type { RemovedHistories, StoredHistory } from './history.js';
