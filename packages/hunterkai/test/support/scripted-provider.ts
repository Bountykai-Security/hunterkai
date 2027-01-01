/**
 * A scripted Anthropic Messages endpoint for end-to-end CLI tests: a `fetch` that answers each
 * request by its role (hunter, follow-up turn, skeptic) and candidate, as a model would, and
 * records every request. No request leaves the process.
 */

import type { FetchFn } from '../../src/byok/provider.js';
import { SKEPTIC_SYSTEM_PROMPT } from '../../src/byok/prompt.js';
import { completeAtoms, header } from './fake-provider.js';

/** What the scripted model answers for one turn. */
export type ScriptedAnswer =
  | 'complete'
  | 'partial'
  | 'decline'
  | 'no-objection'
  /** A guard objection at the sink node. */
  | 'object'
  /** A guard objection at the first guard node of the slice (the sink when it lists none). */
  | 'object-guard'
  | 'object-off-chop'
  /** An objection at the sink, citing a scan id the engine refuses outright. */
  | 'object-bad-scan-id'
  /**
   * Prose holding [`UNUSABLE_ANSWER_TEXT`], a key-shaped secret and two JSON objects: an answer
   * the reader does not use.
   */
  | 'unusable';

/** Text of the `unusable` answer that must never reach the terminal, a report or the engine. */
export const UNUSABLE_ANSWER_TEXT = 'unusable-scripted-answer-4b1d';
/** A key-shaped secret inside the `unusable` answer: masked wherever the answer is kept. */
export const UNUSABLE_ANSWER_SECRET = 'sk-ant-api03-UNUSABLE-ANSWER-SECRET-0000000000';

/** One request the endpoint received. */
export interface ScriptedCall {
  url: string;
  headers: Record<string, string>;
  body: string;
  turn: 'hunter' | 'follow-up' | 'skeptic';
  candidate: string;
}

/** A turn of the conversation and the candidate it is about. */
export type Script = (turn: ScriptedCall['turn'], candidate: string) => ScriptedAnswer;

/** The answer text of one scripted turn. */
function answer(kind: ScriptedAnswer, firstUser: string): string {
  const h = header(firstUser);
  switch (kind) {
    case 'complete':
      return JSON.stringify({ atoms: completeAtoms(firstUser) });
    case 'partial': {
      const [flows, , , noSanitizer] = completeAtoms(firstUser);
      return JSON.stringify({ atoms: [flows, noSanitizer] });
    }
    case 'decline':
      return JSON.stringify({ atoms: [{ atom: 'decline', reason: 'not-a-vulnerability' }] });
    case 'no-objection':
      return JSON.stringify({ atoms: [{ atom: 'judgement_note', code: 'no-objection' }] });
    case 'object':
      return JSON.stringify({ atoms: [{ atom: 'neutralizer_at', node: { scan_id: h.scanId, node: h.sink }, mechanism: 'guard' }] });
    case 'object-guard':
      return JSON.stringify({
        atoms: [{ atom: 'neutralizer_at', node: { scan_id: h.scanId, node: h.guard >= 0 ? h.guard : h.sink }, mechanism: 'guard' }],
      });
    case 'object-off-chop':
      return JSON.stringify({ atoms: [{ atom: 'neutralizer_at', node: { scan_id: h.scanId, node: 4000 }, mechanism: 'guard' }] });
    case 'object-bad-scan-id':
      return JSON.stringify({ atoms: [{ atom: 'neutralizer_at', node: { scan_id: 'x-', node: h.sink }, mechanism: 'guard' }] });
    case 'unusable': {
      const atoms = JSON.stringify({ atoms: completeAtoms(firstUser) });
      return `${UNUSABLE_ANSWER_TEXT} key ${UNUSABLE_ANSWER_SECRET}. Draft: ${atoms}\nAnswer: ${atoms}`;
    }
  }
}

/** The default script: complete hunter answers, no objection. */
export const AGREEING: Script = (turn) => (turn === 'skeptic' ? 'no-objection' : 'complete');

/** A `fetch` for the Anthropic Messages API that follows `script`, and the calls it received. */
export function scriptedAnthropic(script: Script = AGREEING): { fetch: FetchFn; calls: ScriptedCall[] } {
  const calls: ScriptedCall[] = [];
  const fetch: FetchFn = async (input, init) => {
    const body = String(init?.body ?? '');
    const request = JSON.parse(body) as { system: string; messages: Array<{ role: string; content: string }> };
    const firstUser = request.messages[0]?.content ?? '';
    const turn: ScriptedCall['turn'] =
      request.system === SKEPTIC_SYSTEM_PROMPT ? 'skeptic' : request.messages.length > 1 ? 'follow-up' : 'hunter';
    const candidate = /^candidate: (.+)$/m.exec(firstUser)?.[1] ?? '';
    calls.push({ url: String(input), headers: init?.headers as Record<string, string>, body, turn, candidate });
    return new Response(
      JSON.stringify({
        content: [{ type: 'text', text: answer(script(turn, candidate), firstUser) }],
        stop_reason: 'end_turn',
        usage: { input_tokens: 500, output_tokens: 50 },
      }),
      { status: 200 },
    );
  };
  return { fetch, calls };
}
