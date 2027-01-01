/**
 * A fault-injecting provider and an in-memory engine for funnel tests.
 *
 * The provider answers from the header the funnel writes above each slice, as a model that
 * follows the prompt would. The engine applies the outcome rules of `submit_claims`
 * (`docs/rpc.md`, section 3.7) to the atoms it receives, so funnel tests see the tiers the real
 * engine would record.
 */

import { failureFromThrown, ProviderError, type Provider, type ProviderOutcome, type ProviderRequest, type ProviderUsage } from '../../src/byok/provider.js';
import type { FunnelEngine } from '../../src/byok/funnel.js';
import { SKEPTIC_SYSTEM_PROMPT } from '../../src/byok/prompt.js';
import { EngineRpcError } from '../../src/engine/errors.js';
import type {
  AtomCheck,
  BlockingCause,
  ObjectionVerdict,
  SliceResult,
  SubmitClaimsParams,
  SubmitClaimsResult,
  Tier,
  VulnClass,
} from '../../src/types.js';
import { scanIdProblem } from './engine-scan-id.js';

/** What one call does. */
export type Fault =
  /** Hunter: the four load-bearing atoms; skeptic: no objection. */
  | 'ok'
  /** Hunter: flows and no_class_sanitizer only (source_controlled and reaches_position left out). */
  | 'partial'
  | 'decline'
  /** Skeptic: a sink-not-dangerous objection at the sink node of the slice (always a dispute). */
  | 'object'
  /** Skeptic: a guard objection at the slice's guard node (the sink when it lists none). */
  | 'object-guard'
  /** Skeptic: an objection at a node no slice has. */
  | 'object-off-chop'
  /** Skeptic: an objection at the sink node, citing a scan id the engine refuses (`x-`). */
  | 'object-bad-scan-id'
  | '429'
  | '500'
  | '529'
  /** The provider cannot be reached. */
  | 'network'
  | 'refusal'
  /** An answer cut at the output limit (Anthropic's stop reason `max_tokens`). */
  | 'invalid-json'
  /** An answer cut at the output limit (an OpenAI-compatible finish reason `length`). */
  | 'cut-at-length'
  /** Prose holding [`UNUSABLE_TEXT`] and two JSON objects: a draft and the answer. */
  | 'two-objects'
  | 'cut-stream'
  | 'timeout'
  | 'hang-until-cancel';

/** Every fault, for random plans. */
export const FAULTS: readonly Fault[] = [
  'ok',
  'partial',
  'decline',
  'object',
  'object-guard',
  'object-off-chop',
  'object-bad-scan-id',
  '429',
  '500',
  '529',
  'network',
  'refusal',
  'invalid-json',
  'cut-at-length',
  'two-objects',
  'cut-stream',
  'timeout',
];

/** Text of the `two-objects` answer that must never reach an event, the terminal or the engine. */
export const UNUSABLE_TEXT = 'unusable-answer-marker-7f3e';

/** How long a hung call holds the event loop open: far above any test timeout, but bounded. */
const HUNG_CALL_HOLD_MS = 10_000;

/**
 * Wait until the signal aborts, then reject with what the abort means. A real hung call holds an
 * open connection, which keeps the event loop alive; the held timer stands in for it, since a
 * timeout signal's own timer does not keep the loop alive and the test runner would otherwise
 * see an empty loop and cancel the test before the timeout fires.
 */
export function hangUntilAborted<T>(signal: AbortSignal | undefined, onAbort: () => unknown): Promise<T> {
  return new Promise<T>((_resolve, reject) => {
    const hold = setTimeout(() => undefined, HUNG_CALL_HOLD_MS);
    const fail = (): void => {
      clearTimeout(hold);
      reject(onAbort());
    };
    if (signal?.aborted) fail();
    else signal?.addEventListener('abort', fail, { once: true });
  });
}

/** A small deterministic PRNG (mulberry32). */
export function prng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** The header lines the funnel wrote above the slice (in the first user turn). */
export function header(user: string): {
  scanId: string;
  witness: string;
  cls: string;
  source: number;
  sink: number;
  sourceAtom: string;
  position: string;
  /** The first guard node the header lists, or -1. */
  guard: number;
} {
  const field = (name: string): string => new RegExp(`^${name}: (.+)$`, 'm').exec(user)?.[1] ?? '';
  return {
    scanId: field('scan id'),
    witness: field('witness id'),
    cls: field('class'),
    source: Number(field('source node') || -1),
    sink: Number(field('sink node') || -1),
    sourceAtom: field('source spec atoms').split(', ')[0] ?? '',
    position: field('position of the tainted data at the sink'),
    guard: Number(/^ {2}(\d+) guard /m.exec(user)?.[1] ?? -1),
  };
}

/** Which role and turn a request is. */
export function turnOf(request: ProviderRequest): 'hunter' | 'follow-up' | 'skeptic' {
  if (request.system === SKEPTIC_SYSTEM_PROMPT) return 'skeptic';
  return (request.previous?.length ?? 0) > 0 ? 'follow-up' : 'hunter';
}

/**
 * How many calls a run may send to a provider that is always too busy: all up to the fourth, and so
 * the last, about a third candidate. `candidates` names the candidate of every call, in the order they
 * were sent. With several calls in flight, other candidates get calls before that one. How many depends
 * on when their slices arrive, and so on the speed of the machine; that no call follows it does not.
 */
export function callsUntilThreeGaveUp(candidates: readonly string[]): number {
  const calls = new Map<string, number>();
  let gaveUp = 0;
  const last = candidates.findIndex((candidate) => {
    calls.set(candidate, (calls.get(candidate) ?? 0) + 1);
    if (calls.get(candidate) === 4) gaveUp += 1;
    return gaveUp === 3;
  });
  return last + 1;
}

/** The four load-bearing atoms a hunter that agrees with the evidence answers. */
export function completeAtoms(user: string): unknown[] {
  const h = header(user);
  const source = { scan_id: h.scanId, node: h.source };
  const sink = { scan_id: h.scanId, node: h.sink };
  return [
    { atom: 'flows', source, sink, class: h.cls, witness: h.witness },
    { atom: 'source_controlled', source, spec_atom: h.sourceAtom },
    { atom: 'reaches_position', sink, position: h.position },
    { atom: 'no_class_sanitizer', witness: h.witness, class: h.cls },
  ];
}

/** A provider whose every call follows a plan. */
export class FakeProvider implements Provider {
  readonly id = 'anthropic' as const;
  readonly model = 'claude-opus-5-5';
  readonly calls: ProviderRequest[] = [];

  constructor(private readonly plan: (call: number, request: ProviderRequest) => Fault) {}

  /** Usage well under any worst case: a quarter of the prompt bytes in, 300 tokens out. */
  usage(request: ProviderRequest): ProviderUsage {
    const turns = (request.previous ?? []).reduce((n, t) => n + Buffer.byteLength(t.content), 0);
    const input = Math.ceil((Buffer.byteLength(request.system) + Buffer.byteLength(request.user) + turns) / 4);
    return { inputTokens: input, outputTokens: Math.min(300, request.maxOutputTokens), cacheReadTokens: 0, cacheWriteTokens: 0 };
  }

  /** Requests of one role or turn. */
  callsOf(turn: 'hunter' | 'follow-up' | 'skeptic'): ProviderRequest[] {
    return this.calls.filter((r) => turnOf(r) === turn);
  }

  async complete(request: ProviderRequest): Promise<ProviderOutcome> {
    const call = this.calls.length;
    this.calls.push(request);
    const fault = this.plan(call, request);
    const usage = this.usage(request);
    const first = request.previous?.[0]?.content ?? request.user;
    const h = header(first);
    const text = (body: unknown): ProviderOutcome => ({ kind: 'text', text: JSON.stringify(body), usage, stopReason: 'end_turn' });
    const skeptic = turnOf(request) === 'skeptic';
    switch (fault) {
      case 'ok':
        return skeptic ? text({ atoms: [{ atom: 'judgement_note', code: 'no-objection' }] }) : text({ atoms: completeAtoms(first) });
      case 'partial': {
        const [flows, , , noSanitizer] = completeAtoms(first);
        return text({ atoms: [flows, noSanitizer] });
      }
      case 'object':
        return text({ atoms: [{ atom: 'neutralizer_at', node: { scan_id: h.scanId, node: h.sink }, mechanism: 'sink-not-dangerous' }] });
      case 'object-guard': {
        const node = h.guard >= 0 ? h.guard : h.sink;
        return text({ atoms: [{ atom: 'neutralizer_at', node: { scan_id: h.scanId, node }, mechanism: 'guard' }] });
      }
      case 'object-off-chop':
        return text({ atoms: [{ atom: 'neutralizer_at', node: { scan_id: h.scanId, node: 999 }, mechanism: 'guard' }] });
      case 'object-bad-scan-id':
        return text({ atoms: [{ atom: 'neutralizer_at', node: { scan_id: 'x-', node: h.sink }, mechanism: 'guard' }] });
      case 'decline':
        return { kind: 'text', text: '```json\n{"atoms":[{"atom":"decline","reason":"insufficient-context"}]}\n```', usage, stopReason: 'end_turn' };
      case '429':
        throw new ProviderError('rate_limited', 'HTTP 429', { status: 429, retryAfterMs: 1 });
      case '500':
        throw new ProviderError('server_error', 'HTTP 500', { status: 500 });
      case '529':
        throw new ProviderError('overloaded', 'HTTP 529', { status: 529 });
      case 'network':
        throw new ProviderError('network', 'the provider cannot be reached');
      case 'refusal':
        return { kind: 'refused', usage };
      case 'invalid-json':
        return { kind: 'text', text: '{"atoms": [ {"atom": "flows", ', usage, stopReason: 'max_tokens' };
      case 'cut-at-length':
        return { kind: 'text', text: '{"atoms": [ {"atom": "decline", ', usage, stopReason: 'length' };
      case 'two-objects': {
        const answer = JSON.stringify({ atoms: completeAtoms(first) });
        return { kind: 'text', text: `A draft (${UNUSABLE_TEXT}): ${answer}\nThe answer: ${answer}`, usage, stopReason: 'end_turn' };
      }
      case 'cut-stream':
        throw new ProviderError('cut_stream', 'the response was cut off');
      case 'timeout':
      case 'hang-until-cancel':
        return hangUntilAborted<ProviderOutcome>(request.signal, () =>
          failureFromThrown(new Error('aborted'), request.signal, 'request'),
        );
    }
  }
}

const LOAD_BEARING = ['flows', 'source_controlled', 'reaches_position', 'no_class_sanitizer'];
const JUDGEMENT_ONLY = new Set(['decline', 'judgement_note', 'path_feasible']);

/** The engine's reason for a check on the chop that holds a complete claim back. */
export const GUARDED_CHOP_REASON = 'the chop holds checks the engine cannot rule out as guards (first at app/views.py:7)';

/** The node of the guard a guarded slice lists. */
const GUARD_NODE = 12;

/**
 * An in-memory engine: slices for any id, a record of submissions, and the outcome rules of
 * `submit_claims` over each finding's submissions. Atoms whose kind is in `failKinds` do not
 * verify, and `unguarded` verifies only on a chop without checks. A skeptic's objection at a node
 * of the slice is certified only when `certifies` says the engine's facts support it, and is a
 * dispute otherwise; one anywhere else is refused. Like the real engine, it refuses a node
 * reference whose scan id is not a valid scan id with `invalid_params` and records nothing of
 * that submission.
 */
export class FakeEngine implements FunnelEngine {
  readonly submissions: SubmitClaimsParams[] = [];
  failSubmitAfter = Infinity;
  /** Atom kinds the engine refuses. */
  failKinds = new Set<string>();
  /** Candidates whose submissions with atoms the engine refuses as invalid params. */
  refuseAtomsOf = new Set<string>();
  /** Candidates whose every submission the engine refuses as invalid params. */
  refuseAllOf = new Set<string>();
  /** Candidates whose chop holds a check: their slice lists a guard node. */
  guarded = new Set<string>();
  /** Whether the engine's recorded facts certify an objection (none do by default, as in the engine). */
  certifies: (id: string, node: number, mechanism: string) => boolean = () => false;
  private readonly judged = new Map<string, { hunter?: [Tier, BlockingCause | undefined]; objection: boolean }>();

  constructor(private readonly scanId = 's-test-1', private readonly cls: VulnClass = 'sql-injection') {}

  async slice(params: { scan_id: string; id: string }): Promise<SliceResult> {
    return {
      scan_id: params.scan_id,
      id: params.id,
      occurrence_id: 'hk1-000000000000000000000000',
      class: this.cls,
      tier: 'candidate',
      redaction: 'redact-v1',
      witness: `w-${params.id}`,
      text: `def handler(<param:1>):\n    <call:sink>(<param:1>)  # ${params.id}`,
      truncated: false,
      nodes: [
        { node: 10, role: 'source', label: 'source `test.source` (API source)' },
        { node: 11, role: 'sink', label: 'sink `test.sink`, data lands in the query text' },
        ...(this.guarded.has(params.id) ? [{ node: GUARD_NODE, role: 'guard' as const, label: 'guard: comparison' }] : []),
      ],
      unresolved_calls: [],
      incomplete_regions: 0,
      source_atoms: ['test.source'],
      position: 'query-text',
    };
  }

  /** Submissions of one role. */
  of(role: 'hunter' | 'skeptic'): SubmitClaimsParams[] {
    return this.submissions.filter((s) => s.judge.role === role);
  }

  async submitClaims(params: SubmitClaimsParams): Promise<SubmitClaimsResult> {
    if (this.submissions.length >= this.failSubmitAfter) throw new Error('engine went away');
    const invalid =
      ('atoms' in params ? scanIdProblem(params.atoms) : undefined) ??
      (this.refuseAllOf.has(params.id) || ('atoms' in params && this.refuseAtomsOf.has(params.id))
        ? 'atoms[0]: not a valid claim atom'
        : undefined);
    if (invalid) throw new EngineRpcError('submit_claims', -32602, invalid, 'invalid_params');
    this.submissions.push(params);
    const state = this.judged.get(params.id) ?? { objection: false };
    const atoms = 'atoms' in params ? params.atoms : [];
    const guarded = this.guarded.has(params.id);
    const sliceNodes = guarded ? [10, 11, GUARD_NODE] : [10, 11];
    let objection: ObjectionVerdict | undefined;
    const checks: AtomCheck[] = [];
    for (const [index, a] of atoms.entries()) {
      if (a.atom === 'neutralizer_at') {
        const onSlice = a.node.scan_id === params.scan_id && sliceNodes.includes(a.node.node);
        if (objection) {
          checks.push({ index, verified: false, reason: 'only the first objection at a node of the slice counts' });
        } else if (!onSlice) {
          checks.push({ index, verified: false, reason: `node ${a.node.node} is not a node of this scan` });
        } else {
          const certified = this.certifies(params.id, a.node.node, a.mechanism);
          const reason = certified ? `the engine's facts show the ${a.mechanism} stops the flow` : 'no recorded fact shows that this node stops the flow';
          objection = { state: certified ? 'certified' : 'disputed', node: a.node.node, mechanism: a.mechanism, reason, location: { path: 'app/views.py', line: 7 } };
          checks.push({
            index,
            verified: certified,
            reason: certified ? reason : `recorded as a dispute; the engine could not certify the objection: ${reason}; the finding stays listed`,
          });
        }
      } else if (a.atom === 'unguarded' && guarded) {
        checks.push({ index, verified: false, reason: GUARDED_CHOP_REASON });
      } else if (JUDGEMENT_ONLY.has(a.atom) || this.failKinds.has(a.atom)) {
        checks.push({ index, verified: false, reason: 'not verified' });
      } else {
        checks.push({ index, verified: true });
      }
    }
    let heldByGuards = false;
    if (params.judge.role === 'hunter') {
      if (!('atoms' in params)) {
        state.hunter = ['candidate', params.not_judged === 'budget' ? 'budget' : 'not-judged'];
      } else if (atoms.some((a) => a.atom === 'decline')) {
        state.hunter = ['candidate', 'judge-unconfirmed'];
      } else {
        const verified = new Set<string>(atoms.filter((_a, i) => checks[i]?.verified).map((a) => a.atom));
        const failed = atoms.some((a, i) => !checks[i]?.verified && !JUDGEMENT_ONLY.has(a.atom));
        const complete = LOAD_BEARING.every((k) => verified.has(k)) && !failed;
        heldByGuards = complete && guarded && !verified.has('unguarded');
        state.hunter = complete && !heldByGuards ? ['validated', undefined] : ['candidate', 'judge-unconfirmed'];
      }
    } else if ('atoms' in params) {
      const cited = atoms.some((a) => a.atom === 'neutralizer_at');
      state.objection = objection?.state === 'certified';
      if (cited && !objection) objection = { state: 'refused', reason: "no objection cites a node of this finding's slice" };
    }
    this.judged.set(params.id, state);
    const [tier, cause]: [Tier, BlockingCause | undefined] = state.objection
      ? ['unresolved', 'judge-objection']
      : (state.hunter ?? ['candidate', undefined]);
    return {
      scan_id: this.scanId,
      id: params.id,
      atoms: checks,
      tier,
      ...(cause ? { blocking_cause: cause } : {}),
      ...(objection ? { objection } : {}),
      ...(heldByGuards ? { guarded_chop: { guards: 1, reason: GUARDED_CHOP_REASON } } : {}),
    };
  }
}
