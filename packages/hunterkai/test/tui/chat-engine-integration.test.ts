/**
 * The app's chat port over the real chat engine (`src/chat`), composed the way the app's services
 * open a session: the engine module loaded by `loadChatEngine`, events through a relay given at
 * creation, and the session wrapped by `adaptChatSession`. The model and the engine are fakes; no
 * network and no engine process.
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { ChatEventRelay, adaptChatSession, loadChatEngine, type ChatEvent, type ChatSessionPort } from '../../src/tui/chat-port.js';
import {
  PRICE,
  RepoEngine,
  ScriptedModel,
  chatContext,
  chatHome,
  chatModel,
  flowFinding,
  lineOf,
  trust,
  writeFiles,
  type FindingRule,
  type ScriptStep,
} from '../chat/support/chat-fakes.js';
import { tempDir } from '../support/helpers.js';

const OCCURRENCE = 'hk1-000000000000000000000b01';

const VIEWS = ['from app.db import find_user', '', '', 'def search(request):', '    name = request.args.get("name")', '    return find_user(name)', ''].join('\n');
const DB = [
  'import sqlite3',
  '',
  '',
  'def find_user(name):',
  '    conn = sqlite3.connect("app.db")',
  '    cur = conn.cursor()',
  `    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")`,
  '    return cur.fetchall()',
  '',
].join('\n');
const SAFE_QUERY = '    cur.execute("SELECT * FROM users WHERE name = ?", (name,))';

const RULE: FindingRule = (files) => {
  const db = files.get('app/db.py') ?? '';
  const views = files.get('app/views.py') ?? '';
  if (!db.includes(`'" + name + "'`)) return [];
  return [
    flowFinding({
      occurrence: OCCURRENCE,
      source: { path: 'app/views.py', line: lineOf(views, 'request.args') },
      sink: { path: 'app/db.py', line: lineOf(db, 'cur.execute(') },
    }),
  ];
};

/** The model's answer to a fix request: a diff that binds the name as a parameter. */
function fixAnswer(): ScriptStep {
  const lines = DB.split('\n');
  const index = lines.findIndex((l) => l.includes('cur.execute('));
  const diff = [
    '--- a/app/db.py',
    '+++ b/app/db.py',
    `@@ -${index},3 +${index},3 @@`,
    ` ${lines[index - 1] ?? ''}`,
    `-${lines[index] ?? ''}`,
    `+${SAFE_QUERY}`,
    ` ${lines[index + 1] ?? ''}`,
  ].join('\n');
  return { text: `The name is now passed as a bound parameter.\n\n\`\`\`diff\n${diff}\n\`\`\`` };
}

interface Opened {
  port: ChatSessionPort;
  repo: string;
  model: ScriptedModel;
}

/** Open a session over a seeded scan of a small repository, as the app's services do. */
async function open(steps: ScriptStep[], onEvent: (event: ChatEvent) => void, options: { audit?: boolean } = {}): Promise<Opened> {
  const repo = tempDir('hunterkai-app-chat-');
  writeFiles(repo, { 'app/views.py': VIEWS, 'app/db.py': DB });
  const home = chatHome();
  await trust(home, repo);
  const engine = new RepoEngine(repo, RULE);
  const scanId = await engine.seed();
  const model = new ScriptedModel(steps);
  const createChatSession = await loadChatEngine();
  const relay = new ChatEventRelay();
  const session = await createChatSession({
    root: repo,
    mode: 'byok',
    budgetUsd: 5,
    scanId,
    ...(options.audit === true ? { audit: true } : {}),
    context: chatContext(home),
    engine: async () => engine,
    chatModel: chatModel(model, PRICE),
    sleep: async () => undefined,
    onEvent: relay.emit,
  });
  return { port: adaptChatSession(session, onEvent, relay), repo, model };
}

describe('the chat port over the real chat engine', () => {
  it('shows a chat turn once each: streamed text, its cost and its end', async () => {
    const events: ChatEvent[] = [];
    const { port } = await open([{ text: 'One finding so far.', deltas: ['One finding ', 'so far.'] }], (e) => events.push(e));
    await port.send('What did the scan find?');
    const text = events.flatMap((e) => (e.type === 'assistant_delta' ? [e.text] : [])).join('');
    assert.equal(text, 'One finding so far.');
    const costs = events.filter((e) => e.type === 'cost');
    assert.equal(costs.length, 1, 'one model call, one cost event');
    const ends = events.filter((e) => e.type === 'turn_end');
    assert.deepEqual(ends, [{ type: 'turn_end', outcome: 'completed' }]);
    await port.close();
  });

  it('runs a fix through consent, proposal, apply and re-scan', async () => {
    const events: ChatEvent[] = [];
    const consents: string[] = [];
    let port: ChatSessionPort | undefined;
    const opened = await open([fixAnswer()], (event) => {
      events.push(event);
      if (event.type === 'consent_request') {
        consents.push(event.request.requestId);
        void port?.answerConsent(event.request.requestId, { allow: true, remember: false });
      }
    });
    port = opened.port;
    const proposal = await port.fix('HK-0001');
    assert.equal(consents.length, 1, 'the request was shown before it was sent');
    assert.equal(opened.model.requests.length, 1);
    assert.equal(proposal.findingId, 'HK-0001');
    assert.ok(proposal.diff.includes('name = ?'), proposal.diff);
    const outcome = await proposal.apply();
    assert.equal(outcome.applied, true);
    assert.equal(outcome.rescan, 'fixed');
    assert.ok(readFileSync(path.join(opened.repo, 'app', 'db.py'), 'utf8').includes(SAFE_QUERY));
    await port.close();
  });

  it('declines to send a fix request when the user says no', async () => {
    let port: ChatSessionPort | undefined;
    const opened = await open([fixAnswer()], (event) => {
      if (event.type === 'consent_request') void port?.answerConsent(event.request.requestId, { allow: false, remember: false });
    });
    port = opened.port;
    await assert.rejects(port.fix('HK-0001'), /nothing was sent/);
    assert.equal(opened.model.requests.length, 0, 'nothing reached the model');
    assert.equal(readFileSync(path.join(opened.repo, 'app', 'db.py'), 'utf8'), DB);
    await port.close();
  });

  it('refuses fixes after an audit scan', async () => {
    const opened = await open([fixAnswer()], () => undefined, { audit: true });
    await assert.rejects(opened.port.fix('HK-0001'), /audit mode/);
    assert.equal(opened.model.requests.length, 0);
    await opened.port.close();
  });
});
