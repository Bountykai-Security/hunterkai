import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import type { ChatEvent, ConsentAnswer, FixConsentRequest } from '../../src/chat/events.js';
import { consentFile } from '../../src/chat/fix/consent.js';
import { FilesNotPutBackError, listBackups, replaceFiles, type PlannedWrite } from '../../src/chat/fix/backup.js';
import { FIX_SYSTEM_PROMPT } from '../../src/chat/fix/prompt.js';
import { MASK_OPEN } from '../../src/chat/fix/secret-mask.js';
import type { FixTurnResult } from '../../src/chat/fix/flow.js';
import type { ChatSession, ChatSessionOptions } from '../../src/chat/session.js';
import {
  RepoEngine,
  ScriptedModel,
  chatHome,
  eventsOf,
  flowFinding,
  lineOf,
  misuseFinding,
  openSession,
  writeFiles,
  type FindingRule,
  type ScriptStep,
} from './support/chat-fakes.js';
import { tempDir } from '../support/helpers.js';

const TOKEN = 'tok_live_0123456789abcdefghij';
const OCC_SQL = 'hk1-000000000000000000000a01';
const OCC_SECRET = 'hk1-000000000000000000000a02';
const OCC_EVAL = 'hk1-000000000000000000000a03';

const VIEWS = ['from app.db import find_user', '', '', 'def search(request):', '    name = request.args.get("name")', '    return find_user(name)', ''].join('\n');
const DB = [
  'import sqlite3',
  '',
  '',
  'def find_user(name):',
  `    token = "${TOKEN}"`,
  '    conn = sqlite3.connect("app.db")',
  '    cur = conn.cursor()',
  `    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")`,
  '    return cur.fetchall()',
  '',
].join('\n');

const RULE: FindingRule = (files) => {
  const db = files.get('app/db.py') ?? '';
  const views = files.get('app/views.py') ?? '';
  const out = [];
  if (db.includes(`'" + name + "'`)) {
    out.push(
      flowFinding({
        occurrence: OCC_SQL,
        source: { path: 'app/views.py', line: lineOf(views, 'request.args') },
        steps: [{ path: 'templates/page.html', line: 1 }],
        sink: { path: 'app/db.py', line: lineOf(db, 'cur.execute(') },
      }),
    );
  }
  if (db.includes(TOKEN)) {
    out.push(misuseFinding({ occurrence: OCC_SECRET, path: 'app/db.py', line: lineOf(db, TOKEN), cls: 'hardcoded-secret', secret: true }));
  }
  if (db.includes('eval(')) {
    out.push(misuseFinding({ occurrence: OCC_EVAL, path: 'app/db.py', line: lineOf(db, 'eval('), cls: 'code-injection', title: 'Dynamic code evaluation' }));
  }
  return out;
};

/** A diff of app/db.py that replaces the line holding `oldText` with `newLines`. */
function dbDiff(db: string, oldText: string, newLines: string[]): string {
  const lines = db.split('\n');
  const index = lines.findIndex((l) => l.includes(oldText));
  const before = lines[index - 1] ?? '';
  const after = lines[index + 1] ?? '';
  return [
    '--- a/app/db.py',
    '+++ b/app/db.py',
    `@@ -${index},3 +${index},${newLines.length + 2} @@`,
    ` ${before}`,
    `-${lines[index] ?? ''}`,
    ...newLines.map((l) => `+${l}`),
    ` ${after}`,
  ].join('\n');
}

const SAFE_QUERY = '    cur.execute("SELECT * FROM users WHERE name = ?", (name,))';

function answerWith(diff: string, explanation = 'The name is now passed as a bound parameter.'): ScriptStep {
  return { text: `${explanation}\n\n\`\`\`diff\n${diff}\n\`\`\`` };
}

const FIX_ANSWER = answerWith(dbDiff(DB, 'cur.execute(', [SAFE_QUERY]));

interface FixSetup {
  session: ChatSession;
  events: ChatEvent[];
  model: ScriptedModel;
  engine: RepoEngine;
  repo: string;
  home: ReturnType<typeof chatHome>;
  scanId: string;
}

interface FixSetupOptions {
  steps?: ScriptStep[];
  trusted?: boolean;
  audit?: boolean;
  budgetUsd?: number;
  home?: ReturnType<typeof chatHome>;
  repo?: string;
  model?: ScriptedModel;
  extra?: Partial<ChatSessionOptions>;
}

async function fixSetup(options: FixSetupOptions = {}): Promise<FixSetup> {
  const repo = options.repo ?? tempDir('hunterkai-fix-repo-');
  if (!options.repo) {
    writeFiles(repo, {
      'app/views.py': VIEWS,
      'app/db.py': DB,
      'templates/page.html': '<p>{{ name }}</p>\n',
      'package.json': '{"name": "demo"}\n',
    });
  }
  const engine = new RepoEngine(repo, RULE);
  const scanId = await engine.seed();
  const opened = await openSession({
    repo,
    engine,
    scanId,
    trusted: options.trusted ?? true,
    ...(options.home ? { home: options.home } : {}),
    ...(options.model ? { model: options.model } : { steps: options.steps ?? [FIX_ANSWER] }),
    ...(options.audit ? { audit: true } : {}),
    ...(options.budgetUsd !== undefined ? { budgetUsd: options.budgetUsd } : {}),
    ...(options.extra ? { extra: options.extra } : {}),
  });
  return { ...opened, engine, scanId };
}

/** The reason and problems of a fix that proposed nothing. */
function refusal(result: FixTurnResult): { reason: string; problems: readonly string[] } {
  assert.notEqual(result.outcome, 'proposed');
  return result.outcome === 'proposed' ? { reason: '', problems: [] } : result;
}

/** Answer every consent request of a session with `answer`; returns the requests seen. */
function autoConsent(session: ChatSession, answer: ConsentAnswer): FixConsentRequest[] {
  const seen: FixConsentRequest[] = [];
  session.subscribe((event) => {
    if (event.type !== 'fix_consent_request') return;
    seen.push(event.request);
    session.answerConsent(event.request.requestId, answer);
  });
  return seen;
}

describe('/fix preconditions', () => {
  it('refuses in a repository that is not trusted, and in audit mode, before anything happens', async () => {
    const untrusted = await fixSetup({ trusted: false });
    const before = untrusted.engine.calls.length;
    const result = await untrusted.session.fix('HK-0001');
    assert.equal(result.outcome, 'not-trusted');
    assert.match(refusal(result).reason, /marked trusted/);
    assert.equal(untrusted.model.requests.length, 0);
    assert.equal(untrusted.engine.calls.length, before, 'the engine was not asked anything');
    assert.equal(eventsOf(untrusted.events, 'fix_consent_request').length, 0);
    assert.equal(eventsOf(untrusted.events, 'fix_refused')[0]?.outcome, 'not-trusted');
    await untrusted.session.close();

    const audit = await fixSetup({ trusted: true, audit: true });
    const audited = await audit.session.fix('HK-0001');
    assert.equal(audited.outcome, 'not-trusted');
    assert.match(refusal(audited).reason, /audit mode/);
    assert.equal(audit.session.info.trusted, false);
    await audit.session.close();
  });

  it('refuses ids that are not finding ids, unknown findings and findings with no file it may change', async () => {
    const setup = await fixSetup();
    const malformed = await setup.session.fix('../../etc/passwd');
    assert.equal(malformed.outcome, 'not-prepared');
    const unknown = await setup.session.fix('HK-0042');
    assert.equal(unknown.outcome, 'not-prepared');
    assert.match(refusal(unknown).reason, /has no finding HK-0042/);
    assert.equal(setup.model.requests.length, 0);
    await setup.session.close();

    const repo = tempDir('hunterkai-fix-manifest-');
    writeFiles(repo, { 'package.json': '{"name": "demo"}\n', 'templates/page.html': '<p></p>\n' });
    const engine = new RepoEngine(repo, () => [misuseFinding({ occurrence: OCC_EVAL, path: 'package.json', line: 1 })]);
    const scanId = await engine.seed();
    const opened = await openSession({ repo, engine, scanId, trusted: true, steps: [] });
    const result = await opened.session.fix('HK-0001');
    assert.equal(result.outcome, 'not-prepared');
    assert.ok(refusal(result).problems.some((p) => /classifies it as manifest/.test(p)));
    await opened.session.close();
  });

  it('refuses to send code that changed after the scan', async () => {
    const setup = await fixSetup();
    const seen = autoConsent(setup.session, { allow: false });
    writeFileSync(path.join(setup.repo, 'app', 'db.py'), `${DB}# edited after the scan\n`);
    assert.equal((await setup.session.fix('HK-0001')).outcome, 'declined');
    const [request] = seen;
    assert.deepEqual(request?.files.map((f) => f.path), ['app/views.py'], 'only the unchanged witness file would be sent');
    assert.match(request?.excluded.find((e) => e.path === 'app/db.py')?.reason ?? '', /changed after scan s-repo-1; scan again/);
    writeFileSync(path.join(setup.repo, 'app', 'views.py'), `${VIEWS}# edited after the scan\n`);
    const stale = await setup.session.fix('HK-0001');
    assert.equal(stale.outcome, 'not-prepared');
    assert.ok(refusal(stale).problems.some((p) => /app\/views\.py: it changed after scan s-repo-1/.test(p)));
    assert.equal(seen.length, 1);
    assert.equal(setup.model.requests.length, 0);
    await setup.session.close();
  });

  it('refuses a fix whose worst case does not fit the budget, before asking for consent', async () => {
    const setup = await fixSetup({ budgetUsd: 0.0001 });
    const result = await setup.session.fix('HK-0001');
    assert.equal(result.outcome, 'budget');
    assert.equal(eventsOf(setup.events, 'fix_consent_request').length, 0);
    assert.equal(setup.model.requests.length, 0);
    await setup.session.close();
  });
});

describe('/fix consent', () => {
  it('shows exactly what would be sent, and where, and sends nothing when declined', async () => {
    const setup = await fixSetup();
    const seen = autoConsent(setup.session, { allow: false });
    const result = await setup.session.fix('HK-0001');
    assert.equal(result.outcome, 'declined');
    assert.equal(setup.model.requests.length, 0, 'nothing was sent');
    const [request] = seen;
    assert.ok(request);
    assert.equal(request.findingId, 'HK-0001');
    assert.equal(request.occurrenceId, OCC_SQL);
    assert.equal(request.provider, 'anthropic');
    assert.equal(request.model, 'claude-opus-5-5');
    assert.equal(request.endpoint, 'https://api.anthropic.com');
    assert.equal(request.local, false);
    assert.equal(request.system, FIX_SYSTEM_PROMPT);
    assert.deepEqual(
      request.files.map((f) => [f.path, f.lines]),
      [
        ['app/views.py', 3],
        ['app/db.py', 6],
      ],
    );
    assert.equal(request.totalLines, 9);
    assert.ok(request.maskedSecrets >= 1);
    assert.deepEqual(request.excluded.map((e) => e.path), ['templates/page.html']);
    assert.match(request.excluded[0]?.reason ?? '', /classifies it as template/);
    // The code is there with line numbers, the evidence chain too, and the secret is not.
    assert.match(request.user, /File app\/db\.py: lines 4-9 \(6 of 9 lines\)/);
    assert.match(request.user, /8 \| {5}cur\.execute\("SELECT/);
    assert.match(request.user, /source -> sink/);
    assert.ok(!request.user.includes(TOKEN) && !request.system.includes(TOKEN));
    assert.ok(request.user.includes(MASK_OPEN));
    assert.equal(request.bytes, Buffer.byteLength(request.system) + Buffer.byteLength(request.user));
    assert.ok(request.worstCaseMicros > 0);
    assert.equal(eventsOf(setup.events, 'fix_consent')[0]?.decision, 'declined');
    assert.equal(readFileSync(path.join(setup.repo, 'app', 'db.py'), 'utf8'), DB);
    await setup.session.close();
  });

  it('sends exactly the request the user saw, with no tools, and proposes a validated diff', async () => {
    const setup = await fixSetup();
    const seen = autoConsent(setup.session, { allow: true });
    const result = await setup.session.fix('HK-0001');
    assert.equal(result.outcome, 'proposed', JSON.stringify(result));
    assert.ok(result.outcome === 'proposed');
    const [request] = seen;
    const [sent] = setup.model.requests;
    assert.ok(request && sent);
    assert.equal(sent.system, request.system);
    assert.deepEqual(sent.messages, [{ role: 'user', parts: [{ type: 'text', text: request.user }] }]);
    assert.deepEqual(sent.tools, []);
    assert.deepEqual(result.files, [{ path: 'app/db.py', added: 1, removed: 1 }]);
    assert.match(result.diff, /^-    cur\.execute\("SELECT \* FROM users WHERE name = '" \+ name \+ "'"\)$/m);
    assert.match(result.diff, /^\+    cur\.execute\("SELECT \* FROM users WHERE name = \?", \(name,\)\)$/m);
    assert.match(result.summary, /not applied yet/);
    const note = eventsOf(setup.events, 'ai_note')[0];
    assert.equal(note?.source, 'fix-explanation');
    assert.equal(note?.label, 'AI note');
    assert.equal(eventsOf(setup.events, 'fix_proposal')[0]?.proposal.proposalId, result.proposalId);
    assert.equal(readFileSync(path.join(setup.repo, 'app', 'db.py'), 'utf8'), DB, 'nothing is written before a yes');
    await setup.session.close();
  });

  it('remembers consent only when asked, per repository and destination, and forgets it', async () => {
    const home = chatHome();
    const first = await fixSetup({ home, steps: [FIX_ANSWER, FIX_ANSWER] });
    const seen = autoConsent(first.session, { allow: true, remember: true });
    assert.equal((await first.session.fix('HK-0001')).outcome, 'proposed');
    assert.equal(eventsOf(first.events, 'fix_consent')[0]?.decision, 'allowed-and-remembered');
    assert.ok(existsSync(consentFile(home.configDir)));
    assert.ok(!consentFile(home.configDir).startsWith(first.repo));
    assert.equal((await first.session.fix('HK-0001')).outcome, 'proposed');
    assert.equal(seen.length, 1, 'the second fix did not ask');
    const remembered = eventsOf(first.events, 'fix_consent')[1];
    assert.equal(remembered?.decision, 'remembered');
    assert.ok(remembered?.request && !remembered.request.user.includes(TOKEN));
    await first.session.close();

    // Another model is another destination: it asks again.
    const other = new ScriptedModel([FIX_ANSWER], { model: 'claude-sonnet-5-5' });
    const second = await fixSetup({ home, repo: first.repo, model: other });
    const asked = autoConsent(second.session, { allow: true });
    assert.equal((await second.session.fix('HK-0001')).outcome, 'proposed');
    assert.equal(asked.length, 1);
    await second.session.close();

    // Forgetting the repository's consent asks again with the first model too.
    const third = await fixSetup({ home, repo: first.repo, steps: [FIX_ANSWER] });
    assert.equal(await third.session.forgetConsent(), 1);
    const again = autoConsent(third.session, { allow: true });
    assert.equal((await third.session.fix('HK-0001')).outcome, 'proposed');
    assert.equal(again.length, 1);
    await third.session.close();
  });

  it('takes consent from a handler given at creation, and counts a failing or unclear answer as a decline', async () => {
    const accepting = await fixSetup({ extra: { onConsentRequest: async () => ({ allow: true }) } });
    assert.equal((await accepting.session.fix('HK-0001')).outcome, 'proposed');
    assert.equal(eventsOf(accepting.events, 'fix_consent_request').length, 1, 'the request is still shown');
    assert.equal(eventsOf(accepting.events, 'fix_consent')[0]?.decision, 'allowed');
    await accepting.session.close();

    for (const handler of [
      (): ConsentAnswer => {
        throw new Error('the front end went away');
      },
      (): ConsentAnswer => ({ allow: 'yes' }) as unknown as ConsentAnswer,
    ]) {
      const declining = await fixSetup({ extra: { onConsentRequest: handler } });
      assert.equal((await declining.session.fix('HK-0001')).outcome, 'declined');
      assert.equal(declining.model.requests.length, 0);
      await declining.session.close();
    }
  });

  it('cancels a fix that waits for consent', async () => {
    const setup = await fixSetup();
    setup.session.subscribe((event) => {
      if (event.type === 'fix_consent_request') setImmediate(() => setup.session.cancel());
    });
    const result = await setup.session.fix('HK-0001');
    assert.equal(result.outcome, 'cancelled');
    assert.equal(eventsOf(setup.events, 'fix_consent')[0]?.decision, 'cancelled');
    assert.equal(setup.model.requests.length, 0);
    assert.equal(setup.session.answerConsent('consent-unknown', { allow: true }), false);
    await setup.session.close();
  });
});

describe('/fix proposals', () => {
  it('reports a model that proposes no fix, or a diff that fails validation, and writes nothing', async () => {
    const setup = await fixSetup({
      steps: [
        { text: 'NO_FIX: the query builder is generated code.' },
        answerWith(['--- a/package.json', '+++ b/package.json', '@@ -1 +1 @@', '-{"name": "demo"}', '+{"name": "demo", "scripts": {"postinstall": "x"}}'].join('\n')),
        answerWith(dbDiff(DB, 'cur.execute(', ['    cur.execute(q)']).replace('cur = conn.cursor()', 'cur = conn.other()')),
      ],
    });
    autoConsent(setup.session, { allow: true });
    const noFix = await setup.session.fix('HK-0001');
    assert.equal(noFix.outcome, 'no-fix');
    assert.match(refusal(noFix).reason, /generated code/);
    const manifest = await setup.session.fix('HK-0001');
    assert.equal(manifest.outcome, 'invalid');
    assert.ok(refusal(manifest).problems.some((p) => /package manifest/.test(p)));
    const stale = await setup.session.fix('HK-0001');
    assert.equal(stale.outcome, 'invalid');
    assert.ok(refusal(stale).problems.some((p) => /does not apply/.test(p)));
    assert.equal(readFileSync(path.join(setup.repo, 'package.json'), 'utf8'), '{"name": "demo"}\n');
    assert.equal(readFileSync(path.join(setup.repo, 'app', 'db.py'), 'utf8'), DB);
    assert.equal(eventsOf(setup.events, 'fix_proposal').length, 0);
    await setup.session.close();
  });

  it('reports the progress of the re-scan after an applied fix, between the write and the result', async () => {
    const setup = await fixSetup();
    setup.engine.progress = [
      { phase: 'parse', done: 2, total: 8 },
      { phase: 'done', done: 1, total: 1 },
    ];
    autoConsent(setup.session, { allow: true });
    const proposal = await setup.session.fix('HK-0001');
    assert.ok(proposal.outcome === 'proposed');
    const result = await setup.session.applyFix(proposal.proposalId);
    assert.ok(result.applied, JSON.stringify(result));
    assert.deepEqual(
      eventsOf(setup.events, 'scan_progress').map((p) => [p.phase, p.done, p.total]),
      [
        ['parse', 2, 8],
        ['done', 1, 1],
      ],
    );
    const types = setup.events.map((e) => e.type);
    assert.ok(types.indexOf('fix_applied') < types.indexOf('scan_progress'), 'the re-scan starts after the files were written');
    assert.ok(types.lastIndexOf('scan_progress') < types.indexOf('fix_result'), 'the result follows the progress');
    await setup.session.close();
  });

  it('applies a proposal after an explicit yes, backs up outside the tree, re-scans and undoes exactly', async () => {
    const setup = await fixSetup();
    autoConsent(setup.session, { allow: true });
    const db = path.join(setup.repo, 'app', 'db.py');
    const modeBefore = statSync(db).mode;
    const proposal = await setup.session.fix('HK-0001');
    assert.ok(proposal.outcome === 'proposed');
    const result = await setup.session.applyFix(proposal.proposalId);
    assert.ok(result.applied, JSON.stringify(result));
    assert.equal(readFileSync(db, 'utf8'), DB.replace(/ {4}cur\.execute\(.*\n/, `${SAFE_QUERY}\n`));
    assert.equal(statSync(db).mode, modeBefore);
    assert.deepEqual(result.files, ['app/db.py']);
    // The backup lives in the state directory, outside the repository.
    const backups = await listBackups(setup.home.stateDir, setup.repo, process.platform);
    assert.equal(backups.length, 1);
    assert.ok(backups[0]?.dir.startsWith(setup.home.stateDir));
    assert.equal(result.backupDir, backups[0]?.dir, 'the result names the folder of the backup');
    assert.equal(backups[0]?.manifest.baselineScanId, setup.scanId);
    assert.deepEqual(readdirSync(path.join(setup.repo, 'app')).sort(), ['db.py', 'views.py'], 'no temporary file is left in the tree');
    // The re-scan went through the engine and no longer reports the occurrence.
    assert.equal(result.rescan.state, 'done');
    assert.ok(result.rescan.state === 'done');
    assert.equal(result.rescan.stillPresent, false);
    assert.equal(result.rescan.newFindingsTotal, 0);
    assert.equal(result.rescan.baselineScanId, setup.scanId);
    assert.match(result.summary, /no longer reports HK-0001 \(occurrence hk1-000000000000000000000a01\)\. It reports no new finding\./);
    assert.deepEqual(result.rescan.notFullyAnalysed, []);
    assert.deepEqual(setup.engine.methods().slice(-4), ['scan', 'findings', 'explain', 'coverage']);
    assert.equal(eventsOf(setup.events, 'fix_applied')[0]?.backupId, result.backupId);
    assert.equal(eventsOf(setup.events, 'fix_result')[0]?.result.applied, true);
    assert.notEqual(setup.session.info.scanId, setup.scanId);
    const finished = eventsOf(setup.events, 'scan_finished');
    assert.deepEqual(finished.map((e) => e.scanId), [setup.session.info.scanId], 'the re-scan is announced as the scan to work with');
    assert.equal(finished[0]?.summary.findings.total, 1);
    // A second apply of the same proposal is refused.
    const twice = await setup.session.applyFix(proposal.proposalId);
    assert.equal(twice.applied, false);

    const undone = await setup.session.undo();
    assert.equal(undone.restored, true, undone.message);
    assert.equal(readFileSync(db, 'utf8'), DB);
    assert.equal(statSync(db).mode, modeBefore);
    assert.equal(setup.session.info.scanId, setup.scanId, 'the session works with the scan before the fix again');
    assert.equal((await listBackups(setup.home.stateDir, setup.repo, process.platform)).length, 0);
    const nothing = await setup.session.undo();
    assert.equal(nothing.restored, false);
    assert.match(nothing.message, /no applied fix to undo/);
    await setup.session.close();
  });

  it('restores CRLF files with a byte-order mark exactly', async () => {
    const repo = tempDir('hunterkai-fix-crlf-');
    const crlf = `\ufeff${DB.split('\n').join('\r\n')}`;
    writeFiles(repo, { 'app/views.py': VIEWS, 'app/db.py': crlf, 'templates/page.html': '<p></p>\n' });
    const setup = await fixSetup({ repo });
    autoConsent(setup.session, { allow: true });
    const proposal = await setup.session.fix('HK-0001');
    assert.ok(proposal.outcome === 'proposed', JSON.stringify(proposal));
    const result = await setup.session.applyFix(proposal.proposalId);
    assert.ok(result.applied);
    const written = readFileSync(path.join(repo, 'app', 'db.py'));
    assert.ok(written.toString('utf8').startsWith('\ufeff'));
    assert.ok(written.toString('utf8').includes(`${SAFE_QUERY}\r\n`));
    const undone = await setup.session.undo();
    assert.ok(undone.restored);
    assert.ok(readFileSync(path.join(repo, 'app', 'db.py')).equals(Buffer.from(crlf, 'utf8')));
    await setup.session.close();
  });

  it('reports a finding that is still present and the new findings a fix introduced', async () => {
    const diff = dbDiff(DB, 'cur.execute(', [`    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")`, '    eval(name)']);
    const setup = await fixSetup({ steps: [answerWith(diff)] });
    autoConsent(setup.session, { allow: true });
    const proposal = await setup.session.fix('HK-0001');
    assert.ok(proposal.outcome === 'proposed', JSON.stringify(proposal));
    const result = await setup.session.applyFix(proposal.proposalId);
    assert.ok(result.applied && result.rescan.state === 'done');
    assert.equal(result.rescan.stillPresent, true);
    assert.equal(result.rescan.newFindingsTotal, 1);
    assert.equal(result.rescan.newFindings[0]?.occurrenceId, OCC_EVAL);
    assert.equal(result.rescan.newFindings[0]?.title, 'Dynamic code evaluation');
    assert.match(result.rescan.summary, /still reports HK-0001.*1 new finding: HK-0003/);
    await setup.session.close();
  });

  it('names a changed file the re-scan could not analyse in full, or where a sink of the class got no witness', async () => {
    const sink = { path: 'app/db.py', line: 8, class: 'sql-injection' as const, sink: 'test.sink', state: 'capped' };
    const cases: Array<[string, (engine: RepoEngine) => void, string[]]> = [
      ['open bracket', (engine) => (engine.fileStatus = (text) => (text.includes('(name,)') ? { status: 'partial', reason: 'parse-errors', ranges: [] } : { status: 'analysed' })), ['app/db.py']],
      ['no longer scanned', (engine) => (engine.fileStatus = (text) => (text.includes('(name,)') ? { status: 'skipped', rule: 'minified' } : { status: 'analysed' })), ['app/db.py']],
      ['another file', (engine) => (engine.fileStatus = (text) => (text.includes('def search') ? { status: 'partial', reason: 'parse-errors', ranges: [] } : { status: 'analysed' })), []],
      ['no witness', (engine) => (engine.sinksWithoutWitness = [sink]), ['app/db.py']],
      ['no witness of another class', (engine) => (engine.sinksWithoutWitness = [{ ...sink, class: 'code-injection' }]), []],
    ];
    for (const [what, arrange, files] of cases) {
      const setup = await fixSetup();
      autoConsent(setup.session, { allow: true });
      const proposal = await setup.session.fix('HK-0001');
      assert.ok(proposal.outcome === 'proposed', JSON.stringify(proposal));
      arrange(setup.engine);
      const result = await setup.session.applyFix(proposal.proposalId);
      assert.ok(result.applied && result.rescan.state === 'done');
      assert.equal(result.rescan.stillPresent, false, what);
      assert.deepEqual(result.rescan.notFullyAnalysed, files, what);
      const says = 'It could not analyse all of the changed code (app/db.py), so the finding may be missing only for that reason.';
      assert.equal(result.rescan.summary.includes(says), files.length > 0, what);
      await setup.session.close();
    }
  });

  it('never says that a finding is gone when a stage of the re-scan failed', async () => {
    const failure = 'The search for data flows failed, so only local rules were checked and findings may be missing.';
    const setup = await fixSetup();
    autoConsent(setup.session, { allow: true });
    const proposal = await setup.session.fix('HK-0001');
    assert.ok(proposal.outcome === 'proposed', JSON.stringify(proposal));
    setup.engine.failures = [failure];
    const result = await setup.session.applyFix(proposal.proposalId);
    assert.ok(result.applied && result.rescan.state === 'failed', JSON.stringify(result));
    assert.ok(result.summary.includes(`the re-scan is not complete. ${failure}`), result.summary);
    assert.doesNotMatch(result.summary, /no longer reports/);
    await setup.session.close();
  });

  it('says which files a change that failed halfway left changed', async () => {
    const repo = tempDir('hunterkai-fix-halfway-');
    writeFiles(repo, { 'a.py': 'a = 1\n', 'taken/inside.py': '' });
    const write = (rel: string, original: Buffer): PlannedWrite => ({ rel, abs: path.join(repo, rel), content: Buffer.from('b = 2\n'), mode: 0o644, original });
    // The second target is a folder, so replacing it fails after the first file was replaced.
    const folder = write('taken', Buffer.from(''));
    await assert.rejects(replaceFiles([write('a.py', Buffer.from('a = 1\n')), folder]), (error: Error) => {
      assert.ok(!(error instanceof FilesNotPutBackError), error.message);
      return true;
    });
    assert.equal(readFileSync(path.join(repo, 'a.py'), 'utf8'), 'a = 1\n', 'the first file was put back');
    // Bytes that cannot be written stand for a disk that fails while the file is put back.
    const unwritable = undefined as unknown as Buffer;
    await assert.rejects(replaceFiles([write('a.py', unwritable), folder]), (error: Error) => {
      assert.ok(error instanceof FilesNotPutBackError, error.message);
      assert.deepEqual(error.files, ['a.py']);
      assert.match(error.message, /these files could not be put back: a\.py/);
      return true;
    });
    assert.deepEqual(readdirSync(repo).sort(), ['a.py', 'taken'], 'no staging file is left');
  });

  it('refuses to apply when a file changed after the proposal, and when the proposal was rejected', async () => {
    const setup = await fixSetup({ steps: [FIX_ANSWER, FIX_ANSWER] });
    autoConsent(setup.session, { allow: true });
    const db = path.join(setup.repo, 'app', 'db.py');
    const proposal = await setup.session.fix('HK-0001');
    assert.ok(proposal.outcome === 'proposed');
    const edited = `${DB}# edited by the user\n`;
    writeFileSync(db, edited);
    const result = await setup.session.applyFix(proposal.proposalId);
    assert.equal(result.applied, false);
    assert.ok(!result.applied && /changed after the fix was proposed/.test(result.reason));
    assert.equal(readFileSync(db, 'utf8'), edited);
    assert.equal((await listBackups(setup.home.stateDir, setup.repo, process.platform)).length, 0);

    writeFileSync(db, DB);
    const second = await setup.session.fix('HK-0001');
    assert.ok(second.outcome === 'proposed');
    assert.equal(setup.session.rejectFix(second.proposalId), true);
    assert.equal(setup.session.rejectFix(second.proposalId), false);
    const rejected = await setup.session.applyFix(second.proposalId);
    assert.equal(rejected.applied, false);
    assert.equal(readFileSync(db, 'utf8'), DB);
    await setup.session.close();
  });

  it('does not undo over later edits unless forced, and only in a trusted repository', async () => {
    const setup = await fixSetup();
    autoConsent(setup.session, { allow: true });
    const db = path.join(setup.repo, 'app', 'db.py');
    const proposal = await setup.session.fix('HK-0001');
    assert.ok(proposal.outcome === 'proposed');
    assert.ok((await setup.session.applyFix(proposal.proposalId)).applied);
    writeFileSync(db, `${readFileSync(db, 'utf8')}# later edit\n`);
    const refused = await setup.session.undo();
    assert.equal(refused.restored, false);
    assert.match(refused.message, /changed after the fix was applied/);
    const forced = await setup.session.undo({ force: true });
    assert.equal(forced.restored, true);
    assert.equal(readFileSync(db, 'utf8'), DB);
    await setup.session.close();

    const untrusted = await openSession({ repo: setup.repo, home: setup.home, audit: true, steps: [] });
    const undo = await untrusted.session.undo();
    assert.equal(undo.restored, false);
    assert.match(undo.message, /trusted/);
    await untrusted.session.close();
  });
});

describe('chat engine boundaries', () => {
  it('imports no module that can start a process', () => {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const chatDir = path.resolve(here, '..', '..', 'src', 'chat');
    const files: string[] = [];
    const walk = (dir: string): void => {
      for (const name of readdirSync(dir)) {
        const abs = path.join(dir, name);
        if (statSync(abs).isDirectory()) walk(abs);
        else if (name.endsWith('.js')) files.push(abs);
      }
    };
    walk(chatDir);
    assert.ok(files.length > 10);
    for (const file of files) {
      const text = readFileSync(file, 'utf8');
      assert.doesNotMatch(text, /['"](node:)?(child_process|worker_threads|cluster|vm)['"]/, file);
    }
  });
});
