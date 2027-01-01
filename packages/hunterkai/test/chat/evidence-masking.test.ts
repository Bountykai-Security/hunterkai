/**
 * Secrets on evidence lines never reach a model: the engine quotes the source line of every step
 * of a flow, and chat and /fix send that text.
 *
 * The last test runs when `HUNTERKAI_TEST_ENGINE` names an engine binary, and is skipped otherwise.
 */

import assert from 'node:assert/strict';
import { readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import type { FixConsentRequest } from '../../src/chat/events.js';
import { MASK_OPEN, maskEvidence, maskLine, maskText } from '../../src/chat/fix/secret-mask.js';
import { historyFile } from '../../src/chat/history.js';
import { capToolText } from '../../src/chat/tools.js';
import { DEFAULT_TIMEOUTS, EngineClient } from '../../src/engine/client.js';
import { EngineSupervisor } from '../../src/engine/supervisor.js';
import { maskSecret, redactor } from '../../src/redact.js';
import type { Finding } from '../../src/types.js';
import { daysAfterShippedPrices, runCli, sha256, tempDir, testHome } from '../support/helpers.js';
import { scriptedAnthropic } from '../support/scripted-provider.js';
import { RepoEngine, allText, eventsOf, flowFinding, lineOf, openSession, writeFiles, type ScriptStep } from './support/chat-fakes.js';

const BEARER = 'q7Zk2mVb9XcL4tRw8YpN3dHs';
const URL_PASSWORD = 'Winter-Harbor-88';
const LITERAL = 'copper lantern 4417';
const NESTED = 'silver anchor 2093';
const SECRETS = [BEARER, URL_PASSWORD, LITERAL, NESTED];
/** What a mask that ends at the first space of a value leaves. */
const REMAINDERS = [LITERAL, NESTED].map((secret) => secret.slice(secret.indexOf(' ') + 1));

const CLIENT = [
  'def fetch(request):',
  '    name = request.args.get("name")',
  `    row = lookup(name, dsn="postgres://app:${URL_PASSWORD}@db.internal/app")`,
  `    login(row, password="${LITERAL}")`,
  `    execute(row, args="store --password='${NESTED}' --row " + row)`,
  `    return post(row, headers={"Accept": "*/*", "X-Forward": "Bearer ${BEARER}"})`,
  '',
].join('\n');

/** Longest piece of a source line the engine quotes, in bytes. */
const QUOTED_BYTES = 200;

/** `explain` as the engine renders it: every step quotes its source line, cut without a mark. */
function engineText(files: ReadonlyMap<string, string>): (finding: Finding) => string {
  const quote = (at: Finding['location']): string =>
    (files.get(at.path)?.split('\n')[at.span.start_line - 1] ?? '').trim().slice(0, QUOTED_BYTES);
  return (f) =>
    [
      `${f.id}  ${f.title}`,
      `  at: ${f.location.path}:${f.location.span.start_line}`,
      `  code: ${quote(f.location)}`,
      `  ${f.message}`,
      '  evidence chain (source first):',
      ...(f.witness ?? []).map((s, i) => `    ${i + 1}. ${s.note}  ${s.location.path}:${s.location.span.start_line}  edge ${s.edge}  \`${quote(s.location)}\``),
      '',
    ].join('\n');
}

async function sessionOver(source: string, steps: ScriptStep[]) {
  const repo = tempDir('hunterkai-evidence-');
  writeFiles(repo, { 'app/client.py': source });
  const at = (needle: string) => ({ path: 'app/client.py', line: lineOf(source, needle) });
  const engine = new RepoEngine(repo, () => [
    flowFinding({
      occurrence: 'hk1-0000000000000000000000d1',
      title: `SSRF: request data reaches post(auth="Bearer ${BEARER}")`,
      source: at('request.args'),
      steps: [at('postgres://'), at('login('), at('execute(')],
      sink: at('return post('),
    }),
  ]);
  engine.explainText = engineText(new Map([['app/client.py', source]]));
  const scanId = await engine.seed();
  return openSession({ repo, engine, scanId, trusted: true, steps });
}

function holdsNone(text: string, what: string): void {
  for (const secret of [...SECRETS, ...REMAINDERS]) assert.ok(!text.includes(secret), `${what} holds ${secret}`);
}

describe('secrets on evidence lines', () => {
  it('are in no chat request, event or history record', async () => {
    const { session, events, model, home, repo } = await sessionOver(CLIENT, [
      {
        calls: [
          { name: 'explain', input: { id: 'HK-0001' } },
          { name: 'list_findings' },
          { name: 'get_code', input: { id: 'HK-0001' } },
          { name: 'fix_note', input: { id: 'HK-0001' } },
          { name: 'coverage', input: { path_prefix: 'app/' } },
        ],
      },
      { text: 'HK-0001 sends request data to another service.' },
    ]);
    const result = await session.send('Explain HK-0001.');
    assert.equal(result.outcome, 'completed');
    assert.equal(model.requests.length, 2);
    for (const r of eventsOf(events, 'tool_result')) assert.equal(r.ok, true, `${r.name}: ${r.output}`);

    const sent = allText(model.requests);
    holdsNone(sent, 'a chat request');
    // The evidence itself is still there: places, code and what was masked.
    assert.match(sent, /app\/client\.py:3 {2}edge strict/);
    assert.match(sent, /lookup\(name, dsn=/);
    assert.ok(sent.includes(`postgres://app:${MASK_OPEN}masked secret, 16 chars`), sent);
    holdsNone(allText(events), 'an event');
    await session.close();
    holdsNone(readFileSync(historyFile(home.stateDir, repo, process.platform), 'utf8'), 'the history');
  });

  it('are in no fix request, and the consent data counts every mask of the request', async () => {
    const { session, model } = await sessionOver(CLIENT, [{ text: 'NO_FIX: the caller must choose the host.' }]);
    let consent: FixConsentRequest | undefined;
    session.subscribe((event) => {
      if (event.type !== 'fix_consent_request') return;
      consent = event.request;
      session.answerConsent(event.request.requestId, { allow: true });
    });
    const result = await session.fix('HK-0001');
    assert.equal(result.outcome, 'no-fix', JSON.stringify(result));
    assert.ok(consent);
    assert.equal(model.requests.length, 1);
    holdsNone(allText(model.requests), 'the fix request');
    holdsNone(allText(consent), 'the consent data');
    // Four lines of the excerpt, the title twice, the code line and four steps of the chain.
    assert.equal(consent.user.split(MASK_OPEN).length - 1, 11, consent.user);
    assert.equal(consent.maskedSecrets, 11);
    assert.deepEqual(consent.files.map((f) => f.maskedSecrets), [4]);
  });

  it('are masked when the engine cut the quoted line inside the secret', async () => {
    const pad = 'a'.repeat(QUOTED_BYTES);
    for (const [line, secret] of [
      [`run("${pad.slice(0, 150)}", dsn="postgres://app:${URL_PASSWORD}-${pad}@db/x")`, URL_PASSWORD],
      [`run("${pad.slice(0, 150)}", password="${LITERAL} ${pad}")`, LITERAL],
      [`run("${pad.slice(0, 120)}", key="-----BEGIN PRIVATE KEY-----\\nMIIEabcd0123${pad}")`, 'MIIEabcd0123'],
    ] as const) {
      const source = CLIENT.replace(/^ {4}login\(.*$/m, `    ${line}  # login(`);
      const { session, model } = await sessionOver(source, [
        { calls: [{ name: 'explain', input: { id: 'HK-0001' } }] },
        { text: 'Done.' },
      ]);
      await session.send('Explain HK-0001.');
      const sent = allText(model.requests);
      assert.ok(line.slice(0, QUOTED_BYTES).includes(secret), 'the quoted part holds the secret');
      assert.ok(!sent.includes(secret), sent);
      assert.match(sent, /app\/client\.py:4 {2}edge strict/);
      await session.close();
    }
  });
});

describe('maskEvidence', () => {
  it('masks a credential whose end was cut, with or without the mark of a cut', () => {
    for (const [line, secret] of [
      ['  code: connect("postgres://app:hal', 'hal'],
      ['    2. call  a.py:1  edge strict  `connect("postgres://app:halfpass… [12 more characters]`', 'halfpass'],
      ['    2. call  a.py:1  edge strict  `connect(password="half pass`', 'half pass'],
      ['  code: api_token = "h', '"h'],
      ['  code: password = "correct horse"', 'horse'],
      ['  code: const token = `correct horse`', 'horse'],
      ['    2. call  a.js:1  edge strict  `const token = `correct horse``', 'horse'],
      ['  code: key = "-----BEGIN EC PRIVATE KEY-----\\nMHcCAQ', 'MHcCAQ'],
    ] as const) {
      const masked = maskEvidence(line);
      assert.ok(!masked.text.includes(secret), `${line} -> ${masked.text}`);
      assert.equal(masked.count, 1, masked.text);
      assert.equal(masked.text.split(MASK_OPEN).length, 2, masked.text);
    }
    const step = maskEvidence('  1. call  a.py:1  edge strict  `f("https://u:pa… [9 more characters]`').text;
    assert.ok(step.endsWith('… [9 more characters]`'), step);
  });

  it('masks a credential inside another quoted value, in evidence and in the code of a fix request', () => {
    for (const [code, secrets] of [
      [`run(args="store --password='Winter Harbor Lake' -h " + host, shell=True)`, ['Winter Harbor Lake']],
      [`run(host, env={"DSN": "host=db passwd='winter harbor lake'"})`, ['winter harbor lake']],
      [`command = "store --password=\\"Winter Harbor Lake\\" -h " + host`, ['Winter Harbor Lake']],
      [`body = "{\\"user\\": \\"application\\", \\"password\\": \\"Winter Harbor Lake\\"}"`, ['Winter Harbor Lake']],
      [`command = "store --password='Winter Harbor " + suffix + "' -h db"`, ['Winter Harbor ']],
      [`run("store --password=\\"Winter Harbor " + suffix + "\\" -h db")`, ['Winter Harbor ']],
      [`pair = "a secret='first one' and a token='second one'"`, ['first one', 'second one']],
      // What stands after the closing quote of `url` reads as the value of `token` as well.
      ['open(url="https://h.example/?token=" or base, password="Winter Harbor Lake")', ['Winter Harbor Lake']],
      // A label or a parameter with a type before the name reads like a name with a type.
      [`message = "login failed: password='Winter Harbor Lake'"`, ['Winter Harbor Lake']],
      ['else: password = "Winter Harbor Lake"', ['Winter Harbor Lake']],
      ['def connect(host: str, password="Winter Harbor Lake"):', ['Winter Harbor Lake']],
    ] as const) {
      for (const masked of [maskLine(code), maskEvidence(`  code: ${code}`), maskEvidence(`    2. call  a.py:4  edge strict  \`${code}\``)]) {
        for (const secret of secrets) assert.ok(!masked.text.includes(secret), `${code} -> ${masked.text}`);
        assert.ok(masked.count >= secrets.length, masked.text);
        assert.equal(masked.text.split(MASK_OPEN).length - 1, masked.count, masked.text);
      }
    }
    const inside = maskLine(`run(args="store --password='Winter Harbor Lake' -h " + host, shell=True)`);
    assert.equal(inside.text, `run(args="store --password='${maskText(18)}' -h " + host, shell=True)`);
    assert.equal(inside.count, 1);
    const value = "a token='Winter Harbor' inside";
    assert.deepEqual(maskLine(`secret = "${value}"`), { text: `secret = "${maskText(value.length)}"`, count: 1 });
  });

  it('masks a quoted key and its value right after the label of the engine', () => {
    for (const code of ['"db_passwd": "Winter-Harbor-88"', "'aws_secret_access_key': 'Winter/Harbor+88',", '"db_passwd": "Winter-Harb']) {
      for (const line of [`  code: ${code}`, `    2. call  a.py:4  edge strict  \`${code}\``]) {
        const masked = maskEvidence(line);
        assert.ok(!masked.text.includes('Winter'), masked.text);
        assert.ok(masked.text.includes('db_passwd') || masked.text.includes('aws_secret_access_key'), masked.text);
        assert.equal(masked.count, 1, masked.text);
      }
    }
  });

  it('masks a credential cut off inside another cut value', () => {
    for (const code of ["const line = `store -h ${host} --password='Winter Harbor La", `run(args="store -h db --password='Winter Harbor La`]) {
      for (const line of [`  code: ${code}`, `    2. call  a.js:4  edge strict  \`${code}… [12 more characters]\``]) {
        const masked = maskEvidence(line);
        assert.ok(!masked.text.includes('Winter'), masked.text);
        assert.ok(masked.text.includes('store -h '), masked.text);
        assert.equal(masked.count, 1, masked.text);
      }
    }
  });

  it('masks the whole credential around a pair that has no end', () => {
    for (const code of [
      'client_secret = "Winter Harbor token=\\"x" + suffix',
      `client_secret = "Winter Harbor token='x y" + suffix`,
      `password = "it's Winter Harbor token='x y z"`,
    ]) {
      for (const line of [`  code: ${code}`, `    2. call  a.py:4  edge strict  \`${code}\``]) {
        const masked = maskEvidence(line);
        assert.ok(!masked.text.includes('Winter'), masked.text);
        assert.equal(masked.count, 1, masked.text);
      }
    }
  });

  it('writes masks the chat keeps as they are, whatever the quotes', () => {
    for (const code of ['const token = `correct horse`', 'const token = "correct horse"', "run('store --token=\\'correct horse\\'')"]) {
      const { text } = maskEvidence(`  code: ${code}`);
      assert.ok(text.includes(maskText(13)), text);
      assert.deepEqual(capToolText(text, 1000), { text, truncated: false });
    }
  });

  it('leaves a value that the engine masked as it is', () => {
    for (const secret of ['Pl4inT3xtPw', 'Zx8kQm2Vt7Rw4Yb9Nc6Hd3Jf5Lg1Ps0A', 'My pass phrase 88', 'k3yw0rd']) {
      const mask = maskSecret(secret);
      for (const code of [
        `run("store --user=root --password=${mask} db")`,
        `connect(user, password="${mask}")`,
        `{"api_key": "${mask}", "host": "db"}`,
        `headers = {'x-api-key': '${mask}'}`,
        `const token = \`${mask}`,
      ]) {
        for (const line of [code, `  code: ${code}`, `    2. call  a.py:4  edge strict  \`${code}\``]) {
          assert.deepEqual(maskEvidence(line), { text: line, count: 0 });
          assert.equal(redactor.redact(line), line);
        }
      }
      // What holds more than the mask may hold more of a secret.
      for (const [code, more] of [
        [`password = "${mask}-and-more"`, 'and-more'],
        [`password = "before-${mask}"`, 'before-'],
      ] as const) {
        assert.ok(!maskEvidence(code).text.includes(more), `${code} -> ${maskEvidence(code).text}`);
      }
    }
  });

  it('leaves the code that joins a value to a string as it is', () => {
    for (const code of [
      'url = "https://h.example/?token=" + token + "&host=" + host + "/x"',
      'message = "Password: " + user.name + " is wrong"',
      'message = "Password: ".concat(user.name, " is wrong")',
      'message = "Password: %s, " % user.name + " is wrong"',
      `sql = "SELECT * FROM users WHERE token='" + token + "'"`,
      'run("store --password=\\"" + password + "\\" -h " + host)',
      'post(url, "{\\"token\\": \\"" + token + "\\"}")',
    ]) {
      assert.deepEqual(maskLine(code), { text: code, count: 0 });
    }
  });

  it('leaves ordinary evidence as it is', () => {
    const text = [
      'HK-0001  SSRF: request data reaches an outgoing request',
      '  at: src/api_token/session.py:12 in src.api_token.session.password_reset',
      '  code: token = request.headers.get("Authorization")',
      '    1. request parameter  src/a.py:3  edge strict  `requests.get("http://localhost:8080`',
      '    2. call  src/a.py:4  edge wide  `password = form.password.data`',
      '  guards checked on the chop: ' + 'len(name) > 3 at src/a.py:9; '.repeat(300),
      '  spec atoms: py.flask.request.args (source, builtin)',
      '',
    ].join('\n');
    const masked = maskEvidence(text);
    assert.equal(masked.count, 0);
    assert.ok(masked.text === text, 'the text is unchanged');
  });

  it('stays fast on hostile text', () => {
    const started = performance.now();
    for (const hostile of [
      'token="'.repeat(20_000),
      `password='${'\\'.repeat(100_000)}`,
      'a://u:'.repeat(20_000),
      '-----BEGIN PRIVATE KEY-----'.repeat(4_000),
      `"${'k'.repeat(80)}": "`.repeat(2_000),
      `a="b='c=\`d=\\"e=\\'f=\\\``.repeat(4_000),
      `${'k'.repeat(80)}: ${'t'.repeat(30)}, ${'t'.repeat(25)}="`.repeat(1_000),
      `password="${'x'.repeat(1000)}' `.repeat(100),
    ]) {
      maskEvidence(hostile);
    }
    assert.ok(performance.now() - started < 5000, `${performance.now() - started} ms`);
  });
});

const ENGINE = process.env.HUNTERKAI_TEST_ENGINE;

const APP = `import subprocess

import requests
from flask import Flask, request

app = Flask(__name__)


@app.route("/status")
def status():
    host = request.args.get("host", "") or "postgres://app:${URL_PASSWORD}@db.internal/app"
    line = "ping -c 1 {}".format(host, password="${LITERAL}")
    return subprocess.run(line, shell=True, env={"Authorization": "Bearer ${BEARER}", "DSN": "host=db passwd='${NESTED}'"}).stdout
`;

describe('secrets on evidence lines, with a real engine', { skip: ENGINE ? false : 'set HUNTERKAI_TEST_ENGINE to an engine binary' }, () => {
  it('are in no chat, fix or judge request', async () => {
    const file = realpathSync(path.resolve(ENGINE as string));
    const digest = sha256(file);
    const repo = tempDir('hunterkai-evidence-');
    writeFiles(repo, { 'app.py': APP });
    const supervisor = new EngineSupervisor({
      launch: { command: file, args: ['serve'], engine: { path: file, realPath: file, sha256: digest, source: 'config' } },
      stateDir: path.join(tempDir(), 'state'),
      clientVersion: '0.1.0',
      env: process.env,
      platform: process.platform,
    });
    const engine = new EngineClient(supervisor, DEFAULT_TIMEOUTS);
    try {
      const { scan_id: scanId } = await engine.scan({ root: repo, config: { mode: 'offline', trusted: false } });
      const flow = (await engine.findings({ scan_id: scanId })).findings.find((f) => f.class === 'command-injection' && f.claim_type === 'flow');
      assert.ok(flow, 'the sample has a command injection');
      const raw = (await engine.explain({ id: flow.id, scan_id: scanId })).text;
      assert.match(raw, /subprocess\.run\(line, shell=True, env=\{"Authorization"/, 'the evidence quotes the line');

      const { session, model } = await openSession({
        repo,
        engine,
        scanId,
        trusted: true,
        steps: [
          { calls: ['explain', 'get_code'].map((name) => ({ name, input: { id: flow.id } })) },
          { text: 'It runs a shell command.' },
          { text: 'NO_FIX: not needed for this test.' },
        ],
      });
      assert.equal((await session.send('Explain it.')).outcome, 'completed');
      let masks = -1;
      session.subscribe((event) => {
        if (event.type !== 'fix_consent_request') return;
        masks = event.request.maskedSecrets;
        session.answerConsent(event.request.requestId, { allow: true });
      });
      assert.equal((await session.fix(flow.id)).outcome, 'no-fix');
      await session.close();
      assert.equal(model.requests.length, 3);
      holdsNone(allText(model.requests), 'a request');
      const fix = allText(model.requests[2]?.messages);
      assert.match(fix, /subprocess\.run\(line, shell=True/);
      assert.ok(masks >= 3, `${masks} masks`);
      assert.equal(fix.split(MASK_OPEN).length - 1, masks);
    } finally {
      await supervisor.shutdown();
    }

    const { fetch, calls } = scriptedAnthropic(() => 'decline');
    const home = testHome({ path: file, sha256: digest });
    const env = { ...home.env, HUNTERKAI_ANTHROPIC_API_KEY: 'sk-ant-api03-EVIDENCE-TEST-KEY-hunterkai-000000' };
    const judged = await runCli(['scan', repo, '--byok', '--budget', '1'], { env, deps: { fetch }, now: daysAfterShippedPrices(8) });
    assert.equal(judged.code, 0, judged.stderr);
    assert.ok(calls.length > 0, 'the judge was asked');
    holdsNone(allText(calls), 'a judge request');
  });
});
