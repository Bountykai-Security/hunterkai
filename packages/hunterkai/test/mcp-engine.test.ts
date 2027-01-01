/**
 * The MCP server against a real engine build: the whole agent workflow, with every claim atom
 * built only from what the tools rendered, as a host would.
 *
 * Runs when `HUNTERKAI_TEST_ENGINE` names an engine binary (for example
 * `target/debug/hunterkai-engine` after `cargo build -p hunterkai-engine`); skipped otherwise, so
 * the package's tests need no Rust toolchain.
 */

import assert from 'node:assert/strict';
import { mkdirSync, realpathSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';

import { DEFAULT_TIMEOUTS, EngineClient } from '../src/engine/client.js';
import { EngineSupervisor } from '../src/engine/supervisor.js';
import { createMcpServer } from '../src/mcp/server.js';
import type { Finding, ProgressParams } from '../src/types.js';
import { heldPrograms, writeFiles } from './support/held-programs.js';
import { sha256, tempDir, testHome } from './support/helpers.js';

const ENGINE = process.env.HUNTERKAI_TEST_ENGINE;

const VIEWS = `from flask import Flask, request

from app.pages import page_of

app = Flask(__name__)


@app.route("/users")
def users():
    name = request.args.get("name", "")
    return page_of(name)
`;

const PAGES = `from flask import render_template_string


def page_of(name):
    return render_template_string(f"<h1>{name}</h1>")
`;

function text(result: unknown): string {
  return ((result as { content?: Array<{ text?: string }> }).content ?? []).map((c) => c.text ?? '').join('\n');
}

function match(source: string, pattern: RegExp): RegExpMatchArray {
  const m = source.match(pattern);
  assert.ok(m, `${String(pattern)} not found in:\n${source}`);
  return m;
}

/** The MCP server over the engine under test, and a host connected to it. */
async function hosted() {
  const engine = realpathSync(path.resolve(ENGINE as string));
  let onProgress: ((p: ProgressParams) => void) | undefined;
  const supervisor = new EngineSupervisor({
    launch: { command: engine, args: ['serve'], engine: { path: engine, realPath: engine, sha256: sha256(engine), source: 'config' } },
    stateDir: path.join(tempDir(), 'state'),
    clientVersion: '0.1.0',
    env: process.env,
    platform: process.platform,
    onProgress: (p) => onProgress?.(p),
  });
  const engineClient = new EngineClient(supervisor, DEFAULT_TIMEOUTS);
  const mcp = createMcpServer({
    version: '0.1.0',
    engine: async () => engineClient,
    prepareScan: async (target) => ({ root: realpathSync(target), trusted: false }),
    scanWaitMs: 120_000,
  });
  onProgress = mcp.onProgress;
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await mcp.server.connect(serverSide);
  const client = new Client({ name: 'test-host', version: '1.0.0' });
  await client.connect(clientSide);
  return {
    engineClient,
    call: async (name: string, args: Record<string, unknown>): Promise<string> => {
      const result = await client.callTool({ name, arguments: args });
      assert.ok(!result.isError, `${name}: ${text(result)}`);
      return text(result);
    },
    refused: async (name: string, args: Record<string, unknown>): Promise<string> => {
      const result = await client.callTool({ name, arguments: args });
      assert.equal(result.isError, true, `${name}: ${text(result)}`);
      return text(result);
    },
    fixFindings: async (): Promise<string> => {
      const { messages } = await client.getPrompt({ name: 'fix_findings' });
      const content = messages[0]?.content;
      return content?.type === 'text' ? content.text : assert.fail('not a text');
    },
    close: async (): Promise<void> => {
      await client.close();
      await mcp.server.close();
      await supervisor.shutdown();
    },
  };
}

/** A route of its own in a file of its own: a query or a command from request data. */
const route = (name: string, body: string): string => `import sqlite3
import subprocess

from flask import Flask, abort, request

app = Flask(__name__)


@app.route("/${name}")
def ${name}():
    value = request.args["value"]
${body}
`;

describe('MCP server on a real engine', { skip: ENGINE ? false : 'set HUNTERKAI_TEST_ENGINE to an engine binary' }, () => {
  it('hands the findings to an agent as a task, and says afterwards what is left of them', async () => {
    const repo = tempDir('hunterkai-repo-');
    const write = (name: string, body: string): void => writeFileSync(path.join(repo, `${name}.py`), route(name, body));
    write('fixed', '    return str(sqlite3.connect("a.db").execute("SELECT 1 FROM t WHERE n = \'" + value + "\'").fetchall())');
    write('same', '    return subprocess.check_output("ping -c 1 " + value, shell=True)');
    write('checked', '    return subprocess.check_output("nslookup " + value, shell=True)');
    write('broken', '    return subprocess.check_output("host " + value, shell=True)');
    const { call, refused, fixFindings, close } = await hosted();
    try {
      assert.match(await fixFindings(), /^HunterKai has no finished scan of this project that it can read\./);
      const first = match(await call('scan', { path: repo }), /^scan (\S+): done/m)[1] ?? '';
      const task = await fixFindings();
      assert.match(task, /This message holds 4 findings, the most severe first/);
      for (const name of ['fixed', 'same', 'checked', 'broken']) assert.match(task, new RegExp(`^- Place: \`${name}\\.py:\\d+\`, in \`${name}\\.${name}\`$`, 'm'), name);
      assert.ok(task.includes(`\`compare_scans\` with \`earlier\` set to \`${first}\``), task);
      assert.match(await refused('compare_scans', {}), /is the only scan of this folder that this session knows/);

      write('fixed', '    return str(sqlite3.connect("a.db").execute("SELECT 1 FROM t WHERE n = ?", (value,)).fetchall())');
      write('checked', '    if value not in ("a.example", "b.example"):\n        abort(404)\n    return subprocess.check_output("nslookup " + value, shell=True)');
      write('broken', '    return subprocess.check_output("host " + value, shell=True))');
      write('fresh', '    return str(eval(value))');
      const second = match(await call('scan', { path: repo }), /^scan (\S+): done/m)[1] ?? '';
      const compared = await call('compare_scans', {});
      assert.ok(compared.startsWith(`scan ${second} compared with the earlier scan ${first}\n`), compared);
      assert.match(compared, /^No longer found: 1\n {2}HK-\d+ .* fixed\.py:\d+$/m);
      assert.match(compared, /^Still found: 1\n {2}HK-\d+ .* same\.py:\d+$/m);
      assert.match(compared, /^New \(with the ids of the new scan\): 1\n {2}HK-\d+ .* fresh\.py:\d+$/m);
      const unclear = match(compared, /^Cannot tell: 2\n((?: {2}.*\n)+)/m)[1] ?? '';
      assert.match(unclear, / checked\.py:\d+\n {4}HunterKai still reports it\b/);
      assert.match(unclear, / broken\.py:\d+\n {4}HunterKai could not analyse all of broken\.py/);
      assert.match(compared, /^The new scan could not analyse all of broken\.py, so findings can be missing there\./m);
      assert.equal(await call('compare_scans', { earlier: first, later: second }), compared);

      // The engine itself knows which folder a scan read.
      const other = tempDir('hunterkai-repo-');
      writeFileSync(path.join(other, 'a.py'), 'x = 1\n');
      const third = match(await call('scan', { path: other }), /^scan (\S+): done/m)[1] ?? '';
      assert.match(await refused('compare_scans', { earlier: first, later: third }), /did not read .*Two scans can be compared when both read the same folder/);
      assert.match(await refused('compare_scans', { earlier: '20200101T000000Z-00000000', later: second }), /HunterKai has no scan 20200101T000000Z-00000000/);
    } finally {
      await close();
    }
  });

  it('lists every candidate of a scan page by page, as many as its report counts', async () => {
    const repo = tempDir('hunterkai-repo-');
    const views = Array.from(
      { length: 70 },
      (_v, i) => `
@app.route("/ping/${i}")
def ping_${i}():
    return subprocess.check_output("ping -c 1 " + request.args["host_${i}"], shell=True)
`,
    );
    writeFileSync(path.join(repo, 'app.py'), `import subprocess\n\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n${views.join('\n')}`);
    const { call, engineClient, close } = await hosted();
    try {
      const scanned = await call('scan', { path: repo });
      assert.ok(scanned.includes(`\nfolder: ${repo}\n`), scanned);
      const scan_id = match(scanned, /scan (\S+): done/)[1] as string;
      const total = Number(match(scanned, /candidate, not yet judged: (\d+)/)[1]);
      assert.ok(total >= 70, scanned);
      const report = JSON.parse((await engineClient.report({ scan_id, format: 'json' })).content ?? '') as { findings: Finding[] };
      const reported = report.findings.filter((f) => f.tier === 'candidate').map((f) => f.id);
      assert.equal(reported.length, total, 'the report holds as many');

      const ids: string[] = [];
      for (let offset = 0; ids.length < total; offset = ids.length) {
        const page = await call('top_candidates', { scan_id, offset });
        const listed = page.match(/^HK-\d+/gm) ?? [];
        assert.ok(listed.length > 0, page);
        ids.push(...listed);
        assert.match(page, new RegExp(`^candidates ${offset + 1} to ${ids.length} of ${total} in scan`));
        assert.match(page, ids.length < total ? new RegExp(`with offset ${ids.length}\\]$`) : /\[end of the list: [^\n]*\]\nNext: [^\n]+$/);
      }
      assert.deepEqual([...ids].sort(), [...reported].sort());
      // The report itself lists a few findings of a rule and counts the rest.
      assert.match(await call('report', { scan_id }), new RegExp(`\\n${total - 5} more not listed: ${total - 5} py\\.command-injection\\.`));
    } finally {
      await close();
    }
  });

  it('gives an agent what held rules find: counted, listed on request, and in the task', async () => {
    const engine = realpathSync(path.resolve(ENGINE as string));
    const programs = await heldPrograms(testHome({ path: engine, sha256: sha256(engine) }).env);
    const repo = tempDir('hunterkai-repo-');
    writeFiles(repo, programs);
    writeFileSync(path.join(repo, 'listed.py'), route('listed', '    return subprocess.check_output("ping -c 1 " + value, shell=True)'));
    const { call, engineClient, fixFindings, close } = await hosted();
    try {
      const scan_id = match(await call('scan', { path: repo }), /^scan (\S+): done/m)[1] ?? '';
      const { findings } = await engineClient.findings({ scan_id, limit: 1000 });
      const held = findings.filter((finding) => finding.blocking_cause === 'held-rule').map((finding) => finding.id);
      const others = findings.filter((finding) => finding.tier === 'candidate').map((finding) => finding.id);
      assert.ok(held.length > 1 && others.length > 0);
      const last = await call('top_candidates', { scan_id });
      assert.match(last, /^All of them are of rules that still raise [^\n]* tier "held" lists exactly those\. Look there after the listed findings, when the user wants a thorough look or before a push\.$/m);
      assert.ok(!held.some((id) => last.includes(id)));

      const ids: string[] = [];
      for (let offset = 0; offset < held.length; offset += 1) ids.push(...((await call('top_candidates', { scan_id, tier: 'held', offset, limit: 1 })).match(/^HK-\d+/gm) ?? []));
      assert.deepEqual(ids, held);
      const [task = '', part = ''] = (await fixFindings()).split('\n## Less sure\n');
      assert.deepEqual(part.match(/^### HK-\d+/gm)?.map((line) => line.slice(4)).sort(), [...held].sort());
      for (const id of others) assert.match(task, new RegExp(`^## \\d+\\. ${id}: `, 'm'));
    } finally {
      await close();
    }
  });

  it('lets a host judge a candidate from tool output alone', async () => {
    const repo = tempDir('hunterkai-repo-');
    mkdirSync(path.join(repo, 'app'));
    writeFileSync(path.join(repo, 'app', 'views.py'), VIEWS);
    writeFileSync(path.join(repo, 'app', 'pages.py'), PAGES);
    const { call, close } = await hosted();
    try {
      const scanned = await call('scan', { path: repo });
      const scan_id = match(scanned, /scan (\S+): done/)[1] as string;

      const top = await call('top_candidates', { scan_id });
      const id = match(top, /(HK-\d{4})\b[^\n]*Server-side template injection/)[1] as string;

      const slice = await call('get_slice', { scan_id, id });
      const witness = match(slice, /witness id (w-\d+)/)[1] as string;
      const source = Number(match(slice, /^ {2}(\d+) source /m)[1]);
      const sink = Number(match(slice, /^ {2}(\d+) sink /m)[1]);
      const sourceAtom = match(slice, /^ {2}\d+ source source `([^`]+)`/m)[1] as string;
      assert.match(slice, /data lands in template source text/);

      const expanded = await call('expand', { scan_id, node: sink });
      assert.match(expanded, /app\/pages\.py:5:12 in app\.pages\.page_of \(function \d+\)/);
      assert.match(expanded, /next on the witness: none \(this is the sink\)/);
      const guards = await call('guards', { scan_id, node: sink });
      assert.match(guards, /never proves that a check dominates/);
      assert.match(guards, /an `unguarded` atom citing this witness verifies/);
      const callers = await call('callers', { scan_id, node: sink });
      assert.match(callers, /callers of app\.pages\.page_of/);
      assert.match(callers, /in app\.views\.users \(function \d+\): direct call, edge strict; witnesses entering the callee/);
      const atSource = await call('expand', { scan_id, node: source });
      const view = Number(match(atSource, /in app\.views\.users \(function (\d+)\)/)[1]);
      const routes = await call('callers', { scan_id, function: view });
      assert.match(routes, /registered as a handler at app\/views\.py:8:1/);

      // A claim citing another scan does not verify and raises nothing.
      const foreign = await call('validate_finding', {
        scan_id,
        id,
        atoms: [{ atom: 'source_controlled', source: { scan_id: 's-another-scan', node: source }, spec_atom: sourceAtom }],
      });
      assert.match(foreign, /not verified \(the atom cites another scan\)/);
      assert.match(foreign, /candidate, judged, not raised \(blocking cause: judge-unconfirmed\)/);
      assert.doesNotMatch(foreign, /not yet judged/);

      const atoms = [
        { atom: 'flows', source: { scan_id, node: source }, sink: { scan_id, node: sink }, class: 'template-injection', witness },
        { atom: 'source_controlled', source: { scan_id, node: source }, spec_atom: sourceAtom },
        { atom: 'reaches_position', sink: { scan_id, node: sink }, position: 'template-source' },
        { atom: 'no_class_sanitizer', witness, class: 'template-injection' },
        { atom: 'unguarded', witness, guard_kinds: [] },
      ];
      const decline = { atom: 'decline', reason: 'insufficient-context' };
      const note = { atom: 'judgement_note', code: 'reviewed' };
      // Whatever else verified, a declined finding is not raised, and a note alone takes the place of claims.
      for (const judged of [[...atoms, decline], [decline], [note]]) {
        assert.match(await call('validate_finding', { scan_id, id, atoms }), /tier the engine now records: agent-observed/);
        const answer = await call('validate_finding', { scan_id, id, atoms: judged });
        assert.match(answer, /(?:decline: recorded \(a declined finding is not raised\)|judgement_note: recorded \(a note is not a claim\))$/m);
        assert.match(answer, /tier the engine now records: candidate, judged, not raised/);
      }

      const claims = await call('validate_finding', { scan_id, id, atoms });
      assert.match(claims, /re-checked 5 claim atoms; 5 verified/);
      assert.match(claims, /tier the engine now records: agent-observed/);

      const listed = await call('list_validated', { scan_id });
      assert.match(listed, new RegExp(`${id} {2}agent-observed`));
      assert.match(listed, /5 of 5 atoms verified, submitted by an agent host/);
      assert.doesNotMatch(listed, /Confirmed/);
    } finally {
      await close();
    }
  });
});
