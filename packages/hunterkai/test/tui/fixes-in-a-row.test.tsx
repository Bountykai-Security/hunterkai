/**
 * `/fix` over the real chat session: the app, the session, the files on disk and an in-memory
 * engine that numbers the findings anew in every scan. Only the model and the engine are fakes.
 */

import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, it } from 'node:test';

import { listBackups } from '../../src/chat/fix/backup.js';
import { createChatSession } from '../../src/chat/session.js';
import type { ChatModelRequest } from '../../src/chat/model/types.js';
import { App } from '../../src/tui/app.js';
import { AppController } from '../../src/tui/app-controller.js';
import { ChatEventRelay, adaptChatSession } from '../../src/tui/chat-port.js';
import type { AppServices, FindingList, ScanOutcome, ScanRequest } from '../../src/tui/services.js';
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
import { EVERY_FEATURE, FakeServices, KEYS, openScreen, settle, waitUntil } from '../support/app-fakes.js';
import { tempDir } from '../support/helpers.js';
import { renderForTest, type Rendered } from '../support/ink-harness.js';

const NAMES = ['accounts', 'invoices', 'reports'];
const UNSAFE = `    cur.execute("SELECT * FROM t WHERE name = '" + name + "'")`;
const SAFE = '    cur.execute("SELECT * FROM t WHERE name = ?", (name,))';
const occurrence = (name: string): string => `hk1-0000000000000000000000c${NAMES.indexOf(name) + 1}`;
const fileOf = (name: string): string => `app/${name}.py`;
const source = (name: string): string => [`def find_${name}(cur, request):`, '    name = request.args["name"]', UNSAFE, '    return cur.fetchall()', ''].join('\n');

/** One finding for each file that still puts the name into the query text. */
const RULE: FindingRule = (files) =>
  NAMES.flatMap((name) => {
    const text = files.get(fileOf(name)) ?? '';
    if (!text.includes(`'" + name + "'`)) return [];
    const at = (needle: string) => ({ path: fileOf(name), line: lineOf(text, needle) });
    return [flowFinding({ occurrence: occurrence(name), title: `SQL injection in ${name}`, source: at('request.args'), sink: at('cur.execute(') })];
  });

/** The files a request to the model holds code of. */
function filesIn(request: ChatModelRequest): string[] {
  const text = JSON.stringify(request.messages);
  return NAMES.filter((name) => text.includes(`find_${name}`));
}

/** Answers with a change of the file the request is about, whichever that is. */
const answer =
  (line = SAFE): ScriptStep =>
  (request) => {
    const file = fileOf(filesIn(request)[0] ?? 'none');
    const diff = [`--- a/${file}`, `+++ b/${file}`, '@@ -2,3 +2,3 @@', '     name = request.args["name"]', `-${UNSAFE}`, `+${line}`, '     return cur.fetchall()'];
    return { text: ['The name is a bound parameter now.', '', '```diff', ...diff, '```'].join('\n') };
  };

/** Services whose scans, findings and chat work on a repository on disk. */
class RepositoryServices extends FakeServices {
  readonly engine: RepoEngine;
  readonly home = chatHome();

  constructor(
    readonly root: string,
    readonly scripted: ScriptedModel,
  ) {
    super();
    this.engine = new RepoEngine(root, RULE);
    this.repo = { root, trusted: true, canTrust: true };
    this.settings = { ...this.settings, mode: 'byok' };
    this.model = { ...this.model, keySource: 'environment' };
  }

  override async scan(request: ScanRequest): Promise<ScanOutcome> {
    const result = await this.engine.scan({ root: this.root, config: { mode: 'offline', trusted: true } });
    return { scanId: result.scan_id, root: this.root, audit: request.audit, trusted: true, summary: result.summary };
  }

  override async findings(scanId: string): Promise<FindingList> {
    const page = await this.engine.findings({ scan_id: scanId, limit: 1000 });
    return { findings: page.findings, total: page.total };
  }

  override openChat: AppServices['openChat'] = async (request, onEvent) => {
    await trust(this.home, this.root);
    const relay = new ChatEventRelay();
    const session = await createChatSession({
      root: request.root,
      mode: 'byok',
      budgetUsd: request.budgetUsd,
      ...(request.scanId !== undefined ? { scanId: request.scanId } : {}),
      context: chatContext(this.home),
      engine: this.engine,
      chatModel: chatModel(this.scripted, PRICE),
      sleep: async () => undefined,
      onEvent: relay.emit,
    });
    return adaptChatSession(session, onEvent, relay);
  };
}

const opened: Rendered[] = [];

afterEach(() => {
  for (const ui of opened.splice(0)) ui.unmount();
});

async function openApp(steps: ScriptStep[]) {
  const root = tempDir('hunterkai-app-fixes-');
  writeFiles(root, Object.fromEntries(NAMES.map((name) => [fileOf(name), source(name)])));
  const services = new RepositoryServices(root, new ScriptedModel(steps));
  const controller = new AppController(services, { version: '0.1.0', features: EVERY_FEATURE });
  const ui = renderForTest(<App controller={controller} services={services} />, 100, 40);
  opened.push(ui);
  await controller.start();
  await settle();
  const until = (text: string | RegExp) =>
    waitUntil(
      () => (typeof text === 'string' ? ui.frame().includes(text) : text.test(ui.frame())),
      () => ui.frame(),
    );
  const content = (name: string): string => readFileSync(path.join(root, 'app', `${name}.py`), 'utf8');
  /** The findings on screen, "HK-0001 accounts" for each. */
  const listed = async (scan: string): Promise<string[]> => {
    await ui.submit('/findings');
    await until('Enter  read it');
    const overlay = controller.getSnapshot().overlay;
    assert.equal(overlay?.kind === 'findings' ? overlay.scanId : undefined, scan);
    const found = rowsOf(ui.frame());
    await ui.type(KEYS.escape, 80);
    return found;
  };
  const approve = async (): Promise<void> => {
    await until('Send this request?');
    await ui.type('y');
    await until('Apply this change to your files?');
    await ui.type('y');
  };
  return { ui, controller, services, until, content, listed, approve };
}

/** The findings of the list on screen, "HK-0001 accounts" for each. */
function rowsOf(frame: string): string[] {
  return [...openScreen(frame).matchAll(/SQL injection in (\w+).*?(HK-\d{4})/g)].map((m) => `${m[2]} ${m[1]}`);
}

/** Make the next scan of the session wait until the returned function is called. */
function holdRescan(services: RepositoryServices): () => void {
  let release: () => void = () => undefined;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const scan = services.engine.scan.bind(services.engine);
  services.engine.scan = async (...args) => {
    await gate;
    return scan(...args);
  };
  return release;
}

describe('two fixes in a row', () => {
  it('each acts on the finding the list on screen shows', async () => {
    const { ui, controller, services, until, content, listed, approve } = await openApp([answer(), answer()]);
    const model = services.scripted;
    await ui.submit('/scan');
    await until('Scan s-repo-1 took');
    assert.deepEqual(await listed('s-repo-1'), ['HK-0001 accounts', 'HK-0002 invoices', 'HK-0003 reports']);

    await ui.submit('/fix HK-0001');
    await approve();
    await until('The list is now that of the re-scan: 2 findings, numbered anew.');
    assert.deepEqual(filesIn(model.requests[0] as ChatModelRequest), ['accounts']);
    assert.equal(content('accounts'), source('accounts').replace(UNSAFE, SAFE));
    assert.equal(content('invoices'), source('invoices'));
    assert.equal(content('reports'), source('reports'));
    assert.match(ui.frame(), /· 2 findings/, 'the count follows the re-scan');
    assert.deepEqual(controller.getSnapshot().findingIds, ['HK-0001', 'HK-0002']);
    assert.deepEqual(await listed('s-repo-2'), ['HK-0001 invoices', 'HK-0002 reports']);

    // HK-0002 named the invoices in the first scan; on screen it is the reports now.
    await ui.submit('/fix HK-0002');
    await approve();
    await until('The list is now that of the re-scan: 1 finding, numbered anew.');
    assert.deepEqual(filesIn(model.requests[1] as ChatModelRequest), ['reports']);
    assert.equal(content('reports'), source('reports').replace(UNSAFE, SAFE));
    assert.equal(content('invoices'), source('invoices'), 'the file of the earlier HK-0002 is untouched');
    assert.deepEqual(await listed('s-repo-3'), ['HK-0001 invoices']);
    assert.equal(model.requests.length, 2);
  });

  it('does not call a finding fixed when the changed file could not be analysed in full', async () => {
    const { ui, services, until, content, approve } = await openApp([answer(SAFE.slice(0, -1))]);
    // Like the engine: a file with an open bracket is analysed in part, and gives no finding here.
    services.engine.fileStatus = (text) =>
      text.split('(').length === text.split(')').length ? { status: 'analysed' } : { status: 'partial', reason: 'parse-errors', ranges: [{ start: 0, end: 1 }] };
    await ui.submit('/scan');
    await until('Scan s-repo-1 took');
    await ui.submit('/fix HK-0002');
    await approve();
    await until('numbered anew');
    assert.equal(content('invoices'), source('invoices').replace(UNSAFE, SAFE.slice(0, -1)), 'the change is applied, open bracket and all');
    const said = ui.frame().replace(/\s+/g, ' ');
    assert.ok(
      said.includes(
        'Applied. HK-0002 is no longer listed, but HunterKai could not analyse all of the changed code (app/invoices.py). Review the change yourself.',
      ),
      said,
    );
    assert.doesNotMatch(said, /no longer reports/);
  });

  it('counts the findings of the re-scan as /findings lists them', async () => {
    const { ui, services, until, listed, approve } = await openApp([answer()]);
    // Like the engine: test code counts in the summary, and the list leaves it out.
    const { scan, findings } = services.engine;
    services.engine.scan = async (...args) => {
      const result = await scan.apply(services.engine, args);
      return { ...result, summary: { ...result.summary, test_scope: { total: 1, by_tier: [['candidate', 1]] } } };
    };
    services.engine.findings = async (params) => {
      const page = await findings.call(services.engine, { ...params, offset: 0, limit: 1000 });
      const kept = page.findings.filter((f) => f.location.path !== fileOf('reports'));
      return { ...page, total: kept.length, findings: kept.slice(params.offset ?? 0) };
    };
    await ui.submit('/scan');
    await until('Scan s-repo-1 took');
    await ui.submit('/fix HK-0001');
    await approve();
    await until('numbered anew');
    assert.match(
      ui.frame().replace(/\s+/g, ' '),
      /The list is now that of the re-scan: 1 finding, numbered anew\. \/findings shows them\. 1 more in test, fixture or example code is not in the list\./,
    );
    assert.deepEqual(await listed('s-repo-2'), ['HK-0001 invoices']);
  });

  it('gives no count when the findings of the re-scan could not be read', async () => {
    const { ui, services, until, approve } = await openApp([answer()]);
    await ui.submit('/scan');
    await until('Scan s-repo-1 took');
    services.findings = async () => {
      throw new Error('engine stopped');
    };
    await ui.submit('/fix HK-0001');
    await approve();
    await until('The list is now that of the re-scan, numbered anew. /findings shows it.');
  });

  it('names the folder with the files as they were before', async () => {
    const { ui, services, until, approve } = await openApp([answer()]);
    await ui.submit('/scan');
    await until('Scan s-repo-1 took');
    await ui.submit('/fix HK-0002');
    await approve();
    await until('numbered anew');
    const [backup] = await listBackups(services.home.stateDir, services.root, process.platform);
    assert.ok(backup !== undefined);
    // The line wraps, so compare without white space.
    const sentence = `The files as they were before are in ${backup.dir} (manifest.json names each one).`;
    assert.ok(ui.frame().replace(/\s/g, '').includes(sentence.replace(/\s/g, '')), ui.frame());
    assert.ok(existsSync(path.join(backup.dir, 'manifest.json')));
    assert.equal(readFileSync(path.join(backup.dir, 'files', '0.bin'), 'utf8'), source('invoices'));
  });

  it('names the finding by its id in the re-scan when it is still listed', async () => {
    // The first file is fixed on disk by hand, and the change to the second checks nothing.
    const { ui, services, until, approve } = await openApp([answer(`${UNSAFE}  # checked by the caller`)]);
    await ui.submit('/scan');
    await until('Scan s-repo-1 took');
    writeFiles(services.root, { [fileOf('accounts')]: source('accounts').replace(UNSAFE, SAFE) });
    await ui.submit('/fix HK-0002');
    await approve();
    await until('Applied. HunterKai still lists this finding.');
    await until('numbered anew. This finding is HK-0001 there.');
  });

  it('puts the re-scan in a findings list that is open when it finishes', async () => {
    const { ui, services, until, approve } = await openApp([answer()]);
    await ui.submit('/scan');
    await until('Scan s-repo-1 took');
    const release = holdRescan(services);
    await ui.submit('/fix HK-0001');
    await approve();
    await until('Applying the change');
    await ui.submit('/findings');
    await until('3 findings: 3 ');
    await ui.type(KEYS.down);
    await ui.type(KEYS.enter);
    await until('2 of 3');
    release();
    await until('2 findings in ');
    await until('The open findings list now shows scan s-repo-2, which numbers its findings anew.');
    assert.deepEqual(rowsOf(ui.frame()), ['HK-0001 invoices', 'HK-0002 reports']);
    assert.match(ui.frame(), /1 of 2/, 'the list starts at its top');
  });

  it('closes a findings list that is open when the findings of the re-scan cannot be read', async () => {
    const { ui, services, until, approve } = await openApp([answer()]);
    await ui.submit('/scan');
    await until('Scan s-repo-1 took');
    const release = holdRescan(services);
    await ui.submit('/fix HK-0001');
    await approve();
    await until('Applying the change');
    await ui.submit('/findings');
    await until('3 findings: 3 ');
    services.findings = async () => {
      throw new Error('engine stopped');
    };
    release();
    await until('cannot load the findings: engine stopped');
    await until('The open findings list was closed: it was of scan s-repo-1.');
    await until('ask about the code');
  });

  it('names the finding and its place on both screens that ask', async () => {
    const { ui, until } = await openApp([answer()]);
    await ui.submit('/scan');
    await until('Scan s-repo-1 took');
    await ui.submit('/fix HK-0003');
    await until('Send this request?');
    const about = 'SQL injection in reports · app/reports.py:3';
    const box = (): string => openScreen(ui.frame());
    assert.ok(box().includes(`For:   ${about}`), box());
    await ui.type('y');
    await until('Apply this change to your files?');
    assert.ok(box().includes(`Finding: ${about}`), box());
  });

  it('refuses an id that is not in the list, and a fix on a scan the files have left behind', async () => {
    const { ui, services, until, approve } = await openApp([answer()]);
    await ui.submit('/scan');
    await until('Scan s-repo-1 took');
    await ui.submit('/fix HK-0009');
    await until('HK-0009 is not in the list of scan s-repo-1');
    services.engine.scan = async () => {
      throw new Error('engine stopped');
    };
    await ui.submit('/fix HK-0001');
    await approve();
    await until('Applied. No re-scan result came back');
    await ui.submit('/fix HK-0002');
    await until('Your files changed after the last scan: run /scan first');
    assert.equal(services.scripted.requests.length, 1);
  });
});
