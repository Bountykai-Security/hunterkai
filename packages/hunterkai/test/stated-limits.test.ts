/**
 * The published documentation says what a reader relies on: what a report does not list, what can be
 * missing, and what a command needs. Each test names statements that must stand in a document, or
 * that must not come back.
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import { configFile } from '../src/config.js';
import { packageInfo } from '../src/package-info.js';
import { hunterkaiDirs } from '../src/paths.js';
import { POLICIES_DIR } from '../src/policy.js';
import { trustFile } from '../src/trust.js';

const repositoryRoot = path.join(packageInfo().root, '..', '..');

/** A document of the repository, each run of white space as one space. */
function text(file: string): string {
  return readFileSync(path.join(repositoryRoot, file), 'utf8').replace(/\s+/g, ' ');
}

/** `file` holds every one of `statements`. */
function says(file: string, ...statements: string[]): void {
  const document = text(file);
  assert.deepEqual(statements.filter((statement) => !document.includes(statement)), [], file);
}

describe('stated limits', () => {
  it('promises no more than a report prints and a finished scan records', () => {
    says('README.md', 'every scan report that lists a finding says so', 'every finished scan records what it could not analyse');
    says('CHANGELOG.md', 'We fixed some of the largest causes we found.');
    for (const file of ['README.md', 'CHANGELOG.md']) {
      assert.doesNotMatch(text(file), /and every report (?:that lists a finding )?says so|every scan records/, file);
    }
    // Without a scan id or a bundle, `verify` ends with a usage error.
    says('README.md', '`hunterkai verify <scan id>`');
    assert.doesNotMatch(text('README.md'), /`hunterkai verify`/);
  });

  it('says how a violation of a route policy fails a job', () => {
    // A violation is held at Plausible, so the recommended list alone never fails on it.
    const advice = 'add `plausible` to `--fail-on`. It then fails on every other Plausible finding too.';
    says('docs/reference.md', 'No finding gets `validated-policy` in this version', advice);
    says('docs/continuous-integration.md', advice);
  });

  it('says that only some fix notes have more code, and only some tell when a finding does not apply', () => {
    for (const file of ['README.md', 'docs/reference.md']) says(file, 'can add code examples and, for some findings, when they do not apply');
  });

  it('says which uploads and which HTML give no finding', () => {
    says('README.md', "candidate, when the code itself shows that the file keeps the client's name in a folder the application serves", 'the type and size of an uploaded file');
    says('README.md', 'does not recognise a relative path, such as `static/uploads`, or one made from `app.root_path` as the folder that Flask serves');
    for (const file of ['README.md', 'docs/supported-frameworks.md']) {
      assert.match(text(file), /returns HTML as a plain string gives no cross-site scripting finding/, file);
    }
  });

  it('names the frequent reasons for a Plausible finding, and does not call the list complete', () => {
    says('README.md', 'Among the findings held at Plausible, each with its reason:', 'went by the name of the method', 'data that is stored first, for example in a database, and read later', 'whose origin HunterKai does not see');
    says('docs/supported-frameworks.md', 'it goes by the name of the method');
  });

  it('says what an old Node.js means, and how to name the scanned folder', () => {
    says('README.md', 'You need Node.js 22 or newer. With an older one, npm only warns and leaves the engine out', 'hunterkai explain HK-0001 --path ./their-repo');
  });

  it('names what is evaluated less exactly, or read only in part', () => {
    says('README.md', 'The type of a route parameter is not evaluated in Flask and Django.', 'Request data in one field can count as being in all.');
    for (const file of ['README.md', 'docs/reference.md']) assert.match(text(file), /parser does not know(?: every valid form of TypeScript and JSX)?\./, file);
    // What the parser cannot read is not always a mistake in the code.
    for (const file of ['README.md', 'docs/reference.md', 'docs/continuous-integration.md']) assert.doesNotMatch(text(file), /syntax error/, file);
  });

  it('says that a scan which reached a work limit can miss findings, and where that is written', () => {
    for (const file of ['README.md', 'docs/reference.md']) {
      assert.match(text(file), /findings can be missing[^.]*\. The coverage ledger in the JSON report names the limit as `capped`\. The text report says it only in some cases: it counts the files that a limit cut off/, file);
      assert.doesNotMatch(text(file), /text report does not mention it/, file);
    }
    says('README.md', 'when there are findings, it does not say that a limit stopped a stage of the scan.');
    says('docs/reference.md', 'it says that a limit stopped a stage of the scan only when the scan has no finding at all.');
  });

  it('says what PowerShell does to a report in a pipe, and the line that repairs it', () => {
    says('docs/platforms-and-windows.md', 'not with `>` or a pipe', '[Console]::OutputEncoding = [Text.Encoding]::UTF8', 'chcp 65001');
  });

  it('leads an agent to the misuse and the Plausible findings, not to the candidates only', () => {
    const guide = 'docs/coding-agents.md';
    // The prompt is a quote: each of its lines begins with a mark, wherever a line ends.
    const prompt = /> Scan [^`#]*/.exec(text(guide))?.[0].replaceAll(' > ', ' ') ?? '';
    assert.match(prompt, /Then read the report for the misuse findings/);
    says(guide, 'The candidates are not all findings.', 'for the tier `plausible`', '`hunterkai scan <folder> --show plausible`', 'The `coverage` tool names the limit as `capped`.');
    says('docs/reference.md', 'which also lists the misuse findings');
  });

  it('warns that Codex drops the settings of an entry that is registered again', () => {
    says('docs/coding-agents.md', 'Registering again replaces the whole `hunterkai` entry');
    says('docs/reference.md', 'your own settings in it included');
  });

  it('names the messages that are not followed and the routes that are not listed', () => {
    says('docs/supported-frameworks.md', 'Messages over web sockets are followed in FastAPI and Starlette only.', 'does not list the routes of NestJS');
    says('docs/reference.md', 'Routes of NestJS, and of a server made with the `http` modules of Node.js, are not listed');
  });

  it('names the checks of a finding in the protocol, and says what a column counts', () => {
    const listed = /MAX_LISTED_CHECKS: usize = (\d+);/.exec(text('crates/hunterkai-engine/src/records.rs'))?.[1] ?? 'unknown';
    says('docs/rpc.md', '`guards_on_chop` and `sanitizers_on_chop` (optional', `at most ${listed} of each`, 'Columns count bytes; SARIF counts characters.');
    // A program must not drop a finding because one of the lists has an entry.
    says('docs/rpc.md', 'An entry does not mean that the finding is protected', 'also one that protects against another class, and the dangerous call itself');
  });

  it('says where the state directory is, what it keeps, and what is lost with it', () => {
    const reference = 'docs/reference.md';
    const kept = /RUNS_KEPT: usize = (\d+);/.exec(text('crates/hunterkai-ledger/src/store.rs'))?.[1] ?? 'unknown';
    says(reference, 'every folder you have ever scanned', `the last ${kept} scans of each`, 'For every project, this is lost:');
    for (const [platform, home, env] of [
      ['linux', '/home/me', {}],
      ['darwin', '/Users/me', {}],
      ['win32', 'C:\\Users\\me', { LOCALAPPDATA: 'C:\\Users\\me\\AppData\\Local' }],
    ] as const) {
      const { config, state } = hunterkaiDirs({ env, platform, home });
      const shown = (dir: string): string => dir.replace(home, '~').replace('~\\AppData\\Local', '%LOCALAPPDATA%');
      says(reference, `\`${shown(config)}\``, `\`${shown(state)}\``);
    }
  });

  it('names the whole settings directory to delete, because the command prints only a file in it', () => {
    const { config } = hunterkaiDirs({ env: {}, platform: process.platform, home: homedir() });
    assert.notEqual(configFile(config), config);
    for (const file of [trustFile(config), path.join(config, POLICIES_DIR)]) assert.equal(path.dirname(file), path.dirname(configFile(config)));
    says('README.md', '**To uninstall,** run `hunterkai config path`', '(docs/coding-agents.md#remove-everything)');
    for (const file of ['README.md', 'docs/coding-agents.md']) {
      says(file, 'delete that directory and the folder that holds the configuration file: your trusted folders and route policies are in it too');
    }
    says('docs/reference.md', 'the configuration file, `config.json`, which is in the settings directory, and the state directory.');
  });

  it('says in the changelog what nobody has tried yet', () => {
    const [, untested = ''] = /### Not tested (.*)/.exec(text('CHANGELOG.md')) ?? [];
    for (const what of ['Windows 10', 'macOS', 'arm64', 'on GitHub itself', 'with npm itself', "Cursor's desktop app", 'stand-in program']) assert.ok(untested.includes(what), what);
    says('CHANGELOG.md', 'A scan has work limits.');
  });

  it('says in which forms a list of changed files is read', () => {
    says('docs/reference.md', 'with names in quotes or in UTF-16');
    says('docs/rpc.md', 'UTF-16 with a byte-order mark', '`diff.unmatched_names` (optional)');
  });
});
