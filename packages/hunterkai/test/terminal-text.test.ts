/**
 * Report text on a terminal: its lines break between words at the width of the window, after the
 * line breaks of a fix note are undone. What a person copies stays whole: the code of an example and
 * a command of HunterKai. A pipe, a file and data for a program get what was rendered.
 */

import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { packageInfo } from '../src/package-info.js';
import { joinNoteLines, NARROWEST_WINDOW, wrapLines } from '../src/terminal-text.js';
import { textWidth } from '../src/tui/text-rows.js';
import { runCli, sampleRepo, tempDir, testHome, writeMockEngine } from './support/helpers.js';
import { defaultFindings } from './support/mock-engine.js';

const WINDOWS = [60, 80, 100, 120];

const LONG_PATH = 'services/customer-statements/handlers/download/monthly_statement_archive_download_request_handler.py:118';

/** The next step of a report, and the sentence beside the counts that says how to list the findings of held rules. */
const NEXT = 'hunterkai explain HK-0001 --scan 20261225T100000Z-00000001';
const HELD =
  'Held for review: 1 finding of a rule that still raises more false alarms than real findings on ordinary code (1 py.path-traversal). ' +
  '`hunterkai scan --show plausible` lists them (in SARIF: --sarif-include plausible).';

const REPORT = `HunterKai 0.1.0 · project · scan 20261225T100000Z-00000001 · offline · 237 ms

Candidates, not yet judged (2)
  HunterKai applies the sanitizers it knows. It does not yet evaluate most checks in your code, so a candidate may already be protected.
  HK-0001  [critical] OS command injection: request data reaches a command that a shell reads
           app/reports.py:28  in app.reports.export, data enters at app/reports.py:27
           │ subprocess.check_output("make-report --output /var/reports/" + target + " --format pdf --with-a-long-option-name", shell=True)
           fix: Run commands without a shell
  HK-0002  [high] Path traversal: request data chooses a file
           ${LONG_PATH}  in download
           fix: https://docs.example.com/security/how-to/confine-a-path-that-comes-from-a-request-to-one-folder.html

Coverage: analysed 214 of 220 files; 6 skipped, the names of the largest: アプリケーション/ダウンロード.js, web/vendor/chart.min.js, web/vendor/table.min.js.
Next: ${NEXT}
`;

const EXPLANATION = `HK-0001  OS command injection: request data reaches a command that a shell reads
  tier: candidate, not yet judged
  severity: critical  rule: py.command-injection  CWE-78
  at: app/reports.py:28 in app.reports.export
  code: subprocess.check_output("make-report " + target, shell=True)

What is wrong
  The program builds a command line from data that comes from outside and gives it to a shell. A
  shell reads characters such as a semicolon in it as the start of the next
  command.

The path of the data (evidence chain, source first)
  1. app/reports.py:27 in app.reports.export: the data enters here  \`request.args\`
  2. app/reports.py:28 in app.reports.export: reaches the dangerous call  \`subprocess.check_output("make-report " + target, shell=True)\`

  sanitizers found on the path: none
  checks found on the path: none

How to fix it
  Run commands without a shell.

  - Give the program and its arguments as a list, so that no shell
    reads them.
  - An argument that begins with a dash can still be read as an option.
    Put two dashes before it.

    \`\`\`python
    # the name of a report,
    # never an option
    if target and not target.startswith("/") and ".." not in target.split("/") and len(target) < 100:
        subprocess.run(["make-report", "--", target], check=True)
    \`\`\`

  | Runs a shell | Runs none |
  |---|---|
  | \`os.system\` | \`subprocess.run\` with a list |

Engine details
  class: command-injection
  disposition: open`;

/** The words of a text, without the bars that quoted code gets on every row. */
function words(text: string): string[] {
  return text.split(/[\s│]+/);
}

/** The code of the examples in a text, as it stands between two fences, and the text without them. */
function examples(text: string): { code: string[]; prose: string } {
  const parts = text.split(/^ *```.*$/m);
  return { code: parts.filter((_, i) => i % 2 === 1), prose: parts.filter((_, i) => i % 2 === 0).join('') };
}

/**
 * Every row of the prose fits the window or is a single word that no row holds, no word was cut, lost
 * or moved, and the code of every example is as it was.
 */
function assertReadable(shown: string, text: string, columns: number): void {
  const { code, prose } = examples(shown);
  assert.deepEqual(code, examples(text).code);
  for (const row of prose.split('\n')) {
    const said = row.replace(/^[\s│]*(?:HK-\d+ +|\d+\. +|- +)?/, '');
    assert.ok(textWidth(row) <= columns || !said.includes(' '), `wider than ${columns}: ${row}`);
  }
  assert.deepEqual(words(shown), words(text));
}

describe('lines on a terminal', () => {
  it('break between words at every width, and what is longer than the window stays whole', () => {
    for (const columns of WINDOWS) {
      const shown = wrapLines(REPORT, columns);
      assertReadable(shown, REPORT, columns);
      assert.ok(shown.split('\n').some((row) => row.trim().startsWith(LONG_PATH)), `the path at ${columns}`);
    }
    assert.ok(wrapLines(REPORT, 60).includes('\n           https://docs.example.com/security/how-to/confine-a-path-that-comes-from-a-request-to-one-folder.html\n'));
    assert.equal(wrapLines(REPORT, 200), REPORT);
  });

  it('go on below the first word, and quoted code keeps its bar', () => {
    assert.equal(
      wrapLines(REPORT.split('\n').slice(4, 7).join('\n'), 60),
      `  HK-0001  [critical] OS command injection: request data
           reaches a command that a shell reads
           app/reports.py:28  in app.reports.export, data
           enters at app/reports.py:27
           │ subprocess.check_output("make-report --output
           │ /var/reports/" + target + " --format pdf
           │ --with-a-long-option-name", shell=True)`,
    );
    assert.equal(wrapLines('  1. one two three four five', 20), '  1. one two three\n     four five');
    assert.equal(wrapLines('- one two three four five', 20), '- one two three four\n  five');
    // A narrow window keeps at least half of its columns for the words.
    assert.equal(wrapLines(`${' '.repeat(16)}one two`, 20), `${' '.repeat(16)}one\n${' '.repeat(10)}two`);
  });

  it('do not break inside a command of HunterKai, so that a copy of it runs', () => {
    for (let columns = NARROWEST_WINDOW; columns <= 200; columns += 1) {
      const rows = wrapLines(`${REPORT}${HELD}`, columns).split('\n');
      assert.ok(rows.includes(NEXT) || rows.includes(`Next: ${NEXT}`), `the next step at ${columns}`);
      assert.ok(rows.some((row) => row.includes('`hunterkai scan --show plausible`')), `the way to the findings at ${columns}`);
    }
    assert.equal(wrapLines(`Next: ${NEXT}`, 64), `Next: ${NEXT}`);
    assert.equal(wrapLines(`Next: ${NEXT}`, 60), `Next:\n${NEXT}`);
    assert.equal(wrapLines('lists them all (`hunterkai scan --show all`), or some', 30), 'lists them all\n(`hunterkai scan --show all`),\nor some');
    // The words before the next step are those the engine writes.
    const renderer = readFileSync(path.join(packageInfo().root, '..', '..', 'crates', 'hunterkai-report', 'src', 'text.rs'), 'utf8');
    assert.ok(renderer.includes('"Next: hunterkai explain {} --scan {}"'));
  });

  it('do not count colours as width', () => {
    const colour = (text: string): string => `\u001b[1;31m${text}\u001b[0m`;
    const exact = `${colour('one')} ${colour('two')} ${colour('three')} ${colour('four')} x`;
    assert.equal(wrapLines(exact, 20), exact);
    assert.equal(wrapLines(`${exact} ${colour('five')}`, 20), `${exact}\n${colour('five')}`);
    assert.equal(wrapLines(`${colour('  - one')} two three four five`, 20), `${colour('  - one')} two three\n    four five`);
  });

  it('are joined first where a fix note was broken at another width', () => {
    const joined = joinNoteLines(EXPLANATION);
    assert.deepEqual(words(joined), words(EXPLANATION));
    const before = EXPLANATION.split('\n');
    const lines = joined.split('\n');
    assert.ok(lines.includes('  The program builds a command line from data that comes from outside and gives it to a shell. A shell reads characters such as a semicolon in it as the start of the next command.'));
    assert.ok(lines.includes('  - Give the program and its arguments as a list, so that no shell reads them.'));
    assert.ok(lines.includes('  - An argument that begins with a dash can still be read as an option. Put two dashes before it.'));
    // What describes the finding, code, tables and the parts in which every line stands for itself stay.
    assert.deepEqual(lines.slice(0, 7), before.slice(0, 7));
    const part = (from: string, to: string, of: string[]): string[] => of.slice(of.indexOf(from), of.indexOf(to));
    assert.deepEqual(part('The path of the data (evidence chain, source first)', 'How to fix it', lines), part('The path of the data (evidence chain, source first)', 'How to fix it', before));
    assert.deepEqual(lines.slice(lines.indexOf('    ```python')), before.slice(before.indexOf('    ```python')));
    for (const columns of WINDOWS) assertReadable(wrapLines(joined, columns), EXPLANATION, columns);
  });

  it('hold for every fix note, and its code stays line by line', () => {
    const dir = path.join(packageInfo().root, '..', '..', 'rules', 'fix-notes');
    let withCode = 0;
    for (const name of readdirSync(dir)) {
      const note = readFileSync(path.join(dir, name), 'utf8').replace(/\r\n/g, '\n');
      const body = note.split('\n').map((line) => (line === '' ? '' : line.startsWith('## ') ? line.slice(3) : `  ${line}`));
      const text = ['HK-0001  A finding', '  at: a.py:1', '', 'How to fix it', ...body].join('\n');
      const joined = joinNoteLines(text);
      withCode += examples(text).code.length > 0 ? 1 : 0;
      for (const columns of WINDOWS) assertReadable(wrapLines(joined, columns), text, columns);
      assert.ok(joined.split('\n').length < text.split('\n').length, `${name} has no paragraph of two lines`);
    }
    assert.ok(withCode > 10);
  });

  it('know every part that the engine gives an explanation', () => {
    const renderer = readFileSync(path.join(packageInfo().root, '..', '..', 'crates', 'hunterkai-engine', 'src', 'explain.rs'), 'utf8');
    const titles = [...renderer.matchAll(/part\(\s*&mut out,\s*"([^"]+)"/g)].map((found) => found[1]);
    // Another part must be named in PARTS_OF_LINES when its lines stand for themselves.
    assert.deepEqual(titles, ['What is wrong', 'The path of the data (evidence chain, source first)', 'How to fix it', 'Engine details']);
  });
});

describe('scan and explain on a terminal', () => {
  /** A repository with one scan of a mock engine whose findings and explanations have long lines. */
  async function scanned() {
    const [finding] = defaultFindings();
    assert.ok(finding);
    const title = `OS command injection: request data reaches a command that a shell reads, in ${LONG_PATH}, before anything looks at what it holds`;
    const { env } = testHome(writeMockEngine(tempDir(), { findings: [{ ...finding, title }], explanation: EXPLANATION, notices: [REPORT.split('\n')[3] ?? '', HELD] }));
    const repo = sampleRepo();
    const run = (argv: string[], terminal: object = {}) => runCli(argv, { env, cwd: repo, ...terminal });
    return { run, title };
  }

  it('break their lines at the width of the window', async () => {
    const { run } = await scanned();
    const plain = { scan: await run(['scan']), explain: await run(['explain', 'HK-0001']) };
    for (const columns of WINDOWS) {
      const terminal = { tty: true, ttyOutput: true, columns };
      const scan = await run(['scan'], terminal);
      assert.equal(scan.code, 0, scan.stderr);
      assert.notEqual(scan.stdout, plain.scan.stdout);
      assertReadable(scan.stdout, plain.scan.stdout, columns);
      const beside = await run(['scan', '--output', path.join(tempDir(), 'report.txt')], terminal);
      for (const row of beside.stderr.split(/[\r\n]+/)) assert.ok(textWidth(row.trimEnd()) <= columns || !row.trim().includes(' '), `wider than ${columns}: ${row}`);
      assert.ok(beside.stderr.includes('`hunterkai scan --show plausible`'), `the command at ${columns}`);
      const explain = await run(['explain', 'HK-0001'], terminal);
      assertReadable(explain.stdout, plain.explain.stdout, columns);
      assert.ok(explain.stdout.includes('  - Give the program and its arguments as a list, so that'), 'the note is joined');
    }
  });

  it('give a pipe, a file and a program exactly what was rendered', async () => {
    const { run, title } = await scanned();
    const report = `HunterKai mock report\nHK-0001  misuse-present  ${title}\n`;
    assert.equal((await run(['scan'])).stdout, report);
    assert.equal((await run(['explain', 'HK-0001'])).stdout, `${EXPLANATION}\n`);
    // Only the messages go to the terminal; or the terminal does not say how wide it is.
    for (const terminal of [{ tty: true, columns: 60 }, { tty: true, ttyOutput: true }, { tty: true, ttyOutput: true, columns: 0 }]) {
      assert.equal((await run(['scan'], terminal)).stdout, report);
      assert.equal((await run(['explain', 'HK-0001'], terminal)).stdout, `${EXPLANATION}\n`);
    }
    for (const format of ['json', 'sarif', 'md']) {
      const piped = await run(['scan', '--format', format]);
      const shown = await run(['scan', '--format', format], { tty: true, ttyOutput: true, columns: 60 });
      assert.equal(shown.stdout.replaceAll(/s-mock-\d+/g, ''), piped.stdout.replaceAll(/s-mock-\d+/g, ''), format);
    }
  });

  it('never begin a row with a command for the runner of a CI job', async () => {
    const [finding] = defaultFindings();
    assert.ok(finding);
    const { env } = testHome(writeMockEngine(tempDir(), { findings: [{ ...finding, title: `${'word '.repeat(7)}::error::x and more words` }] }));
    const shown = await runCli(['scan', sampleRepo()], { env, tty: true, ttyOutput: true, columns: 60 });
    assert.match(shown.stdout, /^ +\\u\{3a\}:error::x/m);
    assert.doesNotMatch(shown.stdout, /^\s*::/m);
  });
});
