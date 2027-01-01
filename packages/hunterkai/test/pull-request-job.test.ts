/**
 * The pull request job of the CI guide, run as the guide has it: the commands come from the guide's
 * own YAML, and only the base commit is filled in.
 *
 * Runs when `HUNTERKAI_TEST_ENGINE` names an engine binary, and is skipped otherwise, and on
 * Windows, because the job of the guide runs in the shell of a Linux runner.
 */

import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { packageInfo } from '../src/package-info.js';
import { CLI_PATH, sha256, tempDir, testHome } from './support/helpers.js';

const ENGINE = process.env.HUNTERKAI_TEST_ENGINE;
const SKIP = process.platform === 'win32' ? 'the job runs on Linux' : ENGINE ? false : 'set HUNTERKAI_TEST_ENGINE to an engine binary';

const GUIDE_FILE = readFileSync(path.join(packageInfo().root, '..', '..', 'docs', 'continuous-integration.md'), 'utf8');

/** The guide with each run of white space as one space. */
const GUIDE = GUIDE_FILE.replace(/\s+/g, ' ');

/** The step that scans the change, and the step that compares it with a scan of the base. */
const SCAN = /^ +- run: (hunterkai audit \. --diff .*)$/m.exec(GUIDE_FILE)?.[1] ?? '';
const COMPARISON = /^ +run: \|\n((?: {10}.*\n)+)/m.exec(GUIDE_FILE)?.[1] ?? '';

/** The code of `app.py`: a route that writes request data into a page template, through two helpers. */
interface App {
  /** The body of the helper that may refuse a host. */
  refuse?: string;
  /** What the helper returns that may clean a host. */
  cleaned?: string;
  /** A line right before the template is rendered. */
  before?: string;
}

function app({ refuse = 'return None', cleaned = 'host', before = '' }: App = {}): string {
  return `from flask import Flask, abort, render_template_string, request

app = Flask(__name__)


def refuse_options(host):
    ${refuse}


def cleaned(host):
    return ${cleaned}


@app.route("/ping")
def ping():
    host = request.args["host"]
    refuse_options(host)
    host = cleaned(host)
${before}    return render_template_string("<p>" + host + "</p>")
`;
}

/** A check that HunterKai does not recognise. */
const CHECK = 'if host.startswith("-"): abort(400)';

/** The checkout of a pull request that turns the files `base` into the files `change`. */
class PullRequest {
  readonly checkout = path.join(tempDir('hunterkai-pull-request-'), 'checkout');
  readonly #base: string;
  readonly #env: Record<string, string>;

  constructor(base: Record<string, string>, change: Record<string, string>) {
    const engine = realpathSync(path.resolve(ENGINE as string));
    const home = testHome({ path: engine, sha256: sha256(engine) });
    const bin = path.join(home.root, 'bin');
    mkdirSync(bin);
    writeFileSync(path.join(bin, 'hunterkai'), `#!/bin/sh\nexec '${process.execPath}' '${CLI_PATH}' "$@"\n`);
    chmodSync(path.join(bin, 'hunterkai'), 0o755);
    this.#env = { ...home.env, HOME: home.root, GIT_CONFIG_NOSYSTEM: '1', PATH: `${bin}${path.delimiter}${home.env.PATH ?? ''}` };
    mkdirSync(this.checkout);
    this.#git('init', '--quiet');
    this.#base = this.#commit(base);
    this.#commit(change);
    // The checkout of a pull request is on no branch.
    this.#git('checkout', '--quiet', '--detach');
  }

  #git(...args: string[]): string {
    return execFileSync('git', args, { cwd: this.checkout, env: this.#env, encoding: 'utf8' }).trim();
  }

  #commit(files: Record<string, string>): string {
    for (const [file, text] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(this.checkout, file)), { recursive: true });
      writeFileSync(path.join(this.checkout, file), text);
    }
    this.#git('add', '--all', '--force');
    this.#git('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '--quiet', '--message', 'Change');
    return this.#git('rev-parse', 'HEAD');
  }

  /** Runs one step of the guide as a runner does, and gives its exit status and its output. */
  run(step: string): { status: number | null; stdout: string; stderr: string } {
    assert.notEqual(step, '', 'the guide has the step');
    const script = step.replaceAll('${{ github.event.pull_request.base.sha }}', this.#base);
    const { status, stdout, stderr } = spawnSync('bash', ['-e', '-c', script], {
      cwd: this.checkout,
      env: { ...this.#env, BASE: this.#base },
      encoding: 'utf8',
    });
    return { status, stdout, stderr };
  }

  /** The files that the JSON report of the change names as not read, or read only in part. */
  notReadCompletely(): string[] {
    const report = path.join(this.checkout, '..', 'change.json');
    const { stderr } = this.run(`${SCAN} --format json --output ../change.json`);
    assert.ok(existsSync(report), stderr);
    const { ledger } = JSON.parse(readFileSync(report, 'utf8')) as { ledger: { files: Array<{ path: string; status: string }> } };
    return ledger.files.filter((file) => file.status !== 'analysed').map((file) => file.path).sort();
  }
}

describe('the pull request job of the CI guide, with a real engine', { skip: SKIP }, () => {
  it('finds no old secret new in a tracked file that .gitignore covers', () => {
    // Both have the form of an AWS key, so that the scan lists them. They stand here in pieces, so that
    // no secret scanner lists this file.
    const id = ['AKIA', 'Q3ZX7RT2', 'WM5NB8KD'].join('');
    const secret = ['k9Vq2LxT7bRz4NwY', 'p1HsD8fGm3JcQ6uE', 'a5ZtXo0B'].join('');
    const base = {
      '.gitignore': 'settings.yml\n',
      'settings.yml': `aws_access_key_id: ${id}\naws_secret_access_key: ${secret}\n`,
      'app.py': 'LIMIT = 1\n',
    };
    const change = new PullRequest(base, { 'app.py': 'LIMIT = 2\n' });
    const comparison = change.run(COMPARISON);
    assert.equal(comparison.status, 0, comparison.stdout + comparison.stderr);
    assert.match(comparison.stdout, /Base results: [1-9]\d* findings? read/);
    assert.equal(readFileSync(path.join(change.checkout, 'app.py'), 'utf8'), 'LIMIT = 2\n', 'the checkout holds the change again');
    assert.equal(change.run(SCAN).status, 0);
  });

  it('sees a cleaning call that a helper no longer makes only in the comparison with the base', () => {
    const change = new PullRequest({ 'app.py': app({ cleaned: 'str(int(host))' }) }, { 'app.py': app() });
    assert.equal(change.run(SCAN).status, 0);
    const { status, stdout, stderr } = change.run(COMPARISON);
    assert.equal(status, 1, stdout + stderr);
    assert.match(stdout, /new since the base results/);
  });

  it('passes a change that harms nothing beside a finding of the base', () => {
    const change = new PullRequest({ 'app.py': app() }, { 'limits.py': 'LIMIT = 1\n' });
    for (const step of [SCAN, COMPARISON]) assert.equal(change.run(step).status, 0, step);
  });

  it('needs both steps for a check that HunterKai does not recognise, as the guide says', () => {
    const besideTheCall = new PullRequest({ 'app.py': app({ before: `    ${CHECK}\n` }) }, { 'app.py': app() });
    assert.equal(besideTheCall.run(SCAN).status, 1);
    assert.equal(besideTheCall.run(COMPARISON).status, 0);
    assert.match(GUIDE, /Add this step after the last one, and keep that one:/);

    const inAHelper = new PullRequest({ 'app.py': app({ refuse: CHECK }) }, { 'app.py': app() });
    for (const step of [SCAN, COMPARISON]) assert.equal(inAHelper.run(step).status, 0, step);
    assert.match(GUIDE, /A pull request that takes such a check out of a helper function passes\./);
  });

  it('passes a dangerous call behind a check that HunterKai cannot work out, as the guide says', () => {
    // No spec pack describes this package, so nobody says what its check lets through.
    const check = '    if not validator.ok(host): abort(400)\n';
    const change = new PullRequest({ 'app.py': 'LIMIT = 1\n' }, { 'app.py': `import validator\n${app({ before: check })}` });
    const { status, stdout, stderr } = change.run(SCAN);
    assert.equal(status, 0, stdout + stderr);
    assert.match(stdout, /Not listed: 1 Plausible/);
    assert.match(GUIDE, /the report only counts it \(`Not listed: 1 Plausible`\), and the job passes\./);

    assert.doesNotMatch(stdout, /Server-side template injection/);
    assert.match(change.run(`${SCAN} --show plausible`).stdout, /Server-side template injection/);
    const failing = /With `(--fail-on [a-z,-]+)` they fail the job too/.exec(GUIDE)?.[1];
    assert.ok(failing, 'the guide says how to make these findings fail the job');
    assert.equal(change.run(`${SCAN} ${failing}`).status, 1);
  });

  it('names no file that was not read completely when the findings lie outside the change, as the guide says', () => {
    const added = { 'partial.py': 'def broken(:\n    pass\n\nLIMIT = 1\n', 'index.js': 'require("./routes.txt");\n', 'routes.txt': 'console.log(1);\n' };
    const change = new PullRequest({ 'app.py': app() }, added);
    const { status, stdout } = change.run(SCAN);
    assert.equal(status, 0, stdout);
    assert.match(stdout, /lies outside the change/);
    assert.doesNotMatch(stdout, /partial|routes\.txt|left out/);
    assert.deepEqual(change.notReadCompletely(), ['partial.py', 'routes.txt']);
    assert.match(GUIDE, /When the tree has findings and none touches the change, it mentions neither such files nor files with another ending\./);
  });
});
