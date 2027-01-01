/**
 * What a person sees of findings whose rules are held for review: their number, and nothing else until
 * the person asks for them. Coding agents get them (`hunterkai check`, `hunterkai handover`, the MCP
 * server), and none of that changes a list, a count or a file of a person.
 *
 * Runs when `HUNTERKAI_TEST_ENGINE` names an engine binary, and is skipped otherwise.
 */

import assert from 'node:assert/strict';
import { realpathSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { isHandoverFinding, isHeldFinding } from '../src/handover/selection.js';
import { findingSections } from '../src/tui/finding-words.js';
import { findingsIn, heldPrograms, writeFiles } from './support/held-programs.js';
import { runCli, sha256, tempDir, testHome } from './support/helpers.js';

const ENGINE = process.env.HUNTERKAI_TEST_ENGINE;

const LISTED = `import subprocess

from flask import request


def run():
    return subprocess.check_output("ping -c 1 " + request.args["host"], shell=True)
`;

describe('what a person sees of held findings', { skip: ENGINE ? false : 'set HUNTERKAI_TEST_ENGINE to an engine binary' }, () => {
  it('is their number in the default list and in the app, and nothing in SARIF', async () => {
    const engine = realpathSync(path.resolve(ENGINE as string));
    const { env } = testHome({ path: engine, sha256: sha256(engine) });
    const repo = tempDir('hunterkai-repo-');
    writeFiles(repo, { ...(await heldPrograms(env)), 'app/run.py': LISTED });
    const all = await findingsIn(repo, env);
    const held = all.filter(isHeldFinding);
    const listed = all.filter(isHandoverFinding);
    assert.ok(held.length > 1 && listed.length > 0, 'this engine finds what the test is about');

    const print = async (...args: string[]): Promise<string> => (await runCli(['scan', repo, ...args], { env })).stdout;
    /** The findings of `some` that an answer names, by either of their ids. */
    const names = (text: string, some: typeof all): string[] => some.filter((f) => text.includes(f.id) || text.includes(f.occurrence_id)).map((f) => f.id);
    for (const args of [[], ['--format', 'md'], ['--format', 'sarif']]) {
      const text = await print(...args);
      assert.deepEqual(names(text, held), [], `${args.join(' ')}:\n${text}`);
      assert.deepEqual(names(text, listed), listed.map((f) => f.id), text);
    }
    const text = await print();
    assert.match(text, new RegExp(`\\b${held.length} findings? of `), text);
    assert.deepEqual(names(await print('--show', 'plausible'), held), held.map((f) => f.id), 'a person who asks for them gets them');

    // The app lists every finding, the ones to read first at the top.
    const [first, second] = findingSections(all);
    assert.deepEqual(first?.findings.map((f) => f.id).sort(), listed.map((f) => f.id).sort());
    assert.match(second?.title ?? '', /^Less sure \(\d+\): read the others first$/);
    for (const { id } of held) assert.ok(second?.findings.some((f) => f.id === id), id);
  });
});
