/**
 * Small programs whose findings come from rules that can be held for review, because on ordinary code
 * they raise more false alarms than real findings.
 *
 * Which rules are held changes from release to release. So a test never expects a certain rule to be
 * held: it asks the engine under test which of these programs have held findings only.
 */

import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';

import type { Finding } from '../../src/types.js';
import { runCli, tempDir } from './helpers.js';

const PROGRAMS: Readonly<Record<string, string>> = {
  'app/marks.py': `import hashlib


def mark(password):
    return hashlib.md5(password.encode()).hexdigest()
`,
  'app/letters.py': `from flask import Flask, request

app = Flask(__name__)


@app.route("/letters")
def letters():
    title = request.args["title"]
    with open("letters/" + title) as page:
        return page.read()
`,
  'app/leave.py': `from flask import Flask, redirect, request

app = Flask(__name__)


@app.route("/leave")
def leave():
    return redirect(request.args["target"])
`,
  'web/leave.js': `const express = require('express');

const router = express.Router();

router.get('/leave', (req, res) => {
  res.redirect(req.query.target);
});

module.exports = router;
`,
  'web/seal.js': `const crypto = require('node:crypto');

function seal(password) {
  return crypto.createHash('md5').update(password).digest('hex');
}

module.exports = { seal };
`,
};

/** Write files into a folder, their folders included. */
export function writeFiles(folder: string, files: Readonly<Record<string, string>>): void {
  for (const [file, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(folder, file)), { recursive: true });
    writeFileSync(path.join(folder, file), text);
  }
}

/** Every finding of a new scan of a folder, whatever a report lists of them. */
export async function findingsIn(folder: string, env: Record<string, string>): Promise<Finding[]> {
  const { stdout, stderr } = await runCli(['scan', folder, '--format', 'json'], { env });
  assert.notEqual(stdout, '', stderr);
  return (JSON.parse(stdout) as { findings: Finding[] }).findings;
}

/** Those of the programs in which the engine of `env` finds something, and only by rules that it holds for review: at least two. */
export async function heldPrograms(env: Record<string, string>): Promise<Record<string, string>> {
  const folder = tempDir('hunterkai-held-');
  writeFiles(folder, PROGRAMS);
  const findings = await findingsIn(folder, env);
  const held = Object.entries(PROGRAMS).filter(([file]) => {
    const own = findings.filter((finding) => finding.location.path === file);
    return own.length > 0 && own.every((finding) => finding.blocking_cause === 'held-rule');
  });
  assert.ok(held.length > 1, 'this engine holds hardly a rule of these programs for review: add programs for rules that it holds');
  return Object.fromEntries(held);
}
