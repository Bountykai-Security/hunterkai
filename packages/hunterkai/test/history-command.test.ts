/**
 * `hunterkai history`: list, and delete after asking, saying exactly what was deleted.
 */

import assert from 'node:assert/strict';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { HistoryStore, historyDir, historyFile, listChatHistories } from '../src/chat/history.js';
import { isYes } from '../src/commands/history.js';
import { runCli, tempDir, testHome } from './support/helpers.js';

const platform = process.platform;

async function store(stateDir: string, root: string, turns = 1): Promise<string> {
  const { store: history } = await HistoryStore.open(stateDir, root, platform);
  for (let i = 0; i < turns; i++) {
    history.append({ kind: 'user', at: '2026-11-12T10:00:00Z', text: `question ${i}` });
    history.append({ kind: 'assistant', at: '2026-11-12T10:00:01Z', parts: [{ type: 'text', text: `answer ${i}` }] });
  }
  await history.save();
  return historyFile(stateDir, root, platform);
}

/** A home with conversations about two directories that exist. */
async function setup() {
  const home = testHome();
  const alpha = tempDir('hunterkai-history-alpha-');
  const beta = tempDir('hunterkai-history-beta-');
  const alphaFile = await store(home.stateDir, alpha, 2);
  const betaFile = await store(home.stateDir, beta);
  return { home, alpha, beta, alphaFile, betaFile };
}

describe('hunterkai history', () => {
  it('lists the conversation of the current directory, and of every repository with --all', async () => {
    const { home, alpha, beta } = await setup();
    const one = await runCli(['history'], { env: home.env, cwd: alpha });
    assert.equal(one.code, 0, one.stderr);
    assert.match(one.stdout, /^1 stored conversation:/);
    assert.match(one.stdout, new RegExp(`${alpha.replaceAll('\\', '\\\\')}: 4 records`, 'i'));
    assert.ok(!one.stdout.toLowerCase().includes(beta.toLowerCase()));

    const all = await runCli(['history', '--all'], { env: home.env, cwd: alpha });
    assert.match(all.stdout, /^2 stored conversations:/);
    assert.match(all.stdout, /Delete with: hunterkai history delete/);
  });

  it('says so when nothing is stored', async () => {
    const home = testHome();
    const dir = tempDir('hunterkai-history-empty-');
    const result = await runCli(['history', 'list', dir], { env: home.env });
    assert.equal(result.code, 0);
    assert.match(result.stdout, /^no conversation is stored for /);
    const all = await runCli(['history', '--all'], { env: home.env });
    assert.equal(all.stdout, 'no conversation is stored\n');
  });

  it('asks before deleting, deletes on yes, and says exactly what went', async () => {
    const { home, alpha, alphaFile, betaFile } = await setup();
    const result = await runCli(['history', 'delete', alpha], { env: home.env, stdin: 'y\n' });
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stderr, /This deletes the stored conversation about this repository:/);
    assert.match(result.stderr, /: 4 records, /);
    assert.match(result.stderr, /Delete\? \[y\/N\] /);
    assert.match(result.stdout, /^Deleted 1 stored conversation:\n/);
    assert.ok(result.stdout.includes(path.basename(alphaFile)), 'the deleted file is named');
    assert.match(result.stdout, /Only the conversation files are deleted\. Scan results, fix backups, remembered fix consents and your settings are not touched\./);
    assert.equal(existsSync(alphaFile), false);
    assert.ok(existsSync(betaFile), "another repository's conversation stays");
  });

  it('keeps everything on no, on an empty answer and on anything else', async () => {
    const { home, alpha, alphaFile } = await setup();
    for (const answer of ['n\n', '\n', 'maybe\n', 'yes please\n']) {
      const result = await runCli(['history', 'delete', alpha], { env: home.env, stdin: answer });
      assert.equal(result.code, 0, result.stderr);
      assert.equal(result.stdout, 'not deleted; nothing was changed\n', JSON.stringify(answer));
      assert.ok(existsSync(alphaFile));
    }
  });

  it('accepts yes in any case, and nothing else as a yes', () => {
    for (const answer of ['y', 'Y', 'yes', 'YES', ' yes ']) assert.ok(isYes(answer), answer);
    for (const answer of ['', 'n', 'no', 'ye', 'yy', 'y es', 'sure']) assert.ok(!isYes(answer), answer);
  });

  it('refuses to delete when no answer can be read, and says how to proceed', async () => {
    const { home, alpha, alphaFile } = await setup();
    const result = await runCli(['history', 'delete', alpha], { env: home.env });
    assert.equal(result.code, 2);
    assert.match(result.stderr, /no answer was read from standard input, so nothing was deleted; pass --yes/);
    assert.ok(existsSync(alphaFile));
  });

  it('deletes without asking with --yes', async () => {
    const { home, alpha, alphaFile } = await setup();
    const result = await runCli(['history', 'delete', alpha, '--yes'], { env: home.env });
    assert.equal(result.code, 0, result.stderr);
    assert.doesNotMatch(result.stderr, /Delete\?/);
    assert.match(result.stdout, /^Deleted 1 stored conversation:/);
    assert.equal(existsSync(alphaFile), false);
  });

  it('deletes every repository with --all, naming each', async () => {
    const { home, alpha, beta, alphaFile, betaFile } = await setup();
    const result = await runCli(['history', 'delete', '--all'], { env: home.env, stdin: 'yes\n' });
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stderr, /This deletes 2 stored conversations, one per repository:/);
    assert.match(result.stdout, /^Deleted 2 stored conversations:\n/);
    for (const root of [alpha, beta]) assert.ok(result.stdout.toLowerCase().includes(root.toLowerCase()), root);
    assert.ok(!existsSync(alphaFile) && !existsSync(betaFile));
    assert.deepEqual(await listChatHistories(home.stateDir, { platform }), []);
  });

  it('refuses a path together with --all', async () => {
    const { home, alpha } = await setup();
    const result = await runCli(['history', 'delete', alpha, '--all', '--yes'], { env: home.env });
    assert.equal(result.code, 2);
    assert.match(result.stderr, /give a path or --all, not both/);
  });

  it('deletes the conversation of a directory that no longer exists', async () => {
    const home = testHome();
    const gone = path.join(tempDir('hunterkai-history-gone-'), 'removed-project');
    const file = await store(home.stateDir, gone);
    const result = await runCli(['history', 'delete', gone, '--yes'], { env: home.env });
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, /^Deleted 1 stored conversation:/);
    assert.equal(existsSync(file), false);
  });

  it('says so when there is nothing to delete, without asking', async () => {
    const home = testHome();
    const dir = tempDir('hunterkai-history-nothing-');
    const result = await runCli(['history', 'delete', dir], { env: home.env });
    assert.equal(result.code, 0);
    assert.match(result.stdout, /^no conversation is stored for .*; nothing was deleted\n$/);
    assert.doesNotMatch(result.stderr, /Delete\?/);
  });

  it('deletes a file it cannot read, and names it as unreadable', async () => {
    const home = testHome();
    mkdirSync(historyDir(home.stateDir), { recursive: true });
    const file = path.join(historyDir(home.stateDir), `${'d'.repeat(32)}.json`);
    writeFileSync(file, 'not json at all');
    const result = await runCli(['history', 'delete', '--all', '--yes'], { env: home.env });
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, /a conversation file that could not be read: records not counted, 15 bytes/);
    assert.equal(existsSync(file), false);
  });
});
