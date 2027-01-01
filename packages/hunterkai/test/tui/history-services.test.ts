/**
 * The app's real services list and delete stored conversations in the user's state directory, and
 * only there.
 */

import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';

import { HistoryStore, historyFile } from '../../src/chat/history.js';
import { commandContext } from '../../src/commands/context.js';
import type { CliIo } from '../../src/io.js';
import { engineServices } from '../../src/tui/engine-services.js';
import { tempDir, testHome } from '../support/helpers.js';

async function store(stateDir: string, root: string): Promise<string> {
  const { store: history } = await HistoryStore.open(stateDir, root, process.platform);
  history.append({ kind: 'user', at: '2026-11-12T10:00:00Z', text: 'question' });
  await history.save();
  return historyFile(stateDir, root, process.platform);
}

function services() {
  const home = testHome();
  const io: CliIo = {
    stdin: new PassThrough(),
    stdout: new PassThrough(),
    stderr: new PassThrough(),
    env: home.env,
    cwd: tempDir('hunterkai-app-folder-'),
    platform: process.platform,
    arch: process.arch,
    now: () => new Date(),
  };
  return { home, app: engineServices(commandContext(io, {})) };
}

describe('the app services for stored conversations', () => {
  it("list one folder's conversation, or every one, and delete exactly the listed files", async () => {
    const { home, app } = services();
    const alpha = tempDir('hunterkai-app-alpha-');
    const beta = tempDir('hunterkai-app-beta-');
    const alphaFile = await store(home.stateDir, alpha);
    const betaFile = await store(home.stateDir, beta);
    try {
      const here = await app.storedConversations(alpha, false);
      assert.deepEqual(here.map((e) => [e.root, e.records, e.file]), [[alpha, 1, alphaFile]]);
      assert.equal((await app.storedConversations(alpha, true)).length, 2);

      const result = await app.deleteConversations(here);
      assert.equal(result.removed.length, 1);
      assert.equal(existsSync(alphaFile), false);
      assert.ok(existsSync(betaFile), "the other folder's conversation stays");
      assert.deepEqual(await app.storedConversations(alpha, false), []);
    } finally {
      await app.close();
    }
  });

  it('refuse to delete a file that is not one of their conversations', async () => {
    const { home, app } = services();
    const file = await store(home.stateDir, tempDir('hunterkai-app-forged-'));
    try {
      const [entry] = await app.storedConversations('/anywhere', true);
      assert.ok(entry);
      const result = await app.deleteConversations([{ ...entry, file: `${file}.bak` }]);
      assert.equal(result.removed.length, 0);
      assert.equal(result.failed.length, 1);
      assert.ok(existsSync(file));
    } finally {
      await app.close();
    }
  });
});
