/**
 * Listing and deleting stored conversations: exactly the named files go, nothing else does, and the
 * words that describe them are safe to print.
 */

import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import {
  HistoryStore,
  historyDir,
  historyFile,
  listChatHistories,
  removeChatHistories,
  type StoredHistory,
} from '../../src/chat/history.js';
import {
  HISTORY_KEPT_NOTE,
  MAX_NAMED_CONVERSATIONS,
  deletionQuestionLines,
  deletionResultLines,
  describeConversation,
  formatBytes,
  listConversationLines,
} from '../../src/chat/history-report.js';
import { escapeLine } from '../../src/escape.js';
import { tempDir } from '../support/helpers.js';

const platform = process.platform;
const escape = (text: string): string => escapeLine(text, 500);

/** Store a conversation of `turns` question-and-answer pairs about `root`. */
async function store(stateDir: string, root: string, turns = 1): Promise<void> {
  const { store: history } = await HistoryStore.open(stateDir, root, platform);
  for (let i = 0; i < turns; i++) {
    history.append({ kind: 'user', at: '2026-11-12T10:00:00Z', text: `question ${i}` });
    history.append({ kind: 'assistant', at: '2026-11-12T10:00:01Z', parts: [{ type: 'text', text: `answer ${i}` }] });
  }
  await history.save();
}

describe('listing stored conversations', () => {
  it('lists one repository with its record count and size, and changes nothing', async () => {
    const stateDir = tempDir('hunterkai-history-');
    await store(stateDir, '/work/alpha', 3);
    await store(stateDir, '/work/beta');
    const [entry, ...rest] = await listChatHistories(stateDir, { root: '/work/alpha', platform });
    assert.equal(rest.length, 0);
    assert.equal(entry?.root, '/work/alpha');
    assert.equal(entry?.records, 6);
    assert.equal(entry?.file, historyFile(stateDir, '/work/alpha', platform));
    assert.ok((entry?.bytes ?? 0) > 100);
    assert.equal(readdirSync(historyDir(stateDir)).length, 2, 'listing deletes nothing');
  });

  it('lists every repository in a stable order', async () => {
    const stateDir = tempDir('hunterkai-history-');
    for (const root of ['/work/one', '/work/two', '/work/three']) await store(stateDir, root);
    const all = await listChatHistories(stateDir, { platform });
    assert.deepEqual(all.map((e) => path.basename(e.file)), [...all.map((e) => path.basename(e.file))].sort());
    assert.deepEqual(all.map((e) => e.root).sort(), ['/work/one', '/work/three', '/work/two']);
  });

  it('lists nothing when nothing is stored, with or without the directory', async () => {
    const stateDir = tempDir('hunterkai-history-');
    assert.deepEqual(await listChatHistories(stateDir, { platform }), []);
    assert.deepEqual(await listChatHistories(stateDir, { root: '/work/none', platform }), []);
    mkdirSync(historyDir(stateDir), { recursive: true });
    assert.deepEqual(await listChatHistories(stateDir, { platform }), []);
  });

  it('lists a file it cannot read, with its size, so it can still be deleted', async () => {
    const stateDir = tempDir('hunterkai-history-');
    mkdirSync(historyDir(stateDir), { recursive: true });
    const name = `${'a'.repeat(32)}.json`;
    writeFileSync(path.join(historyDir(stateDir), name), '{"version": 99}');
    writeFileSync(path.join(historyDir(stateDir), 'notes.txt'), 'not a history file');
    const all = await listChatHistories(stateDir, { platform });
    assert.equal(all.length, 1, 'only files named like histories are listed');
    assert.equal(all[0]?.root, undefined);
    assert.equal(all[0]?.records, undefined);
    assert.equal(all[0]?.bytes, 15);
  });

  it('does not list a directory or a link that has a history file name', async () => {
    const stateDir = tempDir('hunterkai-history-');
    mkdirSync(path.join(historyDir(stateDir), `${'b'.repeat(32)}.json`), { recursive: true });
    assert.deepEqual(await listChatHistories(stateDir, { platform }), []);
  });
});

describe('removing stored conversations', () => {
  it('removes exactly the listed files and reports each', async () => {
    const stateDir = tempDir('hunterkai-history-');
    await store(stateDir, '/work/alpha');
    await store(stateDir, '/work/beta');
    const [alpha] = await listChatHistories(stateDir, { root: '/work/alpha', platform });
    assert.ok(alpha);
    const result = await removeChatHistories(stateDir, [alpha]);
    assert.deepEqual(result.removed.map((e) => e.root), ['/work/alpha']);
    assert.equal(result.gone.length + result.failed.length, 0);
    assert.equal(existsSync(alpha.file), false);
    assert.equal((await listChatHistories(stateDir, { platform })).length, 1, 'the other repository keeps its conversation');
  });

  it('says a file was already gone instead of claiming it deleted it', async () => {
    const stateDir = tempDir('hunterkai-history-');
    await store(stateDir, '/work/alpha');
    const listed = await listChatHistories(stateDir, { platform });
    assert.equal((await removeChatHistories(stateDir, listed)).removed.length, 1);
    const again = await removeChatHistories(stateDir, listed);
    assert.equal(again.removed.length, 0);
    assert.equal(again.gone.length, 1);
  });

  it('refuses any file that is not a history file of the state directory', async () => {
    const stateDir = tempDir('hunterkai-history-');
    const outside = tempDir('hunterkai-outside-');
    const target = path.join(outside, `${'c'.repeat(32)}.json`);
    writeFileSync(target, 'keep me');
    const inside = path.join(historyDir(stateDir), 'settings.json');
    mkdirSync(historyDir(stateDir), { recursive: true });
    writeFileSync(inside, 'keep me too');
    const forged: StoredHistory[] = [
      { file: target, root: undefined, records: undefined, bytes: 7 },
      { file: inside, root: undefined, records: undefined, bytes: 11 },
      { file: path.join(historyDir(stateDir), '..', '..', 'config.json'), root: undefined, records: undefined, bytes: 0 },
    ];
    const result = await removeChatHistories(stateDir, forged);
    assert.equal(result.removed.length, 0);
    assert.equal(result.failed.length, 3);
    assert.ok(existsSync(target) && existsSync(inside), 'nothing outside the history files was touched');
  });
});

describe('the words about stored conversations', () => {
  const entry = (extra: Partial<StoredHistory> = {}): StoredHistory => ({
    file: '/state/chat/history/0123456789abcdef0123456789abcdef.json',
    root: '/work/alpha',
    records: 12,
    bytes: 18_700,
    ...extra,
  });

  it('formats sizes in whole bytes, KiB and MiB', () => {
    assert.equal(formatBytes(1), '1 byte');
    assert.equal(formatBytes(812), '812 bytes');
    assert.equal(formatBytes(18_700), '18.3 KiB');
    assert.equal(formatBytes(2 * 1024 * 1024), '2.0 MiB');
    assert.equal(formatBytes(Number.NaN), 'unknown size');
    assert.equal(formatBytes(-1), 'unknown size');
  });

  it('describes a conversation by repository, records, size and file', () => {
    assert.equal(
      describeConversation(entry(), escape),
      '/work/alpha: 12 records, 18.3 KiB (file /state/chat/history/0123456789abcdef0123456789abcdef.json)',
    );
    assert.match(describeConversation(entry({ records: 1 }), escape), /: 1 record, /);
    assert.match(describeConversation(entry({ root: undefined, records: undefined }), escape), /^a conversation file that could not be read: records not counted, /);
  });

  it('escapes a repository path that holds control characters', () => {
    const line = describeConversation(entry({ root: '/work/\u001b[2Jevil\u202e' }), escape);
    assert.ok(!/[\u001b\u202e]/.test(line), line);
    assert.match(line, /\\u\{1b\}\[2Jevil\\u\{202e\}/);
  });

  it('names at most 20 conversations, then counts the rest', () => {
    const many = Array.from({ length: MAX_NAMED_CONVERSATIONS + 5 }, (_, i) => entry({ root: `/work/r${i}` }));
    const lines = listConversationLines(many, escape);
    assert.equal(lines.length, MAX_NAMED_CONVERSATIONS + 1);
    assert.equal(lines.at(-1), '  and 5 more');
  });

  it('asks about one folder or every repository, and says what stays', () => {
    const one = deletionQuestionLines([entry()], 'folder', escape);
    assert.equal(one[0], 'This deletes the stored conversation about this repository:');
    assert.equal(one.at(-1), HISTORY_KEPT_NOTE);
    const all = deletionQuestionLines([entry(), entry({ root: '/work/beta' })], 'all', escape);
    assert.equal(all[0], 'This deletes 2 stored conversations, one per repository:');
    assert.match(HISTORY_KEPT_NOTE, /Scan results, fix backups, remembered fix consents and your settings are not touched/);
  });

  it('reports what was deleted, what was already gone and what failed', () => {
    const done = deletionResultLines({ removed: [entry()], gone: [], failed: [] }, escape);
    assert.equal(done[0], 'Deleted 1 stored conversation:');
    assert.match(done[1] ?? '', /\/work\/alpha: 12 records/);
    const mixed = deletionResultLines(
      { removed: [], gone: [entry()], failed: [{ entry: entry({ root: '/work/beta' }), message: 'EPERM: operation not permitted' }] },
      escape,
    );
    assert.equal(mixed[0], 'Nothing was deleted.');
    assert.ok(mixed.includes('1 conversation was already gone.'));
    assert.ok(mixed.some((line) => line.startsWith('Could not delete /work/beta') && line.endsWith('EPERM: operation not permitted')));
  });
});
