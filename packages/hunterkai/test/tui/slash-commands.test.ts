import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { InputHistory } from '../../src/tui/input-history.js';
import {
  applyEditKey,
  cleanInsert,
  deleteWordBackward,
  editAtEnd,
  insertText,
  isEnter,
  moveCursor,
  splitAtEnter,
} from '../../src/tui/line-editor.js';
import { MAX_INPUT_CHARS, SLASH_COMMANDS, asWord, listedCommands, parseInput, suggest as suggestFor, typedWords } from '../../src/tui/slash-commands.js';
import { EVERY_FEATURE, NO_MODEL_FEATURES } from '../support/app-fakes.js';
import type { Key } from 'ink';

/** Suggestions in a version of the app with every feature. */
const suggest = (input: string, ids: readonly string[] = []) => suggestFor(input, ids, EVERY_FEATURE);

function key(change: Partial<Key> = {}): Key {
  return {
    upArrow: false,
    downArrow: false,
    leftArrow: false,
    rightArrow: false,
    pageDown: false,
    pageUp: false,
    home: false,
    end: false,
    return: false,
    escape: false,
    ctrl: false,
    shift: false,
    tab: false,
    backspace: false,
    delete: false,
    meta: false,
    super: false,
    hyper: false,
    capsLock: false,
    numLock: false,
    ...change,
  };
}

describe('the words after a command', () => {
  const words = (rest: string, platform: NodeJS.Platform = 'linux'): string[] => typedWords(rest, platform).map(({ text }) => text);

  it('are taken as a shell takes them', () => {
    assert.deepEqual(words('  my   shop '), ['my', 'shop']);
    assert.deepEqual(words('"my shop" --diff main'), ['my shop', '--diff', 'main']);
    assert.deepEqual(words("'/work/it is \"mine\"'"), ['/work/it is "mine"']);
    assert.deepEqual(words('my\\ shop\\ \\(1\\) end'), ['my shop (1)', 'end']);
    assert.deepEqual(typedWords('a\\ b c', 'darwin').map(({ exact }) => exact), [true, false]);
    assert.deepEqual(words(''), []);
  });

  it('keep a backslash that separates folders, and a quote that nobody closed', () => {
    assert.deepEqual(words('C:\\work\\ shop', 'win32'), ['C:\\work\\', 'shop']);
    assert.deepEqual(words('"C:\\my shop"', 'win32'), ['C:\\my shop']);
    assert.deepEqual(words("it's mine"), ["it's", 'mine']);
    assert.deepEqual(words('"my shop'), ['"my', 'shop']);
    assert.deepEqual(words('src\\app'), ['src\\app'], 'before a letter it says nothing');
  });

  it('hold any path, as one word', () => {
    for (const platform of ['linux', 'win32'] as const) {
      for (const path of ['../shop', '../my shop', '-old', "it's mine", 'C:\\my shop\\', '~/my shop', 'a\\b', 'a "b" c', ...(platform === 'win32' ? [] : ['a\\ b', `both " and ' \u{1f600}`, 'two\nrows'])]) {
        const typed = asWord(path, platform);
        const [word, ...more] = typedWords(typed, platform);
        assert.deepEqual([word?.text, more.length], [path, 0], `${platform}: ${typed}`);
        assert.ok(!typed.startsWith('-'), typed);
      }
    }
    assert.equal(asWord('../shop', 'linux'), '../shop');
    assert.equal(asWord('C:\\shop', 'win32'), 'C:\\shop');
    assert.equal(asWord('../my shop', 'linux'), '"../my shop"');
  });

  it('are read in time, whatever was pasted', () => {
    assert.equal(words("'a ".repeat(30_000)).length, 30_000);
  });
});

describe('slash command parsing', () => {
  it('parses commands, arguments and the rest of the line', () => {
    assert.deepEqual(parseInput('/scan'), { kind: 'command', name: 'scan', args: [], rest: '' });
    assert.deepEqual(parseInput('  /SCAN  src/app  '), { kind: 'command', name: 'scan', args: ['src/app'], rest: 'src/app' });
    assert.deepEqual(parseInput('/dismiss HK-0001 test helper only'), {
      kind: 'command',
      name: 'dismiss',
      args: ['HK-0001', 'test', 'helper', 'only'],
      rest: 'HK-0001 test helper only',
    });
  });

  it('accepts aliases', () => {
    assert.equal((parseInput('/quit') as { name: string }).name, 'exit');
    assert.equal((parseInput('/?') as { name: string }).name, 'help');
  });

  it('sends everything else to the chat, with // for a leading slash', () => {
    assert.deepEqual(parseInput('why is HK-0002 a candidate?'), { kind: 'chat', text: 'why is HK-0002 a candidate?' });
    assert.deepEqual(parseInput('//etc/hosts is read'), { kind: 'chat', text: '/etc/hosts is read' });
    assert.deepEqual(parseInput('   '), { kind: 'empty' });
  });

  it('reports unknown commands and a bare slash', () => {
    assert.deepEqual(parseInput('/nope now'), { kind: 'unknown', name: 'nope' });
    assert.deepEqual(parseInput('/'), { kind: 'unknown', name: '' });
  });

  it('bounds hostile input', () => {
    const huge = parseInput(`/scan ${'a '.repeat(MAX_INPUT_CHARS)}`);
    assert.equal(huge.kind, 'command');
    if (huge.kind === 'command') assert.ok(huge.args.length <= 64);
    const chat = parseInput('x'.repeat(MAX_INPUT_CHARS * 2));
    assert.equal(chat.kind === 'chat' ? chat.text.length : 0, MAX_INPUT_CHARS);
  });
});

describe('slash command autocomplete', () => {
  it('lists every command for a bare slash, in registry order', () => {
    const all = suggest('/');
    assert.deepEqual(all.map((s) => s.label), SLASH_COMMANDS.map((c) => `/${c.name}`));
    assert.equal(all[0]?.usage, '/scan [path] [--diff <base>]');
    assert.equal(all[1]?.usage, undefined, '/findings takes nothing');
  });

  it('describes every command on one row of a menu and of the help at 80 columns', () => {
    for (const { name, summary } of SLASH_COMMANDS) assert.ok(summary.length <= 52, `${name}: ${summary.length} characters`);
  });

  it('completes by prefix, marking which completions can run as they are', () => {
    const fi = suggest('/fi');
    assert.deepEqual(
      fi.map((s) => s.value),
      ['/findings', '/fix '],
    );
    assert.equal(fi[0]?.complete, true);
    assert.equal(fi[1]?.complete, false, '/fix needs an id');
    assert.deepEqual(suggest('/EX').map((s) => s.value), ['/explain ', '/exit']);
    assert.deepEqual(suggest('/zzz'), []);
    assert.deepEqual(suggest('/ro').map((s) => s.usage), ['/routes [page|next|prev|pointers]']);
    assert.deepEqual(suggest('/po').map((s) => s.value), ['/policy ']);
    assert.equal(suggest('/po')[0]?.complete, true, '/policy shows the status without an argument');
  });

  it('offers finding ids of the last scan after /explain, /fix and /dismiss', () => {
    const ids = ['HK-0001', 'HK-0002', 'HK-0010'];
    assert.deepEqual(suggest('/explain hk-000', ids).map((s) => s.value), ['/explain HK-0001', '/explain HK-0002']);
    assert.deepEqual(suggest('/dismiss HK-001', ids).map((s) => s.value), ['/dismiss HK-0010 ']);
    const words = new Map([['HK-0010', 'high · SQL injection · app/db.py:31']]);
    assert.deepEqual(suggestFor('/handover HK-00', ids, NO_MODEL_FEATURES, words).map((s) => s.hint), ['', '', 'high · SQL injection · app/db.py:31']);
    assert.deepEqual(suggest('/handover ', ids).map((s) => s.value), ['/handover', '/handover file', '/handover check', '/handover HK-0001', '/handover HK-0002', '/handover HK-0010']);
    assert.deepEqual(suggest('/handover ch', ids).map((s) => s.value), ['/handover check']);
    assert.deepEqual(suggest('/handover '), [], 'nothing to hand over yet');
    assert.deepEqual(suggest('/scan HK', ids), []);
    assert.deepEqual(suggest('/explain HK-0001 more', ids), []);
    assert.deepEqual(suggest('/explain HK-0001', ids), [], 'an exact id needs no suggestion');
  });

  it('suggests nothing for chat text', () => {
    assert.deepEqual(suggest('hello /scan'), []);
    assert.deepEqual(suggest('//scan'), []);
  });
});

describe('the commands of a version', () => {
  const names = (features: Parameters<typeof listedCommands>[0]) => listedCommands(features).map((c) => c.name);

  it('are all of them when it has every feature', () => {
    assert.deepEqual(names(EVERY_FEATURE), SLASH_COMMANDS.map((c) => c.name));
    assert.equal(listedCommands(EVERY_FEATURE).find((c) => c.name === 'mode')?.args, '[offline|byok|local|agent]');
  });

  it('leave out what only a model of its own would use when it has none', () => {
    const left = SLASH_COMMANDS.map((c) => c.name).filter((name) => !names(NO_MODEL_FEATURES).includes(name));
    assert.deepEqual(left, ['fix', 'history', 'budget', 'model']);
    assert.equal(listedCommands(NO_MODEL_FEATURES).find((c) => c.name === 'mode')?.args, '[offline|agent]');
  });

  it('keep the two features apart', () => {
    assert.ok(!names({ fix: false, ownKeyChat: true }).includes('fix'));
    assert.ok(names({ fix: false, ownKeyChat: true }).includes('budget'));
    assert.ok(names({ fix: true, ownKeyChat: false }).includes('fix'));
    assert.ok(names({ fix: true, ownKeyChat: false }).includes('model'));
  });

  it('are the only ones suggested, and still parse when they are not listed', () => {
    const offered = (input: string, ids: readonly string[] = []) => suggestFor(input, ids, NO_MODEL_FEATURES).map((s) => s.value);
    assert.deepEqual(offered('/fi'), ['/findings']);
    assert.deepEqual(offered('/fix '), []);
    assert.deepEqual(offered('/fix HK', ['HK-0001']), [], 'no finding id is offered for a command that is not there');
    assert.deepEqual(offered('/explain HK', ['HK-0001']), ['/explain HK-0001']);
    assert.deepEqual(offered('/bud'), []);
    assert.deepEqual(parseInput('/fix HK-0001'), { kind: 'command', name: 'fix', args: ['HK-0001'], rest: 'HK-0001' });
  });
});

describe('input history', () => {
  it('walks back and forth and restores the draft', () => {
    const history = new InputHistory();
    history.push('/scan');
    history.push('first question');
    history.push('first question');
    assert.equal(history.size, 2, 'a repeat of the newest entry is not added');
    assert.equal(history.previous('draft'), 'first question');
    assert.equal(history.previous('ignored'), '/scan');
    assert.equal(history.previous('ignored'), undefined);
    assert.equal(history.next(), 'first question');
    assert.equal(history.next(), 'draft');
    assert.equal(history.next(), undefined);
  });

  it('keeps a bounded number of entries and skips empty ones', () => {
    const history = new InputHistory(3);
    for (const entry of ['a', '', 'b', 'c', 'd']) history.push(entry);
    assert.equal(history.size, 3);
    assert.equal(history.previous(''), 'd');
    assert.equal(history.previous(''), 'c');
    assert.equal(history.previous(''), 'b');
    assert.equal(history.previous(''), undefined);
  });
});

describe('line editing', () => {
  it('inserts, moves and deletes by code point', () => {
    let state = editAtEnd('ab');
    state = moveCursor(state, -1);
    state = insertText(state, '😀', 100);
    assert.deepEqual(state, { value: 'a😀b', cursor: 2 });
    state = applyEditKey(state, '', key({ backspace: true }), { maxChars: 100, multiline: false }) ?? state;
    assert.deepEqual(state, { value: 'ab', cursor: 1 });
    state = applyEditKey(state, '', key({ delete: true }), { maxChars: 100, multiline: false }) ?? state;
    assert.deepEqual(state, { value: 'a', cursor: 1 });
  });

  it('supports the usual control keys', () => {
    const opts = { maxChars: 100, multiline: false };
    const start = editAtEnd('scan the folder');
    assert.equal(applyEditKey(start, 'a', key({ ctrl: true }), opts)?.cursor, 0);
    assert.equal(applyEditKey(start, 'w', key({ ctrl: true }), opts)?.value, 'scan the ');
    assert.equal(applyEditKey(start, 'u', key({ ctrl: true }), opts)?.value, '');
    assert.equal(applyEditKey(start, '', key({ return: true }), opts), undefined);
    assert.equal(deleteWordBackward(editAtEnd('one two  ')).value, 'one ');
  });

  it('finds every Enter in a chunk of typed input', () => {
    assert.deepEqual(splitAtEnter('/help'), ['/help']);
    assert.deepEqual(splitAtEnter('/help\r'), ['/help', '']);
    assert.deepEqual(splitAtEnter('a\r\nb\nc'), ['a', 'b', 'c']);
    assert.equal(isEnter('\r', key({ return: true })), true);
    assert.equal(isEnter('\r\r', key()), true, 'two presses in one chunk');
    assert.equal(isEnter('a\r', key()), false);
    assert.equal(isEnter('', key()), false);
  });

  it('never inserts control characters or escape sequences', () => {
    assert.equal(cleanInsert('a\u001b[31mb\u0007c\r\nd', false), 'abc d');
    assert.equal(cleanInsert('a\r\nb', true), 'a\nb');
    const state = applyEditKey(editAtEnd(''), '\u0000\u0008', key(), { maxChars: 10, multiline: false });
    assert.equal(state, undefined);
  });

  it('respects the length bound', () => {
    assert.equal(insertText(editAtEnd('abc'), 'defgh', 5).value, 'abcde');
    assert.deepEqual(insertText(editAtEnd('abcde'), 'x', 5), editAtEnd('abcde'));
  });
});
